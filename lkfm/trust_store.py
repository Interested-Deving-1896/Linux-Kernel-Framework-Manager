"""Persistent, append-only-audited public trust-root metadata store.

This store persists public trust records only. Every write requires an injected
authorization verifier and optimistic version check. The local hash chain is
tamper-evident, not tamper-proof; production deployments must checkpoint it
outside this database.
"""
from __future__ import annotations
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

AuthorizationVerifier = Callable[[str, Mapping[str, Any] | None, Mapping[str, Any], Mapping[str, Any]], bool]


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(dict(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def _hash(value: Mapping[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(_canonical(value)).hexdigest()


class SQLiteTrustRootStore:
    """SQLite-backed trust-root store with mandatory authorization and CAS."""

    def __init__(self, database_path: str | Path, *, authorization_verifier: AuthorizationVerifier):
        if not callable(authorization_verifier):
            raise TypeError("authorization_verifier is required")
        self._path = Path(database_path)
        if self._path.exists() and self._path.is_symlink():
            raise ValueError("trust store database path must not be a symlink")
        if not self._path.parent.exists() or not self._path.parent.is_dir():
            raise ValueError("trust store parent directory must already exist")
        self._authorization_verifier = authorization_verifier
        schema_path = Path(__file__).resolve().parent.parent / "schemas" / "lkfm" / "trust-root-record.schema.json"
        self._schema = json.loads(schema_path.read_text(encoding="utf-8"))
        self._validator = Draft202012Validator(self._schema, format_checker=FormatChecker())
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._path, timeout=10, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA synchronous = FULL")
        connection.execute("PRAGMA secure_delete = ON")
        return connection

    def _secure_permissions(self) -> None:
        for candidate in (self._path, Path(str(self._path) + "-wal"), Path(str(self._path) + "-shm")):
            try:
                if candidate.exists():
                    os.chmod(candidate, 0o600)
            except OSError:
                pass

    def _initialize(self) -> None:
        connection = self._connect()
        try:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS trust_roots (
                    root_id TEXT PRIMARY KEY,
                    key_fingerprint TEXT NOT NULL UNIQUE,
                    record_json TEXT NOT NULL,
                    version INTEGER NOT NULL CHECK(version > 0)
                );
                CREATE TABLE IF NOT EXISTS trust_root_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    root_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    record_sha256 TEXT NOT NULL,
                    previous_event_sha256 TEXT,
                    event_sha256 TEXT NOT NULL
                );
            """)
            self._secure_permissions()
        finally:
            connection.close()

    def _validate(self, record: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(record, Mapping):
            raise ValueError("trust-root record must be a mapping")
        value = dict(record)
        self._validator.validate(value)
        before = datetime.fromisoformat(value["not_before"].replace("Z", "+00:00"))
        after = datetime.fromisoformat(value["not_after"].replace("Z", "+00:00"))
        if before.tzinfo is None or after.tzinfo is None or after <= before:
            raise ValueError("trust-root validity window must be offset-aware and increasing")
        return value

    def get(self, root_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT record_json FROM trust_roots WHERE root_id = ?", (root_id,)
            ).fetchone()
        return json.loads(row["record_json"]) if row else None

    def resolve(self, key_fingerprint: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT record_json FROM trust_roots WHERE key_fingerprint = ?", (key_fingerprint,)
            ).fetchone()
        return json.loads(row["record_json"]) if row else None

    def put(
        self, record: Mapping[str, Any], *, expected_version: int | None,
        authorization: Mapping[str, Any],
    ) -> int:
        """Create/update one root; every write requires signed authorization.

        expected_version=None means create-only. An integer means update only
        when the stored version matches exactly. There is no delete operation.
        """
        proposed = self._validate(record)
        if not isinstance(authorization, Mapping) or not authorization:
            raise PermissionError("operation-scoped authorization evidence is required")
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            current_row = connection.execute(
                "SELECT record_json, version FROM trust_roots WHERE root_id = ?",
                (proposed["root_id"],),
            ).fetchone()
            current = json.loads(current_row["record_json"]) if current_row else None
            current_version = current_row["version"] if current_row else None
            if current is None:
                if expected_version is not None:
                    raise RuntimeError("trust-root create conflict: root already absent")
                next_version, action = 1, "created"
            else:
                if not isinstance(expected_version, int) or isinstance(expected_version, bool) or expected_version != current_version:
                    raise RuntimeError("trust-root version conflict; refresh before retrying")
                if current["key_fingerprint"] != proposed["key_fingerprint"]:
                    raise ValueError("a root's key fingerprint is immutable; create a superseding root")
                if current["status"] in ("revoked", "retired") and proposed["status"] != current["status"]:
                    raise ValueError("revoked and retired roots cannot be reactivated")
                next_version, action = current_version + 1, "updated"
            try:
                authorized = self._authorization_verifier(action, current, proposed, authorization)
            except Exception as exc:
                raise PermissionError("trust-root authorization verification failed") from exc
            if authorized is not True:
                raise PermissionError("trust-root write is not authorized")
            record_json = _canonical(proposed).decode("utf-8")
            connection.execute(
                "INSERT INTO trust_roots(root_id,key_fingerprint,record_json,version) VALUES(?,?,?,?) "
                "ON CONFLICT(root_id) DO UPDATE SET record_json=excluded.record_json, version=excluded.version",
                (proposed["root_id"], proposed["key_fingerprint"], record_json, next_version),
            )
            previous = connection.execute(
                "SELECT event_sha256 FROM trust_root_events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            previous_hash = previous["event_sha256"] if previous else None
            cursor = connection.execute(
                "INSERT INTO trust_root_events(root_id,version,action,record_sha256,previous_event_sha256,event_sha256) "
                "VALUES(?,?,?,?,?,?)",
                (proposed["root_id"], next_version, action, _hash(proposed), previous_hash, "pending"),
            )
            sequence = cursor.lastrowid
            event = {
                "sequence": sequence, "root_id": proposed["root_id"], "version": next_version,
                "action": action, "record_sha256": _hash(proposed),
                "previous_event_sha256": previous_hash,
            }
            connection.execute(
                "UPDATE trust_root_events SET event_sha256=? WHERE sequence=?",
                (_hash(event), sequence),
            )
            connection.commit()
            self._secure_permissions()
            return next_version
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def verify_audit_chain(self) -> bool:
        """Verify sequence, previous-hash links, and event hashes."""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT sequence,root_id,version,action,record_sha256,previous_event_sha256,event_sha256 "
                "FROM trust_root_events ORDER BY sequence"
            ).fetchall()
        previous_hash = None
        latest_by_root = {}
        for row in rows:
            event = {
                "sequence": row["sequence"], "root_id": row["root_id"],
                "version": row["version"], "action": row["action"],
                "record_sha256": row["record_sha256"],
                "previous_event_sha256": row["previous_event_sha256"],
            }
            if row["previous_event_sha256"] != previous_hash or row["event_sha256"] != _hash(event):
                return False
            previous_hash = row["event_sha256"]
            latest_by_root[row["root_id"]] = row["record_sha256"]
        with self._connect() as connection:
            current_rows = connection.execute("SELECT root_id, record_json FROM trust_roots").fetchall()
        current_by_root = {row["root_id"]: _hash(json.loads(row["record_json"])) for row in current_rows}
        return current_by_root == latest_by_root
