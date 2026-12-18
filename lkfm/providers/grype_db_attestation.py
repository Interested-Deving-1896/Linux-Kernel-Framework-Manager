"""Verify an LKFM-authorized publisher statement for exact Grype DB bytes."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
from typing import Any

from lkfm.providers.grype_db import verify_grype_database_archive

_FINGERPRINT = re.compile(r"^sha256:[0-9a-f]{64}$")
_REQUIRED = {
    "schema_version", "purpose", "publisher_identity", "manifest_sha256",
    "archive_sha256", "database_id", "schema_version_upstream", "built",
    "issued_at", "signer_fingerprint", "signature",
}


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        dict(value), sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False,
    ).encode("utf-8")


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _parse_time(value: Any, field: str = "issued_at") -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc)


def verify_grype_database_publisher_statement(
    manifest_bytes: bytes,
    archive_bytes: bytes,
    statement: Mapping[str, Any],
    *,
    signature_verifier: Callable[[bytes, str, str], bool],
    trusted_publishers: Mapping[str, str],
    now: datetime | None = None,
    max_age: timedelta = timedelta(days=7),
    future_skew: timedelta = timedelta(minutes=5),
) -> dict[str, Any]:
    """Verify exact bytes against an independently provisioned signer-to-publisher pin map."""
    if not isinstance(statement, Mapping) or set(statement) != _REQUIRED:
        raise ValueError("publisher statement has missing, unexpected, or unsupported fields")
    if statement.get("schema_version") != 1 or isinstance(statement.get("schema_version"), bool):
        raise ValueError("unsupported publisher statement schema")
    if statement.get("purpose") != "lkfm.grype-database-snapshot":
        raise ValueError("publisher statement purpose is invalid")
    if not isinstance(manifest_bytes, bytes) or not manifest_bytes:
        raise ValueError("exact non-empty manifest bytes are required")
    if not isinstance(archive_bytes, bytes) or not archive_bytes:
        raise ValueError("exact non-empty archive bytes are required")
    if not callable(signature_verifier) or not isinstance(trusted_publishers, Mapping):
        raise TypeError("a trusted signature verifier and publisher pin map are required")
    if not isinstance(max_age, timedelta) or max_age < timedelta(0):
        raise ValueError("max_age must be a non-negative timedelta")
    if not isinstance(future_skew, timedelta) or future_skew < timedelta(0):
        raise ValueError("future_skew must be a non-negative timedelta")
    if now is not None and (not isinstance(now, datetime) or now.tzinfo is None):
        raise ValueError("verification clock must be a timezone-aware datetime")

    publisher_identity = statement.get("publisher_identity")
    database_id = statement.get("database_id")
    upstream_schema = statement.get("schema_version_upstream")
    built = statement.get("built")
    if not isinstance(publisher_identity, str) or not publisher_identity.strip():
        raise ValueError("publisher_identity must be a non-empty string")
    if not isinstance(database_id, str) or not database_id.strip():
        raise ValueError("database_id must be a non-empty string")
    if isinstance(upstream_schema, bool) or not isinstance(upstream_schema, int) or upstream_schema < 1:
        raise ValueError("schema_version_upstream must be a positive integer")
    if not isinstance(built, str):
        raise ValueError("built must be an ISO-8601 timestamp")
    _parse_time(built, "built")

    database = verify_grype_database_archive(archive_bytes, manifest_bytes)
    fingerprint = statement.get("signer_fingerprint")
    if not isinstance(fingerprint, str) or not _FINGERPRINT.fullmatch(fingerprint):
        raise ValueError("signer fingerprint is malformed")
    publisher = trusted_publishers.get(fingerprint)
    if not isinstance(publisher, str) or not publisher.strip():
        raise PermissionError("signer is not pinned to an authorized database publisher")
    if publisher_identity != publisher:
        raise PermissionError("statement publisher identity does not match the independent signer pin")

    expected = {
        "manifest_sha256": _sha256(manifest_bytes),
        "archive_sha256": _sha256(archive_bytes),
        "database_id": database["database_id"],
        "schema_version_upstream": database["schema_version"],
        "built": database["built"],
    }
    if any(statement.get(key) != value for key, value in expected.items()):
        raise ValueError("publisher statement does not bind the exact manifest and archive metadata")

    issued_at = _parse_time(statement.get("issued_at"))
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if issued_at > current + future_skew:
        raise ValueError("publisher statement is from the future")
    if current - issued_at > max_age:
        raise ValueError("publisher statement is stale")

    payload = {key: value for key, value in statement.items() if key != "signature"}
    signature = statement.get("signature")
    if not isinstance(signature, str) or not signature:
        raise ValueError("publisher statement signature is missing")
    try:
        valid = signature_verifier(_canonical(payload), fingerprint, signature)
    except Exception as exc:
        raise RuntimeError("publisher signature verification is unavailable") from exc
    if valid is not True:
        raise PermissionError("publisher statement signature is invalid or untrusted")

    return {
        "status": "verified",
        "publisher_identity": publisher,
        "signer_fingerprint": fingerprint,
        "manifest_sha256": expected["manifest_sha256"],
        "archive_sha256": expected["archive_sha256"],
        "database_id": database["database_id"],
        "database_schema_version": database["schema_version"],
        "database_built": database["built"],
        "statement_sha256": _sha256(_canonical(statement)),
        "signature_verified": True,
        "identity_pin_source": "independently_provisioned",
    }
