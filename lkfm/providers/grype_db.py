"""Integrity checks for Grype v6 database distribution snapshots.

The adapter verifies archive bytes against a supplied distribution manifest.
It does not authenticate the manifest publisher; the existing LKFM signed
attestation must bind the exact archive bytes to an independently trusted key.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from datetime import datetime
from typing import Any
from urllib.parse import urlparse


_SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _parse_manifest(manifest_bytes: bytes) -> Mapping[str, Any]:
    if not isinstance(manifest_bytes, bytes) or not manifest_bytes:
        raise ValueError("manifest_bytes must contain exact non-empty UTF-8 JSON")
    try:
        value = json.loads(manifest_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Grype distribution manifest must be valid UTF-8 JSON") from exc
    if not isinstance(value, Mapping):
        raise ValueError("Grype distribution manifest root must be an object")
    return value


def verify_grype_database_archive(
    archive_bytes: bytes,
    manifest_bytes: bytes,
) -> dict[str, Any]:
    """Verify the exact Grype v6 archive bytes against latest.json metadata."""
    if not isinstance(archive_bytes, bytes) or not archive_bytes:
        raise ValueError("archive_bytes must contain the exact non-empty database archive")
    manifest = _parse_manifest(manifest_bytes)
    required = ("schemaVersion", "built", "checksum", "url")
    if any(key not in manifest for key in required):
        raise ValueError("Grype distribution manifest is missing required metadata")

    schema_version = manifest.get("schemaVersion")
    if not isinstance(schema_version, int) or isinstance(schema_version, bool) or schema_version < 1:
        raise ValueError("schemaVersion must be a positive integer")
    built = manifest.get("built")
    if not isinstance(built, str) or not built.strip():
        raise ValueError("built must be a non-empty timestamp")
    try:
        timestamp = datetime.fromisoformat(built.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("built must be an ISO-8601 timestamp") from exc
    if timestamp.tzinfo is None:
        raise ValueError("built timestamp must include a timezone")

    checksum = manifest.get("checksum")
    if not isinstance(checksum, str) or not _SHA256.fullmatch(checksum):
        raise ValueError("manifest checksum must be a lowercase SHA-256 digest")
    url = manifest.get("url")
    parsed_url = urlparse(url) if isinstance(url, str) else None
    if not parsed_url or parsed_url.scheme != "https" or not parsed_url.netloc:
        raise ValueError("database archive URL must use HTTPS")
    status = manifest.get("status")
    if status is not None and status != "active":
        raise ValueError("database distribution is not active")

    actual = _digest(archive_bytes)
    if actual != checksum:
        raise ValueError("database archive bytes do not match the manifest checksum")

    return {
        "database_id": f"grype-db-v{schema_version}",
        "schema_version": schema_version,
        "built": timestamp.isoformat().replace("+00:00", "Z"),
        "archive_sha256": actual,
        "manifest_sha256": _digest(manifest_bytes),
        "archive_url": url,
        "distribution_status": status or "unspecified",
    }


def verify_grype_report_database_binding(
    report_bytes: bytes,
    manifest_bytes: bytes,
    archive_bytes: bytes,
) -> dict[str, Any]:
    """Require the report's DB schema/build metadata to match verified archive."""
    verified = verify_grype_database_archive(archive_bytes, manifest_bytes)
    if not isinstance(report_bytes, bytes) or not report_bytes:
        raise ValueError("report_bytes must contain exact non-empty Grype JSON")
    try:
        report = json.loads(report_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Grype report must be valid UTF-8 JSON") from exc
    descriptor = report.get("descriptor") if isinstance(report, Mapping) else None
    db = descriptor.get("db") if isinstance(descriptor, Mapping) else None
    if not isinstance(descriptor, Mapping) or descriptor.get("name") != "grype" or not isinstance(db, Mapping):
        raise ValueError("report must contain Grype descriptor database metadata")
    if db.get("schemaVersion") != verified["schema_version"] or db.get("built") != verified["built"]:
        raise ValueError("Grype report database metadata does not match verified archive manifest")
    return {
        **verified,
        "report_sha256": _digest(report_bytes),
        "report_database_binding": "matched",
    }
