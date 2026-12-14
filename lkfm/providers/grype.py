"""Strict, offline normalization of Grype JSON reports into LKFM evidence.

This adapter never launches Grype or fetches its database. The caller supplies
exact report bytes plus independently observed artifact/source/target identity.
All reported vulnerabilities remain open; remediation is never inferred.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _required_text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def normalize_grype_report(
    report_bytes: bytes,
    *,
    assessment_id: str,
    assessed_at: str,
    artifact_digest: str,
    source_repository: str,
    source_revision: str,
    target: Mapping[str, Any],
    scan_completed: bool,
) -> dict[str, Any]:
    """Normalize a Grype JSON report without upgrading its trust level.

    scan_completed must be supplied by the process supervisor. A valid JSON
    document alone cannot prove that the scanner completed successfully.
    The output is still only normalized evidence: callers must authenticate
    the assessment and exact advisory database snapshot separately.
    """
    if not isinstance(report_bytes, bytes) or not report_bytes:
        raise ValueError("report_bytes must contain the exact non-empty report")
    if not isinstance(target, Mapping):
        raise ValueError("target identity must be a mapping")
    _required_text(assessment_id, "assessment_id")
    _required_text(assessed_at, "assessed_at")
    _required_text(artifact_digest, "artifact_digest")
    _required_text(source_repository, "source_repository")
    _required_text(source_revision, "source_revision")
    if not isinstance(scan_completed, bool):
        raise ValueError("scan_completed must be an explicit boolean")

    try:
        report = json.loads(
            report_bytes.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError(f"invalid JSON constant: {value}")),
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Grype report must be valid UTF-8 JSON") from exc
    if not isinstance(report, Mapping):
        raise ValueError("Grype report root must be an object")

    descriptor = report.get("descriptor")
    db = descriptor.get("db") if isinstance(descriptor, Mapping) else None
    if not isinstance(descriptor, Mapping) or not isinstance(db, Mapping):
        raise ValueError("Grype descriptor and database metadata are required")
    scanner_id = _required_text(descriptor.get("name"), "descriptor.name")
    if scanner_id.lower() != "grype":
        raise ValueError("report descriptor is not Grype")
    scanner_version = _required_text(descriptor.get("version"), "descriptor.version")
    # Current Grype JSON reports expose schemaVersion, not a generic version.
    database_version = _required_text(str(db.get("schemaVersion", db.get("version", ""))), "descriptor.db.schemaVersion")
    database_updated_at = _required_text(db.get("built"), "descriptor.db.built")

    matches = report.get("matches")
    if not isinstance(matches, list):
        raise ValueError("Grype matches must be an array")

    findings: list[dict[str, str]] = []
    for index, match in enumerate(matches):
        if not isinstance(match, Mapping):
            raise ValueError(f"Grype match {index} must be an object")
        vulnerability = match.get("vulnerability")
        package = match.get("artifact")
        if not isinstance(vulnerability, Mapping) or not isinstance(package, Mapping):
            raise ValueError(f"Grype match {index} lacks vulnerability or artifact identity")
        finding_id = _required_text(vulnerability.get("id"), f"matches[{index}].vulnerability.id")
        component_name = _required_text(package.get("name"), f"matches[{index}].artifact.name")
        component_version = package.get("version")
        if not isinstance(component_version, str) or not component_version.strip():
            component_version = "unknown"
        severity = vulnerability.get("severity")
        if not isinstance(severity, str):
            severity = "unknown"
        severity = severity.lower()
        if severity not in {"critical", "high", "medium", "low"}:
            severity = "unknown"
        # Never infer remediation from Grype fix metadata.
        findings.append({
            "id": finding_id,
            "severity": severity,
            "status": "open",
            "component": f"{component_name}@{component_version}",
        })

    architecture = _required_text(target.get("architecture"), "target.architecture")
    kernel_release = _required_text(target.get("kernel_release"), "target.kernel_release")
    return {
        "schema_version": 1,
        "assessment_id": assessment_id,
        "assessed_at": assessed_at,
        "artifact_digest": artifact_digest,
        "source": {"repository": source_repository, "revision": source_revision},
        "target": {"architecture": architecture, "kernel_release": kernel_release},
        "scanner": {"id": "grype", "version": scanner_version},
        "database": {"id": "grype-db", "version": database_version, "updated_at": database_updated_at},
        "scan_status": "complete" if scan_completed is True else "incomplete",
        "findings": findings,
    }


def grype_report_digest(report_bytes: bytes) -> str:
    """Return a SHA-256 digest for archival binding of the exact report bytes."""
    if not isinstance(report_bytes, bytes) or not report_bytes:
        raise ValueError("report_bytes must contain the exact non-empty report")
    return _sha256(report_bytes)
