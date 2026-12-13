"""Fail-closed kernel vulnerability evidence gate.

This module evaluates normalized scanner evidence. It does not scan kernels,
query advisory feeds, decide whether a CVE applies, or change artifact state.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping
from urllib.parse import urlparse


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def evaluate_kernel_vulnerability_gate(
    assessment: Mapping[str, Any],
    *,
    artifact_digest: str,
    source_revision: str,
    policy: Mapping[str, Any],
    evaluated_at: str | None = None,
) -> dict[str, Any]:
    """Evaluate scanner evidence against artifact identity and freshness policy.

    An exact artifact/source mismatch, unapproved scanner, or open finding
    denies the gate. Incomplete scans, stale/future advisory data, malformed
    evidence, and missing policy inputs are indeterminate, never allowed.
    """
    now = _parse_time(evaluated_at) if evaluated_at is not None else datetime.now(timezone.utc)
    if now is None:
        raise ValueError("evaluated_at must be an offset-aware ISO-8601 timestamp")
    if not isinstance(assessment, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("assessment and policy must be mappings")

    assessment_id = assessment.get("assessment_id")
    policy_id = policy.get("policy_id")
    policy_version = policy.get("policy_version")

    def result(decision: str, reason: str, unresolved: list[str] | None = None) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "assessment_id": assessment_id if isinstance(assessment_id, str) else "unknown",
            "artifact_digest": artifact_digest,
            "source_revision": source_revision,
            "policy": {
                "policy_id": policy_id if isinstance(policy_id, str) else "unknown",
                "policy_version": policy_version if isinstance(policy_version, str) else "unknown",
            },
            "evaluated_at": now.isoformat().replace("+00:00", "Z"),
            "decision": decision,
            "reason": reason,
            "unresolved_findings": unresolved or [],
        }

    if not isinstance(policy_id, str) or not policy_id.strip() or not isinstance(policy_version, str) or not policy_version.strip():
        return result("indeterminate", "A versioned vulnerability policy is required.")
    if assessment.get("schema_version") != 1 or not isinstance(assessment_id, str) or not assessment_id.strip():
        return result("indeterminate", "Assessment schema version or identity is missing.")
    if assessment.get("artifact_digest") != artifact_digest or not isinstance(artifact_digest, str) or len(artifact_digest) != 71 or not artifact_digest.startswith("sha256:") or any(c not in "0123456789abcdef" for c in artifact_digest[7:]):
        return result("denied", "Assessment is not bound to the exact artifact digest.")
    source = assessment.get("source")
    if not isinstance(source, Mapping) or source.get("revision") != source_revision:
        return result("denied", "Assessment is not bound to the exact kernel source revision.")
    if not isinstance(source_revision, str) or len(source_revision) not in (40, 64) or any(c not in "0123456789abcdef" for c in source_revision):
        return result("indeterminate", "Expected source revision is not a valid Git object identifier.")
    scanner = assessment.get("scanner")
    allowed_scanners = policy.get("allowed_scanners")
    if not isinstance(scanner, Mapping) or not isinstance(scanner.get("id"), str) or not isinstance(allowed_scanners, (list, tuple)) or scanner["id"] not in allowed_scanners:
        return result("denied", "Scanner identity is missing or not approved by policy.")
    if not isinstance(scanner.get("version"), str) or not scanner["version"].strip():
        return result("indeterminate", "Scanner version is missing.")
    if assessment.get("scan_status") != "complete":
        return result("indeterminate", "Vulnerability scan did not complete successfully.")
    database = assessment.get("database")
    if not isinstance(database, Mapping) or not all(isinstance(database.get(k), str) and database[k].strip() for k in ("id", "version")):
        return result("indeterminate", "Vulnerability database identity/version is missing.")
    updated_at = _parse_time(database.get("updated_at"))
    max_age = policy.get("max_database_age_seconds")
    if updated_at is None or not isinstance(max_age, int) or isinstance(max_age, bool) or max_age <= 0:
        return result("indeterminate", "Vulnerability database freshness metadata or policy is invalid.")
    age = (now - updated_at).total_seconds()
    if age < 0 or age > max_age:
        return result("indeterminate", "Vulnerability database is future-dated or older than the policy freshness limit.")
    assessed_at = _parse_time(assessment.get("assessed_at"))
    max_assessment_age = policy.get("max_assessment_age_seconds")
    if assessed_at is None or assessed_at > now or not isinstance(max_assessment_age, int) or isinstance(max_assessment_age, bool) or max_assessment_age <= 0:
        return result("indeterminate", "Assessment timestamp or assessment freshness policy is missing or invalid.")
    if (now - assessed_at).total_seconds() > max_assessment_age:
        return result("indeterminate", "Vulnerability assessment is older than the policy freshness limit.")
    findings = assessment.get("findings")
    if not isinstance(findings, list):
        return result("indeterminate", "Structured vulnerability findings are missing.")
    unresolved: list[str] = []
    for finding in findings:
        if not isinstance(finding, Mapping):
            return result("indeterminate", "A vulnerability finding is malformed.")
        finding_id = finding.get("id")
        status = finding.get("status")
        severity = finding.get("severity")
        if not isinstance(finding_id, str) or not finding_id.strip() or severity not in ("critical", "high", "medium", "low", "unknown"):
            return result("indeterminate", "A vulnerability finding has incomplete identity or severity.")
        if status == "open":
            unresolved.append(finding_id)
        elif status in ("mitigated", "not_affected"):
            evidence_uri = finding.get("evidence_uri")
            parsed = urlparse(evidence_uri) if isinstance(evidence_uri, str) else None
            if not parsed or not parsed.scheme or not (parsed.netloc or parsed.scheme == "file"):
                return result("indeterminate", f"Finding {finding_id} lacks verifiable mitigation/applicability evidence.")
        else:
            return result("indeterminate", f"Finding {finding_id} has an unknown disposition.")
    if unresolved:
        return result("denied", "One or more vulnerability findings remain unresolved.", sorted(unresolved))
    return result("allowed", "Assessment is complete, fresh, artifact-bound, source-bound, and all findings have evidence-backed dispositions.")
