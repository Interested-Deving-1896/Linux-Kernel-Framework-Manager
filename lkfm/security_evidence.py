"""Authenticated scanner and advisory evidence boundary."""
from __future__ import annotations
from collections.abc import Callable, Mapping
import hashlib
import json
import re
from typing import Any
from lkfm.security import evaluate_kernel_vulnerability_gate

_FINGERPRINT = re.compile(r"^sha256:[0-9a-f]{64}$")


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(dict(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def evaluate_authenticated_vulnerability_evidence(
    assessment: Mapping[str, Any], *, database_snapshot: bytes,
    attestation: Mapping[str, Any],
    signature_verifier: Callable[[bytes, str, str], bool],
    artifact_digest: str, source_revision: str,
    policy: Mapping[str, Any], evaluated_at: str | None = None,
    scanner_executable_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify signed provenance before allowing the normalized findings gate.

    When scanner_executable_sha256 is supplied by the process supervisor, a
    version-2 attestation is mandatory and must bind that exact observed digest.
    Legacy version-1 evidence remains supported only for callers without a
    supervisor-observed executable digest.
    """
    result = {
        "schema_version": 1,
        "assessment_id": assessment.get("assessment_id", "unknown") if isinstance(assessment, Mapping) else "unknown",
        "artifact_digest": artifact_digest, "source_revision": source_revision,
        "decision": "indeterminate", "reason": "Authenticated evidence is incomplete.",
        "unresolved_findings": [], "evidence_authentication": {"status": "not_verified"},
    }
    if not isinstance(assessment, Mapping) or not isinstance(attestation, Mapping):
        result["reason"] = "Assessment and attestation must be mappings."
        return result
    if not isinstance(database_snapshot, bytes) or not database_snapshot or not callable(signature_verifier):
        result["reason"] = "Exact non-empty database bytes and a trusted signature verifier are required."
        return result
    version = attestation.get("schema_version")
    legacy_fields = {
        "schema_version", "assessment_sha256", "database_sha256", "database_id",
        "database_version", "database_updated_at", "scanner_id", "scanner_version",
        "artifact_digest", "source_revision", "signer_fingerprint", "signature",
    }
    v2_fields = legacy_fields | {"scanner_executable_sha256"}
    expected_fields = v2_fields if version == 2 else legacy_fields
    if set(attestation) != expected_fields or version not in (1, 2):
        result["reason"] = "Attestation has missing, unexpected, or unsupported fields."
        return result
    if scanner_executable_sha256 is not None:
        if version != 2 or not isinstance(scanner_executable_sha256, str) or not _FINGERPRINT.fullmatch(scanner_executable_sha256):
            result["reason"] = "Supervisor-run Grype requires a version-2 attestation and valid executable digest."
            return result
        if attestation.get("scanner_executable_sha256") != scanner_executable_sha256:
            result["decision"] = "denied"
            result["reason"] = "Attestation does not bind the supervisor-observed scanner executable digest."
            result["evidence_authentication"] = {"status": "scanner_executable_binding_mismatch"}
            return result
    elif version != 1:
        result["reason"] = "Version-2 attestation requires an independently observed scanner executable digest."
        return result
    try:
        assessment_hash = _sha256(_canonical(assessment))
    except (TypeError, ValueError):
        result["reason"] = "Assessment is not canonical JSON data."
        return result
    database_hash = _sha256(database_snapshot)
    scanner, database = assessment.get("scanner"), assessment.get("database")
    expected = {
        "assessment_sha256": assessment_hash, "database_sha256": database_hash,
        "database_id": database.get("id") if isinstance(database, Mapping) else None,
        "database_version": database.get("version") if isinstance(database, Mapping) else None,
        "database_updated_at": database.get("updated_at") if isinstance(database, Mapping) else None,
        "scanner_id": scanner.get("id") if isinstance(scanner, Mapping) else None,
        "scanner_version": scanner.get("version") if isinstance(scanner, Mapping) else None,
        "artifact_digest": artifact_digest, "source_revision": source_revision,
    }
    if any(attestation.get(k) != v for k, v in expected.items()):
        result["decision"] = "denied"
        result["reason"] = "Attestation does not bind exact assessment, snapshot, scanner, artifact, and source."
        result["evidence_authentication"] = {"status": "binding_mismatch", "assessment_sha256": assessment_hash, "database_sha256": database_hash}
        return result
    fingerprint, signature = attestation.get("signer_fingerprint"), attestation.get("signature")
    if not isinstance(fingerprint, str) or not _FINGERPRINT.fullmatch(fingerprint) or not isinstance(signature, str) or not signature.strip():
        result["reason"] = "Signer fingerprint or signature is malformed."
        return result
    payload = {k: v for k, v in attestation.items() if k != "signature"}
    try:
        verified = signature_verifier(_canonical(payload), fingerprint, signature)
    except Exception:
        result["reason"] = "Signature verification is unavailable."
        result["evidence_authentication"] = {"status": "verification_unavailable", "signer_fingerprint": fingerprint}
        return result
    if verified is not True:
        result["decision"] = "denied"
        result["reason"] = "Attestation signature is invalid or untrusted."
        result["evidence_authentication"] = {"status": "invalid_signature", "signer_fingerprint": fingerprint}
        return result
    result = evaluate_kernel_vulnerability_gate(
        assessment, artifact_digest=artifact_digest, source_revision=source_revision,
        policy=policy, evaluated_at=evaluated_at,
    )
    result["evidence_authentication"] = {
        "status": "verified", "signer_fingerprint": fingerprint,
        "assessment_sha256": assessment_hash, "database_sha256": database_hash,
        "signature_verified": True, "database_snapshot_supplied_as_bytes": True,
    }
    if scanner_executable_sha256 is not None:
        result["evidence_authentication"]["scanner_executable_sha256"] = scanner_executable_sha256
    return result
