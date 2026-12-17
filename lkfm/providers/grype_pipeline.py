"""Fail-closed orchestration of exact Grype and advisory evidence inputs.

This module does not launch Grype or retrieve a database. A supervisor supplies
exact report, manifest, and archive bytes plus independently observed target
identity and a signed attestation. The pipeline binds them before evaluating
the existing vulnerability policy.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from lkfm.providers.grype import normalize_grype_report, grype_report_digest
from lkfm.providers.grype_db import verify_grype_report_database_binding
from lkfm.security_evidence import evaluate_authenticated_vulnerability_evidence


def evaluate_grype_evidence_pipeline(
    report_bytes: bytes,
    manifest_bytes: bytes,
    database_archive_bytes: bytes,
    *,
    assessment_id: str,
    assessed_at: str,
    artifact_digest: str,
    source_repository: str,
    source_revision: str,
    target: Mapping[str, Any],
    scan_completed: bool,
    attestation: Mapping[str, Any],
    signature_verifier: Callable[[bytes, str, str], bool],
    policy: Mapping[str, Any],
    evaluated_at: str | None = None,
    scanner_executable_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify report/database identity, authenticate bytes, then apply policy.

    The signature verifier must independently resolve an authorized signer and
    current revocation state. The supervisor's completion flag must reflect the
    actual scanner process exit status, not merely successful JSON parsing.
    """
    binding = verify_grype_report_database_binding(
        report_bytes, manifest_bytes, database_archive_bytes
    )
    assessment = normalize_grype_report(
        report_bytes,
        assessment_id=assessment_id,
        assessed_at=assessed_at,
        artifact_digest=artifact_digest,
        source_repository=source_repository,
        source_revision=source_revision,
        target=target,
        scan_completed=scan_completed,
    )
    database = assessment["database"]
    if (
        database["id"] != "grype-db"
        or database["version"] != str(binding["schema_version"])
        or database["updated_at"] != binding["built"]
    ):
        raise ValueError("normalized assessment database identity differs from verified archive")

    decision = evaluate_authenticated_vulnerability_evidence(
        assessment,
        database_snapshot=database_archive_bytes,
        attestation=attestation,
        signature_verifier=signature_verifier,
        artifact_digest=artifact_digest,
        source_revision=source_revision,
        policy=policy,
        evaluated_at=evaluated_at,
        scanner_executable_sha256=scanner_executable_sha256,
    )
    return {
        "schema_version": 1,
        "pipeline": "lkfm-grype-authenticated-evidence",
        "assessment": assessment,
        "database_verification": binding,
        "report_sha256": grype_report_digest(report_bytes),
        "decision": decision,
    }


def run_grype_evidence_pipeline(
    executable: str,
    target_directory: str,
    database_cache_directory: str,
    manifest_bytes: bytes,
    database_archive_bytes: bytes,
    *,
    assessment_id: str,
    assessed_at: str,
    artifact_digest: str,
    source_repository: str,
    source_revision: str,
    target: Mapping[str, Any],
    attestation: Mapping[str, Any],
    signature_verifier: Callable[[bytes, str, str], bool],
    policy: Mapping[str, Any],
    timeout_seconds: int = 300,
    evaluated_at: str | None = None,
) -> dict[str, Any]:
    """Execute the offline supervisor, then authenticate and evaluate its report.

    The executable, target, and pre-imported database cache must be provisioned
    by a separately controlled isolated runner. This function does not create
    the OS sandbox or authenticate the scanner binary/cache itself.
    """
    from lkfm.providers.grype_supervisor import run_grype_offline

    execution = run_grype_offline(
        executable,
        target_directory,
        database_cache_directory,
        timeout_seconds=timeout_seconds,
    )
    result = evaluate_grype_evidence_pipeline(
        execution["report_bytes"],
        manifest_bytes,
        database_archive_bytes,
        assessment_id=assessment_id,
        assessed_at=assessed_at,
        artifact_digest=artifact_digest,
        source_repository=source_repository,
        source_revision=source_revision,
        target=target,
        scan_completed=execution["scan_completed"],
        attestation=attestation,
        signature_verifier=signature_verifier,
        policy=policy,
        evaluated_at=evaluated_at,
        scanner_executable_sha256=execution["scanner_executable_sha256"],
    )
    result["execution"] = {
        "exit_code": execution["exit_code"],
        "scan_completed": execution["scan_completed"],
        "scanner_executable_sha256": execution["scanner_executable_sha256"],
        "network_updates_disabled": execution["network_updates_disabled"],
        "sandbox_enforced": execution["sandbox_enforced"],
    }
    return result
