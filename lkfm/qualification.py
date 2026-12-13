"""Central fail-closed aggregation of LKFM kernel artifact qualification evidence.

This evaluator composes previously produced evidence. It does not build, scan,
verify signatures, fetch trust roots, probe hardware, mutate lifecycle state, or
authorize staging/installation/activation.
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import hashlib
import json
from typing import Any

from lkfm.security import evaluate_kernel_vulnerability_gate


def _digest(value: Any) -> bool:
    return (isinstance(value, str) and len(value) == 71
            and value.startswith("sha256:")
            and all(c in "0123456789abcdef" for c in value[7:]))


def _canonical_fingerprint(value: Mapping[str, Any]) -> str | None:
    try:
        encoded = json.dumps(dict(value), sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError):
        return None
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def evaluate_kernel_artifact_qualification(
    artifact: Mapping[str, Any], *, policy: Mapping[str, Any],
    evaluated_at: str | None = None,
) -> dict[str, Any]:
    """Aggregate build, target, tests, security, signature and CVE evidence.

    The result is 'qualified' only when every required check is positively
    evidenced. Contradictions/failed checks are 'blocked'; absent, malformed,
    stale, or unverifiable evidence is 'indeterminate'. No lifecycle field on
    the input artifact is changed.
    """
    now = _timestamp(evaluated_at) if evaluated_at is not None else datetime.now(timezone.utc)
    if now is None:
        raise ValueError("evaluated_at must be an offset-aware ISO-8601 timestamp")
    if not isinstance(artifact, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("artifact and policy must be mappings")

    policy_id, policy_version = policy.get("policy_id"), policy.get("policy_version")
    if not all(isinstance(x, str) and x.strip() for x in (policy_id, policy_version)):
        raise ValueError("versioned qualification policy identity is required")

    reasons: list[dict[str, str]] = []

    def add(code: str, detail: str, decision: str = "indeterminate") -> None:
        reasons.append({"code": code, "detail": detail, "decision": decision})

    def allowlist(value: Any, key: str) -> bool | None:
        configured = policy.get(key)
        if not isinstance(configured, (list, tuple)) or not configured:
            return None
        return value in configured

    source = artifact.get("source")
    build = artifact.get("build")
    target = artifact.get("target")
    qualification = artifact.get("qualification")
    signature = artifact.get("signature")
    vuln = artifact.get("vulnerability_assessment")
    digest = artifact.get("artifact_digest")

    if not isinstance(source, Mapping) or not isinstance(source.get("repository"), str) or not source.get("repository"):
        add("source-identity-missing", "Artifact source repository identity is missing.")
    revision = source.get("revision") if isinstance(source, Mapping) else None
    if not isinstance(revision, str) or len(revision) not in (40, 64) or any(c not in "0123456789abcdef" for c in revision):
        add("source-revision-invalid", "Artifact source revision is not a full Git object identifier.")

    if not _digest(digest):
        add("artifact-digest-invalid", "Artifact digest must be a lowercase SHA-256 digest.")
    if not isinstance(build, Mapping):
        add("build-evidence-missing", "Build evidence is missing.")
    else:
        if build.get("result") == "failed":
            add("build-failed", "Build provider reports failure.", "blocked")
        elif build.get("result") != "passed":
            add("build-incomplete", "Build did not positively report a pass.")
        provider_allowed = allowlist(build.get("provider"), "allowed_build_providers")
        if provider_allowed is None:
            add("build-provider-policy-missing", "Policy must define a non-empty allowed_build_providers list.")
        elif not provider_allowed:
            add("build-provider-unapproved", "Build provider is not in the qualification policy allowlist.", "blocked")
        toolchain_allowed = allowlist(build.get("toolchain"), "allowed_toolchains")
        if toolchain_allowed is None:
            add("toolchain-policy-missing", "Policy must define a non-empty allowed_toolchains list.")
        elif not toolchain_allowed:
            add("toolchain-unapproved", "Toolchain is not in the qualification policy allowlist.", "blocked")
        if not _digest(build.get("config_digest")):
            add("config-digest-invalid", "Build configuration digest is missing or malformed.")

    if not isinstance(target, Mapping):
        add("target-evidence-missing", "Target profile evidence is missing.")
    else:
        architecture_allowed = allowlist(target.get("architecture"), "allowed_architectures")
        if architecture_allowed is None:
            add("architecture-policy-missing", "Policy must define a non-empty allowed_architectures list.")
        elif not architecture_allowed:
            add("target-architecture-unapproved", "Target architecture is missing or not allowed by policy.", "blocked")
        required_profile = policy.get("require_profile_id", False)
        if required_profile and (not isinstance(target.get("profile_id"), str) or not target["profile_id"].strip()):
            add("target-profile-missing", "Policy requires an explicit target profile identifier.")

    if not isinstance(qualification, Mapping):
        add("qualification-evidence-missing", "Qualification record is missing.")
    else:
        if qualification.get("security_review") == "failed":
            add("security-review-failed", "Security review explicitly failed.", "blocked")
        elif qualification.get("security_review") != "passed":
            add("security-review-incomplete", "Security review has not positively passed.")
        checks = qualification.get("checks")
        required_checks = policy.get("required_checks")
        if not isinstance(checks, list) or any(not isinstance(x, str) for x in checks):
            add("qualification-checks-malformed", "Qualification checks must be a list of identifiers.")
        elif not isinstance(required_checks, (list, tuple)) or not required_checks:
            add("required-check-policy-missing", "Policy must define a non-empty required_checks list.")
        else:
            missing = sorted(set(required_checks) - set(checks))
            if missing:
                add("required-checks-missing", "Required qualification checks are missing: " + ", ".join(missing) + ".")

    if not isinstance(signature, Mapping):
        add("signature-evidence-missing", "Signature trust evidence is missing.")
    else:
        decision = signature.get("trust_decision")
        if signature.get("status") != "verified" or not isinstance(decision, Mapping):
            add("signature-not-verified", "Artifact does not contain a verified signature trust decision.", "blocked" if signature.get("status") == "invalid" else "indeterminate")
        else:
            verification = decision.get("verification")
            signer = decision.get("signer")
            if (decision.get("schema_version") != 1 or decision.get("decision") != "verified"
                or decision.get("artifact_digest") != digest
                or not isinstance(verification, Mapping)
                or verification.get("signature_valid") is not True
                or verification.get("artifact_digest_match") is not True
                or verification.get("identity_trusted") is not True
                or verification.get("revocation_status") != "good"
                or not isinstance(signer, Mapping)
                or not isinstance(signer.get("identity"), str) or not signer.get("identity")
                or not _digest(signer.get("key_fingerprint"))
                or decision.get("signature_evidence_uri") != signature.get("evidence_uri")
                or decision.get("signer", {}).get("identity") != signature.get("identity")):
                add("signature-trust-binding-invalid", "Signature trust record is incomplete or does not bind to the exact artifact and signer.", "blocked")

    if not isinstance(vuln, Mapping):
        add("vulnerability-assessment-missing", "A bound vulnerability assessment is required.")
    else:
        assessment = vuln.get("assessment")
        if not isinstance(assessment, Mapping):
            add("vulnerability-assessment-malformed", "Bound vulnerability assessment payload is missing.")
        else:
            fingerprint = _canonical_fingerprint(assessment)
            if (vuln.get("decision") != "allowed" or not _digest(fingerprint)
                or vuln.get("assessment_sha256") != fingerprint
                or vuln.get("artifact_digest") != digest
                or vuln.get("source_revision") != revision
                or assessment.get("artifact_digest") != digest
                or not isinstance(assessment.get("source"), Mapping)
                or assessment["source"].get("revision") != revision
                or vuln.get("assessment_id") != assessment.get("assessment_id")):
                add("vulnerability-binding-invalid", "Vulnerability assessment fingerprint, artifact digest, source revision or identity does not match.", "blocked")
            else:
                gate_policy = policy.get("vulnerability_policy")
                if not isinstance(gate_policy, Mapping):
                    add("vulnerability-policy-missing", "Versioned vulnerability gate policy is required.")
                else:
                    gate = evaluate_kernel_vulnerability_gate(
                        assessment, artifact_digest=digest, source_revision=revision,
                        policy=gate_policy, evaluated_at=now.isoformat().replace("+00:00", "Z"),
                    )
                    if gate.get("decision") == "denied":
                        add("vulnerability-gate-denied", gate.get("reason", "Vulnerability gate denied the artifact."), "blocked")
                    elif gate.get("decision") != "allowed":
                        add("vulnerability-gate-indeterminate", gate.get("reason", "Vulnerability gate could not establish a safe result."))

    blocked = any(item["decision"] == "blocked" for item in reasons)
    status = "blocked" if blocked else ("indeterminate" if reasons else "qualified")
    return {
        "schema_version": 1,
        "decision": status,
        "policy": {"policy_id": policy_id, "policy_version": policy_version},
        "artifact": {
            "artifact_id": artifact.get("artifact_id", "unknown"),
            "artifact_digest": digest if isinstance(digest, str) else "unknown",
            "source_revision": revision if isinstance(revision, str) else "unknown",
        },
        "evaluated_at": now.isoformat().replace("+00:00", "Z"),
        "reasons": reasons,
        "lifecycle_authorized": False,
    }
