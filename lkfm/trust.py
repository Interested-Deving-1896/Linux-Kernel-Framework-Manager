"""Offline policy evaluator for injected artifact-signature verification evidence.

This module never fetches evidence, loads keys, performs cryptography, or mutates
artifact lifecycle state. Cryptographic verification and revocation lookup are
injected by the caller; absent, malformed, or failed evidence cannot be trusted.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from typing import Any, Callable, Mapping
from urllib.parse import urlparse

SignatureVerifier = Callable[[str, str, str, str, str], Mapping[str, Any]]
RevocationChecker = Callable[[str], str]



def compute_artifact_digest(artifact_bytes: bytes) -> str:
    """Compute the SHA-256 digest of the exact artifact byte sequence."""
    if not isinstance(artifact_bytes, bytes):
        raise TypeError("artifact_bytes must be bytes")
    return "sha256:" + hashlib.sha256(artifact_bytes).hexdigest()


def _is_sha256(value: str) -> bool:
    return isinstance(value, str) and len(value) == 71 and value.startswith("sha256:") and all(
        char in "0123456789abcdef" for char in value[7:]
    )


def _is_uri(value: str) -> bool:
    parsed = urlparse(value)
    return bool(parsed.scheme and (parsed.netloc or parsed.scheme == "file"))


def evaluate_signature_trust(
    *,
    artifact_digest: str,
    signature_evidence_uri: str,
    signer_identity: str,
    key_fingerprint: str,
    algorithm: str,
    policy: Mapping[str, Any],
    verifier: SignatureVerifier,
    revocation_checker: RevocationChecker,
    verifier_id: str = "lkfm-trust-evaluator",
    evaluated_at: str | None = None,
) -> dict[str, Any]:
    """Return a schema-shaped decision; never equate missing evidence with trust.

    The verifier must return signature_valid and signed_artifact_digest. The
    latter is compared byte-for-byte with the requested artifact digest here.
    """
    if not _is_sha256(artifact_digest) or not _is_sha256(key_fingerprint):
        raise ValueError("artifact digest and key fingerprint must be lowercase sha256 digests")
    if not all(isinstance(v, str) and v.strip() for v in (
        signature_evidence_uri, signer_identity, algorithm, verifier_id
    )) or not _is_uri(signature_evidence_uri):
        raise ValueError("evidence URI, signer identity, algorithm and verifier ID are required")
    if not isinstance(policy, Mapping) or not all(
        isinstance(policy.get(k), str) and policy[k].strip()
        for k in ("policy_id", "policy_version")
    ):
        raise ValueError("policy_id and policy_version are required")

    allowed_algorithms = policy.get("allowed_algorithms", [])
    allowed_signers = policy.get("allowed_signers", {})
    fingerprints = allowed_signers.get(signer_identity, []) if isinstance(allowed_signers, Mapping) else []
    base = {
        "schema_version": 1,
        "policy": {"policy_id": policy["policy_id"], "policy_version": policy["policy_version"]},
        "evaluation": {
            "evaluated_at": evaluated_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "verifier": verifier_id,
        },
        "artifact_digest": artifact_digest,
        "signature_evidence_uri": signature_evidence_uri,
        "signer": {"identity": signer_identity, "key_fingerprint": key_fingerprint},
        "verification": {
            "signature_valid": False,
            "artifact_digest_match": False,
            "identity_trusted": False,
            "revocation_status": "unknown",
            "algorithm": algorithm,
        },
    }

    def result(decision: str, reason: str) -> dict[str, Any]:
        return {**base, "decision": decision, "reason": reason}

    if not isinstance(allowed_algorithms, (list, tuple)) or algorithm not in allowed_algorithms:
        return result("rejected", "Signature algorithm is not allowed by the selected policy.")
    if not isinstance(fingerprints, (list, tuple)) or key_fingerprint not in fingerprints:
        return result("rejected", "Signer identity and key fingerprint are not trusted by the selected policy.")
    base["verification"]["identity_trusted"] = True

    try:
        evidence = verifier(signature_evidence_uri, artifact_digest, signer_identity, key_fingerprint, algorithm)
        if not isinstance(evidence, Mapping):
            return result("indeterminate", "Signature verifier returned no structured evidence.")
        valid = evidence.get("signature_valid")
        signed_digest = evidence.get("signed_artifact_digest")
        if not isinstance(valid, bool) or not isinstance(signed_digest, str):
            return result("indeterminate", "Signature verifier evidence is incomplete.")
        base["verification"]["signature_valid"] = valid
        base["verification"]["artifact_digest_match"] = signed_digest == artifact_digest
        if not valid:
            return result("rejected", "Cryptographic signature verification failed.")
        if signed_digest != artifact_digest:
            return result("rejected", "Signature evidence is bound to a different artifact digest.")
    except Exception:
        return result("indeterminate", "Signature verification failed or could not be completed.")

    try:
        revocation = revocation_checker(key_fingerprint)
    except Exception:
        revocation = "unknown"
    if revocation not in ("good", "revoked", "unknown", "not-checked"):
        revocation = "unknown"
    base["verification"]["revocation_status"] = revocation
    if revocation == "revoked":
        return result("rejected", "Signing key is revoked.")
    if revocation != "good":
        return result("indeterminate", "Signing-key revocation status is not confirmed good.")
    return result("verified", "Signature, exact artifact digest, trusted signer and revocation checks passed.")


def bind_verified_signature_to_artifact(
    artifact: Mapping[str, Any], decision: Mapping[str, Any]
) -> dict[str, Any]:
    """Return a copied artifact with a verified trust record bound to its signature.

    This is a data-binding helper only. It does not change qualification or
    lifecycle state and cannot authorize staging, installation, or activation.
    """
    if not isinstance(artifact, Mapping) or not isinstance(decision, Mapping):
        raise ValueError("artifact and trust decision must be mappings")
    if decision.get("schema_version") != 1 or decision.get("decision") != "verified":
        raise ValueError("only a version-1 verified trust decision can be bound to an artifact")
    policy = decision.get("policy")
    evaluation = decision.get("evaluation")
    verification = decision.get("verification")
    if not isinstance(policy, Mapping) or not all(
        isinstance(policy.get(key), str) and policy[key].strip()
        for key in ("policy_id", "policy_version")
    ):
        raise ValueError("verified trust decision must include a versioned policy identity")
    if not isinstance(evaluation, Mapping) or not all(
        isinstance(evaluation.get(key), str) and evaluation[key].strip()
        for key in ("evaluated_at", "verifier")
    ):
        raise ValueError("verified trust decision must include evaluation provenance")
    if not isinstance(verification, Mapping) or not (
        verification.get("signature_valid") is True
        and verification.get("artifact_digest_match") is True
        and verification.get("identity_trusted") is True
        and verification.get("revocation_status") == "good"
        and isinstance(verification.get("algorithm"), str)
        and verification.get("algorithm").strip()
    ):
        raise ValueError("verified trust decision is missing required positive verification evidence")
    if not isinstance(decision.get("reason"), str) or not decision["reason"].strip():
        raise ValueError("verified trust decision must include an explanatory reason")
    artifact_digest = artifact.get("artifact_digest")
    if decision.get("artifact_digest") != artifact_digest or not _is_sha256(artifact_digest):
        raise ValueError("trust decision digest does not match the exact artifact digest")
    signer = decision.get("signer")
    signature = artifact.get("signature")
    if not isinstance(signer, Mapping) or not isinstance(signature, Mapping):
        raise ValueError("artifact signature and trust decision signer are required")
    identity = signer.get("identity")
    evidence_uri = decision.get("signature_evidence_uri")
    fingerprint = signer.get("key_fingerprint")
    if not isinstance(identity, str) or not identity.strip():
        raise ValueError("trust decision signer identity is required")
    if not isinstance(evidence_uri, str) or not _is_uri(evidence_uri):
        raise ValueError("trust decision signature evidence URI is required")
    if not _is_sha256(fingerprint):
        raise ValueError("trust decision signer key fingerprint is invalid")
    bound_signature = dict(signature)
    bound_signature.update({
        "status": "verified",
        "identity": identity,
        "evidence_uri": evidence_uri,
        "trust_decision": dict(decision),
    })
    bound_artifact = dict(artifact)
    bound_artifact["signature"] = bound_signature
    return bound_artifact
