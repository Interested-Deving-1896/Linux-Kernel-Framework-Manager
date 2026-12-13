"""Metadata-only consumers for LKFM-qualified kernel artifacts.

These adapters create auditable handoff records. They do not copy artifacts,
deploy images, install packages, or authorize kernel lifecycle operations.
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any


def _handoff(
    artifact: Mapping[str, Any], decision: Mapping[str, Any], *,
    consumer_id: str, policy: Mapping[str, Any], evaluated_at: str | None,
    required_target_fields: tuple[str, ...],
) -> dict[str, Any]:
    if not isinstance(artifact, Mapping) or not isinstance(decision, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("artifact, qualification decision and consumer policy must be mappings")
    if decision.get("schema_version") != 1 or decision.get("decision") != "qualified":
        raise ValueError("consumer accepts only a version-1 qualified LKFM decision")
    if decision.get("lifecycle_authorized") is not False:
        raise ValueError("qualification decision must explicitly deny lifecycle authorization")
    reasons = decision.get("reasons")
    if reasons != []:
        raise ValueError("qualified decision must contain no blocking or indeterminate reasons")
    policy_ref = decision.get("policy")
    if not isinstance(policy_ref, Mapping) or not all(
        isinstance(policy_ref.get(k), str) and policy_ref[k].strip()
        for k in ("policy_id", "policy_version")
    ):
        raise ValueError("qualification decision must identify its policy")
    identity = decision.get("artifact")
    source = artifact.get("source")
    target = artifact.get("target")
    digest = artifact.get("artifact_digest")
    revision = source.get("revision") if isinstance(source, Mapping) else None
    artifact_id = artifact.get("artifact_id")
    if not isinstance(identity, Mapping) or identity.get("artifact_id") != artifact_id:
        raise ValueError("qualification decision artifact identity does not match")
    if identity.get("artifact_digest") != digest or identity.get("source_revision") != revision:
        raise ValueError("qualification decision digest or source revision does not match artifact")
    if not isinstance(artifact_id, str) or not artifact_id.strip():
        raise ValueError("artifact identity is required")
    if not isinstance(digest, str) or len(digest) != 71 or not digest.startswith("sha256:") or any(ch not in "0123456789abcdef" for ch in digest[7:]):
        raise ValueError("artifact digest must be a lowercase SHA-256 digest")
    if not isinstance(revision, str) or len(revision) not in (40, 64) or any(ch not in "0123456789abcdef" for ch in revision):
        raise ValueError("artifact source revision must be a full Git object identifier")
    if not isinstance(source, Mapping) or not isinstance(source.get("repository"), str) or not source["repository"].startswith(("https://", "http://", "ssh://", "git://")):
        raise ValueError("artifact source repository URI is required")
    if not isinstance(target, Mapping):
        raise ValueError("artifact target metadata is required")
    for field in required_target_fields:
        if not isinstance(target.get(field), str) or not target[field].strip():
            raise ValueError(f"consumer requires target field: {field}")
    allowed_architectures = policy.get("allowed_architectures")
    if not isinstance(allowed_architectures, (list, tuple)) or not allowed_architectures:
        raise ValueError("consumer policy must define allowed_architectures")
    if target.get("architecture") not in allowed_architectures:
        raise ValueError("artifact target architecture is not allowed by consumer policy")
    consumer_policy_id = policy.get("policy_id")
    consumer_policy_version = policy.get("policy_version")
    if not all(isinstance(v, str) and v.strip() for v in (consumer_policy_id, consumer_policy_version)):
        raise ValueError("consumer policy must have an explicit versioned identity")
    timestamp = evaluated_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("evaluated_at must be an offset-aware ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError("evaluated_at must be an offset-aware ISO-8601 timestamp")

    target_record = {field: target[field] for field in ("architecture", "kernel_release", "profile_id") if isinstance(target.get(field), str)}
    return {
        "schema_version": 1,
        "handoff_id": f"{consumer_id}:{artifact_id}:{digest}",
        "consumer": {"id": consumer_id, "policy_id": consumer_policy_id, "policy_version": consumer_policy_version},
        "artifact": {
            "artifact_id": artifact_id, "artifact_digest": digest,
            "source_repository": source.get("repository"), "source_revision": revision,
            "target": target_record,
        },
        "qualification": {
            "decision": "qualified", "policy_id": policy_ref["policy_id"],
            "policy_version": policy_ref["policy_version"],
            "evaluated_at": decision.get("evaluated_at"),
        },
        "created_at": parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "transfer_performed": False,
        "lifecycle_authorized": False,
    }


class BDFSArtifactConsumer:
    """Create BDFS rootfs/image-planning metadata for an LKFM-qualified artifact."""
    consumer_id = "bdfs"

    def create_handoff(self, artifact: Mapping[str, Any], decision: Mapping[str, Any],
                       *, policy: Mapping[str, Any], evaluated_at: str | None = None) -> dict[str, Any]:
        return _handoff(
            artifact, decision, consumer_id=self.consumer_id, policy=policy,
            evaluated_at=evaluated_at, required_target_fields=("architecture", "kernel_release"),
        )


class KPortArtifactConsumer:
    """Create KPort target-profile metadata for an LKFM-qualified artifact."""
    consumer_id = "kport"

    def create_handoff(self, artifact: Mapping[str, Any], decision: Mapping[str, Any],
                       *, policy: Mapping[str, Any], evaluated_at: str | None = None) -> dict[str, Any]:
        return _handoff(
            artifact, decision, consumer_id=self.consumer_id, policy=policy,
            evaluated_at=evaluated_at, required_target_fields=("architecture", "kernel_release", "profile_id"),
        )
