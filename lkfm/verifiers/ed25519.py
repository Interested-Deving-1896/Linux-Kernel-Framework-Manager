"""Ed25519 verifier for the versioned LKFM detached-signature envelope.

Evidence retrieval and public-key resolution are injected. This module never
opens files, performs network access, loads private keys, or changes artifacts.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Callable, Mapping
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

EvidenceLoader = Callable[[str], Mapping[str, Any]]
PublicKeyResolver = Callable[[str, str], bytes]


class Ed25519EnvelopeVerifier:
    """Verify LKFM Ed25519 evidence using caller-supplied evidence/key providers.

    The signature covers canonical UTF-8 JSON containing schema_version,
    algorithm, artifact_digest, signer_identity, and key_fingerprint.
    """

    def __init__(self, *, evidence_loader: EvidenceLoader, public_key_resolver: PublicKeyResolver):
        if not callable(evidence_loader) or not callable(public_key_resolver):
            raise TypeError("evidence_loader and public_key_resolver must be callable")
        self._evidence_loader = evidence_loader
        self._public_key_resolver = public_key_resolver

    @staticmethod
    def canonical_payload(envelope: Mapping[str, Any]) -> bytes:
        payload = {
            "schema_version": envelope["schema_version"],
            "algorithm": envelope["algorithm"],
            "artifact_digest": envelope["artifact_digest"],
            "signer_identity": envelope["signer_identity"],
            "key_fingerprint": envelope["key_fingerprint"],
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")

    def __call__(self, evidence_uri: str, artifact_digest: str, signer_identity: str, key_fingerprint: str, algorithm: str) -> dict[str, Any]:
        envelope = self._evidence_loader(evidence_uri)
        if not isinstance(envelope, Mapping):
            raise ValueError("signature evidence loader must return a mapping")
        expected_fields = {
            "schema_version", "algorithm", "artifact_digest", "signer_identity",
            "key_fingerprint", "signature",
        }
        if set(envelope) != expected_fields:
            raise ValueError("signature evidence envelope has missing or unexpected fields")
        signed_digest = envelope.get("artifact_digest")
        if not isinstance(signed_digest, str):
            signed_digest = ""
        matches = (
            envelope.get("schema_version") == 1
            and envelope.get("algorithm") == algorithm == "ed25519"
            and signed_digest == artifact_digest
            and envelope.get("signer_identity") == signer_identity
            and envelope.get("key_fingerprint") == key_fingerprint
        )
        if not matches:
            return {"signature_valid": False, "signed_artifact_digest": signed_digest}
        public_key_bytes = self._public_key_resolver(signer_identity, key_fingerprint)
        if not isinstance(public_key_bytes, bytes) or len(public_key_bytes) != 32:
            raise ValueError("resolved Ed25519 public key must be exactly 32 raw bytes")
        actual_fingerprint = "sha256:" + hashlib.sha256(public_key_bytes).hexdigest()
        if actual_fingerprint != key_fingerprint:
            return {"signature_valid": False, "signed_artifact_digest": signed_digest}
        encoded_signature = envelope.get("signature")
        if not isinstance(encoded_signature, str):
            raise ValueError("signature envelope is missing its base64 signature")
        try:
            signature = base64.b64decode(encoded_signature, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("signature envelope contains invalid base64") from exc
        if len(signature) != 64:
            raise ValueError("Ed25519 signature must be exactly 64 bytes")
        public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        try:
            public_key.verify(signature, self.canonical_payload(envelope))
        except InvalidSignature:
            return {"signature_valid": False, "signed_artifact_digest": signed_digest}
        return {"signature_valid": True, "signed_artifact_digest": signed_digest}
