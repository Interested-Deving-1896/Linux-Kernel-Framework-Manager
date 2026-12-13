import base64
import hashlib
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lkfm.trust import evaluate_signature_trust
from lkfm.verifiers.ed25519 import Ed25519EnvelopeVerifier


class Ed25519EnvelopeVerifierTests(unittest.TestCase):
    def setUp(self):
        self.private_key = Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
        self.identity = "test-release-signer"
        self.fingerprint = "sha256:" + hashlib.sha256(self.public_key).hexdigest()
        self.digest = "sha256:" + "a" * 64
        self.envelope = {
            "schema_version": 1, "algorithm": "ed25519", "artifact_digest": self.digest,
            "signer_identity": self.identity, "key_fingerprint": self.fingerprint,
        }
        self.envelope["signature"] = base64.b64encode(
            self.private_key.sign(Ed25519EnvelopeVerifier.canonical_payload(self.envelope))
        ).decode("ascii")
        self.verifier = Ed25519EnvelopeVerifier(
            evidence_loader=lambda _uri: self.envelope,
            public_key_resolver=lambda _identity, _fingerprint: self.public_key,
        )
        self.policy = {
            "policy_id": "test-policy", "policy_version": "1",
            "allowed_algorithms": ["ed25519"],
            "allowed_signers": {self.identity: [self.fingerprint]},
        }

    def evaluate(self, verifier=None):
        return evaluate_signature_trust(
            artifact_digest=self.digest, signature_evidence_uri="https://evidence.example/signature.json",
            signer_identity=self.identity, key_fingerprint=self.fingerprint, algorithm="ed25519",
            policy=self.policy, verifier=verifier or self.verifier,
            revocation_checker=lambda _fingerprint: "good", evaluated_at="2026-12-13T12:00:00Z",
        )

    def test_valid_ed25519_envelope_verifies_through_trust_evaluator(self):
        self.assertEqual(self.evaluate()["decision"], "verified")

    def test_tampered_payload_is_rejected(self):
        self.envelope["artifact_digest"] = "sha256:" + "c" * 64
        self.assertEqual(self.evaluate()["decision"], "rejected")

    def test_signature_from_another_key_is_rejected(self):
        other = Ed25519PrivateKey.generate()
        self.envelope["signature"] = base64.b64encode(
            other.sign(Ed25519EnvelopeVerifier.canonical_payload(self.envelope))
        ).decode("ascii")
        self.assertEqual(self.evaluate()["decision"], "rejected")

    def test_wrong_public_key_fingerprint_is_rejected(self):
        other = Ed25519PrivateKey.generate().public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
        verifier = Ed25519EnvelopeVerifier(
            evidence_loader=lambda _uri: self.envelope,
            public_key_resolver=lambda _identity, _fingerprint: other,
        )
        self.assertEqual(self.evaluate(verifier)["decision"], "rejected")

    def test_malformed_signature_evidence_is_indeterminate(self):
        self.envelope["signature"] = "not base64!"
        self.assertEqual(self.evaluate()["decision"], "indeterminate")

    def test_invalid_public_key_length_is_indeterminate(self):
        verifier = Ed25519EnvelopeVerifier(
            evidence_loader=lambda _uri: self.envelope,
            public_key_resolver=lambda _identity, _fingerprint: b"short",
        )
        self.assertEqual(self.evaluate(verifier)["decision"], "indeterminate")



    def test_signed_envelope_matches_versioned_schema(self):
        schema_path = Path(__file__).resolve().parents[1] / "schemas" / "lkfm" / "signature-evidence-envelope.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(self.envelope)

    def test_envelope_schema_rejects_unexpected_fields(self):
        schema_path = Path(__file__).resolve().parents[1] / "schemas" / "lkfm" / "signature-evidence-envelope.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        invalid = dict(self.envelope, unexpected="not-allowed")
        self.assertTrue(list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(invalid)))

    def test_verifier_rejects_unexpected_envelope_fields(self):
        self.envelope["unexpected"] = "not-allowed"
        self.assertEqual(self.evaluate()["decision"], "indeterminate")

if __name__ == "__main__":
    unittest.main()
