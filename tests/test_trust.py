import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from lkfm.trust import evaluate_signature_trust


class SignatureTrustEvaluatorTests(unittest.TestCase):
    digest = "sha256:" + "a" * 64
    fingerprint = "sha256:" + "b" * 64
    policy = {
        "policy_id": "test-release",
        "policy_version": "1",
        "allowed_algorithms": ["ed25519"],
        "allowed_signers": {"release-ci": [fingerprint]},
    }

    def evaluate(self, verifier=None, revocation=None, algorithm="ed25519", signer="release-ci"):
        return evaluate_signature_trust(
            artifact_digest=self.digest,
            signature_evidence_uri="https://evidence.example/signature.json",
            signer_identity=signer,
            key_fingerprint=self.fingerprint,
            algorithm=algorithm,
            policy=self.policy,
            verifier=verifier or (lambda *args: {
                "signature_valid": True, "signed_artifact_digest": self.digest
            }),
            revocation_checker=revocation or (lambda _fingerprint: "good"),
            evaluated_at="2026-12-13T00:00:00Z",
        )

    def test_valid_evidence_produces_verified_decision_and_matches_schema(self):
        decision = self.evaluate()
        self.assertEqual(decision["decision"], "verified")
        schema = json.loads(Path("schemas/lkfm/signature-trust-decision.schema.json").read_text(encoding="utf-8"))
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(decision)

    def test_valid_signature_for_different_digest_is_rejected(self):
        decision = self.evaluate(verifier=lambda *args: {
            "signature_valid": True, "signed_artifact_digest": "sha256:" + "c" * 64
        })
        self.assertEqual(decision["decision"], "rejected")
        self.assertFalse(decision["verification"]["artifact_digest_match"])

    def test_invalid_signature_is_rejected(self):
        decision = self.evaluate(verifier=lambda *args: {
            "signature_valid": False, "signed_artifact_digest": self.digest
        })
        self.assertEqual(decision["decision"], "rejected")
        self.assertFalse(decision["verification"]["signature_valid"])

    def test_untrusted_signer_is_rejected_before_verifier(self):
        called = []
        decision = self.evaluate(verifier=lambda *args: called.append(args), signer="unknown")
        self.assertEqual(decision["decision"], "rejected")
        self.assertFalse(called)

    def test_revoked_key_is_rejected(self):
        self.assertEqual(self.evaluate(revocation=lambda _fingerprint: "revoked")["decision"], "rejected")

    def test_unknown_revocation_is_indeterminate(self):
        self.assertEqual(self.evaluate(revocation=lambda _fingerprint: "unknown")["decision"], "indeterminate")

    def test_verifier_exception_is_indeterminate(self):
        def broken(*_args):
            raise RuntimeError("verification unavailable")
        self.assertEqual(self.evaluate(verifier=broken)["decision"], "indeterminate")

    def test_incomplete_verifier_evidence_is_indeterminate(self):
        self.assertEqual(self.evaluate(verifier=lambda *_args: {"signature_valid": True})["decision"], "indeterminate")

    def test_disallowed_algorithm_is_rejected(self):
        self.assertEqual(self.evaluate(algorithm="unknown")["decision"], "rejected")


if __name__ == "__main__":
    unittest.main()
