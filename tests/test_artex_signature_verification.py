import base64
import copy
import sys
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "artex_contract"))
from validate import evaluate, load_json, validate  # noqa: E402
from verify_signature import canonical_payload, verify_envelope  # noqa: E402


class ArtexSignatureVerificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = load_json(ROOT / "schemas/lkfm/artex-assessment-envelope.schema.json")
        cls.fixture = load_json(ROOT / "tests/fixtures/artex/valid-offline-envelope.json")

    def setUp(self):
        self.private_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        public = self.private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.trust_store = {"keys": [{"key_id": "fixture-ed25519-key",
            "public_key_base64": base64.b64encode(public).decode("ascii")}]}
        self.envelope = copy.deepcopy(self.fixture)
        auth = self.envelope["authorization"]["authentication"]
        auth.update({"method": "detached_signature", "verified": False,
                     "signer_identity": "fixture-ed25519-key", "envelope_digest": "0" * 64})
        self.signature = base64.b64encode(
            self.private_key.sign(canonical_payload(self.envelope))).decode("ascii")

    def test_valid_signature_is_wired_into_schema_validation_and_evaluation(self):
        verified = verify_envelope(self.envelope, self.signature, self.trust_store)
        self.assertEqual(validate(verified, self.schema), [])
        self.assertTrue(verified["authorization"]["authentication"]["verified"])
        self.assertEqual(len(verified["authorization"]["authentication"]["envelope_digest"]), 64)
        from datetime import datetime, timezone
        self.assertEqual(evaluate(verified, now=datetime(2026, 12, 20, 12, 2, tzinfo=timezone.utc)),
                         "eligible_for_lkfm_evaluation")

    def test_signed_import_stays_indeterminate_when_coverage_is_incomplete(self):
        self.envelope["coverage"]["complete"] = False
        self.envelope["coverage"]["skipped_checks"].append("fixture incomplete coverage")
        signature = base64.b64encode(
            self.private_key.sign(canonical_payload(self.envelope))).decode("ascii")
        verified = verify_envelope(self.envelope, signature, self.trust_store)
        self.assertTrue(verified["authorization"]["authentication"]["verified"])
        from datetime import datetime, timezone
        self.assertEqual(evaluate(verified, now=datetime(2026, 12, 20, 12, 2, tzinfo=timezone.utc)),
                         "indeterminate")

    def test_tampered_payload_is_rejected(self):
        changed = copy.deepcopy(self.envelope)
        changed["assessment"]["assessment_id"] = "tampered"
        with self.assertRaisesRegex(ValueError, "verification failed"):
            verify_envelope(changed, self.signature, self.trust_store)

    def test_untrusted_signer_is_rejected(self):
        changed = copy.deepcopy(self.envelope)
        changed["authorization"]["authentication"]["signer_identity"] = "unknown-key"
        with self.assertRaisesRegex(ValueError, "exactly one trusted key"):
            verify_envelope(changed, self.signature, self.trust_store)

    def test_duplicate_trust_key_id_is_rejected(self):
        store = copy.deepcopy(self.trust_store)
        store["keys"].append(copy.deepcopy(store["keys"][0]))
        with self.assertRaisesRegex(ValueError, "exactly one trusted key"):
            verify_envelope(self.envelope, self.signature, store)

    def test_wrong_authentication_method_is_rejected(self):
        changed = copy.deepcopy(self.envelope)
        changed["authorization"]["authentication"]["method"] = "independent_record"
        with self.assertRaisesRegex(ValueError, "must be detached_signature"):
            verify_envelope(changed, self.signature, self.trust_store)


if __name__ == "__main__":
    unittest.main()
