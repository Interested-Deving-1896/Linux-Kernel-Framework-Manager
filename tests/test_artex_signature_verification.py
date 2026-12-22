import base64
import copy
import sys
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "artex_contract"))
from verify_signature import canonical_payload, verify_envelope  # noqa: E402


class ArtexSignatureVerificationTests(unittest.TestCase):
    def setUp(self):
        self.private_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        public = self.private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.trust_store = {"keys": [{
            "key_id": "fixture-ed25519-key",
            "public_key_base64": base64.b64encode(public).decode("ascii")
        }]}
        self.envelope = {
            "schema_version": "1.0.0",
            "authorization": {"authentication": {
                "method": "detached_signature",
                "verified": False,
                "signer_identity": "fixture-ed25519-key",
                "envelope_digest": "0" * 64
            }},
            "assessment": {"assessment_id": "fixture-only"}
        }
        self.signature = base64.b64encode(
            self.private_key.sign(canonical_payload(self.envelope))
        ).decode("ascii")

    def test_valid_signature_sets_verifier_owned_fields(self):
        result = verify_envelope(self.envelope, self.signature, self.trust_store)
        self.assertTrue(result["authorization"]["authentication"]["verified"])
        self.assertNotEqual(result["authorization"]["authentication"]["envelope_digest"], "0" * 64)
        self.assertFalse(self.envelope["authorization"]["authentication"]["verified"])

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
