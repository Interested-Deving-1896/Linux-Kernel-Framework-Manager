import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "artex_contract"))
from validate import evaluate, load_json, validate  # noqa: E402
from import_findings import normalize_findings  # noqa: E402


class ArtexEnvelopeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = load_json(ROOT / "schemas/lkfm/artex-assessment-envelope.schema.json")
        cls.fixture = load_json(ROOT / "tests/fixtures/artex/valid-offline-envelope.json")

    def test_valid_fixture_is_structurally_valid(self):
        self.assertEqual(validate(self.fixture, self.schema), [])

    def test_valid_fixture_is_only_eligible_for_lkfm_evaluation(self):
        self.assertEqual(evaluate(self.fixture), "eligible_for_lkfm_evaluation")

    def test_expired_envelope_is_indeterminate(self):
        from datetime import datetime, timezone
        item = copy.deepcopy(self.fixture)
        item["assessment"]["expires_at"] = "2020-01-01T00:00:00Z"
        self.assertEqual(evaluate(item, now=datetime(2026, 12, 20, tzinfo=timezone.utc)), "indeterminate")

    def test_invalid_assessment_time_order_is_rejected(self):
        item = copy.deepcopy(self.fixture)
        item["assessment"]["expires_at"] = item["assessment"]["started_at"]
        self.assertTrue(any("expires_at" in message for message in validate(item, self.schema)))

    def test_unverified_authentication_is_indeterminate(self):
        item = copy.deepcopy(self.fixture)
        item["authorization"]["authentication"]["verified"] = False
        self.assertEqual(evaluate(item), "indeterminate")

    def test_incomplete_coverage_is_indeterminate(self):
        item = copy.deepcopy(self.fixture)
        item["coverage"]["complete"] = False
        self.assertEqual(evaluate(item), "indeterminate")

    def test_scope_denial_is_blocked(self):
        item = copy.deepcopy(self.fixture)
        item["authorization"]["scope_authorized"] = False
        self.assertEqual(evaluate(item), "blocked")

    def test_policy_violation_is_blocked(self):
        item = copy.deepcopy(self.fixture)
        item["findings"] = [{
            "finding_id": "fixture-policy-violation",
            "severity": "high",
            "confidence": "high",
            "disposition": "open",
            "evidence_digests": [],
            "policy_violation": True
        }]
        self.assertEqual(evaluate(item), "blocked")

    def test_unknown_policy_classification_is_indeterminate(self):
        item = copy.deepcopy(self.fixture)
        item["findings"] = [{
            "finding_id": "unclassified",
            "severity": "unknown",
            "confidence": "unknown",
            "disposition": "open",
            "evidence_digests": [],
            "policy_violation": "unknown"
        }]
        self.assertEqual(evaluate(item), "indeterminate")

    def test_art_ex_json_import_never_claims_complete_proof(self):
        exported = [{
            "id": "node-1",
            "finding_id": "finding-7",
            "severity": "high",
            "status": "confirmed",
            "summary": "fixture only"
        }]
        imported = normalize_findings(exported, self.fixture)
        self.assertEqual(validate(imported, self.schema), [])
        self.assertEqual(imported["findings"][0]["finding_id"], "finding-7")
        self.assertEqual(imported["findings"][0]["policy_violation"], "unknown")
        self.assertFalse(imported["authorization"]["authentication"]["verified"])
        self.assertFalse(imported["coverage"]["complete"])
        self.assertEqual(evaluate(imported), "indeterminate")

    def test_lifecycle_authorization_cannot_be_true(self):
        item = copy.deepcopy(self.fixture)
        item["lkfm_evaluation"]["lifecycle_authorized"] = True
        self.assertTrue(any("lifecycle_authorized" in message for message in validate(item, self.schema)))

    def test_allowlist_digest_mismatch_is_rejected(self):
        item = copy.deepcopy(self.fixture)
        item["target_scope"]["allowlist_sha256"] = "0" * 64
        self.assertTrue(any("digest mismatch" in message for message in validate(item, self.schema)))


if __name__ == "__main__":
    unittest.main()
