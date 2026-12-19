import json
import unittest
from pathlib import Path


class ManifestSchemaContractTests(unittest.TestCase):
    def setUp(self):
        self.schema = json.loads(
            (Path(__file__).parents[1] / "schemas" / "kernel-content-manifest.schema.json").read_text()
        )

    def test_schema_is_draft_2020_12(self):
        self.assertEqual(
            self.schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema",
        )

    def test_identity_and_qualification_are_required(self):
        self.assertTrue({"schema_version", "content_id", "source", "qualification"}
                        .issubset(set(self.schema["required"])))

    def test_ready_marker_is_separate_from_qualification(self):
        self.assertIn("availability", self.schema["properties"])
        self.assertIn("qualification", self.schema["properties"])
        self.assertNotIn("READY", self.schema["properties"])

    def test_qualified_status_requires_review_and_timestamp(self):
        rules = self.schema["properties"]["qualification"]["allOf"]
        self.assertTrue(any(
            rule.get("if", {}).get("properties", {}).get("status", {}).get("const") == "qualified"
            and {"reviewed_by", "qualified_at"}.issubset(set(rule.get("then", {}).get("required", [])))
            for rule in rules
        ))

    def test_digests_are_sha256(self):
        self.assertEqual(
            self.schema["$defs"]["sha256"]["pattern"],
            "^[a-fA-F0-9]{64}$",
        )


if __name__ == "__main__":
    unittest.main()
