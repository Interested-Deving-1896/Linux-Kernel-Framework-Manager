import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


ROOT = Path(__file__).resolve().parents[1]


class ProviderFixturePinTests(unittest.TestCase):
    def test_fixture_pin_manifest_matches_schema(self):
        schema = json.loads((ROOT / "schemas/lkfm/provider-fixture-pins.schema.json").read_text())
        manifest = json.loads((ROOT / "manifests/provider-fixture-pins.json").read_text())
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(manifest)

    def test_lkf_ukm_and_recovered_lkm_pins_are_exact_and_distinct(self):
        manifest = json.loads((ROOT / "manifests/provider-fixture-pins.json").read_text())
        by_id = {item["provider_id"]: item for item in manifest["providers"]}
        self.assertEqual(by_id["lkf"]["source_revision"], "32ba13d34590582aaa19fccbfa3679a88e8179d4")
        self.assertEqual(by_id["ukm"]["source_revision"], "43827c0970e1c2fe3fdf3ed1f503324f2c41796e")
        self.assertEqual(by_id["lkm"]["source_revision"], "c03afdf959161063b06457efb63c034b8c573e94")
        self.assertFalse(by_id["lkm"]["canonical_source"])
        self.assertEqual(by_id["lkm"]["source_branch"], "deps/update-infra-2026-05-18")
        self.assertEqual(len({item["source_revision"] for item in by_id.values()}), 3)

    def test_fixture_manifest_cannot_claim_live_qualification_or_mutations(self):
        manifest = json.loads((ROOT / "manifests/provider-fixture-pins.json").read_text())
        self.assertEqual(manifest["fixture_mode"], "offline-contract-only")
        self.assertFalse(manifest["live_source_execution"])
        self.assertFalse(manifest["mutations_enabled"])
        self.assertTrue(all(item["qualification_status"] == "fixture-only" for item in manifest["providers"]))

    def test_all_peer_provider_fixtures_are_read_only_or_dry_run_only(self):
        manifest = json.loads((ROOT / "manifests/provider-fixture-pins.json").read_text())
        by_id = {item["provider_id"]: item for item in manifest["providers"]}
        self.assertEqual(by_id["lkf"]["tested_capabilities"], ["remix-dry-run-planning"])
        self.assertEqual(by_id["ukm"]["tested_capabilities"], ["read-only-inventory"])
        self.assertEqual(by_id["lkm"]["tested_capabilities"], ["read-only-inventory"])
        for provider in manifest["providers"]:
            self.assertTrue(provider["prohibited_capabilities"])


if __name__ == "__main__":
    unittest.main()
