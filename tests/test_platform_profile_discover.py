import json
import tempfile
import unittest
from pathlib import Path

from tools.platform_profile.discover import _validate_kernel_context, build_inventory


class PlatformProfileDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.sysfs = self.root / "class"
        self.legacy = self.root / "acpi"
        self.sysfs.mkdir()
        self.legacy.mkdir()
        self.context = {
            "release": "7.5.0-test",
            "flavour": "fixture",
            "source_revision": "0123456789abcdef0123456789abcdef01234567",
            "patchset_sha256": None,
            "config_sha256": "a" * 64,
            "architecture": "x86_64",
            "build_id": "fixture-only",
            "artifact_sha256": "b" * 64,
            "config_platform_profile": True,
            "config_platform_profile_legacy": True,
        }

    def tearDown(self):
        self.temp.cleanup()

    def provider(self, name, choices, profile):
        path = self.sysfs / name
        path.mkdir()
        (path / "name").write_text("Example EC\n", encoding="utf-8")
        (path / "choices").write_text(choices, encoding="utf-8")
        (path / "profile").write_text(profile, encoding="utf-8")
        return path

    def test_inventory_is_deterministic_and_provider_specific(self):
        self.provider("platform-profile-1", "quiet balanced\n", "quiet\n")
        self.provider("platform-profile-0", "low-power performance\n", "performance\n")
        (self.legacy / "platform_profile").write_text("balanced", encoding="utf-8")
        result = build_inventory(
            self.sysfs, self.legacy, self.context, "2026-12-24T00:00:00Z"
        )
        self.assertEqual(result["observation_status"], "complete")
        self.assertEqual(
            [p["provider_id"] for p in result["providers"]],
            ["platform-profile-0", "platform-profile-1"],
        )
        self.assertEqual(result["providers"][0]["choices"], ["low-power", "performance"])
        self.assertEqual(result["providers"][0]["profile"], "performance")
        self.assertTrue(result["legacy_aggregate"]["present"])
        self.assertEqual(result["kernel"]["source_revision"], self.context["source_revision"])

    def test_missing_attribute_is_indeterminate(self):
        path = self.sysfs / "platform-profile-0"
        path.mkdir()
        (path / "name").write_text("Partial provider", encoding="utf-8")
        result = build_inventory(self.sysfs, self.legacy, self.context)
        self.assertEqual(result["observation_status"], "partial")
        self.assertEqual(result["providers"][0]["status"], "indeterminate")

    def test_empty_choices_are_indeterminate(self):
        self.provider("platform-profile-0", "", "balanced\n")
        result = build_inventory(self.sysfs, self.legacy, self.context)
        self.assertEqual(result["observation_status"], "partial")
        self.assertEqual(result["providers"][0]["status"], "indeterminate")

    def test_profile_outside_provider_choices_is_indeterminate(self):
        self.provider("platform-profile-0", "quiet balanced\n", "performance\n")
        result = build_inventory(self.sysfs, self.legacy, self.context)
        self.assertEqual(result["observation_status"], "partial")
        self.assertEqual(result["providers"][0]["status"], "indeterminate")

    def test_missing_sysfs_root_is_indeterminate(self):
        result = build_inventory(self.root / "missing", self.legacy, self.context)
        self.assertEqual(result["observation_status"], "indeterminate")
        self.assertEqual(result["providers"], [])

    def test_invalid_source_revision_rejected(self):
        context = dict(self.context, source_revision="main")
        with self.assertRaises(ValueError):
            _validate_kernel_context(context)

    def test_invalid_digest_rejected(self):
        context = dict(self.context, artifact_sha256="not-a-digest")
        with self.assertRaises(ValueError):
            _validate_kernel_context(context)

    def test_duplicate_choices_are_removed_without_merging_providers(self):
        self.provider("platform-profile-0", "balanced balanced performance\n", "balanced\n")
        self.provider("platform-profile-1", "quiet balanced\n", "quiet\n")
        result = build_inventory(self.sysfs, self.legacy, self.context)
        self.assertEqual(result["providers"][0]["choices"], ["balanced", "performance"])
        self.assertEqual(result["providers"][1]["choices"], ["quiet", "balanced"])
        self.assertEqual(len(result["providers"]), 2)


if __name__ == "__main__":
    unittest.main()
