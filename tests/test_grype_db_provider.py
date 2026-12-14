import hashlib
import json
import unittest

from lkfm.providers.grype_db import (
    verify_grype_database_archive,
    verify_grype_report_database_binding,
)


class GrypeDatabaseSnapshotTests(unittest.TestCase):
    archive = b"exact grype database archive bytes"

    def manifest(self, **updates):
        value = {
            "schemaVersion": 6,
            "built": "2026-12-13T10:00:00Z",
            "checksum": "sha256:" + hashlib.sha256(self.archive).hexdigest(),
            "url": "https://grype.anchore.io/databases/v6/example.tar.zst",
            "status": "active",
        }
        value.update(updates)
        return json.dumps(value, separators=(",", ":")).encode()

    def report(self, **updates):
        value = {
            "descriptor": {
                "name": "grype",
                "version": "0.122.0",
                "db": {"schemaVersion": 6, "built": "2026-12-13T10:00:00Z"},
            },
            "matches": [],
        }
        value.update(updates)
        return json.dumps(value, separators=(",", ":")).encode()

    def test_verifies_exact_archive_checksum(self):
        result = verify_grype_database_archive(self.archive, self.manifest())
        self.assertEqual(result["schema_version"], 6)
        self.assertEqual(result["archive_sha256"], "sha256:" + hashlib.sha256(self.archive).hexdigest())
        self.assertEqual(result["distribution_status"], "active")

    def test_rejects_archive_tampering(self):
        with self.assertRaises(ValueError):
            verify_grype_database_archive(self.archive + b"tampered", self.manifest())

    def test_rejects_missing_or_malformed_manifest_fields(self):
        with self.assertRaises(ValueError):
            verify_grype_database_archive(self.archive, b'{"schemaVersion":6}')
        with self.assertRaises(ValueError):
            verify_grype_database_archive(self.archive, self.manifest(checksum="sha256:bad"))

    def test_rejects_inactive_database(self):
        with self.assertRaises(ValueError):
            verify_grype_database_archive(self.archive, self.manifest(status="inactive"))

    def test_rejects_non_https_distribution_url(self):
        with self.assertRaises(ValueError):
            verify_grype_database_archive(self.archive, self.manifest(url="http://example.invalid/db"))

    def test_rejects_timezone_naive_build_time(self):
        with self.assertRaises(ValueError):
            verify_grype_database_archive(self.archive, self.manifest(built="2026-12-13T10:00:00"))

    def test_report_database_metadata_must_match_archive(self):
        result = verify_grype_report_database_binding(self.report(), self.manifest(), self.archive)
        self.assertEqual(result["report_database_binding"], "matched")
        self.assertIn("report_sha256", result)

    def test_report_with_different_schema_or_build_is_rejected(self):
        bad_schema = self.report(descriptor={
            "name": "grype", "version": "0.122.0",
            "db": {"schemaVersion": 5, "built": "2026-12-13T10:00:00Z"},
        })
        with self.assertRaises(ValueError):
            verify_grype_report_database_binding(bad_schema, self.manifest(), self.archive)
        bad_build = self.report(descriptor={
            "name": "grype", "version": "0.122.0",
            "db": {"schemaVersion": 6, "built": "2026-12-12T10:00:00Z"},
        })
        with self.assertRaises(ValueError):
            verify_grype_report_database_binding(bad_build, self.manifest(), self.archive)

    def test_duplicate_manifest_keys_are_rejected(self):
        raw = b'{"schemaVersion":6,"schemaVersion":6}'
        with self.assertRaises(ValueError):
            verify_grype_database_archive(self.archive, raw)


if __name__ == "__main__":
    unittest.main()
