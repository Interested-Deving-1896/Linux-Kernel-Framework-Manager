import hashlib
import json
import unittest

from lkfm.providers.grype import grype_report_digest, normalize_grype_report


class GrypeReportAdapterTests(unittest.TestCase):
    digest = "sha256:" + "a" * 64
    revision = "b" * 40

    def report(self, **updates):
        value = {
            "descriptor": {
                "name": "grype",
                "version": "0.87.0",
                "db": {"version": "2026-12-13", "built": "2026-12-13T10:00:00Z"},
            },
            "matches": [
                {
                    "vulnerability": {"id": "CVE-2026-1234", "severity": "High"},
                    "artifact": {"name": "linux-image", "version": "6.12.1"},
                },
                {
                    "vulnerability": {"id": "GHSA-abcd-efgh-ijkl", "severity": "Negligible"},
                    "artifact": {"name": "kernel-module", "version": "1.2"},
                },
            ],
        }
        value.update(updates)
        return json.dumps(value, separators=(",", ":")).encode()

    def normalize(self, report=None, **kwargs):
        args = {
            "assessment_id": "scan-001",
            "assessed_at": "2026-12-13T11:00:00Z",
            "artifact_digest": self.digest,
            "source_repository": "https://github.com/example/linux.git",
            "source_revision": self.revision,
            "target": {"architecture": "x86_64", "kernel_release": "6.12.1"},
            "scan_completed": True,
        }
        args.update(kwargs)
        return normalize_grype_report(self.report() if report is None else report, **args)

    def test_normalizes_report_and_keeps_all_findings_open(self):
        assessment = self.normalize()
        self.assertEqual(assessment["scanner"], {"id": "grype", "version": "0.87.0"})
        self.assertEqual(assessment["database"]["id"], "grype-db")
        self.assertEqual(assessment["scan_status"], "complete")
        self.assertEqual(assessment["findings"][0]["status"], "open")
        self.assertEqual(assessment["findings"][0]["severity"], "high")
        self.assertEqual(assessment["findings"][1]["severity"], "unknown")
        self.assertEqual(assessment["findings"][1]["status"], "open")

    def test_supervisor_must_confirm_completion(self):
        self.assertEqual(self.normalize(scan_completed=False)["scan_status"], "incomplete")

    def test_missing_completion_signal_is_rejected(self):
        with self.assertRaises(ValueError):
            self.normalize(scan_completed=None)

    def test_wrong_scanner_is_rejected(self):
        report = self.report(descriptor={"name": "other", "version": "1", "db": {"version": "v1", "built": "2026-12-13T10:00:00Z"}})
        with self.assertRaises(ValueError):
            self.normalize(report)

    def test_missing_database_metadata_is_rejected(self):
        report = self.report(descriptor={"name": "grype", "version": "1", "db": {"built": "2026-12-13T10:00:00Z"}})
        with self.assertRaises(ValueError):
            self.normalize(report)

    def test_malformed_match_is_rejected(self):
        with self.assertRaises(ValueError):
            self.normalize(self.report(matches=[{"vulnerability": {"id": "CVE-1"}}]))

    def test_invalid_utf8_and_duplicate_keys_are_rejected(self):
        with self.assertRaises(ValueError):
            self.normalize(b"\xff")
        with self.assertRaises(ValueError):
            self.normalize(b'{"descriptor":{},"descriptor":{},"matches":[]}')

    def test_report_digest_binds_exact_bytes(self):
        raw = self.report()
        self.assertEqual(grype_report_digest(raw), "sha256:" + hashlib.sha256(raw).hexdigest())
        self.assertNotEqual(grype_report_digest(raw), grype_report_digest(raw + b" "))

    def test_input_identity_is_not_inferred_from_report(self):
        result = self.normalize(artifact_digest="sha256:" + "c" * 64, source_revision="d" * 40)
        self.assertEqual(result["artifact_digest"], "sha256:" + "c" * 64)
        self.assertEqual(result["source"]["revision"], "d" * 40)


if __name__ == "__main__":
    unittest.main()
