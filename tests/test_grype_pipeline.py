import hashlib
import json
import unittest

from lkfm.providers.grype_pipeline import evaluate_grype_evidence_pipeline


class GrypeEvidencePipelineTests(unittest.TestCase):
    artifact_digest = "sha256:" + "a" * 64
    revision = "b" * 40
    built = "2026-12-13T10:00:00Z"
    archive = b"fixture: exact Grype database archive bytes"

    def report(self, matches=None):
        return json.dumps({
            "descriptor": {
                "name": "grype", "version": "0.87.0",
                "db": {"schemaVersion": 6, "built": self.built},
            },
            "matches": [] if matches is None else matches,
        }, separators=(",", ":")).encode()

    def manifest(self):
        value = {
            "schemaVersion": 6, "built": self.built,
            "checksum": "sha256:" + hashlib.sha256(self.archive).hexdigest(),
            "url": "https://example.invalid/grype-db.tar.gz", "status": "active",
        }
        return json.dumps(value, separators=(",", ":")).encode()

    def assessment(self, report):
        # The normalizer's canonical shape is deterministic for this fixture.
        from lkfm.providers.grype import normalize_grype_report
        return normalize_grype_report(
            report, assessment_id="scan-001", assessed_at="2026-12-13T11:00:00Z",
            artifact_digest=self.artifact_digest,
            source_repository="https://github.com/example/linux.git",
            source_revision=self.revision,
            target={"architecture": "x86_64", "kernel_release": "6.12.1"},
            scan_completed=True,
        )

    def attestation(self, assessment, scanner_executable_sha256=None):
        canonical = json.dumps(
            assessment, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
        digest = lambda data: "sha256:" + hashlib.sha256(data).hexdigest()
        result = {
            "schema_version": 1,
            "assessment_sha256": digest(canonical),
            "database_sha256": digest(self.archive),
            "database_id": assessment["database"]["id"],
            "database_version": assessment["database"]["version"],
            "database_updated_at": assessment["database"]["updated_at"],
            "scanner_id": assessment["scanner"]["id"],
            "scanner_version": assessment["scanner"]["version"],
            "artifact_digest": self.artifact_digest,
            "source_revision": self.revision,
            "signer_fingerprint": "sha256:" + "c" * 64,
            "signature": "c2lnbmF0dXJl",
        }
        if scanner_executable_sha256 is not None:
            result["schema_version"] = 2
            result["scanner_executable_sha256"] = scanner_executable_sha256
        return result

    @property
    def policy(self):
        return {
            "policy_id": "kernel-security", "policy_version": "1",
            "allowed_scanners": ["grype"],
            "max_database_age_seconds": 86400,
            "max_assessment_age_seconds": 3600,
        }

    def evaluate(self, *, report=None, archive=None, manifest=None,
                 scan_completed=True, verifier=None, attestation=None,
                 scanner_executable_sha256=None):
        raw_report = self.report() if report is None else report
        assessment = self.assessment(raw_report)
        return evaluate_grype_evidence_pipeline(
            raw_report, self.manifest() if manifest is None else manifest,
            self.archive if archive is None else archive,
            assessment_id="scan-001", assessed_at="2026-12-13T11:00:00Z",
            artifact_digest=self.artifact_digest,
            source_repository="https://github.com/example/linux.git",
            source_revision=self.revision,
            target={"architecture": "x86_64", "kernel_release": "6.12.1"},
            scan_completed=scan_completed,
            attestation=self.attestation(assessment) if attestation is None else attestation,
            signature_verifier=verifier or (lambda *_: True),
            policy=self.policy, evaluated_at="2026-12-13T11:30:00Z",
            scanner_executable_sha256=scanner_executable_sha256,
        )

    def test_complete_authenticated_empty_scan_reaches_policy_gate(self):
        result = self.evaluate()
        self.assertEqual(result["decision"]["decision"], "allowed")
        self.assertEqual(result["database_verification"]["archive_sha256"],
                         "sha256:" + hashlib.sha256(self.archive).hexdigest())
        self.assertEqual(result["decision"]["evidence_authentication"]["status"], "verified")

    def test_report_database_mismatch_fails_before_signature_verification(self):
        report = self.report().replace(b'"schemaVersion":6', b'"schemaVersion":7')
        called = []
        with self.assertRaises(ValueError):
            self.evaluate(report=report, verifier=lambda *_: called.append(True) or True)
        self.assertEqual(called, [])

    def test_archive_tampering_fails_manifest_checksum(self):
        with self.assertRaises(ValueError):
            self.evaluate(archive=b"substituted archive")

    def test_invalid_signature_is_denied(self):
        result = self.evaluate(verifier=lambda *_: False)
        self.assertEqual(result["decision"]["decision"], "denied")

    def test_verifier_outage_is_indeterminate(self):
        def unavailable(*_):
            raise RuntimeError("trust service unavailable")
        result = self.evaluate(verifier=unavailable)
        self.assertEqual(result["decision"]["decision"], "indeterminate")

    def test_incomplete_scan_cannot_be_allowed(self):
        result = self.evaluate(scan_completed=False)
        self.assertNotEqual(result["decision"]["decision"], "allowed")

    def test_open_findings_are_not_remediated_or_hidden(self):
        match = {
            "vulnerability": {"id": "CVE-2026-1234", "severity": "High",
                              "fix": {"state": "fixed", "versions": ["9.9"]}},
            "artifact": {"name": "linux-image", "version": "6.12.1"},
        }
        result = self.evaluate(report=self.report([match]))
        self.assertNotEqual(result["decision"]["decision"], "allowed")
        self.assertEqual(result["assessment"]["findings"][0]["status"], "open")


    def test_supervisor_digest_requires_matching_v2_signed_attestation(self):
        report = self.report()
        assessment = self.assessment(report)
        executable_digest = "sha256:" + "d" * 64
        attestation = self.attestation(assessment, executable_digest)
        result = self.evaluate(attestation=attestation,
                               scanner_executable_sha256=executable_digest)
        self.assertEqual(result["decision"]["decision"], "allowed")
        self.assertEqual(
            result["decision"]["evidence_authentication"]["scanner_executable_sha256"],
            executable_digest,
        )

    def test_supervisor_digest_mismatch_is_denied(self):
        report = self.report()
        assessment = self.assessment(report)
        attestation = self.attestation(assessment, "sha256:" + "d" * 64)
        result = self.evaluate(attestation=attestation,
                               scanner_executable_sha256="sha256:" + "e" * 64)
        self.assertEqual(result["decision"]["decision"], "denied")
        self.assertEqual(
            result["decision"]["evidence_authentication"]["status"],
            "scanner_executable_binding_mismatch",
        )

    def test_supervisor_digest_rejects_legacy_v1_attestation(self):
        result = self.evaluate(scanner_executable_sha256="sha256:" + "d" * 64)
        self.assertEqual(result["decision"]["decision"], "indeterminate")


if __name__ == "__main__":
    unittest.main()
