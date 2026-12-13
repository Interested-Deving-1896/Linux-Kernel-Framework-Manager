import unittest

from lkfm.security import bind_vulnerability_assessment_to_artifact, evaluate_kernel_vulnerability_gate


class KernelVulnerabilityGateTests(unittest.TestCase):
    digest = "sha256:" + "a" * 64
    revision = "b" * 40
    now = "2026-12-13T12:00:00Z"

    def assessment(self, **updates):
        value = {
            "schema_version": 1,
            "assessment_id": "assessment-001",
            "assessed_at": "2026-12-13T11:55:00Z",
            "artifact_digest": self.digest,
            "source": {"repository": "https://example.invalid/linux.git", "revision": self.revision},
            "target": {"architecture": "x86_64", "kernel_release": "6.12.1"},
            "scanner": {"id": "approved-scanner", "version": "1.0"},
            "database": {"id": "advisory-db", "version": "2026-12-13", "updated_at": "2026-12-13T11:00:00Z"},
            "scan_status": "complete",
            "findings": [],
        }
        value.update(updates)
        return value

    @property
    def policy(self):
        return {
            "policy_id": "kernel-security",
            "policy_version": "1",
            "allowed_scanners": ["approved-scanner"],
            "max_database_age_seconds": 86400,
            "max_assessment_age_seconds": 3600,
        }

    def evaluate(self, assessment=None, **kwargs):
        return evaluate_kernel_vulnerability_gate(
            assessment or self.assessment(),
            artifact_digest=kwargs.get("artifact_digest", self.digest),
            source_revision=kwargs.get("source_revision", self.revision),
            policy=kwargs.get("policy", self.policy),
            evaluated_at=self.now,
        )

    def test_complete_fresh_artifact_bound_scan_with_no_findings_is_allowed(self):
        self.assertEqual(self.evaluate()["decision"], "allowed")

    def test_unresolved_finding_is_denied(self):
        finding = {"id": "CVE-2099-0001", "severity": "critical", "status": "open", "component": "kernel"}
        result = self.evaluate(self.assessment(findings=[finding]))
        self.assertEqual(result["decision"], "denied")
        self.assertEqual(result["unresolved_findings"], ["CVE-2099-0001"])

    def test_evidence_backed_mitigation_is_allowed(self):
        finding = {
            "id": "CVE-2099-0002", "severity": "high", "status": "mitigated",
            "component": "kernel", "evidence_uri": "https://evidence.example/patch-review"
        }
        self.assertEqual(self.evaluate(self.assessment(findings=[finding]))["decision"], "allowed")

    def test_incomplete_scan_is_indeterminate(self):
        self.assertEqual(self.evaluate(self.assessment(scan_status="incomplete"))["decision"], "indeterminate")

    def test_stale_advisory_database_is_indeterminate(self):
        db = {"id": "advisory-db", "version": "old", "updated_at": "2026-12-01T00:00:00Z"}
        self.assertEqual(self.evaluate(self.assessment(database=db))["decision"], "indeterminate")

    def test_artifact_digest_mismatch_is_denied(self):
        self.assertEqual(self.evaluate(artifact_digest="sha256:" + "c" * 64)["decision"], "denied")

    def test_malformed_artifact_digest_is_denied(self):
        self.assertEqual(self.evaluate(artifact_digest="sha256:" + "g" * 64)["decision"], "denied")

    def test_stale_assessment_is_indeterminate(self):
        old = self.assessment(assessed_at="2026-12-13T10:00:00Z")
        self.assertEqual(self.evaluate(old)["decision"], "indeterminate")

    def test_source_revision_mismatch_is_denied(self):
        self.assertEqual(self.evaluate(source_revision="c" * 40)["decision"], "denied")

    def test_unapproved_scanner_is_denied(self):
        scanner = {"id": "unknown-scanner", "version": "1"}
        self.assertEqual(self.evaluate(self.assessment(scanner=scanner))["decision"], "denied")

    def test_mitigation_without_evidence_is_indeterminate(self):
        finding = {"id": "CVE-2099-0003", "severity": "high", "status": "mitigated", "component": "kernel"}
        self.assertEqual(self.evaluate(self.assessment(findings=[finding]))["decision"], "indeterminate")

    def test_invalid_evaluation_timestamp_is_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_kernel_vulnerability_gate(
                self.assessment(), artifact_digest=self.digest, source_revision=self.revision,
                policy=self.policy, evaluated_at="not-a-time"
            )

    def test_non_json_assessment_cannot_be_allowed(self):
        assessment = self.assessment()
        assessment["unexpected"] = {1, 2, 3}
        self.assertEqual(self.evaluate(assessment)["decision"], "indeterminate")



    def test_allowed_assessment_binds_to_exact_artifact(self):
        assessment = self.assessment()
        gate = self.evaluate(assessment)
        artifact = {"artifact_digest": self.digest, "source": {"revision": self.revision}}
        bound = bind_vulnerability_assessment_to_artifact(artifact, assessment, gate)
        self.assertEqual(bound["vulnerability_assessment"]["decision"], "allowed")
        self.assertEqual(bound["vulnerability_assessment"]["assessment"], assessment)
        self.assertNotIn("vulnerability_assessment", artifact)

    def test_assessment_binding_rejects_tampered_evidence(self):
        assessment = self.assessment()
        gate = self.evaluate(assessment)
        changed = self.assessment(findings=[{"id": "CVE-2099-9", "severity": "high", "status": "open", "component": "kernel"}])
        with self.assertRaises(ValueError):
            bind_vulnerability_assessment_to_artifact(
                {"artifact_digest": self.digest, "source": {"revision": self.revision}}, changed, gate
            )

    def test_assessment_binding_rejects_digest_or_source_mismatch(self):
        assessment = self.assessment()
        gate = self.evaluate(assessment)
        with self.assertRaises(ValueError):
            bind_vulnerability_assessment_to_artifact(
                {"artifact_digest": "sha256:" + "c" * 64, "source": {"revision": self.revision}}, assessment, gate
            )
        with self.assertRaises(ValueError):
            bind_vulnerability_assessment_to_artifact(
                {"artifact_digest": self.digest, "source": {"revision": "c" * 40}}, assessment, gate
            )

    def test_assessment_binding_rejects_non_allowed_gate(self):
        assessment = self.assessment(findings=[{"id": "CVE-2099-9", "severity": "critical", "status": "open", "component": "kernel"}])
        gate = self.evaluate(assessment)
        with self.assertRaises(ValueError):
            bind_vulnerability_assessment_to_artifact(
                {"artifact_digest": self.digest, "source": {"revision": self.revision}}, assessment, gate
            )

if __name__ == "__main__":
    unittest.main()
