import hashlib
import json
import unittest
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker

from lkfm.qualification import evaluate_kernel_artifact_qualification


class CentralQualificationTests(unittest.TestCase):
    now = "2026-12-13T12:00:00Z"
    digest = "sha256:" + "a" * 64
    revision = "b" * 40

    def assessment(self, **updates):
        value = {
            "schema_version": 1, "assessment_id": "scan-001",
            "assessed_at": "2026-12-13T11:55:00Z", "artifact_digest": self.digest,
            "source": {"repository": "https://example.invalid/linux.git", "revision": self.revision},
            "target": {"architecture": "x86_64", "kernel_release": "6.12.1"},
            "scanner": {"id": "approved-scanner", "version": "1.0"},
            "database": {"id": "advisory-db", "version": "2026-12-13", "updated_at": "2026-12-13T11:00:00Z"},
            "scan_status": "complete", "findings": [],
        }
        value.update(updates)
        return value

    def artifact(self, assessment=None):
        assessment = assessment or self.assessment()
        fingerprint = "sha256:" + hashlib.sha256(
            json.dumps(assessment, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()
        ).hexdigest()
        return {
            "artifact_id": "kernel-test",
            "source": {"repository": "https://example.invalid/linux.git", "revision": self.revision},
            "build": {"provider": "lkf", "toolchain": "gcc", "config_digest": "sha256:" + "c" * 64, "result": "passed"},
            "target": {"architecture": "x86_64", "kernel_release": "6.12.1", "profile_id": "generic-x86_64"},
            "artifact_digest": self.digest,
            "signature": {
                "status": "verified", "identity": "release-ci", "evidence_uri": "https://evidence.example/signature",
                "trust_decision": {
                    "schema_version": 1, "decision": "verified", "artifact_digest": self.digest,
                    "signature_evidence_uri": "https://evidence.example/signature",
                    "signer": {"identity": "release-ci", "key_fingerprint": "sha256:" + "d" * 64},
                    "verification": {"signature_valid": True, "artifact_digest_match": True,
                                     "identity_trusted": True, "revocation_status": "good", "algorithm": "ed25519"},
                },
            },
            "qualification": {"status": "pending", "checks": ["build-tests", "target-compatibility"], "security_review": "passed"},
            "vulnerability_assessment": {
                "decision": "allowed", "assessment_sha256": fingerprint, "assessment_id": assessment["assessment_id"],
                "artifact_digest": self.digest, "source_revision": self.revision,
                "policy": {"policy_id": "kernel-security", "policy_version": "1"},
                "evaluated_at": self.now, "assessment": assessment,
            },
            "lifecycle": "assessed",
        }

    @property
    def policy(self):
        return {
            "policy_id": "release-qualification", "policy_version": "1",
            "allowed_build_providers": ["lkf"], "allowed_toolchains": ["gcc"],
            "allowed_architectures": ["x86_64"], "required_checks": ["build-tests", "target-compatibility"],
            "require_profile_id": True,
            "vulnerability_policy": {
                "policy_id": "kernel-security", "policy_version": "1",
                "allowed_scanners": ["approved-scanner"],
                "max_database_age_seconds": 86400, "max_assessment_age_seconds": 3600,
            },
        }

    def evaluate(self, artifact=None, policy=None):
        return evaluate_kernel_artifact_qualification(
            artifact or self.artifact(), policy=policy or self.policy, evaluated_at=self.now
        )

    def test_all_positive_evidence_qualifies_without_authorizing_lifecycle(self):
        result = self.evaluate()
        self.assertEqual(result["decision"], "qualified")
        self.assertFalse(result["lifecycle_authorized"])
        self.assertEqual(result["reasons"], [])

    def test_missing_signature_is_indeterminate(self):
        artifact = self.artifact()
        artifact.pop("signature")
        self.assertEqual(self.evaluate(artifact)["decision"], "indeterminate")

    def test_invalid_signature_is_blocked(self):
        artifact = self.artifact()
        artifact["signature"]["trust_decision"]["verification"]["signature_valid"] = False
        self.assertEqual(self.evaluate(artifact)["decision"], "blocked")

    def test_signature_digest_mismatch_is_blocked(self):
        artifact = self.artifact()
        artifact["signature"]["trust_decision"]["artifact_digest"] = "sha256:" + "e" * 64
        self.assertEqual(self.evaluate(artifact)["decision"], "blocked")

    def test_open_vulnerability_finding_blocks(self):
        assessment = self.assessment(findings=[{
            "id": "CVE-2099-0001", "severity": "critical", "status": "open", "component": "kernel"
        }])
        self.assertEqual(self.evaluate(self.artifact(assessment))["decision"], "blocked")

    def test_stale_advisory_database_is_indeterminate(self):
        assessment = self.assessment(database={
            "id": "advisory-db", "version": "stale", "updated_at": "2026-12-01T00:00:00Z"
        })
        self.assertEqual(self.evaluate(self.artifact(assessment))["decision"], "indeterminate")

    def test_assessment_content_tampering_is_blocked(self):
        artifact = self.artifact()
        artifact["vulnerability_assessment"]["assessment"]["findings"] = [{
            "id": "CVE-2099-0002", "severity": "high", "status": "open", "component": "kernel"
        }]
        self.assertEqual(self.evaluate(artifact)["decision"], "blocked")

    def test_source_revision_mismatch_is_blocked(self):
        artifact = self.artifact()
        artifact["vulnerability_assessment"]["source_revision"] = "e" * 40
        self.assertEqual(self.evaluate(artifact)["decision"], "blocked")

    def test_unapproved_toolchain_is_blocked(self):
        artifact = self.artifact()
        artifact["build"]["toolchain"] = "unknown-compiler"
        self.assertEqual(self.evaluate(artifact)["decision"], "blocked")

    def test_missing_required_qualification_check_is_indeterminate(self):
        artifact = self.artifact()
        artifact["qualification"]["checks"] = ["build-tests"]
        self.assertEqual(self.evaluate(artifact)["decision"], "indeterminate")

    def test_security_review_failure_is_blocked(self):
        artifact = self.artifact()
        artifact["qualification"]["security_review"] = "failed"
        self.assertEqual(self.evaluate(artifact)["decision"], "blocked")

    def test_missing_policy_allowlist_is_indeterminate(self):
        policy = self.policy
        policy.pop("allowed_architectures")
        self.assertEqual(self.evaluate(policy=policy)["decision"], "indeterminate")

    def test_input_artifact_is_not_mutated(self):
        artifact = self.artifact()
        before = json.dumps(artifact, sort_keys=True)
        self.evaluate(artifact)
        self.assertEqual(json.dumps(artifact, sort_keys=True), before)

    def test_decision_record_matches_schema(self):
        schema = json.loads(Path("schemas/lkfm/artifact-qualification-decision.schema.json").read_text(encoding="utf-8"))
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(self.evaluate())

    def test_indeterminate_decision_record_matches_schema(self):
        artifact = self.artifact()
        artifact.pop("signature")
        result = self.evaluate(artifact)
        self.assertEqual(result["decision"], "indeterminate")
        schema = json.loads(Path("schemas/lkfm/artifact-qualification-decision.schema.json").read_text(encoding="utf-8"))
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(result)

    def test_naive_evaluation_time_is_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_kernel_artifact_qualification(self.artifact(), policy=self.policy, evaluated_at="2026-12-13T12:00:00")


if __name__ == "__main__":
    unittest.main()
