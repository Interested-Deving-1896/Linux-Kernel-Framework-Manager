import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = ROOT / "schemas" / "lkfm"


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


class ContractSchemaTests(unittest.TestCase):
    def test_all_schema_documents_are_valid(self):
        for schema_path in sorted(SCHEMA_DIR.glob("*.schema.json")):
            with self.subTest(schema=schema_path.name):
                Draft202012Validator.check_schema(load_json(schema_path))

    def test_component_registry_is_valid(self):
        schema = load_json(SCHEMA_DIR / "component-registry.schema.json")
        registry = load_json(ROOT / "manifests" / "components.json") if (ROOT / "manifests" / "components.json").exists() else None
        self.assertIsNotNone(registry, "JSON registry fixture must exist for schema validation")
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(registry)

    def test_kernel_artifact_qualified_record_is_valid(self):
        schema = load_json(SCHEMA_DIR / "kernel-artifact.schema.json")
        artifact = {
            "schema_version": 1,
            "artifact_id": "linux-6.12.1-x86_64",
            "source": {
                "repository": "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git",
                "revision": "a" * 40
            },
            "build": {
                "provider": "lkf",
                "toolchain": "gcc-14",
                "config_digest": "sha256:" + "b" * 64,
                "result": "passed"
            },
            "target": {"architecture": "x86_64", "kernel_release": "6.12.1"},
            "artifact_digest": "sha256:" + "c" * 64,
            "signature": {
                "status": "verified", "identity": "ci-signing-identity",
                "evidence_uri": "https://example.invalid/attestations/linux-6.12.1",
                "trust_decision": {
                    "schema_version": 1, "decision": "verified",
                    "policy": {"policy_id": "lkfm-ci", "policy_version": "1"},
                    "evaluation": {"evaluated_at": "2026-12-13T00:00:00Z", "verifier": "test-verifier"},
                    "artifact_digest": "sha256:" + "c" * 64,
                    "signature_evidence_uri": "https://example.invalid/attestations/linux-6.12.1",
                    "signer": {"identity": "ci-signing-identity", "key_fingerprint": "sha256:" + "d" * 64},
                    "verification": {
                        "signature_valid": True, "artifact_digest_match": True,
                        "identity_trusted": True, "revocation_status": "good", "algorithm": "ed25519"
                    },
                    "reason": "All signature trust checks passed."
                }
            },
            "vulnerability_assessment": {
                "decision": "allowed",
                "assessment_sha256": "sha256:" + "e" * 64,
                "assessment_id": "scan-001",
                "artifact_digest": "sha256:" + "c" * 64,
                "source_revision": "a" * 40,
                "policy": {"policy_id": "kernel-security", "policy_version": "1"},
                "evaluated_at": "2026-12-13T12:00:00Z",
                "assessment": {
                    "schema_version": 1, "assessment_id": "scan-001",
                    "assessed_at": "2026-12-13T11:55:00Z",
                    "artifact_digest": "sha256:" + "c" * 64,
                    "source": {"repository": "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git", "revision": "a" * 40},
                    "target": {"architecture": "x86_64", "kernel_release": "6.12.1"},
                    "scanner": {"id": "approved-scanner", "version": "1.0"},
                    "database": {"id": "advisory-db", "version": "2026-12-13", "updated_at": "2026-12-13T11:00:00Z"},
                    "scan_status": "complete", "findings": []
                }
            },
            "qualification": {
                "status": "qualified",
                "checks": ["build-tests", "package-integrity", "target-profile"],
                "security_review": "passed"
            },
            "lifecycle": "staged"
        }
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(artifact)

    def test_unqualified_artifact_cannot_be_staged(self):
        schema = load_json(SCHEMA_DIR / "kernel-artifact.schema.json")
        artifact = {
            "schema_version": 1,
            "artifact_id": "unqualified-test",
            "source": {
                "repository": "https://example.invalid/kernel.git",
                "revision": "d" * 40
            },
            "build": {
                "provider": "lkf",
                "toolchain": "gcc",
                "config_digest": "sha256:" + "e" * 64,
                "result": "passed"
            },
            "target": {"architecture": "aarch64", "kernel_release": "test"},
            "artifact_digest": "sha256:" + "f" * 64,
            "qualification": {"status": "pending", "checks": []},
            "lifecycle": "staged"
        }
        errors = list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(artifact))
        self.assertTrue(errors, "staging without qualification and security approval must fail")


    def test_qualified_artifact_requires_verified_signature_and_security_review(self):
        schema = load_json(SCHEMA_DIR / "kernel-artifact.schema.json")
        artifact = {
            "schema_version": 1,
            "artifact_id": "untrusted-artifact",
            "source": {"repository": "https://example.invalid/kernel.git", "revision": "a" * 40},
            "build": {
                "provider": "lkf", "toolchain": "gcc", "config_digest": "sha256:" + "b" * 64,
                "result": "passed"
            },
            "target": {"architecture": "x86_64", "kernel_release": "test"},
            "artifact_digest": "sha256:" + "c" * 64,
            "signature": {"status": "unsigned"},
            "qualification": {
                "status": "qualified", "checks": ["build-tests"], "security_review": "pending"
            },
            "lifecycle": "qualified"
        }
        errors = list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(artifact))
        self.assertTrue(errors, "qualification must require a passed security review and verified signature evidence")

    def test_invalid_digest_is_rejected(self):
        schema = load_json(SCHEMA_DIR / "kernel-artifact.schema.json")
        artifact = {
            "schema_version": 1,
            "artifact_id": "bad-digest",
            "source": {
                "repository": "https://example.invalid/kernel.git",
                "revision": "a" * 40
            },
            "build": {
                "provider": "lkf",
                "toolchain": "gcc",
                "config_digest": "not-a-digest",
                "result": "passed"
            },
            "target": {"architecture": "x86_64", "kernel_release": "test"},
            "artifact_digest": "sha256:" + "b" * 64,
            "qualification": {"status": "pending", "checks": []},
            "lifecycle": "built"
        }
        errors = list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(artifact))
        self.assertTrue(errors)

    def test_provider_inventory_complete_result_is_valid(self):
        schema = load_json(SCHEMA_DIR / "provider-inventory-result.schema.json")
        result = {
            "schema_version": 1,
            "status": "complete",
            "complete": True,
            "providers": [
                {"provider_id": "distro-native", "status": "succeeded", "entries_count": 2}
            ],
            "provider_errors": [],
            "entries": [{"kernel_id": "kernel-a"}, {"kernel_id": "kernel-b"}]
        }
        Draft202012Validator(schema).validate(result)

    def test_provider_inventory_partial_result_preserves_error(self):
        schema = load_json(SCHEMA_DIR / "provider-inventory-result.schema.json")
        result = {
            "schema_version": 1,
            "status": "partial",
            "complete": False,
            "providers": [
                {"provider_id": "distro-native", "status": "succeeded", "entries_count": 2},
                {"provider_id": "mainline", "status": "failed", "entries_count": 0}
            ],
            "provider_errors": [
                {"provider_id": "mainline", "code": "network-error",
                 "message": "Provider request timed out", "retryable": True}
            ],
            "entries": [{"kernel_id": "kernel-a"}, {"kernel_id": "kernel-b"}]
        }
        Draft202012Validator(schema).validate(result)

    def test_provider_inventory_cannot_hide_failure_as_complete(self):
        schema = load_json(SCHEMA_DIR / "provider-inventory-result.schema.json")
        result = {
            "schema_version": 1,
            "status": "complete",
            "complete": True,
            "providers": [
                {"provider_id": "distro-native", "status": "succeeded", "entries_count": 2},
                {"provider_id": "mainline", "status": "failed", "entries_count": 0}
            ],
            "provider_errors": [],
            "entries": [{"kernel_id": "kernel-a"}, {"kernel_id": "kernel-b"}]
        }
        errors = list(Draft202012Validator(schema).iter_errors(result))
        self.assertTrue(errors, "a failed provider must prevent a complete inventory result")

    def test_provider_inventory_partial_requires_structured_error(self):
        schema = load_json(SCHEMA_DIR / "provider-inventory-result.schema.json")
        result = {
            "schema_version": 1,
            "status": "partial",
            "complete": False,
            "providers": [
                {"provider_id": "mainline", "status": "failed", "entries_count": 0}
            ],
            "provider_errors": [],
            "entries": []
        }
        errors = list(Draft202012Validator(schema).iter_errors(result))
        self.assertTrue(errors, "partial inventory must include a structured provider error")


    def test_signature_trust_policy_is_valid(self):
        schema = load_json(SCHEMA_DIR / "signature-trust-policy.schema.json")
        policy = {
            "schema_version": 1,
            "policy_id": "lkfm-release",
            "policy_version": "1",
            "allowed_algorithms": ["ed25519"],
            "allowed_signers": {"release-ci": ["sha256:" + "a" * 64]}
        }
        Draft202012Validator(schema).validate(policy)

    def test_signature_trust_policy_requires_explicit_algorithm_and_fingerprint_allowlists(self):
        schema = load_json(SCHEMA_DIR / "signature-trust-policy.schema.json")
        policy = {
            "schema_version": 1,
            "policy_id": "lkfm-release",
            "policy_version": "1",
            "allowed_algorithms": [],
            "allowed_signers": {"release-ci": ["not-a-fingerprint"]}
        }
        errors = list(Draft202012Validator(schema).iter_errors(policy))
        self.assertTrue(errors, "empty algorithm allowlists and malformed fingerprints must fail")

    def test_signature_trust_decision_verified_requires_all_trust_checks(self):
        schema = load_json(SCHEMA_DIR / "signature-trust-decision.schema.json")
        decision = {
            "schema_version": 1,
            "decision": "verified",
            "policy": {"policy_id": "lkfm-ci-release", "policy_version": "1"},
            "evaluation": {"evaluated_at": "2026-12-13T00:00:00Z", "verifier": "lkfm-trust-evaluator"},
            "artifact_digest": "sha256:" + "a" * 64,
            "signature_evidence_uri": "https://example.invalid/evidence/signature",
            "signer": {"identity": "ci-release-signer", "key_fingerprint": "sha256:" + "b" * 64},
            "verification": {
                "signature_valid": True, "artifact_digest_match": True,
                "identity_trusted": True, "revocation_status": "good",
                "algorithm": "policy-approved-signature"
            },
            "reason": "Signature, digest, trusted identity and revocation checks passed."
        }
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(decision)

    def test_signature_trust_decision_fails_closed_for_untrusted_identity(self):
        schema = load_json(SCHEMA_DIR / "signature-trust-decision.schema.json")
        decision = {
            "schema_version": 1,
            "decision": "verified",
            "policy": {"policy_id": "lkfm-ci-release", "policy_version": "1"},
            "evaluation": {"evaluated_at": "2026-12-13T00:00:00Z", "verifier": "lkfm-trust-evaluator"},
            "artifact_digest": "sha256:" + "a" * 64,
            "signature_evidence_uri": "https://example.invalid/evidence/signature",
            "signer": {"identity": "unknown-signer", "key_fingerprint": "sha256:" + "b" * 64},
            "verification": {
                "signature_valid": True, "artifact_digest_match": True,
                "identity_trusted": False, "revocation_status": "good"
            },
            "reason": "Signer is not trusted by the selected policy."
        }
        errors = list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(decision))
        self.assertTrue(errors, "an untrusted signer must never receive a verified decision")

    def test_signature_trust_decision_requires_reason_when_indeterminate(self):
        schema = load_json(SCHEMA_DIR / "signature-trust-decision.schema.json")
        decision = {
            "schema_version": 1,
            "decision": "indeterminate",
            "policy": {"policy_id": "lkfm-ci-release", "policy_version": "1"},
            "evaluation": {"evaluated_at": "2026-12-13T00:00:00Z", "verifier": "lkfm-trust-evaluator"},
            "artifact_digest": "sha256:" + "a" * 64,
            "signature_evidence_uri": "https://example.invalid/evidence/signature",
            "signer": {"identity": "ci-release-signer", "key_fingerprint": "sha256:" + "b" * 64},
            "verification": {
                "signature_valid": True, "artifact_digest_match": True,
                "identity_trusted": True, "revocation_status": "unknown"
            },
            "reason": ""
        }
        errors = list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(decision))
        self.assertTrue(errors, "indeterminate trust decisions must include an explanation")

    def test_kernel_vulnerability_assessment_schema_is_valid(self):
        schema = load_json(SCHEMA_DIR / "kernel-vulnerability-assessment.schema.json")
        assessment = {
            "schema_version": 1, "assessment_id": "scan-001",
            "assessed_at": "2026-12-13T12:00:00Z",
            "artifact_digest": "sha256:" + "a" * 64,
            "source": {"repository": "https://example.invalid/linux.git", "revision": "b" * 40},
            "target": {"architecture": "x86_64", "kernel_release": "6.12.1"},
            "scanner": {"id": "lkfm-test-scanner", "version": "1.0"},
            "database": {"id": "test-advisories", "version": "2026-12-13", "updated_at": "2026-12-13T11:00:00Z"},
            "scan_status": "complete", "findings": []
        }
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(assessment)

    def test_mitigated_vulnerability_requires_evidence_uri(self):
        schema = load_json(SCHEMA_DIR / "kernel-vulnerability-assessment.schema.json")
        assessment = {
            "schema_version": 1, "assessment_id": "scan-002",
            "assessed_at": "2026-12-13T12:00:00Z",
            "artifact_digest": "sha256:" + "a" * 64,
            "source": {"repository": "https://example.invalid/linux.git", "revision": "b" * 40},
            "target": {"architecture": "x86_64", "kernel_release": "6.12.1"},
            "scanner": {"id": "lkfm-test-scanner", "version": "1.0"},
            "database": {"id": "test-advisories", "version": "2026-12-13", "updated_at": "2026-12-13T11:00:00Z"},
            "scan_status": "complete",
            "findings": [{"id": "CVE-2099-0001", "severity": "high", "status": "mitigated", "component": "kernel"}]
        }
        self.assertTrue(list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(assessment)))


    def test_qualified_artifact_requires_vulnerability_assessment(self):
        schema = load_json(SCHEMA_DIR / "kernel-artifact.schema.json")
        artifact = {
            "schema_version": 1, "artifact_id": "qualified-without-vulnerability-assessment",
            "source": {"repository": "https://example.invalid/linux.git", "revision": "a" * 40},
            "build": {"provider": "lkf", "toolchain": "gcc", "config_digest": "sha256:" + "b" * 64, "result": "passed"},
            "target": {"architecture": "x86_64", "kernel_release": "6.12.1"},
            "artifact_digest": "sha256:" + "c" * 64,
            "signature": {"status": "verified", "identity": "ci", "evidence_uri": "https://example.invalid/sig",
                "trust_decision": {
                    "schema_version": 1, "decision": "verified",
                    "policy": {"policy_id": "ci", "policy_version": "1"},
                    "evaluation": {"evaluated_at": "2026-12-13T00:00:00Z", "verifier": "test"},
                    "artifact_digest": "sha256:" + "c" * 64,
                    "signature_evidence_uri": "https://example.invalid/sig",
                    "signer": {"identity": "ci", "key_fingerprint": "sha256:" + "d" * 64},
                    "verification": {"signature_valid": True, "artifact_digest_match": True, "identity_trusted": True,
                        "revocation_status": "good", "algorithm": "ed25519"},
                    "reason": "passed"
                }},
            "qualification": {"status": "qualified", "checks": ["tests"], "security_review": "passed"},
            "lifecycle": "qualified"
        }
        self.assertTrue(list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(artifact)))


    def test_active_trust_root_requires_fresh_revocation_evidence_shape(self):
        schema = load_json(SCHEMA_DIR / "trust-root-record.schema.json")
        root = {
            "schema_version": 1, "root_id": "release-2026", "signer_identity": "release-ci",
            "algorithm": "ed25519", "key_fingerprint": "sha256:" + "a" * 64,
            "status": "active", "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z", "provenance_uri": "https://keys.example/root-record",
            "revocation": {"status": "good", "checked_at": "2026-12-13T12:00:00Z", "evidence_uri": "https://keys.example/revocation"}
        }
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(root)

    def test_active_trust_root_without_revocation_evidence_is_rejected(self):
        schema = load_json(SCHEMA_DIR / "trust-root-record.schema.json")
        root = {
            "schema_version": 1, "root_id": "release-2026", "signer_identity": "release-ci",
            "algorithm": "ed25519", "key_fingerprint": "sha256:" + "a" * 64,
            "status": "active", "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z", "provenance_uri": "https://keys.example/root-record",
            "revocation": {"status": "unknown"}
        }
        self.assertTrue(list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(root)))

if __name__ == "__main__":
    unittest.main()
