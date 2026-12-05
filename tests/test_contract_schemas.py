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
            "signature": {"status": "verified", "identity": "ci-signing-identity"},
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


if __name__ == "__main__":
    unittest.main()
