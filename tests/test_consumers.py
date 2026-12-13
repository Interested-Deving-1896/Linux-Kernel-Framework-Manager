import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from lkfm.consumers import BDFSArtifactConsumer, KPortArtifactConsumer


class QualifiedArtifactConsumerTests(unittest.TestCase):
    def artifact(self):
        return {
            "artifact_id": "linux-test",
            "source": {"repository": "https://example.invalid/linux.git", "revision": "a" * 40},
            "artifact_digest": "sha256:" + "b" * 64,
            "target": {"architecture": "x86_64", "kernel_release": "6.12.1", "profile_id": "generic-x86_64"},
        }

    def decision(self, artifact=None):
        artifact = artifact or self.artifact()
        return {
            "schema_version": 1, "decision": "qualified",
            "policy": {"policy_id": "release", "policy_version": "1"},
            "artifact": {"artifact_id": artifact["artifact_id"],
                         "artifact_digest": artifact["artifact_digest"],
                         "source_revision": artifact["source"]["revision"]},
            "evaluated_at": "2026-12-13T12:00:00Z", "reasons": [],
            "lifecycle_authorized": False,
        }

    @property
    def policy(self):
        return {"policy_id": "consumer-policy", "policy_version": "1", "allowed_architectures": ["x86_64", "aarch64"]}

    def test_bdfs_handoff_is_metadata_only_and_schema_valid(self):
        artifact = self.artifact()
        handoff = BDFSArtifactConsumer().create_handoff(
            artifact, self.decision(artifact), policy=self.policy, evaluated_at="2026-12-13T12:01:00Z"
        )
        self.assertEqual(handoff["consumer"]["id"], "bdfs")
        self.assertFalse(handoff["transfer_performed"])
        self.assertFalse(handoff["lifecycle_authorized"])
        schema = json.loads(Path("schemas/lkfm/consumer-artifact-handoff.schema.json").read_text())
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(handoff)

    def test_kport_handoff_requires_target_profile(self):
        artifact = self.artifact()
        handoff = KPortArtifactConsumer().create_handoff(
            artifact, self.decision(artifact), policy=self.policy, evaluated_at="2026-12-13T12:01:00Z"
        )
        self.assertEqual(handoff["consumer"]["id"], "kport")
        self.assertEqual(handoff["artifact"]["target"]["profile_id"], "generic-x86_64")

    def test_nonqualified_decision_is_rejected(self):
        decision = self.decision()
        decision["decision"] = "indeterminate"
        with self.assertRaises(ValueError):
            BDFSArtifactConsumer().create_handoff(self.artifact(), decision, policy=self.policy)

    def test_digest_or_source_mismatch_is_rejected(self):
        artifact = self.artifact()
        decision = self.decision(artifact)
        artifact["artifact_digest"] = "sha256:" + "c" * 64
        with self.assertRaises(ValueError):
            BDFSArtifactConsumer().create_handoff(artifact, decision, policy=self.policy)

    def test_lifecycle_authorization_cannot_be_smuggled_in(self):
        decision = self.decision()
        decision["lifecycle_authorized"] = True
        with self.assertRaises(ValueError):
            BDFSArtifactConsumer().create_handoff(self.artifact(), decision, policy=self.policy)

    def test_architecture_outside_consumer_policy_is_rejected(self):
        artifact = self.artifact()
        artifact["target"]["architecture"] = "riscv64"
        with self.assertRaises(ValueError):
            BDFSArtifactConsumer().create_handoff(artifact, self.decision(artifact), policy=self.policy)

    def test_kport_rejects_missing_profile_id(self):
        artifact = self.artifact()
        del artifact["target"]["profile_id"]
        with self.assertRaises(ValueError):
            KPortArtifactConsumer().create_handoff(artifact, self.decision(artifact), policy=self.policy)

    def test_input_artifact_is_not_mutated(self):
        artifact = self.artifact()
        before = json.dumps(artifact, sort_keys=True)
        BDFSArtifactConsumer().create_handoff(artifact, self.decision(artifact), policy=self.policy)
        self.assertEqual(json.dumps(artifact, sort_keys=True), before)


if __name__ == "__main__":
    unittest.main()
