import hashlib
import json
import unittest
from lkfm.security_evidence import evaluate_authenticated_vulnerability_evidence

class AuthenticatedEvidenceTests(unittest.TestCase):
    digest = "sha256:" + "a" * 64
    revision = "b" * 40
    fingerprint = "sha256:" + "c" * 64
    snapshot = b"exact advisory database bytes"

    def assessment(self):
        return {
            "schema_version": 1, "assessment_id": "scan-1",
            "assessed_at": "2026-12-13T11:55:00Z", "artifact_digest": self.digest,
            "source": {"repository": "https://example.invalid/kernel.git", "revision": self.revision},
            "target": {"architecture": "x86_64", "kernel_release": "6.12.1"},
            "scanner": {"id": "scanner-a", "version": "2.4"},
            "database": {"id": "advisories", "version": "2026.12.13", "updated_at": "2026-12-13T11:00:00Z"},
            "scan_status": "complete", "findings": [],
        }

    def attestation(self, assessment=None, snapshot=None):
        a = assessment or self.assessment()
        b = self.snapshot if snapshot is None else snapshot
        digest = lambda data: "sha256:" + hashlib.sha256(data).hexdigest()
        return {
            "schema_version": 1,
            "assessment_sha256": digest(json.dumps(a, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()),
            "database_sha256": digest(b),
            "database_id": a["database"]["id"], "database_version": a["database"]["version"],
            "database_updated_at": a["database"]["updated_at"],
            "scanner_id": a["scanner"]["id"], "scanner_version": a["scanner"]["version"],
            "artifact_digest": self.digest, "source_revision": self.revision,
            "signer_fingerprint": self.fingerprint, "signature": "c2lnbmF0dXJl",
        }

    @property
    def policy(self):
        return {"policy_id": "kernel-security", "policy_version": "1",
                "allowed_scanners": ["scanner-a"], "max_database_age_seconds": 86400,
                "max_assessment_age_seconds": 3600}

    def evaluate(self, assessment=None, attestation=None, snapshot=None, verifier=None):
        a = assessment or self.assessment()
        b = self.snapshot if snapshot is None else snapshot
        return evaluate_authenticated_vulnerability_evidence(
            a, database_snapshot=b, attestation=attestation or self.attestation(a, b),
            signature_verifier=verifier or (lambda *_: True),
            artifact_digest=self.digest, source_revision=self.revision, policy=self.policy,
            evaluated_at="2026-12-13T12:00:00Z",
        )

    def test_valid_signature_and_exact_snapshot_allow_empty_scan(self):
        r = self.evaluate()
        self.assertEqual(r["decision"], "allowed")
        self.assertEqual(r["evidence_authentication"]["status"], "verified")

    def test_verifier_receives_payload_and_signer_fingerprint(self):
        seen = {}
        def verify(payload, fingerprint, signature):
            seen.update(payload=payload, fingerprint=fingerprint, signature=signature)
            return True
        self.assertEqual(self.evaluate(verifier=verify)["decision"], "allowed")
        self.assertIn(b"database_sha256", seen["payload"])
        self.assertEqual(seen["fingerprint"], self.fingerprint)

    def test_invalid_signature_is_denied(self):
        r = self.evaluate(verifier=lambda *_: False)
        self.assertEqual(r["decision"], "denied")
        self.assertEqual(r["evidence_authentication"]["status"], "invalid_signature")

    def test_verifier_outage_is_indeterminate(self):
        def unavailable(*_):
            raise RuntimeError("offline")
        r = self.evaluate(verifier=unavailable)
        self.assertEqual(r["decision"], "indeterminate")
        self.assertEqual(r["evidence_authentication"]["status"], "verification_unavailable")

    def test_snapshot_tampering_is_denied(self):
        original_attestation = self.attestation(snapshot=self.snapshot)
        self.assertEqual(self.evaluate(snapshot=b"changed", attestation=original_attestation).get("decision"), "denied")

    def test_assessment_tampering_is_denied(self):
        a = self.assessment()
        att = self.attestation(a)
        a["scanner"]["version"] = "substituted"
        self.assertEqual(self.evaluate(a, att)["decision"], "denied")

    def test_artifact_source_binding_mismatch_is_denied(self):
        att = self.attestation()
        att["artifact_digest"] = "sha256:" + "d" * 64
        self.assertEqual(self.evaluate(attestation=att)["decision"], "denied")

    def test_missing_snapshot_cannot_allow(self):
        r = evaluate_authenticated_vulnerability_evidence(
            self.assessment(), database_snapshot=b"", attestation=self.attestation(),
            signature_verifier=lambda *_: True, artifact_digest=self.digest,
            source_revision=self.revision, policy=self.policy,
            evaluated_at="2026-12-13T12:00:00Z")
        self.assertEqual(r["decision"], "indeterminate")

    def test_extra_attestation_field_cannot_allow(self):
        att = self.attestation()
        att["unsigned_claim"] = True
        self.assertEqual(self.evaluate(attestation=att)["decision"], "indeterminate")

if __name__ == "__main__":
    unittest.main()
