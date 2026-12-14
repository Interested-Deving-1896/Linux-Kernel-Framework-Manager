import base64
import hashlib
import json
import unittest
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lkfm.security_evidence import evaluate_authenticated_vulnerability_evidence
from lkfm.verifiers.attestation import Ed25519AttestationVerifier


class Ed25519AttestationVerifierTests(unittest.TestCase):
    now = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)

    def setUp(self):
        self.private = Ed25519PrivateKey.generate()
        self.public = self.private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
        self.fingerprint = "sha256:" + hashlib.sha256(self.public).hexdigest()
        self.root = {
            "key_fingerprint": self.fingerprint, "algorithm": "ed25519", "status": "active",
            "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
        }
        self.verifier = Ed25519AttestationVerifier(
            root_resolver=lambda _fp: self.root,
            public_key_resolver=lambda _fp: self.public,
            revocation_checker=lambda _fp: "good",
            clock=lambda: self.now,
        )

    def sign(self, payload):
        return base64.b64encode(self.private.sign(payload)).decode("ascii")

    def test_valid_signature_and_trusted_root(self):
        payload = b"canonical LKFM scanner attestation"
        self.assertIs(self.verifier(payload, self.fingerprint, self.sign(payload)), True)

    def test_tampered_payload_is_rejected(self):
        signature = self.sign(b"original")
        self.assertIs(self.verifier(b"changed", self.fingerprint, signature), False)

    def test_public_key_fingerprint_mismatch_is_rejected(self):
        wrong = "sha256:" + "0" * 64
        self.assertIs(self.verifier(b"payload", wrong, self.sign(b"payload")), False)

    def test_revoked_root_is_rejected(self):
        self.root["status"] = "revoked"
        self.assertIs(self.verifier(b"payload", self.fingerprint, self.sign(b"payload")), False)

    def test_unknown_revocation_is_unavailable(self):
        verifier = Ed25519AttestationVerifier(
            root_resolver=lambda _fp: self.root, public_key_resolver=lambda _fp: self.public,
            revocation_checker=lambda _fp: "unknown", clock=lambda: self.now,
        )
        with self.assertRaises(RuntimeError):
            verifier(b"payload", self.fingerprint, self.sign(b"payload"))

    def test_missing_root_is_unavailable(self):
        verifier = Ed25519AttestationVerifier(
            root_resolver=lambda _fp: None, public_key_resolver=lambda _fp: self.public,
            revocation_checker=lambda _fp: "good", clock=lambda: self.now,
        )
        with self.assertRaises(RuntimeError):
            verifier(b"payload", self.fingerprint, self.sign(b"payload"))

    def test_expired_root_is_rejected(self):
        self.root["not_after"] = "2026-12-01T00:00:00Z"
        self.assertIs(self.verifier(b"payload", self.fingerprint, self.sign(b"payload")), False)

    def test_malformed_signature_is_rejected(self):
        self.assertIs(self.verifier(b"payload", self.fingerprint, "not-base64!"), False)


    def test_sqlite_trust_store_and_revocation_checker_integrate_with_verifier(self):
        import tempfile
        from pathlib import Path
        from lkfm.trust_roots import TrustRootRevocationChecker
        from lkfm.trust_store import SQLiteTrustRootStore

        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteTrustRootStore(
                Path(directory) / "roots.sqlite3",
                authorization_verifier=lambda *_: True,
            )
            store.put({
                "schema_version": 1, "root_id": "ephemeral-root",
                "signer_identity": "scanner-release", "algorithm": "ed25519",
                "key_fingerprint": self.fingerprint, "status": "active",
                "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
                "provenance_uri": "https://keys.example/root",
                "revocation": {"status": "good", "checked_at": "2026-12-13T11:30:00Z",
                               "evidence_uri": "https://keys.example/revocation"},
            }, expected_version=None, authorization={"approved": True})
            checker = TrustRootRevocationChecker(
                root_resolver=store.resolve, max_revocation_age_seconds=3600,
                clock=lambda: self.now,
            )
            verifier = Ed25519AttestationVerifier(
                root_resolver=store.resolve, public_key_resolver=lambda _fp: self.public,
                revocation_checker=checker, clock=lambda: self.now,
            )
            payload = b"persistent-root-backed attestation"
            self.assertIs(verifier(payload, self.fingerprint, self.sign(payload)), True)
            self.assertTrue(store.verify_audit_chain())

    def test_authenticated_assessment_uses_real_ed25519_verifier(self):
        digest = "sha256:" + "a" * 64
        revision = "b" * 40
        snapshot = b"advisory snapshot v1"
        assessment = {
            "schema_version": 1, "assessment_id": "scan-real-signature",
            "assessed_at": "2026-12-13T11:55:00Z", "artifact_digest": digest,
            "source": {"repository": "https://example.invalid/kernel.git", "revision": revision},
            "target": {"architecture": "x86_64", "kernel_release": "6.12.1"},
            "scanner": {"id": "scanner-a", "version": "2.0"},
            "database": {"id": "advisories", "version": "v1", "updated_at": "2026-12-13T11:00:00Z"},
            "scan_status": "complete", "findings": [],
        }
        sha = lambda b: "sha256:" + hashlib.sha256(b).hexdigest()
        attestation = {
            "schema_version": 1,
            "assessment_sha256": sha(json.dumps(assessment, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()),
            "database_sha256": sha(snapshot), "database_id": "advisories",
            "database_version": "v1", "database_updated_at": "2026-12-13T11:00:00Z",
            "scanner_id": "scanner-a", "scanner_version": "2.0",
            "artifact_digest": digest, "source_revision": revision,
            "signer_fingerprint": self.fingerprint, "signature": "",
        }
        payload = json.dumps(
            {k: v for k, v in attestation.items() if k != "signature"},
            sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
        ).encode()
        attestation["signature"] = self.sign(payload)
        import tempfile
        from pathlib import Path
        from lkfm.trust_roots import TrustRootRevocationChecker
        from lkfm.trust_store import SQLiteTrustRootStore

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        store = SQLiteTrustRootStore(
            Path(temporary.name) / "roots.sqlite3",
            authorization_verifier=lambda *_: True,
        )
        store.put({
            "schema_version": 1, "root_id": "scanner-root",
            "signer_identity": "scanner-release", "algorithm": "ed25519",
            "key_fingerprint": self.fingerprint, "status": "active",
            "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
            "provenance_uri": "https://keys.example/root",
            "revocation": {"status": "good", "checked_at": "2026-12-13T11:30:00Z",
                           "evidence_uri": "https://keys.example/revocation"},
        }, expected_version=None, authorization={"approved": True})
        revocation_checker = TrustRootRevocationChecker(
            root_resolver=store.resolve, max_revocation_age_seconds=3600,
            clock=lambda: self.now,
        )
        verifier = Ed25519AttestationVerifier(
            root_resolver=store.resolve, public_key_resolver=lambda _fp: self.public,
            revocation_checker=revocation_checker, clock=lambda: self.now,
        )
        result = evaluate_authenticated_vulnerability_evidence(
            assessment, database_snapshot=snapshot, attestation=attestation,
            signature_verifier=verifier, artifact_digest=digest,
            source_revision=revision,
            policy={"policy_id": "security", "policy_version": "1",
                    "allowed_scanners": ["scanner-a"], "max_database_age_seconds": 86400,
                    "max_assessment_age_seconds": 3600},
            evaluated_at="2026-12-13T12:00:00Z",
        )
        self.assertEqual(result["decision"], "allowed")
        self.assertEqual(result["evidence_authentication"]["status"], "verified")
        self.assertTrue(store.verify_audit_chain())


if __name__ == "__main__":
    unittest.main()
