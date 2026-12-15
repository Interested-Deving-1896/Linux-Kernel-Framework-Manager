import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lkfm.providers.grype_pipeline import evaluate_grype_evidence_pipeline
from lkfm.trust_roots import TrustRootRevocationChecker
from lkfm.trust_store import SQLiteTrustRootStore
from lkfm.verifiers.attestation import Ed25519AttestationVerifier
from lkfm.verifiers.key_store import FileSystemEd25519PublicKeyResolver


class GrypeFilesystemTrustIntegrationTests(unittest.TestCase):
    now = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
    artifact_digest = "sha256:" + "a" * 64
    revision = "b" * 40
    built = "2026-12-13T10:00:00Z"

    def test_exact_grype_evidence_through_filesystem_key_and_persistent_root(self):
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        fingerprint = "sha256:" + hashlib.sha256(public_key).hexdigest()
        archive = b"fixture: exact Grype database archive bytes"
        report = json.dumps({
            "descriptor": {
                "name": "grype", "version": "0.87.0",
                "db": {"schemaVersion": 6, "built": self.built},
            },
            "matches": [],
        }, separators=(",", ":")).encode()
        manifest = json.dumps({
            "schemaVersion": 6, "built": self.built,
            "checksum": "sha256:" + hashlib.sha256(archive).hexdigest(),
            "url": "https://example.invalid/grype-db.tar.gz", "status": "active",
        }, separators=(",", ":")).encode()
        assessment = {
            "schema_version": 1, "assessment_id": "integration-scan",
            "assessed_at": "2026-12-13T11:00:00Z",
            "artifact_digest": self.artifact_digest,
            "source": {
                "repository": "https://github.com/example/linux.git",
                "revision": self.revision,
            },
            "target": {"architecture": "x86_64", "kernel_release": "6.12.1"},
            "scanner": {"id": "grype", "version": "0.87.0"},
            "database": {"id": "grype-db", "version": "6", "updated_at": self.built},
            "scan_status": "complete", "findings": [],
        }
        digest = lambda value: "sha256:" + hashlib.sha256(value).hexdigest()
        attestation = {
            "schema_version": 1,
            "assessment_sha256": digest(json.dumps(
                assessment, sort_keys=True, separators=(",", ":"),
                ensure_ascii=True, allow_nan=False,
            ).encode()),
            "database_sha256": digest(archive),
            "database_id": "grype-db", "database_version": "6",
            "database_updated_at": self.built,
            "scanner_id": "grype", "scanner_version": "0.87.0",
            "artifact_digest": self.artifact_digest,
            "source_revision": self.revision,
            "signer_fingerprint": fingerprint, "signature": "",
        }
        signed_payload = json.dumps(
            {key: value for key, value in attestation.items() if key != "signature"},
            sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
        ).encode()
        attestation["signature"] = base64.b64encode(
            private_key.sign(signed_payload)
        ).decode("ascii")

        with tempfile.TemporaryDirectory() as directory:
            root_dir = Path(directory) / "trust-roots"
            root_dir.mkdir(mode=0o700)
            os.chmod(root_dir, 0o700)
            key_dir = Path(directory) / "public-keys"
            key_dir.mkdir(mode=0o700)
            os.chmod(key_dir, 0o700)
            key_file = key_dir / (
                "sha256-" + fingerprint.removeprefix("sha256:") + ".ed25519.pub"
            )
            key_file.write_bytes(public_key)
            os.chmod(key_file, 0o600)

            store = SQLiteTrustRootStore(
                root_dir / "roots.sqlite3",
                authorization_verifier=lambda *_: True,
            )
            store.put({
                "schema_version": 1, "root_id": "ephemeral-grype-root",
                "signer_identity": "ephemeral-grype-test-signer",
                "algorithm": "ed25519", "key_fingerprint": fingerprint,
                "status": "active",
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2027-01-01T00:00:00Z",
                "provenance_uri": "https://example.invalid/test-root",
                "revocation": {
                    "status": "good", "checked_at": "2026-12-13T11:30:00Z",
                    "evidence_uri": "https://example.invalid/test-revocation",
                },
            }, expected_version=None, authorization={"test_only": True})
            revocation = TrustRootRevocationChecker(
                root_resolver=store.resolve, max_revocation_age_seconds=3600,
                clock=lambda: self.now,
            )
            verifier = Ed25519AttestationVerifier(
                root_resolver=store.resolve,
                public_key_resolver=FileSystemEd25519PublicKeyResolver(key_dir),
                revocation_checker=revocation,
                clock=lambda: self.now,
            )
            result = evaluate_grype_evidence_pipeline(
                report, manifest, archive,
                assessment_id="integration-scan",
                assessed_at="2026-12-13T11:00:00Z",
                artifact_digest=self.artifact_digest,
                source_repository="https://github.com/example/linux.git",
                source_revision=self.revision,
                target={"architecture": "x86_64", "kernel_release": "6.12.1"},
                scan_completed=True, attestation=attestation,
                signature_verifier=verifier,
                policy={
                    "policy_id": "kernel-security", "policy_version": "1",
                    "allowed_scanners": ["grype"],
                    "max_database_age_seconds": 86400,
                    "max_assessment_age_seconds": 3600,
                },
                evaluated_at="2026-12-13T12:00:00Z",
            )
            self.assertEqual(result["decision"]["decision"], "allowed")
            self.assertEqual(
                result["decision"]["evidence_authentication"]["status"], "verified"
            )
            self.assertTrue(store.verify_audit_chain())


if __name__ == "__main__":
    unittest.main()
