import hashlib
import json
import unittest
from datetime import datetime, timedelta, timezone

from lkfm.providers.grype_db_attestation import verify_grype_database_publisher_statement


class GrypeDatabasePublisherStatementTests(unittest.TestCase):
    archive = b"exact database archive bytes"
    signer = "sha256:" + "a" * 64
    now = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)

    def manifest(self):
        return json.dumps({
            "schemaVersion": 6,
            "built": "2026-12-16T10:00:00Z",
            "checksum": "sha256:" + hashlib.sha256(self.archive).hexdigest(),
            "url": "https://grype.anchore.io/databases/v6/example.tar.zst",
            "status": "active",
        }, separators=(",", ":")).encode()

    def statement(self, **updates):
        manifest = self.manifest()
        value = {
            "schema_version": 1,
            "purpose": "lkfm.grype-database-snapshot",
            "publisher_identity": "example-approved-publisher",
            "manifest_sha256": "sha256:" + hashlib.sha256(manifest).hexdigest(),
            "archive_sha256": "sha256:" + hashlib.sha256(self.archive).hexdigest(),
            "database_id": "grype-db-v6",
            "schema_version_upstream": 6,
            "built": "2026-12-16T10:00:00Z",
            "issued_at": "2026-12-17T11:00:00Z",
            "signer_fingerprint": self.signer,
            "signature": "test-signature",
        }
        value.update(updates)
        return value

    def verifier(self, payload, fingerprint, signature):
        return fingerprint == self.signer and signature == "test-signature" and bool(payload)

    def verify(self, statement=None, **kwargs):
        kwargs.setdefault("now", self.now)
        return verify_grype_database_publisher_statement(
            self.manifest(), self.archive, statement or self.statement(),
            signature_verifier=self.verifier,
            trusted_publishers={self.signer: "example-approved-publisher"},
            **kwargs,
        )

    def test_valid_exact_byte_binding(self):
        result = self.verify()
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["identity_pin_source"], "independently_provisioned")

    def test_unpinned_signer_denied(self):
        with self.assertRaises(PermissionError):
            verify_grype_database_publisher_statement(
                self.manifest(), self.archive, self.statement(),
                signature_verifier=self.verifier, trusted_publishers={}, now=self.now,
            )

    def test_identity_substitution_denied(self):
        with self.assertRaises(PermissionError):
            self.verify(self.statement(publisher_identity="attacker"))

    def test_archive_substitution_rejected(self):
        with self.assertRaises(ValueError):
            verify_grype_database_publisher_statement(
                self.manifest(), self.archive + b"x", self.statement(),
                signature_verifier=self.verifier,
                trusted_publishers={self.signer: "example-approved-publisher"}, now=self.now,
            )

    def test_stale_statement_rejected(self):
        with self.assertRaises(ValueError):
            self.verify(self.statement(issued_at="2026-12-01T00:00:00Z"))

    def test_future_statement_rejected(self):
        with self.assertRaises(ValueError):
            self.verify(self.statement(issued_at="2026-12-18T00:00:00Z"))

    def test_invalid_signature_denied(self):
        with self.assertRaises(PermissionError):
            self.verify(self.statement(signature="invalid"))

    def test_extra_or_missing_fields_rejected(self):
        with self.assertRaises(ValueError):
            self.verify(self.statement(extra="x"))
        value = self.statement()
        del value["signature"]
        with self.assertRaises(ValueError):
            self.verify(value)

    def test_negative_or_wrong_type_freshness_windows_rejected(self):
        for kwargs in ({"max_age": timedelta(days=-1)}, {"future_skew": timedelta(seconds=-1)},
                       {"max_age": "7 days"}, {"future_skew": None}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.verify(**kwargs)

    def test_invalid_metadata_types_rejected(self):
        for field, value in (("publisher_identity", []), ("database_id", None),
                             ("schema_version_upstream", True), ("built", 123)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verify(self.statement(**{field: value}))

    def test_naive_verification_clock_rejected(self):
        with self.assertRaises(ValueError):
            self.verify(now=datetime(2026, 12, 17, 12, 0))


if __name__ == "__main__":
    unittest.main()
