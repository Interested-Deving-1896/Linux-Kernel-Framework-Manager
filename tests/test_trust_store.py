import sqlite3
import tempfile
import unittest
from pathlib import Path

from lkfm.trust_store import SQLiteTrustRootStore


class TrustRootStoreTests(unittest.TestCase):
    fingerprint = "sha256:" + "a" * 64

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "trust-roots.sqlite3"
        self.calls = []
        self.store = SQLiteTrustRootStore(
            self.path,
            authorization_verifier=lambda action, current, proposed, authorization: (
                self.calls.append((action, current, proposed, authorization)) or authorization.get("approved") is True
            ),
        )

    def tearDown(self):
        self.temp.cleanup()

    def record(self, **updates):
        value = {
            "schema_version": 1, "root_id": "release-root-1",
            "signer_identity": "release-ci", "algorithm": "ed25519",
            "key_fingerprint": self.fingerprint, "status": "active",
            "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
            "provenance_uri": "https://keys.example/root-record",
            "revocation": {"status": "good", "checked_at": "2026-12-13T11:30:00Z",
                           "evidence_uri": "https://keys.example/revocation"},
        }
        value.update(updates)
        return value

    def auth(self):
        return {"approved": True, "authorization_id": "approval-001"}

    def test_create_resolve_and_audit_chain(self):
        self.assertEqual(self.store.put(self.record(), expected_version=None, authorization=self.auth()), 1)
        self.assertEqual(self.store.resolve(self.fingerprint), self.record())
        self.assertTrue(self.store.verify_audit_chain())

    def test_update_requires_exact_version_and_appends_event(self):
        self.store.put(self.record(), expected_version=None, authorization=self.auth())
        updated = self.record(status="suspended", revocation={"status": "unknown"})
        self.assertEqual(self.store.put(updated, expected_version=1, authorization=self.auth()), 2)
        self.assertEqual(self.store.get("release-root-1")["status"], "suspended")
        self.assertTrue(self.store.verify_audit_chain())

    def test_missing_or_denied_authorization_cannot_write(self):
        with self.assertRaises(PermissionError):
            self.store.put(self.record(), expected_version=None, authorization={})
        with self.assertRaises(PermissionError):
            self.store.put(self.record(), expected_version=None, authorization={"approved": False})
        self.assertIsNone(self.store.resolve(self.fingerprint))

    def test_stale_version_is_rejected(self):
        self.store.put(self.record(), expected_version=None, authorization=self.auth())
        with self.assertRaises(RuntimeError):
            self.store.put(self.record(status="suspended", revocation={"status": "unknown"}),
                           expected_version=0, authorization=self.auth())

    def test_revoked_root_cannot_be_reactivated(self):
        self.store.put(self.record(status="revoked", revocation={
            "status": "revoked", "checked_at": "2026-12-13T11:30:00Z",
            "evidence_uri": "https://keys.example/revocation"
        }), expected_version=None, authorization=self.auth())
        with self.assertRaises(ValueError):
            self.store.put(self.record(), expected_version=1, authorization=self.auth())

    def test_fingerprint_is_immutable(self):
        self.store.put(self.record(), expected_version=None, authorization=self.auth())
        with self.assertRaises(ValueError):
            self.store.put(self.record(key_fingerprint="sha256:" + "b" * 64),
                           expected_version=1, authorization=self.auth())

    def test_schema_rejects_private_key_material(self):
        record = self.record()
        record["private_key"] = "must-never-be-stored"
        with self.assertRaises(Exception):
            self.store.put(record, expected_version=None, authorization=self.auth())

    def test_invalid_validity_window_is_rejected(self):
        record = self.record(not_before="2027-01-01T00:00:00Z", not_after="2026-01-01T00:00:00Z")
        with self.assertRaises(ValueError):
            self.store.put(record, expected_version=None, authorization=self.auth())

    def test_audit_chain_detects_event_tampering(self):
        self.store.put(self.record(), expected_version=None, authorization=self.auth())
        with sqlite3.connect(self.path) as connection:
            connection.execute("UPDATE trust_root_events SET action='tampered' WHERE sequence=1")
        self.assertFalse(self.store.verify_audit_chain())

    def test_audit_chain_detects_current_record_tampering(self):
        self.store.put(self.record(), expected_version=None, authorization=self.auth())
        with sqlite3.connect(self.path) as connection:
            connection.execute("UPDATE trust_roots SET record_json = ? WHERE root_id = ?", ("{}", "release-root-1"))
        self.assertFalse(self.store.verify_audit_chain())

    def test_database_file_permissions_are_restricted(self):
        self.store.put(self.record(), expected_version=None, authorization=self.auth())
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_revocation_checker_can_resolve_persisted_record(self):
        self.store.put(self.record(), expected_version=None, authorization=self.auth())
        self.assertEqual(self.store.resolve(self.fingerprint)["revocation"]["status"], "good")


if __name__ == "__main__":
    unittest.main()
