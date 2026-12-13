import unittest
from datetime import datetime, timezone
from lkfm.trust_roots import TrustRootRevocationChecker


class TrustRootRevocationCheckerTests(unittest.TestCase):
    now = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
    fingerprint = "sha256:" + "a" * 64

    def root(self, **updates):
        value = {
            "key_fingerprint": self.fingerprint, "status": "active",
            "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
            "revocation": {"status": "good", "checked_at": "2026-12-13T11:30:00Z",
                           "evidence_uri": "https://keys.example/revocation"}
        }
        value.update(updates)
        return value

    def checker(self, root, max_age=3600, resolver=None):
        return TrustRootRevocationChecker(
            root_resolver=resolver or (lambda _fingerprint: root),
            max_revocation_age_seconds=max_age, clock=lambda: self.now
        )

    def test_active_unexpired_root_with_fresh_good_revocation_is_good(self):
        self.assertEqual(self.checker(self.root())(self.fingerprint), "good")

    def test_revoked_root_is_revoked(self):
        self.assertEqual(self.checker(self.root(status="revoked", revocation={"status": "revoked"}))(self.fingerprint), "revoked")

    def test_suspended_root_is_not_good(self):
        self.assertEqual(self.checker(self.root(status="suspended"))(self.fingerprint), "unknown")

    def test_stale_revocation_evidence_is_unknown(self):
        root = self.root(revocation={"status": "good", "checked_at": "2026-12-13T09:00:00Z", "evidence_uri": "https://keys.example/revocation"})
        self.assertEqual(self.checker(root)(self.fingerprint), "unknown")

    def test_expired_root_is_not_good(self):
        self.assertEqual(self.checker(self.root(not_after="2026-12-01T00:00:00Z"))(self.fingerprint), "unknown")

    def test_fingerprint_mismatch_is_unknown(self):
        self.assertEqual(self.checker(self.root(key_fingerprint="sha256:" + "b" * 64))(self.fingerprint), "unknown")

    def test_missing_root_or_resolver_failure_is_unknown(self):
        self.assertEqual(self.checker(None)(self.fingerprint), "unknown")
        broken = self.checker(None, resolver=lambda _fingerprint: (_ for _ in ()).throw(RuntimeError("offline")))
        self.assertEqual(broken(self.fingerprint), "unknown")

    def test_revocation_freshness_policy_must_be_positive(self):
        with self.assertRaises(ValueError):
            self.checker(self.root(), max_age=0)


if __name__ == "__main__":
    unittest.main()
