import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from lkfm.verifiers.key_store import FileSystemEd25519PublicKeyResolver


class PublicKeyResolverTests(unittest.TestCase):
    key = bytes(range(32))
    fingerprint = "sha256:" + hashlib.sha256(key).hexdigest()
    filename = "sha256-" + hashlib.sha256(key).hexdigest() + ".ed25519.pub"

    def make_store(self):
        temporary = tempfile.TemporaryDirectory()
        root = Path(temporary.name) / "keys"
        root.mkdir(mode=0o700)
        os.chmod(root, 0o700)
        return temporary, root

    def test_resolves_exact_raw_key_bytes(self):
        temporary, root = self.make_store()
        self.addCleanup(temporary.cleanup)
        entry = root / self.filename
        entry.write_bytes(self.key)
        os.chmod(entry, 0o600)
        resolver = FileSystemEd25519PublicKeyResolver(root)
        self.assertEqual(resolver(self.fingerprint), self.key)

    def test_missing_key_fails_closed(self):
        temporary, root = self.make_store()
        self.addCleanup(temporary.cleanup)
        with self.assertRaises(FileNotFoundError):
            FileSystemEd25519PublicKeyResolver(root)(self.fingerprint)

    def test_malformed_fingerprint_is_rejected(self):
        temporary, root = self.make_store()
        self.addCleanup(temporary.cleanup)
        with self.assertRaises(ValueError):
            FileSystemEd25519PublicKeyResolver(root)("SHA256:" + "a" * 64)

    def test_key_bytes_must_match_fingerprint(self):
        temporary, root = self.make_store()
        self.addCleanup(temporary.cleanup)
        entry = root / self.filename
        entry.write_bytes(b"x" * 32)
        os.chmod(entry, 0o600)
        with self.assertRaises(ValueError):
            FileSystemEd25519PublicKeyResolver(root)(self.fingerprint)

    def test_wrong_key_length_is_rejected(self):
        temporary, root = self.make_store()
        self.addCleanup(temporary.cleanup)
        entry = root / self.filename
        entry.write_bytes(b"x" * 31)
        os.chmod(entry, 0o600)
        with self.assertRaises(ValueError):
            FileSystemEd25519PublicKeyResolver(root)(self.fingerprint)

    def test_symlink_entry_is_rejected(self):
        temporary, root = self.make_store()
        self.addCleanup(temporary.cleanup)
        outside = Path(temporary.name) / "outside"
        outside.write_bytes(self.key)
        os.chmod(outside, 0o600)
        (root / self.filename).symlink_to(outside)
        with self.assertRaises(OSError):
            FileSystemEd25519PublicKeyResolver(root)(self.fingerprint)

    def test_group_or_world_writable_store_is_rejected(self):
        temporary, root = self.make_store()
        self.addCleanup(temporary.cleanup)
        os.chmod(root, 0o777)
        with self.assertRaises(PermissionError):
            FileSystemEd25519PublicKeyResolver(root)(self.fingerprint)

    def test_group_or_world_writable_key_is_rejected(self):
        temporary, root = self.make_store()
        self.addCleanup(temporary.cleanup)
        entry = root / self.filename
        entry.write_bytes(self.key)
        os.chmod(entry, 0o666)
        with self.assertRaises(PermissionError):
            FileSystemEd25519PublicKeyResolver(root)(self.fingerprint)


if __name__ == "__main__":
    unittest.main()
