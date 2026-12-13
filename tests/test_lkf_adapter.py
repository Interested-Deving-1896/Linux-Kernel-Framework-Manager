import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lkfm.adapters.lkf import LKFRemixDryRunAdapter


class LKFRemixDryRunAdapterTests(unittest.TestCase):
    def _inputs(self, root):
        entrypoint = root / "lkf.sh"
        descriptor = root / "remix.toml"
        entrypoint.write_text("#!/bin/sh\nexit 0\n")
        descriptor.write_text('[remix]\nversion = "6.12"\n')
        return entrypoint, descriptor

    def test_calls_only_remix_dry_run_without_shell_and_uses_minimal_environment(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            entrypoint, descriptor = self._inputs(root)
            completed = subprocess.CompletedProcess([], 0, "resolved plan", "")
            with patch("lkfm.adapters.lkf.subprocess.run", return_value=completed) as run, patch.dict(
                "os.environ",
                {"BASH_ENV": "/tmp/attacker.sh", "GH_TOKEN": "must-not-leak", "LD_PRELOAD": "/tmp/evil.so"},
                clear=True,
            ):
                result = LKFRemixDryRunAdapter(root).plan(descriptor)
            args, kwargs = run.call_args
            self.assertEqual(args[0], ["/usr/bin/bash", str(entrypoint), "remix", "--dry-run", "--file", str(descriptor)])
            self.assertFalse(kwargs.get("shell", False))
            self.assertEqual(set(kwargs["env"]), {
                "PATH", "LC_ALL", "LANG", "LKF_ROOT", "LKF_COLOR",
                "PYTHONNOUSERSITE", "PYTHONDONTWRITEBYTECODE",
            })
            self.assertNotIn("GH_TOKEN", kwargs["env"])
            self.assertNotIn("BASH_ENV", kwargs["env"])
            self.assertNotIn("LD_PRELOAD", kwargs["env"])
            self.assertFalse(result["executed_build"])
            self.assertEqual(result["status"], "planned")

    def test_nonzero_dry_run_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._inputs(root)
            descriptor = root / "remix.toml"
            completed = subprocess.CompletedProcess([], 2, "", "invalid descriptor")
            with patch("lkfm.adapters.lkf.subprocess.run", return_value=completed):
                result = LKFRemixDryRunAdapter(root).plan(descriptor)
            self.assertEqual(result["status"], "rejected")
            self.assertEqual(result["returncode"], 2)

    def test_requires_entrypoint_and_descriptor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(FileNotFoundError):
                LKFRemixDryRunAdapter(root)
            (root / "lkf.sh").write_text("#!/bin/sh\nexit 0\n")
            adapter = LKFRemixDryRunAdapter(root)
            with self.assertRaises(FileNotFoundError):
                adapter.plan(root / "missing.toml")

    def test_rejects_entrypoint_symlink_outside_source_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            root.mkdir()
            outside = Path(tmp) / "outside.sh"
            outside.write_text("#!/bin/sh\nexit 0\n")
            (root / "lkf.sh").symlink_to(outside)
            with self.assertRaises(FileNotFoundError):
                LKFRemixDryRunAdapter(root)


if __name__ == "__main__":
    unittest.main()
