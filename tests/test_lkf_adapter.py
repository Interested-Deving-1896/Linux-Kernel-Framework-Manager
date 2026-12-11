import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lkfm.adapters.lkf import LKFRemixDryRunAdapter


class LKFRemixDryRunAdapterTests(unittest.TestCase):
    def test_calls_only_remix_dry_run_without_shell(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            entrypoint = root / "lkf.sh"
            descriptor = root / "remix.toml"
            entrypoint.write_text("#!/bin/sh\\nexit 0\\n")
            descriptor.write_text("[remix]\\nversion = \"6.12\"\\n")
            completed = subprocess.CompletedProcess([], 0, "resolved plan", "")
            with patch("lkfm.adapters.lkf.subprocess.run", return_value=completed) as run:
                result = LKFRemixDryRunAdapter(root).plan(descriptor)
            args, kwargs = run.call_args
            self.assertEqual(args[0], ["bash", str(entrypoint), "remix", "--dry-run", "--file", str(descriptor)])
            self.assertFalse(kwargs.get("shell", False))
            self.assertFalse(result["executed_build"])
            self.assertEqual(result["status"], "planned")

    def test_nonzero_dry_run_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lkf.sh").write_text("#!/bin/sh\\nexit 0\\n")
            descriptor = root / "remix.toml"
            descriptor.write_text("[remix]\\nversion = \"6.12\"\\n")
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
            (root / "lkf.sh").write_text("#!/bin/sh\\nexit 0\\n")
            adapter = LKFRemixDryRunAdapter(root)
            with self.assertRaises(FileNotFoundError):
                adapter.plan(root / "missing.toml")


if __name__ == "__main__":
    unittest.main()
