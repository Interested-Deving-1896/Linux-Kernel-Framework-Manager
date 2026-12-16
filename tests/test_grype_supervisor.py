from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from lkfm.providers.grype_supervisor import GrypeExecutionError, run_grype_offline


REPORT = {
    "descriptor": {
        "name": "grype",
        "version": "0.99.0",
        "db": {"schemaVersion": 6, "built": "2026-12-14T00:00:00Z"},
    },
    "matches": [],
}


class GrypeSupervisorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.target = self.root / "target"
        self.target.mkdir()
        (self.target / "fixture.txt").write_text("offline fixture", encoding="utf-8")
        self.db = self.root / "db"
        self.db.mkdir()
        self.binary = self.root / "grype-stub"
        self._write_stub(0, REPORT)

    def tearDown(self):
        self.temp.cleanup()

    def _write_stub(self, exit_code, report, delay=0):
        payload = json.dumps(report)
        script = (
            "#!/usr/bin/env python3\n"
            "import json, pathlib, sys, time\n"
            f"time.sleep({float(delay)!r})\n"
            "args = sys.argv[1:]\n"
            "assert args[0].startswith('dir:')\n"
            "assert '--output' in args and args[args.index('--output') + 1] == 'json'\n"
            "assert '--quiet' in args\n"
            "assert __import__('os').environ['GRYPE_DB_AUTO_UPDATE'] == 'false'\n"
            "assert __import__('os').environ['GRYPE_CHECK_FOR_APP_UPDATE'] == 'false'\n"
            "pathlib.Path(args[args.index('--file') + 1]).write_text("
            + repr(payload) + ", encoding='utf-8')\n"
            f"sys.exit({exit_code})\n"
        )
        self.binary.write_text(script, encoding="utf-8")
        self.binary.chmod(0o700)

    def test_success_returns_exact_report_and_completion_evidence(self):
        result = run_grype_offline(self.binary, self.target, self.db)
        self.assertEqual(result["report_bytes"], json.dumps(REPORT).encode())
        self.assertIs(result["scan_completed"], True)
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(
            result["scanner_executable_sha256"],
            "sha256:" + hashlib.sha256(self.binary.read_bytes()).hexdigest(),
        )
        self.assertTrue(result["network_updates_disabled"])
        self.assertFalse(result["sandbox_enforced"])

    def test_executable_change_during_execution_fails_closed(self):
        payload = json.dumps(REPORT)
        script = (
            f"#!{__import__('sys').executable}\\n"
            "import pathlib, sys\\n"
            "args = sys.argv[1:]\\n"
            "pathlib.Path(args[args.index('--file') + 1]).write_text("
            + repr(payload) + ", encoding='utf-8')\\n"
            "pathlib.Path(__file__).write_text('changed executable bytes')\\n"
        )
        self.binary.write_text(script, encoding="utf-8")
        self.binary.chmod(0o700)
        with self.assertRaisesRegex(GrypeExecutionError, "changed during execution"):
            run_grype_offline(self.binary, self.target, self.db)

    def test_nonzero_exit_is_not_a_completed_scan(self):
        self._write_stub(2, REPORT)
        with self.assertRaisesRegex(GrypeExecutionError, "unsuccessfully"):
            run_grype_offline(self.binary, self.target, self.db)

    def test_malformed_report_identity_is_rejected(self):
        self._write_stub(0, {"not_descriptor": True})
        with self.assertRaisesRegex(GrypeExecutionError, "descriptor"):
            run_grype_offline(self.binary, self.target, self.db)

    def test_timeout_is_fail_closed(self):
        self._write_stub(0, REPORT, delay=2)
        with self.assertRaisesRegex(GrypeExecutionError, "timeout"):
            run_grype_offline(self.binary, self.target, self.db, timeout_seconds=1)

    def test_relative_paths_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "absolute"):
            run_grype_offline("grype", self.target, self.db)

    def test_invalid_timeout_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "timeout_seconds"):
            run_grype_offline(self.binary, self.target, self.db, timeout_seconds=0)

    def test_symlink_executable_is_rejected(self):
        link = self.root / "grype-link"
        link.symlink_to(self.binary)
        with self.assertRaisesRegex(ValueError, "symlink"):
            run_grype_offline(link, self.target, self.db)


if __name__ == "__main__":
    unittest.main()
