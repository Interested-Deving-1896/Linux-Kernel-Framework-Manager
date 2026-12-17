from __future__ import annotations

import hashlib
import json
import tempfile
import sys
import unittest
from pathlib import Path

from lkfm.providers.grype_pipeline import run_grype_evidence_pipeline
from lkfm.providers.grype_supervisor import GrypeExecutionError
from test_grype_pipeline import GrypeEvidencePipelineTests


class GrypeSupervisorPipelineIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = GrypeEvidencePipelineTests()
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.target = self.root / "target"
        self.target.mkdir()
        (self.target / "kernel-fixture").write_bytes(b"disposable test target")
        self.database_cache = self.root / "db-cache"
        self.database_cache.mkdir()
        self.executable = self.root / "grype-stub"

    def tearDown(self):
        self.temp.cleanup()

    def write_stub(self, report_bytes, exit_code=0):
        payload = report_bytes.decode("utf-8")
        script = (
            f"#!{sys.executable}\n"
            "import pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "assert args[0].startswith('dir:')\n"
            "assert args[args.index('--output') + 1] == 'json'\n"
            "pathlib.Path(args[args.index('--file') + 1]).write_text("
            + repr(payload) + ", encoding='utf-8')\n"
            f"sys.exit({exit_code})\n"
        )
        self.executable.write_text(script, encoding="utf-8")
        self.executable.chmod(0o700)

    def test_real_process_boundary_feeds_authenticated_policy_pipeline(self):
        report = self.fixture.report()
        assessment = self.fixture.assessment(report)
        self.write_stub(report)
        executable_digest = "sha256:" + hashlib.sha256(self.executable.read_bytes()).hexdigest()
        result = run_grype_evidence_pipeline(
            str(self.executable), str(self.target), str(self.database_cache),
            self.fixture.manifest(), self.fixture.archive,
            assessment_id="scan-001", assessed_at="2026-12-13T11:00:00Z",
            artifact_digest=self.fixture.artifact_digest,
            source_repository="https://github.com/example/linux.git",
            source_revision=self.fixture.revision,
            target={"architecture": "x86_64", "kernel_release": "6.12.1"},
            attestation=self.fixture.attestation(assessment, executable_digest),
            signature_verifier=lambda *_: True,
            policy=self.fixture.policy, timeout_seconds=10,
            evaluated_at="2026-12-13T11:30:00Z",
        )
        self.assertEqual(result["decision"]["decision"], "allowed")
        self.assertTrue(result["execution"]["scan_completed"])
        self.assertEqual(
            result["execution"]["scanner_executable_sha256"],
            "sha256:" + hashlib.sha256(self.executable.read_bytes()).hexdigest(),
        )
        self.assertTrue(result["execution"]["network_updates_disabled"])
        self.assertFalse(result["execution"]["sandbox_enforced"])

    def test_failed_scanner_process_never_reaches_policy_pipeline(self):
        report = self.fixture.report()
        self.write_stub(report, exit_code=2)
        with self.assertRaisesRegex(GrypeExecutionError, "unsuccessfully"):
            run_grype_evidence_pipeline(
                str(self.executable), str(self.target), str(self.database_cache),
                self.fixture.manifest(), self.fixture.archive,
                assessment_id="scan-001", assessed_at="2026-12-13T11:00:00Z",
                artifact_digest=self.fixture.artifact_digest,
                source_repository="https://github.com/example/linux.git",
                source_revision=self.fixture.revision,
                target={"architecture": "x86_64", "kernel_release": "6.12.1"},
                attestation=self.fixture.attestation(self.fixture.assessment(report)),
                signature_verifier=lambda *_: True,
                policy=self.fixture.policy, timeout_seconds=10,
                evaluated_at="2026-12-13T11:30:00Z",
            )


if __name__ == "__main__":
    unittest.main()
