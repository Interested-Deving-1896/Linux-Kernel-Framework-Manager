"""Run Grype against a pre-provisioned local directory and exact local DB.

The caller is responsible for placing this process inside an OS/container sandbox
and for importing an independently authenticated database archive beforehand.
This module disables Grype update checks, avoids shell invocation, uses an
isolated working directory/config home, enforces a timeout, and returns the
exact JSON report bytes only after a successful process exit.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any


class GrypeExecutionError(RuntimeError):
    """Grype did not produce a trustworthy completed report."""


def _absolute_executable(path: str | os.PathLike[str]) -> Path:
    candidate = Path(path)
    if not candidate.is_absolute():
        raise ValueError("Grype executable path must be absolute")
    if candidate.is_symlink():
        raise ValueError("Grype executable must not be a symlink")
    try:
        info = candidate.stat()
    except OSError as exc:
        raise ValueError("Grype executable is unavailable") from exc
    if not stat.S_ISREG(info.st_mode) or not os.access(candidate, os.X_OK):
        raise ValueError("Grype executable must be a regular executable file")
    return candidate


def _absolute_directory(path: str | os.PathLike[str], name: str) -> Path:
    candidate = Path(path)
    if not candidate.is_absolute():
        raise ValueError(f"{name} must be an absolute path")
    if candidate.is_symlink() or not candidate.is_dir():
        raise ValueError(f"{name} must be an existing non-symlink directory")
    return candidate


def _executable_digest(binary: Path) -> str:
    """Fingerprint the executable bytes observed immediately around execution."""
    digest = hashlib.sha256()
    with binary.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def run_grype_offline(
    executable: str | os.PathLike[str],
    target_directory: str | os.PathLike[str],
    database_cache_directory: str | os.PathLike[str],
    *,
    timeout_seconds: int = 300,
) -> dict[str, Any]:
    """Run Grype offline and return its exact report and supervisor evidence.

    The database cache must already contain a database imported from the exact
    archive that LKFM separately verifies and authenticates. No network fetch,
    database import, archive extraction, or host lifecycle operation occurs.
    A successful JSON parse is not a signature/trust decision; callers must
    pass these exact bytes through the authenticated evidence pipeline.

    scanner_executable_sha256 records the executable file bytes observed before
    and after the process. A mismatch fails closed. This fingerprint is not
    publisher authentication, a trusted version pin, or a sandbox guarantee.
    """
    binary = _absolute_executable(executable)
    target = _absolute_directory(target_directory, "target_directory")
    db_cache = _absolute_directory(database_cache_directory, "database_cache_directory")
    if not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool) or not 1 <= timeout_seconds <= 3600:
        raise ValueError("timeout_seconds must be an integer from 1 through 3600")
    executable_digest_before = _executable_digest(binary)

    with tempfile.TemporaryDirectory(prefix="lkfm-grype-") as isolated:
        work = Path(isolated)
        home = work / "home"
        config = work / "config"
        temp = work / "tmp"
        home.mkdir(mode=0o700)
        config.mkdir(mode=0o700)
        temp.mkdir(mode=0o700)
        report_path = work / "grype-report.json"

        # Do not inherit proxy, credential, cloud, or arbitrary GRYPE_* values.
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(config),
            "TMPDIR": str(temp),
            "GRYPE_DB_CACHE_DIR": str(db_cache),
            "GRYPE_DB_AUTO_UPDATE": "false",
            "GRYPE_DB_REQUIRE_UPDATE_CHECK": "false",
            "GRYPE_CHECK_FOR_APP_UPDATE": "false",
            "GRYPE_LOG_QUIET": "true",
        }
        command = [
            str(binary), f"dir:{target}", "--output", "json",
            "--file", str(report_path), "--quiet",
        ]
        try:
            completed = subprocess.run(
                command, cwd=work, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=timeout_seconds, check=False, shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise GrypeExecutionError("Grype exceeded its configured execution timeout") from exc
        except OSError as exc:
            raise GrypeExecutionError("Grype process could not be started") from exc

        if completed.returncode != 0:
            raise GrypeExecutionError(
                f"Grype exited unsuccessfully (exit code {completed.returncode})"
            )
        try:
            executable_digest_after = _executable_digest(binary)
        except OSError as exc:
            raise GrypeExecutionError("Grype executable became unavailable during execution") from exc
        if executable_digest_after != executable_digest_before:
            raise GrypeExecutionError("Grype executable bytes changed during execution")
        try:
            report_bytes = report_path.read_bytes()
        except OSError as exc:
            raise GrypeExecutionError("Grype completed without writing its JSON report") from exc
        if not report_bytes:
            raise GrypeExecutionError("Grype produced an empty JSON report")
        try:
            report = json.loads(report_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GrypeExecutionError("Grype produced malformed UTF-8 JSON") from exc
        descriptor = report.get("descriptor") if isinstance(report, dict) else None
        if not isinstance(descriptor, dict) or str(descriptor.get("name", "")).lower() != "grype":
            raise GrypeExecutionError("Grype report descriptor is missing or has the wrong scanner identity")

        return {
            "report_bytes": report_bytes,
            "scan_completed": True,
            "exit_code": completed.returncode,
            "command": command,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "scanner_executable_sha256": executable_digest_before,
            "network_updates_disabled": True,
            "sandbox_enforced": False,
        }
