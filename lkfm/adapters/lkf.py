"""Safe, non-building LKF remix planner adapter.

Only invokes the audited LKF command path ``lkf.sh remix --dry-run``. It never
calls build, install, DKMS, package-manager, boot, or firmware operations.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any


class LKFRemixDryRunAdapter:
    """Resolve a remix descriptor through LKF without executing its build.

    The LKF source tree and descriptor are supplied explicitly by the caller.
    The adapter requires the canonical lkf.sh entrypoint under that tree.
    """

    def __init__(self, lkf_root: str | Path, *, timeout: int = 30) -> None:
        self.root = Path(lkf_root).resolve()
        self.executable = (self.root / "lkf.sh").resolve()
        self.timeout = timeout
        if not self.executable.is_file():
            raise FileNotFoundError(f"LKF entrypoint not found: {self.executable}")
        if timeout < 1:
            raise ValueError("timeout must be positive")

    def plan(self, descriptor: str | Path, *, cwd: str | Path | None = None) -> dict[str, Any]:
        descriptor_path = Path(descriptor).resolve()
        if not descriptor_path.is_file():
            raise FileNotFoundError(f"remix descriptor not found: {descriptor_path}")
        workdir = Path(cwd).resolve() if cwd is not None else descriptor_path.parent
        if not workdir.is_dir():
            raise NotADirectoryError(str(workdir))

        command = ["bash", str(self.executable), "remix", "--dry-run", "--file", str(descriptor_path)]
        env = os.environ.copy()
        env["LKF_ROOT"] = str(self.root)
        completed = subprocess.run(
            command, cwd=workdir, env=env, text=True, capture_output=True,
            timeout=self.timeout, check=False
        )
        return {
            "provider": "lkf",
            "operation": "remix-dry-run",
            "executed_build": False,
            "returncode": completed.returncode,
            "status": "planned" if completed.returncode == 0 else "rejected",
            "command": command,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
