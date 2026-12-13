"""Safe, non-building LKF remix planner adapter.

Only invokes the audited LKF command path ``lkf.sh remix --dry-run``. It never
calls build, install, DKMS, package-manager, boot, or firmware operations.
The subprocess receives a minimal environment so caller secrets, BASH_ENV,
loader injection variables, and user Python paths are not inherited.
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

    _SAFE_PATH = "/usr/bin:/bin"

    def __init__(self, lkf_root: str | Path, *, timeout: int = 30) -> None:
        self.root = Path(lkf_root).resolve()
        self.executable = (self.root / "lkf.sh").resolve()
        self.timeout = timeout
        if not self.executable.is_file() or not self.executable.is_relative_to(self.root):
            raise FileNotFoundError(f"LKF entrypoint must be a file inside the source tree: {self.executable}")
        if timeout < 1:
            raise ValueError("timeout must be positive")
        bash_candidates = (Path("/usr/bin/bash"), Path("/bin/bash"))
        self.bash = next((candidate for candidate in bash_candidates if candidate.is_file()), None)
        if self.bash is None:
            raise FileNotFoundError("Bash was not found in /usr/bin/bash or /bin/bash")

    def plan(self, descriptor: str | Path, *, cwd: str | Path | None = None) -> dict[str, Any]:
        descriptor_path = Path(descriptor).resolve()
        if not descriptor_path.is_file():
            raise FileNotFoundError(f"remix descriptor not found: {descriptor_path}")
        workdir = Path(cwd).resolve() if cwd is not None else descriptor_path.parent
        if not workdir.is_dir():
            raise NotADirectoryError(str(workdir))

        command = [str(self.bash), str(self.executable), "remix", "--dry-run", "--file", str(descriptor_path)]
        # Do not forward caller credentials, BASH_ENV, LD_PRELOAD, PYTHONPATH,
        # proxy settings, or other ambient variables into a source-controlled script.
        env = {
            "PATH": self._SAFE_PATH,
            "LC_ALL": "C",
            "LANG": "C",
            "LKF_ROOT": str(self.root),
            "LKF_COLOR": "0",
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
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
