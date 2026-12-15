"""Read-only resolver for pinned Ed25519 public keys.

Key files contain exactly 32 raw public-key bytes and are named from their
SHA-256 fingerprint. The resolver rejects symlinks, writable directories/files,
non-regular files, and fingerprint mismatches. It never loads private keys.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path

_FINGERPRINT = re.compile(r"^sha256:([0-9a-f]{64})$")
_FILENAME = "sha256-{digest}.ed25519.pub"


class FileSystemEd25519PublicKeyResolver:
    """Resolve immutable public-key bytes from a pre-provisioned trust directory."""

    def __init__(self, directory: str | os.PathLike[str]):
        self._directory = Path(directory)

    def __call__(self, fingerprint: str) -> bytes:
        match = _FINGERPRINT.fullmatch(fingerprint) if isinstance(fingerprint, str) else None
        if match is None:
            raise ValueError("key fingerprint must be a lowercase SHA-256 fingerprint")
        nofollow = getattr(os, "O_NOFOLLOW", None)
        directory_flag = getattr(os, "O_DIRECTORY", None)
        if nofollow is None or directory_flag is None or not hasattr(os, "supports_dir_fd") or os.open not in os.supports_dir_fd:
            raise RuntimeError("platform lacks required no-follow directory-relative open support")

        dir_fd = os.open(self._directory, os.O_RDONLY | directory_flag | nofollow)
        try:
            directory_stat = os.fstat(dir_fd)
            if not stat.S_ISDIR(directory_stat.st_mode):
                raise ValueError("public-key store must be a directory")
            if directory_stat.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise PermissionError("public-key store directory must not be group/world writable")
            filename = _FILENAME.format(digest=match.group(1))
            file_fd = os.open(
                filename, os.O_RDONLY | nofollow | getattr(os, "O_CLOEXEC", 0),
                dir_fd=dir_fd,
            )
            try:
                file_stat = os.fstat(file_fd)
                if not stat.S_ISREG(file_stat.st_mode):
                    raise ValueError("public-key entry must be a regular file")
                if file_stat.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                    raise PermissionError("public-key entry must not be group/world writable")
                if file_stat.st_size != 32:
                    raise ValueError("Ed25519 public-key entry must contain exactly 32 bytes")
                chunks = bytearray()
                while len(chunks) < 33:
                    block = os.read(file_fd, 33 - len(chunks))
                    if not block:
                        break
                    chunks.extend(block)
                key = bytes(chunks)
            finally:
                os.close(file_fd)
        finally:
            os.close(dir_fd)

        if len(key) != 32:
            raise ValueError("Ed25519 public-key entry must contain exactly 32 bytes")
        actual = "sha256:" + hashlib.sha256(key).hexdigest()
        if actual != fingerprint:
            raise ValueError("public-key bytes do not match requested fingerprint")
        return key
