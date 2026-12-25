#!/usr/bin/env python3
"""Read-only inventory of Linux platform-profile class devices.

This tool never writes sysfs. Kernel build provenance is supplied explicitly
by the caller so observations cannot be mistaken for an unbound host probe.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REVISION_RE = re.compile(r"^[0-9a-f]{40,64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return None


def _validate_kernel_context(value: Any) -> dict[str, Any]:
    required = {
        "release", "flavour", "source_revision", "config_sha256",
        "architecture", "artifact_sha256",
    }
    if not isinstance(value, dict) or not required.issubset(value):
        raise ValueError("kernel context is missing required provenance fields")
    if not all(isinstance(value.get(key), str) and value[key].strip()
               for key in ("release", "flavour", "architecture")):
        raise ValueError("release, flavour and architecture must be non-empty strings")
    if not isinstance(value["source_revision"], str) or not REVISION_RE.fullmatch(value["source_revision"]):
        raise ValueError("source_revision must be an immutable 40- or 64-character hex revision")
    for key in ("config_sha256", "artifact_sha256"):
        if not isinstance(value[key], str) or not SHA256_RE.fullmatch(value[key]):
            raise ValueError(f"{key} must be a 64-character SHA-256 digest")
    patchset = value.get("patchset_sha256")
    if patchset is not None and (not isinstance(patchset, str) or not SHA256_RE.fullmatch(patchset)):
        raise ValueError("patchset_sha256 must be null or a 64-character SHA-256 digest")
    for key in ("config_platform_profile", "config_platform_profile_legacy"):
        if value.get(key) is not None and not isinstance(value[key], bool):
            raise ValueError(f"{key} must be boolean or null")
    if value.get("build_id") is not None and not isinstance(value["build_id"], str):
        raise ValueError("build_id must be a string or null")
    return value


def discover_provider(path: Path) -> dict[str, Any]:
    name = _read_text(path / "name")
    choices_text = _read_text(path / "choices")
    profile = _read_text(path / "profile")
    choices = list(dict.fromkeys(choices_text.split())) if choices_text is not None else []
    # A readable but empty choices file, or a current profile outside this
    # provider's own choices, is not a confirmed available capability.
    available = bool(name) and bool(choices) and profile is not None and profile in choices
    return {
        "provider_id": path.name,
        "sysfs_path": f"/sys/class/platform-profile/{path.name}",
        "name": name or None,
        "choices": choices,
        "profile": profile or None,
        "transport": "unknown",
        "status": "available" if available else "indeterminate",
        "evidence_ref": None,
    }


def build_inventory(
    sysfs_root: Path,
    legacy_root: Path,
    kernel_context: dict[str, Any],
    captured_at: str | None = None,
) -> dict[str, Any]:
    providers: list[dict[str, Any]] = []
    complete = True
    try:
        entries = sorted(os.scandir(sysfs_root), key=lambda entry: entry.name)
    except OSError:
        entries = []
        complete = False
    for entry in entries:
        try:
            if not entry.is_dir(follow_symlinks=True) or not entry.name.startswith("platform-profile-"):
                continue
            provider = discover_provider(Path(entry.path))
            providers.append(provider)
            if provider["status"] != "available":
                complete = False
        except OSError:
            complete = False
    if not providers:
        complete = False

    legacy_path = legacy_root / "platform_profile"
    legacy_enabled = kernel_context.get("config_platform_profile_legacy")
    return {
        "schema_version": "1.0.0",
        "captured_at": captured_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "kernel": {
            "release": kernel_context["release"],
            "flavour": kernel_context["flavour"],
            "source_revision": kernel_context["source_revision"],
            "patchset_sha256": kernel_context.get("patchset_sha256"),
            "config_sha256": kernel_context["config_sha256"],
            "architecture": kernel_context["architecture"],
            "build_id": kernel_context.get("build_id"),
            "artifact_sha256": kernel_context["artifact_sha256"],
            "config_platform_profile": kernel_context.get("config_platform_profile"),
            "config_platform_profile_legacy": legacy_enabled,
        },
        "providers": providers,
        "legacy_aggregate": {
            "present": legacy_path.exists(),
            "enabled": legacy_enabled,
        },
        "observation_status": "complete" if complete else ("partial" if providers else "indeterminate"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel-context", required=True, type=Path,
                        help="JSON file containing verified kernel/build provenance")
    parser.add_argument("--sysfs-root", type=Path,
                        default=Path("/sys/class/platform-profile"),
                        help="platform-profile class directory (default: /sys/class/platform-profile)")
    parser.add_argument("--legacy-root", type=Path, default=Path("/sys/firmware/acpi"),
                        help="legacy ACPI sysfs directory (default: /sys/firmware/acpi)")
    args = parser.parse_args(argv)
    try:
        context = _validate_kernel_context(json.loads(args.kernel_context.read_text(encoding="utf-8")))
        inventory = build_inventory(args.sysfs_root, args.legacy_root, context)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"platform-profile discovery: {exc}", file=sys.stderr)
        return 2
    json.dump(inventory, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0 if inventory["observation_status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
