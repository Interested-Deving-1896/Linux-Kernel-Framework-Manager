#!/usr/bin/env python3
"""Offline structural and fail-closed checks for LKFM ARTEX envelopes."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "schemas" / "lkfm" / "artex-assessment-envelope.schema.json"


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def canonical_allowlist_digest(allowlist: list[str]) -> str:
    payload = json.dumps(allowlist, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def evaluate(envelope: dict[str, Any]) -> str:
    """Return a transport disposition, never a kernel qualification result."""
    if not envelope["authorization"]["scope_authorized"]:
        return "blocked"
    if any(item["policy_violation"] for item in envelope["findings"]):
        return "blocked"
    auth = envelope["authorization"]["authentication"]
    coverage = envelope["coverage"]
    if not auth["verified"]:
        return "indeterminate"
    if envelope["assessment"]["status"] != "completed":
        return "indeterminate"
    if not coverage["complete"] or coverage["errors"]:
        return "indeterminate"
    if coverage["checks_completed"] != coverage["checks_total"]:
        return "indeterminate"
    return "eligible_for_lkfm_evaluation"


def validate(envelope: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    errors = sorted(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(envelope),
                    key=lambda error: list(error.absolute_path))
    messages = [f"{'/'.join(map(str, error.absolute_path)) or '$'}: {error.message}" for error in errors]
    if not messages:
        expected = canonical_allowlist_digest(envelope["target_scope"]["allowlist"])
        if expected != envelope["target_scope"]["allowlist_sha256"]:
            messages.append("target_scope.allowlist_sha256: digest mismatch")
    return messages


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("envelope", type=Path)
    parser.add_argument("--schema", type=Path, default=SCHEMA)
    args = parser.parse_args()
    envelope = load_json(args.envelope)
    schema = load_json(args.schema)
    errors = validate(envelope, schema)
    if errors:
        for error in errors:
            print(f"INVALID: {error}")
        return 1
    print(f"VALID: transport_disposition={evaluate(envelope)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
