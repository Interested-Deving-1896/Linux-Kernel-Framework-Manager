#!/usr/bin/env python3
"""Offline structural, signature, and fail-closed checks for LKFM ARTEX envelopes."""
from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from verify_signature import verify_envelope

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "schemas" / "lkfm" / "artex-assessment-envelope.schema.json"


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def canonical_allowlist_digest(allowlist: list[str]) -> str:
    payload = json.dumps(allowlist, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def evaluate(envelope: dict[str, Any], now: datetime | None = None) -> str:
    """Return a transport disposition, never a kernel qualification result."""
    if not envelope["authorization"]["scope_authorized"]:
        return "blocked"
    if any(item["policy_violation"] is True for item in envelope["findings"]):
        return "blocked"
    if any(item["policy_violation"] != False for item in envelope["findings"]):
        return "indeterminate"
    assessment = envelope["assessment"]
    started = datetime.fromisoformat(assessment["started_at"].replace("Z", "+00:00"))
    finished = datetime.fromisoformat(assessment["finished_at"].replace("Z", "+00:00"))
    expires = datetime.fromisoformat(assessment["expires_at"].replace("Z", "+00:00"))
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    if finished <= started or expires <= finished or current >= expires:
        return "indeterminate"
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
        assessment = envelope["assessment"]
        started = datetime.fromisoformat(assessment["started_at"].replace("Z", "+00:00"))
        finished = datetime.fromisoformat(assessment["finished_at"].replace("Z", "+00:00"))
        expires = datetime.fromisoformat(assessment["expires_at"].replace("Z", "+00:00"))
        if finished <= started:
            messages.append("assessment.finished_at: must be later than started_at")
        if expires <= finished:
            messages.append("assessment.expires_at: must be later than finished_at")
    if not messages:
        expected = canonical_allowlist_digest(envelope["target_scope"]["allowlist"])
        if expected != envelope["target_scope"]["allowlist_sha256"]:
            messages.append("target_scope.allowlist_sha256: digest mismatch")
    return messages


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("envelope", type=Path)
    parser.add_argument("--schema", type=Path, default=SCHEMA)
    parser.add_argument("--signature", type=Path,
                        help="base64 detached Ed25519 signature over this exact envelope")
    parser.add_argument("--trust-store", type=Path,
                        help="operator-managed JSON trust store; required with --signature")
    parser.add_argument("--verified-output", type=Path,
                        help="optional path for the envelope with verifier-owned fields updated")
    args = parser.parse_args()

    if bool(args.signature) != bool(args.trust_store):
        parser.error("--signature and --trust-store must be supplied together")
    if args.verified_output and not args.signature:
        parser.error("--verified-output requires --signature and --trust-store")

    try:
        envelope = load_json(args.envelope)
        if args.signature:
            signature = args.signature.read_text(encoding="ascii").strip()
            envelope = verify_envelope(envelope, signature, load_json(args.trust_store))
        schema = load_json(args.schema)
    except (OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        print(f"INVALID: {exc}")
        return 1

    errors = validate(envelope, schema)
    if errors:
        for error in errors:
            print(f"INVALID: {error}")
        return 1
    if args.verified_output:
        args.verified_output.write_text(
            json.dumps(envelope, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"VALID: transport_disposition={evaluate(envelope)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
