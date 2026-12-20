#!/usr/bin/env python3
"""Offline adapter for ARTEX findings JSON exports; never contacts ARTEX or targets."""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
from typing import Any

from validate import SCHEMA, evaluate, load_json, validate


def normalize_findings(exported: Any, context: dict[str, Any]) -> dict[str, Any]:
    """Map ARTEX FindingDTO rows into an LKFM envelope without inventing proof."""
    if not isinstance(exported, list):
        raise ValueError("ARTEX findings export must be a JSON array")
    envelope = copy.deepcopy(context)
    normalized = []
    for index, row in enumerate(exported):
        if not isinstance(row, dict):
            raise ValueError(f"finding at index {index} must be an object")
        finding_id = row.get("finding_id") or row.get("id")
        if not isinstance(finding_id, str) or not finding_id.strip():
            raise ValueError(f"finding at index {index} has no string finding_id/id")
        severity = str(row.get("severity", "unknown")).lower()
        if severity not in {"critical", "high", "medium", "low", "info"}:
            severity = "unknown"
        status = str(row.get("status", "")).lower()
        disposition = {
            "fixed": "fixed",
            "resolved": "fixed",
            "false_positive": "false_positive",
            "risk_accepted": "accepted",
        }.get(status, "open")
        normalized.append({
            "finding_id": finding_id,
            "severity": severity,
            "confidence": "unknown",
            "disposition": disposition,
            "evidence_digests": [],
            "policy_violation": "unknown",
        })

    envelope["findings"] = normalized
    # The findings export does not carry a cryptographically verified envelope,
    # a complete exploration coverage ledger, or the underlying evidence objects.
    # Do not promote these missing facts to verified/complete during import.
    envelope["authorization"]["authentication"]["verified"] = False
    envelope["coverage"]["complete"] = False
    note = "ARTEX findings JSON export omits complete coverage and authenticated evidence provenance"
    if note not in envelope["coverage"]["skipped_checks"]:
        envelope["coverage"]["skipped_checks"].append(note)
    return envelope


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("findings_export", type=Path, help="offline ARTEX GET /api/exploration/findings/export?format=json output")
    parser.add_argument("--context", required=True, type=Path, help="operator-reviewed LKFM envelope context JSON")
    parser.add_argument("--schema", type=Path, default=SCHEMA)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    envelope = normalize_findings(load_json(args.findings_export), load_json(args.context))
    errors = validate(envelope, load_json(args.schema))
    if errors:
        for error in errors:
            print(f"INVALID: {error}")
        return 1
    args.output.write_text(json.dumps(envelope, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"IMPORTED: findings={len(envelope['findings'])} transport_disposition={evaluate(envelope)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
