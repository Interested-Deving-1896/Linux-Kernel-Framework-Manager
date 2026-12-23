"""Deterministic offline importer for linux-cve-announce RFC822 archives.

The importer never accesses the network and never decides kernel applicability.
It records message provenance and CVE identifiers, then marks a batch complete
only when operator-supplied expected message and CVE counts are both satisfied.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
SUPPORTED_SUFFIXES = {".eml", ".txt"}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _message_text(message: Any) -> str:
    parts: list[str] = []
    if message.is_multipart():
        for part in message.walk():
            if part.get_content_type() == "text/plain" and part.get_content_disposition() != "attachment":
                try:
                    parts.append(part.get_content())
                except (LookupError, UnicodeDecodeError):
                    payload = part.get_payload(decode=True) or b""
                    parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
    else:
        try:
            parts.append(message.get_content())
        except (LookupError, UnicodeDecodeError):
            payload = message.get_payload(decode=True) or b""
            parts.append(payload.decode(message.get_content_charset() or "utf-8", errors="replace"))
    return "\n".join(p for p in parts if isinstance(p, str))


def _timestamp(value: str | None) -> str | None:
    if not value:
        return None
    try:
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            return None
        return dt.isoformat()
    except (TypeError, ValueError, OverflowError):
        return None


def parse_message(path: Path, root: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    message = BytesParser(policy=policy.default).parsebytes(raw)
    subject = str(message.get("Subject", "")).strip()
    text = _message_text(message)
    identifiers = sorted({m.upper() for m in CVE_RE.findall(subject + "\n" + text)})
    message_id = str(message.get("Message-ID", "")).strip() or None
    return {
        "source_file": path.relative_to(root).as_posix(),
        "source_sha256": _sha256(raw),
        "message_id": message_id,
        "subject": subject,
        "date": _timestamp(message.get("Date")),
        "cve_ids": identifiers,
    }


def import_directory(
    input_dir: str | Path,
    *,
    batch_id: str,
    source_url: str,
    expected_messages: int,
    expected_cves: int,
) -> dict[str, Any]:
    root = Path(input_dir)
    if not root.is_dir():
        raise ValueError(f"input directory does not exist: {root}")
    if not batch_id.strip() or not source_url.startswith(("https://", "http://")):
        raise ValueError("batch_id and an HTTP(S) source_url are required")
    if expected_messages < 1 or expected_cves < 1:
        raise ValueError("expected message and CVE counts must be positive")

    paths = sorted(p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in SUPPORTED_SUFFIXES)
    records = [parse_message(p, root) for p in paths]
    all_ids = sorted({cve for record in records for cve in record["cve_ids"]})
    message_ids = [r["message_id"] for r in records if r["message_id"]]
    duplicate_message_ids = sorted({mid for mid in message_ids if message_ids.count(mid) > 1})
    missing_message_ids = [r["source_file"] for r in records if not r["message_id"]]
    missing_cve_records = [r["source_file"] for r in records if not r["cve_ids"]]
    coverage_complete = (
        len(records) == expected_messages
        and len(all_ids) == expected_cves
        and not duplicate_message_ids
        and not missing_message_ids
        and not missing_cve_records
        and all(r["date"] for r in records)
    )
    return {
        "schema_version": "1.0.0",
        "batch_id": batch_id,
        "source": {"url": source_url, "format": "RFC822", "retrieval_mode": "operator-supplied-offline"},
        "expected": {"messages": expected_messages, "unique_cves": expected_cves},
        "observed": {"messages": len(records), "unique_cves": len(all_ids)},
        "coverage": {
            "complete": coverage_complete,
            "duplicate_message_ids": duplicate_message_ids,
            "messages_without_message_ids": missing_message_ids,
            "messages_without_cve_ids": missing_cve_records,
            "messages_without_valid_dates": [r["source_file"] for r in records if not r["date"]],
        },
        "cve_ids": all_ids,
        "messages": records,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input_dir", help="directory containing downloaded .eml/.txt messages")
    parser.add_argument("--batch-id", required=True)
    parser.add_argument("--source-url", required=True)
    parser.add_argument("--expected-messages", required=True, type=int)
    parser.add_argument("--expected-cves", required=True, type=int)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    try:
        result = import_directory(
            args.input_dir, batch_id=args.batch_id, source_url=args.source_url,
            expected_messages=args.expected_messages, expected_cves=args.expected_cves,
        )
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
    Path(args.output).write_text(payload, encoding="utf-8")
    print(f"messages={result['observed']['messages']} unique_cves={result['observed']['unique_cves']} complete={str(result['coverage']['complete']).lower()}")
    return 0 if result["coverage"]["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
