#!/usr/bin/env python3
"""Offline Ed25519 verification for detached ARTEX assessment-envelope signatures."""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def canonical_payload(envelope: dict[str, Any]) -> bytes:
    """Canonical JSON signed by the ARTEX-to-LKFM hand-off process.

    The two verifier-owned fields are omitted to avoid a self-referential digest
    and to prevent an input document from self-asserting successful verification.
    All other fields, including signer_identity, remain covered by the signature.
    """
    payload = copy.deepcopy(envelope)
    auth = payload["authorization"]["authentication"]
    auth.pop("verified", None)
    auth.pop("envelope_digest", None)
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def verify_envelope(envelope: dict[str, Any], signature_b64: str,
                    trust_store: dict[str, Any]) -> dict[str, Any]:
    auth = envelope["authorization"]["authentication"]
    if auth.get("method") != "detached_signature":
        raise ValueError("authentication.method must be detached_signature")
    signer = auth.get("signer_identity")
    if not isinstance(signer, str) or not signer:
        raise ValueError("signer_identity must name a trusted key")
    keys = trust_store.get("keys")
    if not isinstance(keys, list):
        raise ValueError("trust store must contain a keys array")
    matches = [item for item in keys if isinstance(item, dict) and item.get("key_id") == signer]
    if len(matches) != 1:
        raise ValueError("signer_identity must match exactly one trusted key")
    try:
        public_bytes = base64.b64decode(matches[0]["public_key_base64"], validate=True)
        signature = base64.b64decode(signature_b64, validate=True)
        public_key = Ed25519PublicKey.from_public_bytes(public_bytes)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("invalid Ed25519 trust key or detached signature encoding") from exc
    signed_bytes = canonical_payload(envelope)
    try:
        public_key.verify(signature, signed_bytes)
    except InvalidSignature as exc:
        raise ValueError("detached signature verification failed") from exc

    verified = copy.deepcopy(envelope)
    verified_auth = verified["authorization"]["authentication"]
    verified_auth["verified"] = True
    verified_auth["envelope_digest"] = hashlib.sha256(signed_bytes).hexdigest()
    return verified


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("envelope", type=Path)
    parser.add_argument("--signature", required=True, type=Path,
                        help="base64-encoded detached Ed25519 signature")
    parser.add_argument("--trust-store", required=True, type=Path,
                        help="operator-managed JSON trust store; never fetched from ARTEX")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        envelope = json.loads(args.envelope.read_text(encoding="utf-8"))
        trust_store = json.loads(args.trust_store.read_text(encoding="utf-8"))
        signature = args.signature.read_text(encoding="ascii").strip()
        result = verify_envelope(envelope, signature, trust_store)
    except (OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        parser.exit(1, f"INVALID: {exc}\n")
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n",
                           encoding="utf-8")
    print("VERIFIED: Ed25519 signature matches operator-supplied trust store")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
