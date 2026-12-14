"""Ed25519 verifier for signed scanner/advisory evidence attestations."""
from __future__ import annotations
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
import base64
import binascii
import hashlib
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def _time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


class Ed25519AttestationVerifier:
    """Verify canonical evidence bytes against a currently trusted public root.

    Root lookup, revocation lookup, and public-key resolution are injected.
    Missing or stale trust evidence raises (so callers can return indeterminate);
    a revoked/untrusted root or invalid signature returns False.
    """

    def __init__(
        self, *, root_resolver: Callable[[str], Mapping[str, Any] | None],
        public_key_resolver: Callable[[str], bytes],
        revocation_checker: Callable[[str], str],
        clock: Callable[[], datetime] | None = None,
    ):
        if not all(callable(x) for x in (root_resolver, public_key_resolver, revocation_checker)):
            raise TypeError("root, public-key, and revocation resolvers must be callable")
        self._root_resolver = root_resolver
        self._public_key_resolver = public_key_resolver
        self._revocation_checker = revocation_checker
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def __call__(self, payload: bytes, signer_fingerprint: str, encoded_signature: str) -> bool:
        if not isinstance(payload, bytes) or not isinstance(signer_fingerprint, str) or not isinstance(encoded_signature, str):
            raise TypeError("payload, signer fingerprint, and encoded signature have invalid types")
        root = self._root_resolver(signer_fingerprint)
        if not isinstance(root, Mapping):
            raise RuntimeError("trust root is unavailable")
        if root.get("key_fingerprint") != signer_fingerprint or root.get("algorithm") != "ed25519":
            return False
        if root.get("status") == "revoked" or root.get("status") != "active":
            return False
        now = self._clock()
        if not isinstance(now, datetime) or now.tzinfo is None:
            raise RuntimeError("trusted clock is unavailable")
        not_before, not_after = _time(root.get("not_before")), _time(root.get("not_after"))
        if not_before is None or not_after is None:
            raise RuntimeError("trust-root validity evidence is malformed")
        now = now.astimezone(timezone.utc)
        if now < not_before or now >= not_after:
            return False
        revocation = self._revocation_checker(signer_fingerprint)
        if revocation == "revoked":
            return False
        if revocation != "good":
            raise RuntimeError("signing-key revocation status is not confirmed good")
        public_key_bytes = self._public_key_resolver(signer_fingerprint)
        if not isinstance(public_key_bytes, bytes) or len(public_key_bytes) != 32:
            raise RuntimeError("resolved Ed25519 public key must be exactly 32 bytes")
        actual = "sha256:" + hashlib.sha256(public_key_bytes).hexdigest()
        if actual != signer_fingerprint:
            return False
        try:
            signature = base64.b64decode(encoded_signature, validate=True)
        except (binascii.Error, ValueError):
            return False
        if len(signature) != 64:
            return False
        try:
            Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(signature, payload)
        except InvalidSignature:
            return False
        return True
