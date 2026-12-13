"""Fail-closed evaluation of public trust-root lifecycle records."""
from __future__ import annotations
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse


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


class TrustRootRevocationChecker:
    """Resolve public trust-root records and return fresh revocation status.

    The resolver is injected and should read an independently protected trust
    store. This class does not persist roots, rotate keys, or contact services.
    """
    def __init__(self, *, root_resolver: Callable[[str], Mapping[str, Any] | None],
                 max_revocation_age_seconds: int, clock: Callable[[], datetime] | None = None) -> None:
        if not callable(root_resolver):
            raise TypeError("root_resolver must be callable")
        if not isinstance(max_revocation_age_seconds, int) or isinstance(max_revocation_age_seconds, bool) or max_revocation_age_seconds <= 0:
            raise ValueError("max_revocation_age_seconds must be a positive integer")
        self._root_resolver = root_resolver
        self._max_age = max_revocation_age_seconds
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def __call__(self, key_fingerprint: str) -> str:
        try:
            root = self._root_resolver(key_fingerprint)
            now = self._clock()
            if now.tzinfo is None:
                return "unknown"
            now = now.astimezone(timezone.utc)
            if not isinstance(root, Mapping) or root.get("key_fingerprint") != key_fingerprint:
                return "unknown"
            status = root.get("status")
            revocation = root.get("revocation")
            if status == "revoked" or (isinstance(revocation, Mapping) and revocation.get("status") == "revoked"):
                return "revoked"
            if status != "active" or not isinstance(revocation, Mapping) or revocation.get("status") != "good":
                return "unknown"
            not_before = _time(root.get("not_before"))
            not_after = _time(root.get("not_after"))
            checked_at = _time(revocation.get("checked_at"))
            evidence_uri = revocation.get("evidence_uri")
            parsed = urlparse(evidence_uri) if isinstance(evidence_uri, str) else None
            if not_before is None or not_after is None or not_before > now or not_after <= now:
                return "unknown"
            if checked_at is None or checked_at > now or (now - checked_at).total_seconds() > self._max_age:
                return "unknown"
            if not parsed or not parsed.scheme or not (parsed.netloc or parsed.scheme == "file"):
                return "unknown"
            return "good"
        except Exception:
            return "unknown"
