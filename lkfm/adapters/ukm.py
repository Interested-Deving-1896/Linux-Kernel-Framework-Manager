"""Read-only adapter for the independently maintained UKM manager.

This adapter intentionally exposes inventory only. It never calls UKM install,
remove, hold, unhold, DKMS, package-manager, or persistent-state mutation APIs.
UKM remains an optional runtime dependency and is injected by the caller.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def _value(value: Any) -> Any:
    """Convert common enum/version values to stable JSON-compatible strings."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if hasattr(value, "value"):
        return _value(value.value)
    if hasattr(value, "name"):
        return str(value.name)
    return str(value)


def _entry_record(entry: Any, *, source: str = "ukm") -> dict[str, Any]:
    version = getattr(entry, "version", None)
    family = getattr(entry, "family", None)
    status = getattr(entry, "status", None)
    return {
        "source": source,
        "provider_id": str(getattr(entry, "provider_id", "unknown")),
        "version": str(version) if version is not None else None,
        "family": _value(family),
        "architecture": _value(getattr(entry, "arch", None)),
        "flavor": str(getattr(entry, "flavor", "") or ""),
        "description": str(getattr(entry, "description", "") or ""),
        "status": _value(status),
        "held": bool(getattr(entry, "held", False)),
        "size_bytes": getattr(entry, "size_bytes", None),
        "checksum": getattr(entry, "checksum", None),
        "source_url": getattr(entry, "source_url", None),
    }


class UKMInventoryAdapter:
    """Normalize UKM KernelManager inventory into LKFM's fail-closed contract.

    Args:
        manager: An initialized UKM KernelManager-compatible object. Dependency
            injection avoids importing UKM or invoking system discovery here.
    """

    def __init__(self, manager: Any) -> None:
        if not callable(getattr(manager, "list_all", None)):
            raise TypeError("UKM manager must provide callable list_all()")
        self._manager = manager

    def inventory(self, *, refresh: bool = False) -> dict[str, Any]:
        """Return a schema-v1 inventory result without performing mutations."""
        errors: list[dict[str, Any]] = []
        try:
            entries = self._manager.list_all(refresh=refresh)
        except Exception as exc:  # provider failures must remain visible
            entries = []
            errors.append({
                "provider_id": "ukm-manager",
                "code": "inventory-error",
                "message": str(exc) or exc.__class__.__name__,
                "retryable": True,
            })

        raw_errors = getattr(self._manager, "provider_errors", {})
        if isinstance(raw_errors, Mapping):
            for provider_id, message in sorted(raw_errors.items()):
                errors.append({
                    "provider_id": str(provider_id),
                    "code": "provider-error",
                    "message": str(message),
                    "retryable": True,
                })
        elif raw_errors:
            errors.append({
                "provider_id": "ukm-manager",
                "code": "invalid-provider-errors",
                "message": "UKM provider_errors is not a mapping",
                "retryable": False,
            })

        raw_providers = getattr(self._manager, "providers", ())
        providers = []
        for provider in raw_providers or ():
            provider_id = str(getattr(provider, "id", "unknown"))
            failure = any(item["provider_id"] == provider_id for item in errors)
            count = sum(
                1 for entry in entries
                if str(getattr(entry, "provider_id", "")) == provider_id
            )
            providers.append({
                "provider_id": provider_id,
                "status": "failed" if failure else "succeeded",
                "entries_count": count,
            })

        # A manager that cannot report its provider set cannot prove completeness.
        if not providers and not errors:
            errors.append({
                "provider_id": "ukm-manager",
                "code": "provider-inventory-unavailable",
                "message": "UKM manager exposed no provider inventory; completeness cannot be established",
                "retryable": False,
            })

        complete = bool(providers) and not errors and all(
            provider["status"] == "succeeded" for provider in providers
        )
        return {
            "schema_version": 1,
            "status": "complete" if complete else ("partial" if entries else "failed"),
            "complete": complete,
            "providers": providers,
            "provider_errors": errors,
            "entries": [_entry_record(entry) for entry in entries],
        }
