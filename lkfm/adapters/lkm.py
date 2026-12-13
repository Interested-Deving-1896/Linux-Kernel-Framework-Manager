"""Read-only adapter for the recovered LKM manager API.

LKM's current list_all() swallows provider exceptions. To avoid presenting an
incomplete inventory as complete, this adapter enumerates providers
individually and captures each exception. It never calls lifecycle methods.
"""
from __future__ import annotations

from typing import Any

from .ukm import _entry_record


class LKMInventoryAdapter:
    """Normalize recovered LKM providers into LKFM fail-closed inventory.

    The injected manager must expose providers and _arch. Provider objects
    must expose id and list(arch, refresh=...). No LKM import is required.
    """

    def __init__(self, manager: Any) -> None:
        if not hasattr(manager, "providers") or not hasattr(manager, "_arch"):
            raise TypeError("LKM manager must expose providers and _arch")
        self._manager = manager

    def inventory(self, *, refresh: bool = False) -> dict[str, Any]:
        providers = []
        errors = []
        entries = []
        for provider in self._manager.providers:
            provider_id = str(getattr(provider, "id", "unknown"))
            try:
                fetch = getattr(provider, "list", None)
                if not callable(fetch):
                    raise TypeError("provider does not expose callable list()")
                provider_entries = list(fetch(self._manager._arch, refresh=refresh))
                entries.extend(provider_entries)
                providers.append({
                    "provider_id": provider_id,
                    "status": "succeeded",
                    "entries_count": len(provider_entries),
                })
            except Exception as exc:
                providers.append({
                    "provider_id": provider_id,
                    "status": "failed",
                    "entries_count": 0,
                })
                errors.append({
                    "provider_id": provider_id,
                    "code": "provider-error",
                    "message": str(exc) or exc.__class__.__name__,
                    "retryable": True,
                })

        if not providers:
            errors.append({
                "provider_id": "lkm-manager",
                "code": "provider-inventory-unavailable",
                "message": "LKM manager exposed no providers; completeness cannot be established",
                "retryable": False,
            })

        complete = bool(providers) and not errors
        return {
            "schema_version": 1,
            "status": "complete" if complete else ("partial" if entries else "failed"),
            "complete": complete,
            "providers": providers,
            "provider_errors": errors,
            "entries": [_entry_record(entry, source="lkm") for entry in entries],
        }
