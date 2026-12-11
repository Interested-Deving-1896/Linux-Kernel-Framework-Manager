"""Read-only source adapters for LKFM providers."""

from .lkm import LKMInventoryAdapter
from .ukm import UKMInventoryAdapter

__all__ = ["LKMInventoryAdapter", "UKMInventoryAdapter"]
