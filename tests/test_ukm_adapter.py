import unittest
from types import SimpleNamespace

from lkfm.adapters.ukm import UKMInventoryAdapter


class FakeManager:
    def __init__(self, entries=(), errors=None, providers=()):
        self.entries = list(entries)
        self.provider_errors = errors or {}
        self.providers = list(providers)
        self.calls = []

    def list_all(self, refresh=False):
        self.calls.append(refresh)
        return self.entries


class UKMAdapterTests(unittest.TestCase):
    def test_complete_inventory_is_normalized(self):
        entry = SimpleNamespace(
            version="6.12.1", family=SimpleNamespace(value="mainline"),
            provider_id="mainline", arch="x86_64", flavor="generic",
            description="Mainline kernel", status=SimpleNamespace(name="AVAILABLE"),
            held=False, size_bytes=1024, checksum="abc", source_url="https://example.invalid/kernel"
        )
        manager = FakeManager([entry], providers=[SimpleNamespace(id="mainline")])
        result = UKMInventoryAdapter(manager).inventory()
        self.assertTrue(result["complete"])
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["entries"][0]["version"], "6.12.1")
        self.assertEqual(manager.calls, [False])

    def test_partial_inventory_preserves_provider_error(self):
        entry = SimpleNamespace(version="6.12", provider_id="distro")
        manager = FakeManager(
            [entry], {"mainline": "network timeout"},
            [SimpleNamespace(id="distro"), SimpleNamespace(id="mainline")]
        )
        result = UKMInventoryAdapter(manager).inventory(refresh=True)
        self.assertFalse(result["complete"])
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["provider_errors"][0]["provider_id"], "mainline")
        self.assertEqual(manager.calls, [True])

    def test_empty_provider_inventory_fails_closed(self):
        result = UKMInventoryAdapter(FakeManager()).inventory()
        self.assertFalse(result["complete"])
        self.assertEqual(result["status"], "failed")
        self.assertTrue(result["provider_errors"])

    def test_manager_exception_is_reported(self):
        class BrokenManager:
            providers = [SimpleNamespace(id="mainline")]
            provider_errors = {}

            def list_all(self, refresh=False):
                raise TimeoutError("provider timed out")

        result = UKMInventoryAdapter(BrokenManager()).inventory()
        self.assertFalse(result["complete"])
        self.assertEqual(result["provider_errors"][0]["code"], "inventory-error")
        self.assertEqual(result["provider_errors"][0]["message"], "provider timed out")

    def test_adapter_rejects_non_manager(self):
        with self.assertRaises(TypeError):
            UKMInventoryAdapter(object())

    def test_inventory_results_validate_against_shared_schema(self):
        import json
        from pathlib import Path
        from jsonschema import Draft202012Validator

        root = Path(__file__).resolve().parents[1]
        schema = json.loads((root / "schemas/lkfm/provider-inventory-result.schema.json").read_text())
        entry = SimpleNamespace(
            version="6.12", family=SimpleNamespace(value="distro"),
            provider_id="apt", arch="x86_64", flavor="", description="",
            status=SimpleNamespace(name="AVAILABLE"), held=False,
            size_bytes=None, checksum=None, source_url=None
        )
        manager = FakeManager([entry], providers=[SimpleNamespace(id="apt")])
        Draft202012Validator(schema).validate(UKMInventoryAdapter(manager).inventory())


if __name__ == "__main__":
    unittest.main()
