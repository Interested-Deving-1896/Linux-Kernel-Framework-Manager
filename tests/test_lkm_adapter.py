import unittest
from types import SimpleNamespace

from lkfm.adapters.lkm import LKMInventoryAdapter


class LKMAdapterTests(unittest.TestCase):
    def test_complete_inventory_calls_each_provider(self):
        entry = SimpleNamespace(
            version="6.12.1", family=SimpleNamespace(value="distro"),
            provider_id="apt", arch="x86_64", flavor="generic",
            description="", status=SimpleNamespace(name="INSTALLED"),
            held=False, size_bytes=None, checksum=None, source_url=None
        )
        provider = SimpleNamespace(id="apt", list=lambda arch, refresh=False: [entry])
        manager = SimpleNamespace(providers=[provider], _arch="x86_64")
        result = LKMInventoryAdapter(manager).inventory()
        self.assertTrue(result["complete"])
        self.assertEqual(result["entries"][0]["provider_id"], "apt")
        self.assertEqual(result["entries"][0]["source"], "lkm")

    def test_provider_exception_is_not_swallowed(self):
        def fail(arch, refresh=False):
            raise OSError("provider unavailable")
        provider = SimpleNamespace(id="remote", list=fail)
        manager = SimpleNamespace(providers=[provider], _arch="x86_64")
        result = LKMInventoryAdapter(manager).inventory()
        self.assertFalse(result["complete"])
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["provider_errors"][0]["message"], "provider unavailable")

    def test_mixed_provider_results_are_partial(self):
        entry = SimpleNamespace(version="6.12", provider_id="good")
        good = SimpleNamespace(id="good", list=lambda arch, refresh=False: [entry])
        def fail(arch, refresh=False):
            raise TimeoutError("timeout")
        bad = SimpleNamespace(id="bad", list=fail)
        manager = SimpleNamespace(providers=[good, bad], _arch="x86_64")
        result = LKMInventoryAdapter(manager).inventory(refresh=True)
        self.assertFalse(result["complete"])
        self.assertEqual(result["status"], "partial")
        self.assertEqual([p["status"] for p in result["providers"]], ["succeeded", "failed"])

    def test_empty_provider_list_fails_closed(self):
        manager = SimpleNamespace(providers=[], _arch="x86_64")
        result = LKMInventoryAdapter(manager).inventory()
        self.assertFalse(result["complete"])
        self.assertEqual(result["status"], "failed")

    def test_adapter_rejects_incompatible_manager(self):
        with self.assertRaises(TypeError):
            LKMInventoryAdapter(object())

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
        provider = SimpleNamespace(id="apt", list=lambda arch, refresh=False: [entry])
        manager = SimpleNamespace(providers=[provider], _arch="x86_64")
        Draft202012Validator(schema).validate(LKMInventoryAdapter(manager).inventory())


if __name__ == "__main__":
    unittest.main()
