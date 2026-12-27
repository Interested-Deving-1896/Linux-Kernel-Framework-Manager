#!/usr/bin/env python3
"""Validate the LKFM Driver Core JSON Schema and its synthetic fixture."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas/lkfm/driver-core-capability.schema.json"
FIXTURE_PATH = ROOT / "tests/fixtures/driver-core/capability-valid.json"


class DriverCoreSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        cls.fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(cls.schema)
        cls.validator = Draft202012Validator(
            cls.schema, format_checker=FormatChecker()
        )

    def test_synthetic_fixture_is_valid(self) -> None:
        self.validator.validate(self.fixture)

    def test_unknown_top_level_property_is_rejected(self) -> None:
        record = copy.deepcopy(self.fixture)
        record["runtime_claim"] = True
        self.assertTrue(list(self.validator.iter_errors(record)))

    def test_invalid_source_revision_is_rejected(self) -> None:
        record = copy.deepcopy(self.fixture)
        record["kernel"]["source_commit"] = "not-a-commit"
        self.assertTrue(list(self.validator.iter_errors(record)))

    def test_global_escape_hatch_cannot_replace_per_driver_default(self) -> None:
        record = copy.deepcopy(self.fixture)
        record["driver_override"]["default_policy"] = "global_override"
        self.assertTrue(list(self.validator.iter_errors(record)))

    def test_unknown_qualification_state_is_rejected(self) -> None:
        record = copy.deepcopy(self.fixture)
        record["qualification"]["status"] = "probably"
        self.assertTrue(list(self.validator.iter_errors(record)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
