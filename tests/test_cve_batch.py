import json
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from lkfm.cve_batch import import_directory


ROOT = Path(__file__).resolve().parents[1]


class CveBatchImporterTests(unittest.TestCase):
    def write_message(self, root, name, message_id, cve, date="Tue, 22 Dec 2026 12:00:00 +0000"):
        (root / name).write_text(
            f"From: Linux CVE Announce <cve@example.org>\n"
            f"Date: {date}\nMessage-ID: <{message_id}>\n"
            f"Subject: {cve}: example kernel issue\n\n"
            f"Primary notice for {cve}.\n",
            encoding="utf-8",
        )

    def test_exact_complete_batch_is_deterministic_and_schema_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_message(root, "002.eml", "two", "CVE-2026-0002")
            self.write_message(root, "001.eml", "one", "CVE-2026-0001")
            first = import_directory(root, batch_id="linux-cve-announce-2026-12-22",
                                     source_url="https://lists.openwall.net/linux-cve-announce/2026/12/22/",
                                     expected_messages=2, expected_cves=2)
            second = import_directory(root, batch_id="linux-cve-announce-2026-12-22",
                                      source_url="https://lists.openwall.net/linux-cve-announce/2026/12/22/",
                                      expected_messages=2, expected_cves=2)
            self.assertTrue(first["coverage"]["complete"])
            self.assertEqual(first, second)
            self.assertEqual(first["cve_ids"], ["CVE-2026-0001", "CVE-2026-0002"])
            self.assertEqual(len(first["messages"][0]["source_sha256"]), 64)
            schema = json.loads((ROOT / "schemas/lkfm/kernel-cve-batch.schema.json").read_text(encoding="utf-8"))
            Draft202012Validator(schema, format_checker=FormatChecker()).validate(first)

    def test_missing_message_keeps_batch_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_message(root, "001.eml", "one", "CVE-2026-0001")
            result = import_directory(root, batch_id="batch",
                                      source_url="https://example.org/archive",
                                      expected_messages=2, expected_cves=2)
            self.assertFalse(result["coverage"]["complete"])

    def test_message_without_cve_keeps_batch_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_message(root, "001.eml", "one", "CVE-2026-0001")
            (root / "002.eml").write_text(
                "Date: Tue, 22 Dec 2026 12:00:00 +0000\n"
                "Message-ID: <two>\nSubject: no identifier\n\nNo CVE here.\n",
                encoding="utf-8",
            )
            result = import_directory(root, batch_id="batch",
                                      source_url="https://example.org/archive",
                                      expected_messages=2, expected_cves=2)
            self.assertFalse(result["coverage"]["complete"])
            self.assertEqual(result["coverage"]["messages_without_cve_ids"], ["002.eml"])

    def test_duplicate_message_ids_keep_batch_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_message(root, "001.eml", "same", "CVE-2026-0001")
            self.write_message(root, "002.eml", "same", "CVE-2026-0002")
            result = import_directory(root, batch_id="batch",
                                      source_url="https://example.org/archive",
                                      expected_messages=2, expected_cves=2)
            self.assertFalse(result["coverage"]["complete"])
            self.assertEqual(result["coverage"]["duplicate_message_ids"], ["<same>"])

    def test_missing_message_id_keeps_batch_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "001.eml").write_text(
                "Date: Tue, 22 Dec 2026 12:00:00 +0000\\n"
                "Subject: CVE-2026-0001: example\\n\\n",
                encoding="utf-8",
            )
            result = import_directory(root, batch_id="batch",
                                      source_url="https://example.org/archive",
                                      expected_messages=1, expected_cves=1)
            self.assertFalse(result["coverage"]["complete"])
            self.assertEqual(result["coverage"]["messages_without_message_ids"], ["001.eml"])

    def test_missing_or_invalid_date_keeps_batch_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_message(root, "001.eml", "one", "CVE-2026-0001", date="not-a-date")
            result = import_directory(root, batch_id="batch",
                                      source_url="https://example.org/archive",
                                      expected_messages=1, expected_cves=1)
            self.assertFalse(result["coverage"]["complete"])
            self.assertEqual(result["coverage"]["messages_without_valid_dates"], ["001.eml"])

    def test_multiple_cves_in_one_message_are_deduplicated(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "001.eml").write_text(
                "Date: Tue, 22 Dec 2026 12:00:00 +0000\n"
                "Message-ID: <one>\nSubject: CVE-2026-0001 and CVE-2026-0002\n\n",
                encoding="utf-8",
            )
            result = import_directory(root, batch_id="batch",
                                      source_url="https://example.org/archive",
                                      expected_messages=1, expected_cves=2)
            self.assertTrue(result["coverage"]["complete"])
            self.assertEqual(len(result["messages"][0]["cve_ids"]), 2)


if __name__ == "__main__":
    unittest.main()
