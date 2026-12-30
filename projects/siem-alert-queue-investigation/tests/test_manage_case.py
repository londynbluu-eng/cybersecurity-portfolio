import csv
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_DIR = Path(__file__).resolve().parents[1]
SCRIPT = PROJECT_DIR / "scripts" / "manage_case.py"
QUEUE_FILE = PROJECT_DIR / "sample-data" / "alert-queue.csv"


class CaseManagementTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.temp_path = Path(self.temp_dir.name)
        self.queue_path = self.temp_path / "alert-queue.csv"
        self.cases_dir = self.temp_path / "cases"

        self.original_rows = [
            {
                "alert_id": "TEST-001",
                "created_at_utc": "2026-12-30T09:00:00Z",
                "alert_name": "Synthetic test alert",
                "initial_severity": "Medium",
                "host": "WS-TEST",
                "username": "test.user",
                "source_ip": "192.0.2.10",
                "status": "New",
                "assigned_to": "Unassigned",
            }
        ]

        self.fieldnames = list(self.original_rows[0].keys())
        self.write_rows(self.original_rows)

        self.patches = [
            patch("sys.modules", sys.modules),
        ]
        self.patches = []

        # Redirect the script's file paths to temporary test files.
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "manage_case_under_test", SCRIPT
        )
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

        self.queue_patch = patch.object(
            self.module, "QUEUE_FILE", self.queue_path
        )
        self.cases_patch = patch.object(
            self.module, "CASES_DIR", self.cases_dir
        )
        self.queue_patch.start()
        self.cases_patch.start()

    def tearDown(self):
        self.queue_patch.stop()
        self.cases_patch.stop()
        self.temp_dir.cleanup()

    def write_rows(self, rows):
        with self.queue_path.open("w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=self.fieldnames)
            writer.writeheader()
            writer.writerows(rows)

    def read_rows(self):
        with self.queue_path.open("r", newline="", encoding="utf-8") as file:
            return list(csv.DictReader(file))

    def test_assign_updates_owner_and_status(self):
        self.module.assign_case("TEST-001", "Analyst Test")
        row = self.read_rows()[0]
        self.assertEqual(row["assigned_to"], "Analyst Test")
        self.assertEqual(row["status"], "In Progress")

    def test_assign_preserves_non_new_status(self):
        rows = self.read_rows()
        rows[0]["status"] = "Escalated"
        self.write_rows(rows)

        self.module.assign_case("TEST-001", "Analyst Test")
        self.assertEqual(self.read_rows()[0]["status"], "Escalated")

    def test_status_update_persists(self):
        self.module.update_status("TEST-001", "Closed")
        self.assertEqual(self.read_rows()[0]["status"], "Closed")

    def test_invalid_status_rejected(self):
        with self.assertRaises(ValueError):
            self.module.update_status("TEST-001", "Unknown")

    def test_missing_alert_rejected(self):
        with self.assertRaises(ValueError):
            self.module.assign_case("MISSING-001", "Analyst Test")

    def test_note_is_written_to_case_file(self):
        self.module.add_note("TEST-001", "Synthetic investigation note.")
        note_file = self.cases_dir / "TEST-001.md"
        self.assertTrue(note_file.exists())
        self.assertIn("Synthetic investigation note.", note_file.read_text())

    def test_empty_note_rejected(self):
        with self.assertRaises(ValueError):
            self.module.add_note("TEST-001", "   ")


if __name__ == "__main__":
    unittest.main()
