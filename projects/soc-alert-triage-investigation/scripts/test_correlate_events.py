
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = PROJECT_ROOT / "scripts" / "correlate_events.py"


class TestEventCorrelation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = subprocess.run(
            [sys.executable, str(SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        cls.output = cls.result.stdout

    def test_script_exits_successfully(self):
        self.assertEqual(self.result.returncode, 0, self.result.stderr)

    def test_authentication_counts(self):
        self.assertIn("Failed authentications: 4", self.output)
        self.assertIn("Successful authentications: 1", self.output)

    def test_script_indicators_are_counted(self):
        self.assertIn("Script/PowerShell indicator entries: 2", self.output)

    def test_expected_event_count(self):
        self.assertIn("Correlated events: 13", self.output)

    def test_success_follows_three_failures_by_33_seconds(self):
        self.assertIn(
            "Successful login occurred 33 seconds after the last preceding failure.",
            self.output,
        )
        self.assertIn("Failures before that success: 3", self.output)

    def test_timeline_is_chronological(self):
        timestamps = [
            line.split(" | ")[0]
            for line in self.output.splitlines()
            if " | " in line
            and line[:4].isdigit()
        ]
        self.assertEqual(timestamps, sorted(timestamps))
        self.assertEqual(len(timestamps), 13)

    def test_report_does_not_claim_confirmed_compromise(self):
        self.assertIn(
            "do not establish unauthorized access or confirmed compromise",
            self.output,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)

