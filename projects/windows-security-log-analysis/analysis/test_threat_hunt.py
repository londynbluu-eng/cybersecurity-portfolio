import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_DIR / "analysis"))

from threat_hunt import detect_repeated_failures


def make_event(
    timestamp,
    event_id="4625",
    account="unknown_user",
    source="WORKSTATION-01",
):
    return {
        "timestamp": timestamp,
        "event_id": event_id,
        "account": account,
        "source": source,
        "notes": "Synthetic test event",
        "_timestamp": datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        ).astimezone(timezone.utc),
    }


class TestThreatHunt(unittest.TestCase):


    def test_success_between_failures_is_not_after_the_sequence(self):
        events = [
            make_event("2026-12-15T09:03:00Z"),
            make_event(
                "2026-12-15T09:03:05Z",
                event_id="4624",
            ),
            make_event("2026-12-15T09:03:08Z"),
            make_event("2026-12-15T09:03:15Z"),
        ]
        alerts = detect_repeated_failures(events)
        self.assertEqual(len(alerts), 1)
        self.assertFalse(
            alerts[0]["successful_logon_after_failures"]
        )

    def test_three_failures_within_window_trigger_alert(self):
        events = [
            make_event("2026-12-15T09:03:00Z"),
            make_event("2026-12-15T09:03:08Z"),
            make_event("2026-12-15T09:03:15Z"),
        ]
        alerts = detect_repeated_failures(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["failure_count"], 3)
        self.assertFalse(
            alerts[0]["successful_logon_after_failures"]
        )

    def test_two_failures_do_not_trigger_alert(self):
        events = [
            make_event("2026-12-15T09:03:00Z"),
            make_event("2026-12-15T09:03:08Z"),
        ]
        self.assertEqual(detect_repeated_failures(events), [])

    def test_failures_outside_window_do_not_trigger_alert(self):
        events = [
            make_event("2026-12-15T09:00:00Z"),
            make_event("2026-12-15T09:03:00Z"),
            make_event("2026-12-15T09:06:00Z"),
        ]
        self.assertEqual(detect_repeated_failures(events), [])

    def test_success_after_failures_is_correlated(self):
        events = [
            make_event("2026-12-15T09:03:00Z"),
            make_event("2026-12-15T09:03:08Z"),
            make_event("2026-12-15T09:03:15Z"),
            make_event("2026-12-15T09:04:00Z", event_id="4624"),
        ]
        alerts = detect_repeated_failures(events)
        self.assertEqual(len(alerts), 1)
        self.assertTrue(
            alerts[0]["successful_logon_after_failures"]
        )

    def test_success_for_different_account_is_not_correlated(self):
        events = [
            make_event("2026-12-15T09:03:00Z"),
            make_event("2026-12-15T09:03:08Z"),
            make_event("2026-12-15T09:03:15Z"),
            make_event(
                "2026-12-15T09:04:00Z",
                event_id="4624",
                account="analyst01",
            ),
        ]
        alerts = detect_repeated_failures(events)
        self.assertEqual(len(alerts), 1)
        self.assertFalse(
            alerts[0]["successful_logon_after_failures"]
        )


if __name__ == "__main__":
    unittest.main()
