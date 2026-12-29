import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.detector import detect_suspicious_activity

def make_event(timestamp, username="j.smith",
               source_ip="192.0.2.10", status="failed",
               host="WS-101"):
    return {
        "timestamp": datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        ).astimezone(timezone.utc),
        "host": host,
        "username": username,
        "source_ip": source_ip,
        "event_type": "login",
        "status": status,
    }


class TestSuspiciousActivityDetection(unittest.TestCase):

    def test_repeated_failures_followed_by_success(self):
        events = [
            make_event("2026-12-29T09:00:00Z"),
            make_event("2026-12-29T09:00:12Z"),
            make_event("2026-12-29T09:00:25Z"),
            make_event("2026-12-29T09:00:40Z"),
            make_event(
                "2026-12-29T09:01:05Z", status="success"
            ),
        ]

        alerts = detect_suspicious_activity(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["failure_count"], 4)
        self.assertTrue(alerts[0]["success_after_failures"])

    def test_two_failures_do_not_trigger_alert(self):
        events = [
            make_event("2026-12-29T09:00:00Z"),
            make_event("2026-12-29T09:00:15Z"),
        ]

        alerts = detect_suspicious_activity(events)

        self.assertEqual(len(alerts), 0)

    def test_different_source_ips_are_not_combined(self):
        events = [
            make_event(
                "2026-12-29T09:00:00Z", source_ip="192.0.2.10"
            ),
            make_event(
                "2026-12-29T09:00:10Z", source_ip="192.0.2.20"
            ),
            make_event(
                "2026-12-29T09:00:20Z", source_ip="192.0.2.30"
            ),
        ]

        alerts = detect_suspicious_activity(events)

        self.assertEqual(len(alerts), 0)

    def test_different_users_are_not_combined(self):
        events = [
            make_event("2026-12-29T09:00:00Z", username="j.smith"),
            make_event("2026-12-29T09:00:10Z", username="m.lee"),
            make_event("2026-12-29T09:00:20Z", username="a.jones"),
        ]

        alerts = detect_suspicious_activity(events)

        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main()
