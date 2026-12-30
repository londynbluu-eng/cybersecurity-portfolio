#!/usr/bin/env python3
"""Display and validate a synthetic SIEM alert queue."""

import csv
import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]
QUEUE_FILE = PROJECT_DIR / "sample-data" / "alert-queue.csv"

REQUIRED_FIELDS = {
    "alert_id",
    "created_at_utc",
    "alert_name",
    "initial_severity",
    "host",
    "username",
    "source_ip",
    "status",
    "assigned_to",
}

VALID_SEVERITIES = {"Low", "Medium", "High", "Critical"}
VALID_STATUSES = {"New", "In Progress", "Escalated", "Closed"}


def load_alerts():
    """Load alerts and reject malformed or incomplete queue data."""
    with QUEUE_FILE.open("r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames:
            raise ValueError("Alert queue is missing its CSV header.")

        missing_fields = REQUIRED_FIELDS - set(reader.fieldnames)
        if missing_fields:
            raise ValueError(
                "Missing required columns: " + ", ".join(sorted(missing_fields))
            )

        alerts = [
            row
            for row in reader
            if any((value or "").strip() for value in row.values())
        ]

    seen_ids = set()

    for line_number, alert in enumerate(alerts, start=2):
        alert_id = (alert.get("alert_id") or "").strip()

        if not alert_id:
            raise ValueError(f"Missing alert ID near CSV line {line_number}.")

        if alert_id in seen_ids:
            raise ValueError(f"Duplicate alert ID: {alert_id}")

        seen_ids.add(alert_id)

        if alert["initial_severity"] not in VALID_SEVERITIES:
            raise ValueError(
                f"{alert_id}: invalid severity "
                f"{alert['initial_severity']!r}."
            )

        if alert["status"] not in VALID_STATUSES:
            raise ValueError(
                f"{alert_id}: invalid status {alert['status']!r}."
            )

        for field in REQUIRED_FIELDS:
            if not (alert.get(field) or "").strip():
                raise ValueError(f"{alert_id}: field {field!r} is empty.")

    return alerts


def display_queue(alerts):
    """Print a readable summary of the current alert queue."""
    print("SIMULATED SIEM — ALERT QUEUE")
    print("=" * 76)
    print(f"Total alerts: {len(alerts)}")

    for severity in ("Critical", "High", "Medium", "Low"):
        count = sum(
            alert["initial_severity"] == severity for alert in alerts
        )
        print(f"{severity}: {count}")

    print("-" * 76)

    for alert in alerts:
        print(
            f"{alert['alert_id']} | {alert['initial_severity']} | "
            f"{alert['status']} | {alert['alert_name']}"
        )
        print(
            f"  Host: {alert['host']} | User: {alert['username']} | "
            f"Source IP: {alert['source_ip']}"
        )
        print(
            f"  Created (UTC): {alert['created_at_utc']} | "
            f"Assigned: {alert['assigned_to']}"
        )

    print("=" * 76)
    print("Queue validation: PASSED")


def main():
    try:
        alerts = load_alerts()
        display_queue(alerts)
    except (OSError, csv.Error, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
