#!/usr/bin/env python3
"""Manage cases in the synthetic SIEM alert queue."""

import argparse
import csv
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]
QUEUE_FILE = PROJECT_DIR / "sample-data" / "alert-queue.csv"
CASES_DIR = PROJECT_DIR / "cases"

VALID_STATUSES = {"New", "In Progress", "Escalated", "Closed"}


def load_alerts():
    with QUEUE_FILE.open("r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        required = {
            "alert_id",
            "status",
            "assigned_to",
        }

        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise ValueError("Alert queue is missing required columns.")

        alerts = list(reader)

    ids = [row["alert_id"] for row in alerts]

    if len(ids) != len(set(ids)):
        raise ValueError("Alert queue contains duplicate IDs.")

    return alerts


def save_alerts(alerts):
    with QUEUE_FILE.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=alerts[0].keys())
        writer.writeheader()
        writer.writerows(alerts)


def find_alert(alerts, alert_id):
    for alert in alerts:
        if alert["alert_id"] == alert_id:
            return alert

    raise ValueError(f"Alert not found: {alert_id}")


def assign_case(alert_id, analyst):
    if not analyst.strip():
        raise ValueError("Analyst name cannot be empty.")

    alerts = load_alerts()
    alert = find_alert(alerts, alert_id)
    alert["assigned_to"] = analyst.strip()

    if alert["status"] == "New":
        alert["status"] = "In Progress"

    save_alerts(alerts)
    print(f"{alert_id} assigned to {analyst.strip()}.")
    print(f"Status: {alert['status']}")


def update_status(alert_id, status):
    if status not in VALID_STATUSES:
        raise ValueError(
            f"Invalid status. Choose: {', '.join(sorted(VALID_STATUSES))}"
        )

    alerts = load_alerts()
    alert = find_alert(alerts, alert_id)
    alert["status"] = status
    save_alerts(alerts)

    print(f"{alert_id} status updated to {status}.")


def add_note(alert_id, note):
    if not note.strip():
        raise ValueError("Case note cannot be empty.")

    alerts = load_alerts()
    find_alert(alerts, alert_id)

    CASES_DIR.mkdir(parents=True, exist_ok=True)
    case_file = CASES_DIR / f"{alert_id}.md"
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    with case_file.open("a", encoding="utf-8") as file:
        file.write(f"\n## Analyst Note — {timestamp}\n\n")
        file.write(note.strip() + "\n")

        print(f"Note added to {case_file}.")

def main():
    parser = argparse.ArgumentParser(
        description="Manage synthetic SIEM investigation cases."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    assign_parser = subparsers.add_parser("assign", help="Assign an alert.")
    assign_parser.add_argument("alert_id")
    assign_parser.add_argument("--analyst", required=True)

    status_parser = subparsers.add_parser(
        "status", help="Update an alert's status."
    )
    status_parser.add_argument("alert_id")
    status_parser.add_argument(
        "--value",
        required=True,
        choices=sorted(VALID_STATUSES),
    )

    note_parser = subparsers.add_parser(
        "note", help="Append a note to an investigation case."
    )
    note_parser.add_argument("alert_id")
    note_parser.add_argument("--text", required=True)

    args = parser.parse_args()

    try:
        if args.command == "assign":
            assign_case(args.alert_id, args.analyst)
        elif args.command == "status":
            update_status(args.alert_id, args.value)
        elif args.command == "note":
            add_note(args.alert_id, args.text)
    except (OSError, csv.Error, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
