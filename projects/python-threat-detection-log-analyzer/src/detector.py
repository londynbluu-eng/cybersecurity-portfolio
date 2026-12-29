import csv
import json
import sys

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INPUT = PROJECT_ROOT / "sample-data" / "authentication-events.csv"

REQUIRED_FIELDS = {
    "timestamp",
    "host",
    "username",
    "source_ip",
    "event_type",
    "status",
}


def load_events(csv_path):
    """Load and validate authentication events from a CSV file."""
    events = []

    with Path(csv_path).open(
        newline="", encoding="utf-8-sig"
    ) as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames:
            raise ValueError("CSV file is missing a header.")

        missing_fields = REQUIRED_FIELDS - set(reader.fieldnames)
        if missing_fields:
            raise ValueError(
                "CSV is missing required columns: "
                + ", ".join(sorted(missing_fields))
            )

        for row_number, row in enumerate(reader, start=2):
            if not any(value and value.strip() for value in row.values()):
                continue

            if any(
                not row.get(field) or not row[field].strip()
                for field in REQUIRED_FIELDS
            ):
                raise ValueError(
                    f"Row {row_number}: missing required field value."
                )

            try:
                timestamp = datetime.fromisoformat(
                    row["timestamp"].replace("Z", "+00:00")
                )
            except ValueError as error:
                raise ValueError(
                    f"Row {row_number}: invalid timestamp."
                ) from error

            if timestamp.tzinfo is None:
                raise ValueError(
                    f"Row {row_number}: timestamp must include a timezone."
                )

            events.append({
                "timestamp": timestamp.astimezone(timezone.utc),
                "host": row["host"].strip(),
                "username": row["username"].strip(),
                "source_ip": row["source_ip"].strip(),
                "event_type": row["event_type"].strip().lower(),
                "status": row["status"].strip().lower(),
            })

    return sorted(events, key=lambda event: event["timestamp"])


def detect_suspicious_activity(
    events,
    failure_threshold=3,
    window_minutes=5,
    success_followup_minutes=10,
):
    """Detect repeated failed logins and check for a later success."""
    if failure_threshold < 1:
        raise ValueError("failure_threshold must be at least 1.")

    if window_minutes <= 0 or success_followup_minutes < 0:
        raise ValueError("Time windows must be positive or zero as appropriate.")

    grouped_events = defaultdict(list)

    for event in events:
        key = (
            event["host"],
            event["username"],
            event["source_ip"],
        )
        grouped_events[key].append(event)

    alerts = []
    window = timedelta(minutes=window_minutes)
    followup = timedelta(minutes=success_followup_minutes)

    for (host, username, source_ip), group in grouped_events.items():
        failures = [
            event for event in group
            if event["event_type"] == "login"
            and event["status"] == "failed"
        ]
        successes = [
            event for event in group
            if event["event_type"] == "login"
            and event["status"] == "success"
        ]

        for start_index, first_failure in enumerate(failures):
            window_end = first_failure["timestamp"] + window
            window_failures = [
                event for event in failures[start_index:]
                if event["timestamp"] <= window_end
            ]

            if len(window_failures) < failure_threshold:
                continue

            last_failure = window_failures[-1]
            later_successes = [
                event for event in successes
                if last_failure["timestamp"] < event["timestamp"]
                <= last_failure["timestamp"] + followup
            ]

            alerts.append({
                "alert_type": "repeated_login_failures",
                "host": host,
                "username": username,
                "source_ip": source_ip,
                "failure_count": len(window_failures),
                "first_failure": first_failure["timestamp"],
                "last_failure": last_failure["timestamp"],
                "success_after_failures": bool(later_successes),
                "success_timestamp": (
                    later_successes[0]["timestamp"]
                    if later_successes else None
                ),
            })

            # One alert per identity group for this initial version.
            break

    return alerts


def write_json_report(events, alerts, output_path):
    """Write analysis metadata and detection alerts to a JSON report."""
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "input_file": str(DEFAULT_INPUT.name),
        "events_analyzed": len(events),
        "alerts_generated": len(alerts),
        "detection_rule": {
            "name": "repeated_login_failures",
            "failure_threshold": 3,
            "window_minutes": 5,
            "success_followup_minutes": 10,
        },
        "alerts": [
            {
                **alert,
                "first_failure": alert["first_failure"].isoformat(),
                "last_failure": alert["last_failure"].isoformat(),
                "success_timestamp": (
                    alert["success_timestamp"].isoformat()
                    if alert["success_timestamp"] else None
                ),
            }
            for alert in alerts
        ],
    }

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)

    return output_path




def main():
    output_path = PROJECT_ROOT / "reports" / "detection-report.json"

    try:
        events = load_events(DEFAULT_INPUT)
        alerts = detect_suspicious_activity(events)
        report_path = write_json_report(events, alerts, output_path)
    except (OSError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    print(f"Events analyzed: {len(events)}")
    print(f"Alerts generated: {len(alerts)}")
    print(f"JSON report saved: {report_path.relative_to(PROJECT_ROOT)}")

    for number, alert in enumerate(alerts, start=1):
        print(f"\nAlert {number}: {alert['alert_type']}")
        print(f"  Host: {alert['host']}")
        print(f"  Username: {alert['username']}")
        print(f"  Source IP: {alert['source_ip']}")
        print(f"  Failures in window: {alert['failure_count']}")
        print(
            "  Successful login followed failures: "
            f"{'Yes' if alert['success_after_failures'] else 'No'}"
        )

        if alert["success_timestamp"]:
            print(
                "  Success timestamp: "
                f"{alert['success_timestamp'].isoformat()}"
            )

    if not alerts:
        print("No alerts matched the configured detection rule.")

    return 0


    try:
        events = load_events(DEFAULT_INPUT)
        alerts = detect_suspicious_activity(events)
    except (OSError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    print(f"Events analyzed: {len(events)}")
    print(f"Alerts generated: {len(alerts)}")

    for number, alert in enumerate(alerts, start=1):
        print(f"\nAlert {number}: {alert['alert_type']}")
        print(f"  Host: {alert['host']}")
        print(f"  Username: {alert['username']}")
        print(f"  Source IP: {alert['source_ip']}")
        print(f"  Failures in window: {alert['failure_count']}")
        print(
            "  Successful login followed failures: "
            f"{'Yes' if alert['success_after_failures'] else 'No'}"
        )

        if alert["success_timestamp"]:
            print(
                "  Success timestamp: "
                f"{alert['success_timestamp'].isoformat()}"
            )

    if not alerts:
        print("No alerts matched the configured detection rule.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
