import csv
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
CSV_PATH = PROJECT_DIR / "data" / "sample_events.csv"

FAILED_LOGON_EVENT_ID = "4625"
SUCCESSFUL_LOGON_EVENT_ID = "4624"
FAILURE_THRESHOLD = 3
WINDOW_MINUTES = 5

REQUIRED_FIELDS = {
    "timestamp",
    "event_id",
    "account",
    "source",
    "notes",
}


def load_events(file_path):
    """Load and validate synthetic Windows authentication events."""
    events = []

    with file_path.open("r", newline="", encoding="utf-8") as csv_file:
        reader = csv.DictReader(csv_file)

        if not reader.fieldnames:
            raise ValueError("CSV file is missing its header.")

        missing_fields = REQUIRED_FIELDS - set(reader.fieldnames)
        if missing_fields:
            raise ValueError(
                f"CSV is missing required fields: {', '.join(sorted(missing_fields))}"
            )

        for row_number, row in enumerate(reader, start=2):
            if not any(row.values()):
                continue

            try:
                timestamp = datetime.fromisoformat(
                    row["timestamp"].strip().replace("Z", "+00:00")
                )
            except (ValueError, AttributeError):
                raise ValueError(
                    f"Invalid timestamp on CSV row {row_number}."
                ) from None

            if timestamp.tzinfo is None:
                raise ValueError(
                    f"Timestamp on CSV row {row_number} must include a timezone."
                )

            event = {
                key: (value or "").strip()
                for key, value in row.items()
                if key is not None
            }
            event["_timestamp"] = timestamp.astimezone(timezone.utc)
            events.append(event)

    events.sort(key=lambda event: event["_timestamp"])
    return events


def detect_repeated_failures(events):
    """Find accounts with repeated failures within a five-minute window."""
    failures_by_identity = defaultdict(list)

    for event in events:
        if event["event_id"] == FAILED_LOGON_EVENT_ID:
            identity = (event["account"], event["source"])
            failures_by_identity[identity].append(event)

    alerts = []
    window = timedelta(minutes=WINDOW_MINUTES)

    for (account, workstation), failures in failures_by_identity.items():
        for start_index, first_failure in enumerate(failures):
            window_end = first_failure["_timestamp"] + window

            matching_failures = [
                event
                for event in failures[start_index:]
                if event["_timestamp"] <= window_end
            ]

            if len(matching_failures) >= FAILURE_THRESHOLD:
                last_failure = matching_failures[-1]

                later_successes = [
                    event
                    for event in events
                    if event["event_id"] == SUCCESSFUL_LOGON_EVENT_ID
                    and event["account"] == account
                    and event["source"] == workstation
                    and last_failure["_timestamp"] < event["_timestamp"]
                    and event["_timestamp"] <= last_failure["_timestamp"] + window
                ]

                alerts.append(
                    {
                        "alert_type": "repeated_failed_logons",
                        "account": account,
                        "workstation": workstation,
                        "failure_count": len(matching_failures),
                        "first_failure": first_failure["_timestamp"].isoformat(),
                        "last_failure": last_failure["_timestamp"].isoformat(),
                        "successful_logon_after_failures": bool(later_successes),
                        "rule_window_minutes": WINDOW_MINUTES,
                    }
                )
                break

    return alerts


def main():
    if not CSV_PATH.exists():
        raise FileNotFoundError(f"Sample dataset not found: {CSV_PATH}")

    events = load_events(CSV_PATH)
    alerts = detect_repeated_failures(events)

    print("Windows Authentication Threat Hunt")
    print("-" * 36)
    print(f"Events analyzed: {len(events)}")
    print(f"Failed logon events: {sum(e['event_id'] == FAILED_LOGON_EVENT_ID for e in events)}")
    print(f"Alerts generated: {len(alerts)}")

    for number, alert in enumerate(alerts, start=1):
        print(f"\nAlert {number}: {alert['alert_type']}")
        print(f"  Account: {alert['account']}")
        print(f"  Workstation: {alert['workstation']}")
        print(f"  Failures in window: {alert['failure_count']}")
        print(
            "  Successful logon after failures: "
            f"{'Yes' if alert['successful_logon_after_failures'] else 'No'}"
        )
        print(f"  First failure (UTC): {alert['first_failure']}")
        print(f"  Last failure (UTC): {alert['last_failure']}")

    print(
        "\nAssessment: Alerts identify patterns for review; "
        "they do not independently establish malicious activity."
    )


if __name__ == "__main__":
    main()
