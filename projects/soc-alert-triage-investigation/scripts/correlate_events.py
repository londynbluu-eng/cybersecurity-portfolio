
import csv
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "sample-data"

AUTH_FILE = DATA_DIR / "authentication-events.csv"
ENDPOINT_FILE = DATA_DIR / "endpoint-events.csv"

TARGET_HOST = "WS-014"
TARGET_USER = "j.smith"

SUSPICIOUS_INDICATORS = {
    "powershell.exe",
    "unknown_script.ps1",
}


def load_events(path, source):
    """Load CSV records and attach their evidence source."""
    if not path.is_file():
        raise FileNotFoundError(f"Missing input file: {path}")

    with path.open(newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames:
            raise ValueError(f"Missing CSV header: {path.name}")

        required = (
            {"timestamp", "host", "username", "event_type"}
            if source == "endpoint"
            else {
                "timestamp", "host", "username",
                "event_id", "event_type", "status",
            }
        )

        missing = required - set(reader.fieldnames)
        if missing:
            raise ValueError(
                f"{path.name} missing columns: {', '.join(sorted(missing))}"
            )

        events = []

        for line_number, row in enumerate(reader, start=2):
            if None in row or any(
                value is None or not value.strip()
                for value in row.values()
            ):
                raise ValueError(
                    f"{path.name}, row {line_number}: "
                    "unexpected column count or blank value"
                )

            if row["host"] != TARGET_HOST:
                continue
            if row["username"] != TARGET_USER:
                continue

            try:
                timestamp = datetime.fromisoformat(
                    row["timestamp"].replace("Z", "+00:00")
                )
            except ValueError as exc:
                raise ValueError(
                    f"{path.name}, row {line_number}: invalid timestamp"
                ) from exc

            if timestamp.tzinfo is None:
                raise ValueError(
                    f"{path.name}, row {line_number}: "
                    "timestamp must include a timezone"
                )

            row["_timestamp"] = timestamp.astimezone(timezone.utc)
            row["_source"] = source
            events.append(row)

    return events


def describe_event(event):
    """Return a readable event description and analyst note."""
    event_type = event["event_type"]
    source = event["_source"]

    if source == "authentication":
        if event_type == "login_failure":
            return "Failed authentication", "Failure cause unknown"
        if event_type == "login_success":
            return "Successful authentication", (
                "Validate whether access was expected"
            )
        if event_type == "logoff":
            return "Authentication logoff", "Session end recorded"

    details = event.get("details", "")
    if event_type == "process_start":
        if details.lower() in SUSPICIOUS_INDICATORS:
            return f"Process entry: {details}", (
                "Investigate command line, parent process, and authorization"
            )
        return f"Process entry: {details}", (
            "Process name alone does not establish intent"
        )

    if event_type == "network_connection":
        return f"Network connection: {details}", (
            "Validate destination, port, protocol, and context"
        )

    return f"{event_type}: {details}", (
        "Review supporting evidence and expected behavior"
    )


def main():
    try:
        events = load_events(AUTH_FILE, "authentication")
        events.extend(load_events(ENDPOINT_FILE, "endpoint"))
    except (OSError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    events.sort(key=lambda event: event["_timestamp"])

    if not events:
        print(f"No events found for {TARGET_USER} on {TARGET_HOST}.")
        return 0

    print("SOC ALERT EVENT CORRELATION")
    print("=" * 72)
    print(f"Host: {TARGET_HOST}")
    print(f"Account: {TARGET_USER}")
    print("Dataset: Synthetic training data")
    print("Timeline timezone: UTC")
    print(f"Correlated events: {len(events)}")
    print()

    failures = [
        event for event in events
        if event["_source"] == "authentication"
        and event["event_type"] == "login_failure"
    ]
    successes = [
        event for event in events
        if event["_source"] == "authentication"
        and event["event_type"] == "login_success"
    ]
    script_events = [
        event for event in events
        if event["_source"] == "endpoint"
        and event.get("details", "").lower()
        in SUSPICIOUS_INDICATORS
    ]
    network_events = [
        event for event in events
        if event["_source"] == "endpoint"
        and event["event_type"] == "network_connection"
    ]

    print(f"Failed authentications: {len(failures)}")
    print(f"Successful authentications: {len(successes)}")
    print(f"Script/PowerShell indicator entries: {len(script_events)}")
    print(f"Network connection entries: {len(network_events)}")
    print()

    print("CHRONOLOGICAL TIMELINE")
    print("-" * 72)

    for event in events:
        timestamp = event["_timestamp"].strftime("%Y-%m-%d %H:%M:%S UTC")
        description, note = describe_event(event)
        print(f"{timestamp} | {event['_source']}")
        print(f"  Event: {description}")
        print(f"  Note:  {note}")

    if failures and successes:
        first_success = successes[0]["_timestamp"]
        prior_failures = [
            event for event in failures
            if event["_timestamp"] < first_success
        ]

        if prior_failures:
            last_failure = max(
                prior_failures,
                key=lambda event: event["_timestamp"],
            )
            seconds = int(
                (first_success - last_failure["_timestamp"]).total_seconds()
            )
            print()
            print("AUTHENTICATION CORRELATION")
            print("-" * 72)
            print(
                f"Successful login occurred {seconds} seconds after "
                "the last preceding failure."
            )
            print(
                f"Failures before that success: {len(prior_failures)}"
            )

    print()
    print("ANALYST ASSESSMENT")
    print("-" * 72)
    print(
        "The correlated sequence warrants further investigation. "
        "The available records do not establish unauthorized access "
        "or confirmed compromise."
    )
    print(
        "Validate logon context, process command lines, script contents, "
        "and network metadata before determining disposition."
    )
    print("All events are synthetic; no real incident is asserted.")

    return 0


if __name__ == "__main__":
    sys.exit(main())

