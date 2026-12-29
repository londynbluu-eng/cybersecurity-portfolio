
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
import re

PROJECT_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = PROJECT_DIR / "data" / "auth.log"

FAILED_PATTERN = re.compile(
    r"(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) sshd\[\d+\]: Failed password for "
    r"(?:(?:invalid user)\s+)?(?P<account>\S+) "
    r"from (?P<source_ip>\d{1,3}(?:\.\d{1,3}){3})"
)

WINDOW_MINUTES = 5
MIN_FAILURES = 3


def parse_timestamp(value):
    """Parse the sample timestamp using an explicit training year."""
    try:
        return datetime.strptime(f"2026 {value}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def analyze_log(log_file):
    lines = log_file.read_text(encoding="utf-8").splitlines()
    events = []
    unmatched_failed_lines = 0

    for line in lines:
        if "Failed password" not in line:
            continue

        match = FAILED_PATTERN.search(line)

        if not match:
            unmatched_failed_lines += 1
            continue

        record = match.groupdict()
        record["parsed_timestamp"] = parse_timestamp(record["timestamp"])
        events.append(record)

    counts_by_ip = Counter(event["source_ip"] for event in events)
    counts_by_account = Counter(event["account"] for event in events)
    timestamps_by_ip = defaultdict(list)

    for event in events:
        if event["parsed_timestamp"] is not None:
            timestamps_by_ip[event["source_ip"]].append(
                event["parsed_timestamp"]
            )

    print("Linux Authentication Log Analysis")
    print("=" * 36)
    print(f"Total log lines: {len(lines)}")
    print(f"Failed password events parsed: {len(events)}")

    print("\nFailed attempts by source IP:")
    for source_ip, count in sorted(counts_by_ip.items()):
        print(f"  {source_ip}: {count}")

    print("\nFailed attempts by account:")
    for account, count in sorted(counts_by_account.items()):
        print(f"  {account}: {count}")

    print(
        f"\nDetection rule: at least {MIN_FAILURES} failed attempts "
        f"from one source within {WINDOW_MINUTES} minutes"
    )

    alerts_found = 0
    window = timedelta(minutes=WINDOW_MINUTES)

    for source_ip, timestamps in sorted(timestamps_by_ip.items()):
        timestamps.sort()

        for start_index, start_time in enumerate(timestamps):
            end_index = start_index

            while (
                end_index + 1 < len(timestamps)
                and timestamps[end_index + 1] - start_time <= window
            ):
                end_index += 1

            count_in_window = end_index - start_index + 1

            if count_in_window >= MIN_FAILURES:
                print(
                    f"  ALERT: {source_ip} had {count_in_window} "
                    f"failed attempts within the configured window."
                )
                print(f"    Start: {start_time}")
                print(f"    End:   {timestamps[end_index]}")
                alerts_found += 1
                break

    if alerts_found == 0:
        print("  No source met the detection threshold.")

    if unmatched_failed_lines:
        print(
            f"\nWarning: {unmatched_failed_lines} failed-password "
            "line(s) could not be parsed."
        )

    print("\nInterpretation:")
    print(
        "Repeated failures may warrant investigation, but this rule "
        "does not prove malicious activity or account compromise."
    )


if __name__ == "__main__":
    if not LOG_FILE.exists():
        raise FileNotFoundError(f"Training log not found: {LOG_FILE}")

    analyze_log(LOG_FILE)

