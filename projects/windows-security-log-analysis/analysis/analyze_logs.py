
import csv
from collections import Counter
from pathlib import Path

# Locate the sample dataset relative to this script.
project_dir = Path(__file__).resolve().parent.parent
csv_path = project_dir / "data" / "sample_events.csv"

FAILED_LOGON_EVENT_ID = "4625"

def analyze_failed_logons(file_path):
    failed_events = []

    with file_path.open("r", newline="", encoding="utf-8") as csv_file:
        reader = csv.DictReader(csv_file)

        for row in reader:
            if row.get("event_id") == FAILED_LOGON_EVENT_ID:
                failed_events.append(row)

    counts_by_account = Counter(
        event.get("account", "unknown")
        for event in failed_events
    )

    print("Windows Security Log Analysis")
    print("-" * 32)
    print(f"Failed logon events found: {len(failed_events)}")

    print("\nFailed logons by account:")
    for account, count in counts_by_account.items():
        print(f"  {account}: {count}")

    print("\nReview note:")
    print(
        "Repeated failures may warrant investigation, "
        "but do not establish malicious activity on their own."
    )


if __name__ == "__main__":
    if not csv_path.exists():
        raise FileNotFoundError(f"Sample dataset not found: {csv_path}")

    analyze_failed_logons(csv_path)
