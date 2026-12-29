import csv
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "sample-data"

FILES = [
    "authentication-events.csv",
    "endpoint-events.csv",
]


def validate_csv(filename):
    path = DATA_DIR / filename

    if not path.is_file():
        print(f"FAIL: Missing file: {path}")
        return False

    with path.open(newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames:
            print(f"FAIL: {filename} has no header.")
            return False

        rows = list(reader)
        expected_columns = len(reader.fieldnames)
        errors = []

        for row_number, row in enumerate(rows, start=2):
            if None in row or any(value is None for value in row.values()):
                errors.append(f"Row {row_number}: unexpected column count")
                continue

            if any(not value.strip() for value in row.values()):
                errors.append(f"Row {row_number}: missing or blank value")

    if errors:
        print(f"FAIL: {filename}")
        for error in errors:
            print(f"  - {error}")
        return False

    print(f"PASS: {filename} — {len(rows)} rows, {expected_columns} columns")
    return True


def main():
    results = [validate_csv(filename) for filename in FILES]

    if not all(results):
        print("\nValidation failed.")
        return 1

    print("\nAll CSV structure checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
