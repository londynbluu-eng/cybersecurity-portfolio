# SIEM Alert Queue Investigation & Case Management

## Project Overview

This project simulates a Security Operations Center (SOC) workflow for reviewing SIEM alerts, assigning investigation ownership, tracking case status, and documenting analyst findings.

The project uses synthetic alert records and fabricated endpoint and authentication events. It does not connect to a production SIEM or monitor real systems.

## Objectives

- Review and validate a structured alert queue.
- Display alerts by severity, status, host, and assigned analyst.
- Assign alerts to an analyst and track investigation status.
- Record timestamped case notes.
- Validate case-management behavior using automated unit tests.
- Document evidence, investigation decisions, and limitations.

## Tools and Technologies

- Python 3
- Python standard library (`csv`, `argparse`, `datetime`, `pathlib`, `unittest`)
- CSV datasets
- Markdown investigation notes
- Git and GitHub

No paid services or external Python packages are required.

## Project Structure

```text
siem-alert-queue-investigation/
├── README.md
├── sample-data/
│   ├── alert-queue.csv
│   ├── authentication-events.csv
│   └── endpoint-events.csv
├── scripts/
│   ├── alert_queue.py
│   └── manage_case.py
├── cases/
│   └── SIEM-002.md
├── evidence/
├── reports/
│   └── test-results.md
└── tests/
    └── test_manage_case.py
```
## Available Functions

### 1. View the alert queue

Run from the repository root:

    python3 projects/siem-alert-queue-investigation/scripts/alert_queue.py

Displays alert counts, severity, status, host, and assignment. It also validates required fields, supported severity and status values, and duplicate alert IDs.

### 2. Assign an alert

    python3 projects/siem-alert-queue-investigation/scripts/manage_case.py assign SIEM-002 --analyst "SOC Analyst 1"

Assigns the alert to an analyst. If the status is `New`, it changes to `In Progress`. Existing non-new statuses are preserved.

### 3. Update a case status

Supported statuses are `New`, `In Progress`, `Escalated`, and `Closed`.

Example:

    python3 projects/siem-alert-queue-investigation/scripts/manage_case.py status SIEM-002 --value Escalated

### 4. Add an investigation note

    python3 projects/siem-alert-queue-investigation/scripts/manage_case.py note SIEM-002 --text "Document investigation findings here."

Appends a timestamped note to the corresponding Markdown case file.

### 5. Run automated tests

    python3 -m unittest projects/siem-alert-queue-investigation/tests/test_manage_case.py -v

The test suite checks assignment, status persistence, invalid input, missing alerts, and case-note creation.

## Investigation Scenarios

| Alert | Scenario | Initial severity |
|---|---|---|
| SIEM-001 | Repeated authentication failures followed by a successful login | Medium |
| SIEM-002 | Unusual PowerShell execution and child-process activity | High |
| SIEM-003 | Repeated authentication failures without a recorded success | Medium |

These are synthetic training scenarios, not confirmed security incidents.

## Current Case Example: SIEM-002

Synthetic endpoint records show PowerShell activity on `WS-022` under `a.lee`, including a command using `ExecutionPolicy Bypass` and referencing an unknown script in the Downloads directory.

The initial case note recommends validating the script's provenance, reviewing the process tree and surrounding events, checking for approved administrative activity, and correlating available authentication and network telemetry.

These observations warrant investigation but do not independently establish malicious activity or compromise.

## Testing

The case-management test suite contains seven automated tests, all passing in the latest verified run. See [Test Results](reports/test-results.md) for the recorded results.

## Limitations and Future Improvements

This is a local, single-user simulation. It is not a production SIEM, ticketing platform, or multi-user case-management service.

Potential future improvements include:

- Exporting case summaries as JSON.
- Adding evidence references and investigation timelines.
- Recording status-change history.
- Improving validation for malformed CSV data.
- Testing alert queue validation and error handling.
- Integrating with a lab SIEM using authorized test data.

## Ethical and Data Disclaimer

All records are synthetic and intended for educational use. The project does not collect credentials, access third-party systems, or claim to detect real threats.
