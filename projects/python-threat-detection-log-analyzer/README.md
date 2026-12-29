
# Python Threat Detection & Log Analyzer

## Overview

A Python-based security automation project that analyzes synthetic authentication events, identifies repeated failed login attempts, and generates structured JSON alerts for security investigation.

Built to demonstrate foundational SOC Analyst skills, including log analysis, detection logic, data validation, automated testing, and evidence-based reporting.

## Objectives

- Parse authentication events from CSV files.
- Validate required fields and timezone-aware timestamps.
- Detect repeated failed logins within a configurable time window.
- Correlate repeated failures with a subsequent successful login.
- Generate a machine-readable JSON report.
- Validate detection behavior with automated unit tests.

## Detection Logic

The initial detection rule triggers when an identity group records at least three failed login events within five minutes.

Events are grouped by:
- Host
- Username
- Source IP address

The tool then checks whether a successful login occurs within ten minutes after the final failure in the detected sequence.

A successful login following repeated failures increases investigative interest, but does not independently establish compromise.

## Project Structure

```text
python-threat-detection-log-analyzer/
├── README.md
├── sample-data/
│   └── authentication-events.csv
├── src/
│   ├── __init__.py
│   └── detector.py
├── tests/
│   ├── __init__.py
│   └── test_detector.py
└── reports/
    └── detection-report.json
```

## Requirements

- Python 3.9 or later
- No third-party Python packages required

## Run the Detector

From the root of the repository:

```bash
python3 projects/python-threat-detection-log-analyzer/src/detector.py
```

The script analyzes the included dataset and writes its JSON report to:

`projects/python-threat-detection-log-analyzer/reports/detection-report.json`

## Run Automated Tests

```bash
python3 -m unittest discover -s projects/python-threat-detection-log-analyzer/tests -v
```

The test suite checks:
- Repeated failures followed by a successful login.
- Two failures remaining below the detection threshold.
- Failures from different source IPs not being combined.
- Failures from different usernames not being combined.

## Sample Results

Verified against the included synthetic dataset:

- Authentication events analyzed: 12
- Alerts generated: 1
- Detection: `repeated_login_failures`
- Host: `WS-101`
- Username: `j.smith`
- Failed logins within the detected window: 4
- Successful login observed after the failures: Yes

The generated JSON report includes the analysis timestamp, input filename, event and alert counts, detection-rule configuration, and alert details.

## Data and Investigation Notes

All included authentication events use synthetic data. The IP addresses belong to documentation-only address ranges and do not identify real external systems.

Repeated login failures may result from mistyped credentials, misconfigured applications, automated activity, or malicious behavior. Alerts require contextual investigation and corroborating evidence before conclusions can be drawn.

## Current Limitations

- Detection is limited to the supplied CSV event format.
- The initial rule groups events by host, username, and source IP.
- The tool produces one alert per matching identity group in the current implementation.
- Detection thresholds are configured in code.
- The current test suite covers four core detection scenarios, not every possible input or attack pattern.
- This is a local analysis tool, not a live SIEM integration or real-time monitoring service.

## Skills Demonstrated

Python scripting, CSV parsing, input validation, authentication log analysis, time-window-based detection, event correlation, JSON reporting, unit testing, and investigative documentation.
