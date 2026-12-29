

# Linux Authentication Log Investigation

## Project Overview

This project demonstrates a basic SOC-style investigation of Linux SSH authentication logs using command-line tools and Python. The analysis focuses on repeated failed password attempts, targeted account names, source IP frequency, and evidence-based reporting.

**Project type:** Defensive cybersecurity lab

**Case ID:** LINUX-AUTH-001

**Environment:** Synthetic training data

**Status:** Initial investigation and basic functional testing documented

## Objectives

- Filter Linux SSH authentication events.
- Identify and count failed password attempts.
- Group failed attempts by source IP address.
- Extract and count targeted account names.
- Review whether the sample contains successful authentication from a priority source.
- Automate basic log analysis and time-window detection.
- Document findings, limitations, and recommended follow-up.

## Tools and Technologies

- **Terminal:** Execute investigation commands.
- **grep:** Filter authentication events.
- **sed:** Extract account names from log messages.
- **sort and uniq:** Group and count repeated values.
- **Python 3:** Automate log parsing, event counting, and basic detection.
- **Regular expressions:** Extract structured information from log entries.
- **Markdown:** Document findings and investigation reasoning.
- **Git and GitHub:** Version control and portfolio presentation.

## Scenario

A fictional Linux server has recorded a mixture of successful and failed SSH authentication events. The analyst reviews the supplied log to identify patterns that may warrant further investigation.

All events and account labels are synthetic. The IP addresses use documentation-only ranges and are not real threat indicators.

## Key Findings

The supplied dataset contains 10 SSH authentication events, including:

- **6 failed password events.**
- **4 failures** from `198.51.100.77`.
- **2 failures** from `203.0.113.44`.
- Account labels in failed-password events: `admin` (3), `test` (2), and `deploy` (1).
- No successful authentication event from `198.51.100.77` appears in the supplied sample.

The four failed attempts from `198.51.100.77` occurred between 09:15:10 and 09:16:03 in the sample data, meeting the configured detection threshold of at least three failures within five minutes.

These patterns may be consistent with password guessing or account enumeration, but the available evidence does not establish malicious intent or a successful compromise.

## Repository Structure

```text
linux-authentication-investigation/
├── README.md
├── data/
│   └── auth.log
├── evidence/
│   └── investigation-notes.md
├── analysis/
│   └── analyze_auth_log.py
└── reports/
    └── test-results.md
```

## Manual Investigation Commands

Run the following commands from the project directory.

Count failed password events:

```bash
grep -c 'Failed password' data/auth.log
```

Count failures by source IP:

```bash
grep 'Failed password' data/auth.log \
  | grep -oE 'from [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' \
  | sort \
  | uniq -c
```

Count targeted account names:

```bash
grep 'Failed password' data/auth.log \
  | sed -E 's/.*Failed password for (invalid user )?([^ ]+) from.*/\2/' \
  | sort \
  | uniq -c
```

These commands provide a basic way to examine authentication patterns before documenting findings.

## Automated Log Analysis

The Python script automates basic analysis of failed SSH password authentication events.

**Script:** `analysis/analyze_auth_log.py`

The script:

- Parses failed SSH password authentication messages.
- Counts failed attempts by source IP and account name.
- Checks whether a source meets a configurable time-window threshold.
- Reports failed-password lines that cannot be parsed.
- Prints a cautious interpretation of the results.

Run the script from the repository root:

```bash
python3 projects/linux-authentication-investigation/analysis/analyze_auth_log.py
```

The current detection rule flags at least three failed password attempts from one source within five minutes.

This is a configurable training threshold, not a universal security standard. An alert identifies activity for review; it does not independently prove an attack or compromise.

## Test Results

The script passed a basic functional test against the supplied synthetic dataset.

The test verified:

- 10 total log lines.
- 6 failed-password events parsed.
- 4 failures from `198.51.100.77`.
- 2 failures from `203.0.113.44`.
- Account counts of `admin` (3), `deploy` (1), and `test` (2).
- A detection alert for four failed attempts within the configured five-minute window.

The reported detection window began at `2026-12-15 09:15:10` and ended at `2026-12-15 09:16:03`.

Detailed results and limitations are documented in [`reports/test-results.md`](reports/test-results.md).

This test verifies observed behavior on the supplied sample only. It does not establish accuracy across different log formats or edge cases.

## Investigation Notes

See [`evidence/investigation-notes.md`](evidence/investigation-notes.md) for investigation steps, findings, commands, preliminary assessment, and limitations.

## Skills Demonstrated

- Linux command-line investigation.
- SSH authentication log analysis.
- Event filtering and counting.
- Python scripting and regular expressions.
- Basic source-IP and account-based triage.
- Time-window detection logic.
- Functional testing against expected results.
- Evidence documentation.
- Cautious, evidence-based security assessment.

## Limitations and Next Steps

This is a small synthetic dataset, not a live incident or production SOC investigation.

Current limitations include:

- The dataset contains only 10 sample events.
- The sample timestamps omit a year; the script assumes 2026 for this training exercise.
- Only a basic functional test has been documented.
- Additional tests are needed for malformed entries, missing timestamps, unexpected log formats, and detection-window boundary cases.
- The detection rule does not establish whether activity is malicious.

Potential improvements include expanding the synthetic dataset, adding automated tests for edge cases, and evaluating additional authentication patterns.

## Responsible Use

This project is intended for defensive cybersecurity learning with synthetic data. It does not involve unauthorized access, exploitation, or testing against real systems.


