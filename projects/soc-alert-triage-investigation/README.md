
# SOC Alert Triage & Investigation

## Project Overview

This project demonstrates a structured Security Operations Center (SOC) alert triage workflow using synthetic authentication and endpoint event data. The investigation examines repeated login failures followed by a successful login and reviews subsequent endpoint activity.

The project combines manual evidence review, Python-based data validation, event correlation, chronological timeline construction, automated testing, and professional incident documentation.

The goal is to practice evidence-based investigation without treating suspicious-looking events as proof of malicious activity.

## Scenario

A simulated monitoring system generates an alert after multiple failed authentication attempts associated with account `j.smith`, followed by a successful login on workstation `WS-014`.

Subsequent synthetic endpoint records contain process activity, a script-related entry, and a network connection. The analyst must determine what the available evidence supports, identify gaps, and recommend next investigative steps.

## Objectives

- Review and validate structured authentication and endpoint event data.
- Identify patterns in authentication failures and successes.
- Correlate events by timestamp, host, and account.
- Build a chronological investigation timeline.
- Assess preliminary severity while distinguishing evidence from assumptions.
- Document investigative limitations and recommended actions.
- Develop a repeatable Python event-correlation workflow.
- Test expected outputs using Python's `unittest` framework.
- Produce professional SOC investigation documentation.

## Tools and Environment

- **Operating environment:** macOS terminal
- **Analysis language:** Python 3
- **Libraries:** Python standard library, including `csv`, `datetime`, `pathlib`, and `unittest`
- **Data formats:** CSV, text, and Markdown
- **Version control:** Git and GitHub
- **Dataset:** Synthetic training events

No paid subscriptions or production-system access are required.

## Project Structure

```text
soc-alert-triage-investigation/
├── README.md
├── evidence/
│   ├── initial-assessment.md
│   └── investigation-timeline.md
├── reports/
│   ├── correlation-test-results.md
│   └── triage-report.md
├── sample-data/
│   ├── alert-summary.txt
│   ├── authentication-events.csv
│   └── endpoint-events.csv
└── scripts/
    ├── correlate_events.py
    ├── test_correlate_events.py
    └── validate_data.py
```

## Investigation Workflow

1. Reviewed the initial alert description.
2. Examined synthetic authentication events.
3. Recorded an initial assessment and identified evidence gaps.
4. Reviewed synthetic endpoint activity.
5. Correlated relevant authentication and endpoint records into a UTC timeline.
6. Validated CSV structure and required fields using Python.
7. Calculated the time between the last preceding failed authentication and the subsequent successful login.
8. Ran automated tests to verify expected counts, timeline ordering, timing calculations, and evidence-based conclusions.
9. Documented findings, limitations, and recommended investigative actions.

## Data Validation

The validation script checks the supplied CSV files for:

- Missing input files
- Missing or blank field values
- Unexpected row column counts
- Successful CSV parsing and expected file structure

Run the validation from the repository root:

```bash
python3 projects/soc-alert-triage-investigation/scripts/validate_data.py
```

## Event Correlation

The `scripts/correlate_events.py` script uses Python's standard library to:

- Read authentication and endpoint CSV records.
- Validate required columns and timestamp information.
- Filter events relevant to the specified host and account.
- Normalize timestamps to UTC and sort the combined timeline.
- Summarize authentication failures, successful logins, script-related entries, and network connection records.
- Calculate the interval between the last preceding failure and the successful login.
- Present an assessment that distinguishes investigative leads from confirmed findings.

Run the correlation script from the repository root:

```bash
python3 projects/soc-alert-triage-investigation/scripts/correlate_events.py
```

## Automated Testing

The automated test suite checks seven behaviors:

1. The correlation script exits successfully.
2. Authentication counts match the supplied dataset.
3. Script-related and PowerShell entries are counted correctly.
4. The expected number of correlated event records is reported.
5. Successful-login timing and preceding failure counts are correct.
6. Events appear in chronological order.
7. The assessment does not claim confirmed compromise without sufficient evidence.

Run the tests from the repository root:

```bash
python3 -m unittest projects/soc-alert-triage-investigation/scripts/test_correlate_events.py
```

**Recorded test result:** Seven tests passed with no failures. See `reports/correlation-test-results.md` for the documented results and limitations.

## Preliminary Findings

- Four failed authentication events were recorded for `j.smith`.
- Three failures occurred within 29 seconds, followed by a successful authentication 33 seconds after the last preceding failure.
- The authentication data also contains a later failure, which is kept separate from the initial sequence unless further evidence establishes a relationship.
- Subsequent synthetic endpoint entries included PowerShell, a script-related entry, and a network connection.
- Authentication and endpoint records both contain a session-ending event at the same timestamp; these are retained as separate source records.
- The supplied evidence does not establish that the activity was malicious or that the account was compromised.

The report assigns a provisional High investigation priority while leaving the case open for validation. This is a training judgment, not a confirmed incident classification.

## Skills Demonstrated

- SOC alert triage and investigation
- Authentication event analysis
- Endpoint event review
- Cross-source event correlation
- UTC timestamp normalization and chronological sorting
- Python CSV parsing and input validation
- Automated testing with `unittest`
- Evidence documentation and timeline construction
- Preliminary severity and investigation-priority assessment
- Incident-response recommendations
- Technical reporting and Git-based project management

## Limitations and Ethics

All event data is synthetic and intended for educational use. The CSV records are simplified examples rather than complete Windows security or endpoint telemetry. The project does not represent an investigation of a live production environment.

The available data does not provide all the information needed to confirm malicious activity, including complete process command lines, parent-process relationships, script hashes and contents, network protocol details, or an established behavioral baseline.

The automated tests verify expected behavior against the supplied training dataset. They do not establish detection accuracy across every possible log format or real-world attack scenario.

Suspicious-looking entries are treated as leads requiring validation, not proof of compromise. No real incident is asserted.

## Conclusion

This project demonstrates a repeatable approach to reviewing a simulated security alert, validating structured data, correlating authentication and endpoint records, testing analytical logic, documenting uncertainty, and recommending further investigation.

**Case disposition:** Open — additional investigation required.

