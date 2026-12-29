# SOC Alert Triage & Investigation

## Project Overview

This project demonstrates a structured SOC alert triage workflow using synthetic authentication and endpoint event data. The investigation examines repeated login failures followed by a successful login and reviews subsequent endpoint activity.

The goal is to practice evidence validation, timeline construction, preliminary severity assessment, and clear incident documentation without claiming that suspicious-looking events prove malicious activity.

## Scenario

A simulated monitoring system generates an alert after multiple failed authentication attempts associated with account `j.smith`, followed by a successful login on workstation `WS-014`.

Subsequent synthetic endpoint records contain process activity, a script-related entry, and a network connection. The analyst must determine what the available evidence supports, identify gaps, and recommend next investigative steps.

## Objectives

- Review and validate structured authentication and endpoint event data.
- Identify patterns in authentication failures and successes.
- Correlate events by timestamp, host, and account.
- Build an investigation timeline.
- Assess preliminary severity while distinguishing evidence from assumptions.
- Document investigative limitations and recommended actions.
- Produce a professional SOC triage report.

## Tools and Environment

- **Operating environment:** macOS terminal
- **Analysis language:** Python 3
- **Data format:** CSV and Markdown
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
│   └── triage-report.md
└── sample-data/
    ├── alert-summary.txt
    ├── authentication-events.csv
    └── endpoint-events.csv
```

soc-alert-triage-investigation/
├── README.md
├── evidence/
│   ├── initial-assessment.md
│   └── investigation-timeline.md
├── reports/
│   └── triage-report.md
├── sample-data/
│   ├── alert-summary.txt
│   ├── authentication-events.csv
│   └── endpoint-events.csv
└── scripts/
    └── validate_data.py


## Investigation Workflow

1. Reviewed the initial alert description.
2. Examined synthetic authentication events.
3. Recorded an initial assessment and identified evidence gaps.
4. Reviewed synthetic endpoint activity.
5. Correlated events into a UTC timeline.
6. Used Python's CSV module to check row structure, missing values, and unexpected column counts.
7. Prepared a preliminary triage report with investigative recommendations.

### Data Validation

A Python validation script checks the supplied CSV files for:
- Missing input files
- Missing or blank field values
- Unexpected row column counts
- Successful CSV parsing and expected file structure

Run the validation from the repository root:

```bash
python3 projects/soc-alert-triage-investigation/scripts/validate_data.py

## Preliminary Findings

- Four failed authentication events were recorded for `j.smith`.
- A successful authentication followed the initial failures.
- Subsequent synthetic endpoint entries included PowerShell, a script-related entry, and a network connection.
- The supplied evidence does not establish that the activity was malicious or that the account was compromised.

The report assigns a provisional High investigation priority while leaving the case open for validation. This is a training judgment, not a confirmed incident classification.

## Skills Demonstrated

- Security alert triage
- Authentication event analysis
- Endpoint event review
- Timeline construction
- Basic Python data validation
- Evidence documentation
- Preliminary severity assessment
- Incident-response recommendations

## Limitations and Ethics

All event data is synthetic and intended for educational use. The CSV records are simplified examples rather than complete Windows security or endpoint telemetry. The project does not represent an investigation of a live production environment.

Suspicious indicators are treated as leads requiring validation, not proof of compromise.

## Conclusion

This project demonstrates a repeatable approach to reviewing a simulated security alert, validating structured data, correlating event records, documenting uncertainty, and recommending further investigation.

**Case disposition:** Open — additional investigation required.
