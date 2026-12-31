# Splunk Authentication Investigation

## Project Overview

This project demonstrates a basic Security Operations Center (SOC) investigation using Splunk Cloud. The goal was to identify a suspicious authentication pattern involving repeated login failures followed by a successful login.

The investigation uses a **synthetic authentication dataset** created for training. No production systems, real user accounts, or real security incidents were investigated.

## Objectives

- Ingest CSV authentication events into Splunk Cloud.
- Validate event ingestion and field mappings.
- Write and execute a Splunk Search Processing Language (SPL) detection query.
- Identify accounts with repeated failed logins and at least one successful login.
- Review event timelines and document findings, limitations, and recommended next steps.

## Tools and Technologies

- Splunk Cloud — Search & Reporting
- Splunk Search Processing Language (SPL)
- CSV authentication event data
- Python and macOS Terminal for project-file preparation
- Markdown for incident documentation

## Repository Structure

```text
splunk-authentication-investigation/
├── README.md
├── sample-data/
│   └── authentication_events.csv
├── evidence/
│   └── detection-query.spl
└── reports/
    └── incident-report.md
```

## Investigation Scenario

The synthetic dataset contains nine authentication events across three fictional usernames and workstations. The investigation focused on detecting accounts with at least three failed logins and at least one successful login.

## Detection Query

The following SPL query groups authentication events by username, counts failed and successful results, and returns accounts that meet the detection threshold.

```spl
source="authentication_events.csv" index="main"
| stats
    count(eval(result="failed")) AS failed_logins
    count(eval(result="success")) AS successful_logins
    values(source_ip) AS source_ips
    values(extracted_host) AS workstations
    by username
| where failed_logins >= 3 AND successful_logins >= 1
| table username workstations source_ips failed_logins successful_logins
```

The query was tested in Splunk Cloud against the uploaded synthetic dataset.

## Results

The query returned one matching account:

| Field | Result |
|---|---|
| Username | `j.smith` |
| Workstation | `WS-014` |
| Source IP | `198.51.100.24` |
| Failed logins | 4 |
| Successful logins | 1 |

![Event ingestion](evidence/01-authentication-event-ingestion.png)

![Detection results](evidence/02-repeated-failures-followed-by-success.png)

![Outcomes by user](evidence/03-authentication-outcomes-by-user.png)

![Failed logins by source IP](evidence/04-failed-logins-by-source-ip.png)

![j.smith timeline](evidence/05-j-smith-authentication-timeline.png)

A separate timeline search confirmed that the four failed logins occurred before the successful login.

The result indicates a pattern that merits further investigation; it does **not** establish that an account was compromised.

## Analyst Assessment and Limitations

Repeated failed logins followed by a successful authentication can be associated with password guessing, user error, or other authentication issues.

This exercise has important limitations:

- All events are synthetic.
- The query aggregates by username across the selected search period.
- The detection query does not enforce event order or a defined correlation window itself; event order was checked separately.
- The query does not independently establish malicious intent.
- Production use would require validation against the target environment, appropriate time-window logic, additional telemetry, and tuned thresholds.

## Reproduction Steps

1. Upload `sample-data/authentication_events.csv` to a Splunk Cloud training environment.
2. Select the `main` index and confirm the events are ingested.
3. Verify the event count using:

   ```spl
   source="authentication_events.csv" index="main"
   | stats count
   ```

4. Run the detection query shown above.
5. Review the matching account's timeline using:

   ```spl
   source="authentication_events.csv" index="main" username="j.smith"
   | table _time username extracted_host source_ip event_type result
   | sort _time
   ```

6. Compare the results with `reports/incident-report.md`.

Field names and extraction behavior may vary in other Splunk environments. Validate the fields before reusing the queries.

## Evidence and Reporting

- **Detection logic:** `evidence/detection-query.spl`
- **Synthetic dataset:** `sample-data/authentication_events.csv`
- **Investigation report:** `reports/incident-report.md`

## Skills Demonstrated

- SIEM data ingestion and validation
- SPL searches, conditional aggregation, and filtering
- Authentication anomaly investigation
- Field extraction and mapping validation
- Timeline analysis
- Evidence documentation
- Detection limitations and cautious analyst assessment
