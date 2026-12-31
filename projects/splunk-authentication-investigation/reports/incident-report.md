# SOC Investigation Report: Repeated Authentication Failures Followed by Success

## Case Information

- **Case ID:** SPLUNK-AUTH-001
- **Investigation type:** Authentication anomaly detection
- **Platform:** Splunk Cloud — Search & Reporting
- **Data source:** Synthetic authentication CSV
- **Index:** `main`
- **Source type:** `csv`
- **Disposition:** Suspicious pattern identified; further investigation required
- - **MITRE ATT&CK:** T1110 – Brute Force (possible; not confirmed)
- **Environment:** Training lab; no real user or production system was investigated

## 1. Objective

Identify an account with repeated failed authentication attempts followed by a successful login using Splunk Search Processing Language (SPL).

## 2. Dataset and Scope

The dataset contains nine synthetic authentication events across three fictional usernames and workstations. The CSV includes timestamps, usernames, workstation identifiers, source IP addresses, event types, and results.

The events were uploaded to Splunk Cloud and verified with a search returning nine events.

The source IP addresses belong to ranges reserved for documentation and do not identify real external systems.

## 3. Detection Logic

The SPL query groups events by username, counts failed and successful authentication results, and identifies usernames with at least three failures and at least one success.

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

## 4. Findings

The query returned one matching account:

| Field | Observed value |
|---|---|
| Username | `j.smith` |
| Workstation | `WS-014` |
| Source IP | `198.51.100.24` |
| Failed logins | 4 |
| Successful logins | 1 |

A separate timeline search confirmed four failed logins at 15:00, 15:01, 15:02, and 15:03 UTC, followed by a successful login at 15:04 UTC on December 31, 2026.

The other synthetic account with repeated failures had no successful login and did not meet this detection's criteria.

## 5. Analyst Assessment

Repeated authentication failures followed by a successful login can indicate password guessing or another authentication issue. However, this pattern alone does not prove malicious activity or account compromise.

The finding warrants further investigation rather than an automatic conclusion that the account was compromised.

## 6. Recommended Next Steps

1. Review surrounding authentication events and validate the timeline.
2. Confirm whether the login was expected with the account owner or authorized administrator.
3. Correlate with available endpoint, identity-provider, VPN, and network telemetry.
4. Review source context and applicable threat intelligence using real, authorized data.
5. Escalate according to the organization's incident-response procedures if corroborating evidence supports suspicious activity.
6. Document the disposition and preserve relevant evidence.

## 7. Detection Limitations

- The dataset is synthetic and does not represent a production incident.
- The detection aggregates by username across the selected search time range.
- The SPL query does not enforce a chronological sequence or a defined correlation window; the sequence was verified separately with a timeline search.
- The query does not independently prove that the source IP, workstation, or account was malicious.
- A production implementation should use a defined time window, validate event-field mappings, and correlate events in sequence.
- Thresholds should be tuned to the organization's environment to reduce false positives.

## 8. Validation

- Confirmed that the CSV contains nine authentication events.
- Confirmed that Splunk returned nine events after ingestion.
- Confirmed that the detection query returned `j.smith` with four failures and one success.
- Confirmed the individual event sequence using a separate timeline search.
- Confirmed that the original workstation identifier was available in the `extracted_host` field.

## 9. Skills Demonstrated

- Splunk Cloud data ingestion
- SPL search and filtering
- Aggregation with `stats` and conditional `eval`
- Field extraction and field mapping validation
- Authentication event analysis
- Detection validation and timeline review
- Evidence documentation and cautious incident assessment
