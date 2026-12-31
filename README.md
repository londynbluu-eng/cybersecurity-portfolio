# Cybersecurity Portfolio

**Sabrina Searles | CompTIA Security+ | SOC Analysis | Security Operations | Defensive Security | Python Security Automation**

Hampton Roads, Virginia  
[LinkedIn](https://www.linkedin.com/in/sabrina-searles-41083215b) | [GitHub](https://github.com/londynbluu-eng)

Welcome to my cybersecurity portfolio. This repository documents my hands-on learning, security investigations, detection logic, automation projects, and technical documentation focused on identifying suspicious activity and analyzing security events.

My goal is to demonstrate the technical and analytical skills needed for an entry-level **SOC Analyst, Security Operations Analyst, or related defensive cybersecurity role** through practical projects and repeatable investigation workflows.

Projects use synthetic datasets, controlled lab exercises, or appropriately authorized resources.

---

## Skills Directory

### 1. SOC & Security Operations

Projects focused on security event analysis, authentication monitoring, alert triage, SIEM investigations, case management, and incident documentation.

| Project | Skills Demonstrated |
|---|---|
| [Splunk Authentication Investigation](projects/splunk-authentication-investigation/) | Splunk Cloud, SPL searches, authentication analysis, failed-login detection, event timelines, investigation reporting |
| [SIEM Alert Queue Investigation & Case Management](projects/siem-alert-queue-investigation/) | Alert queue validation, severity tracking, analyst assignment, escalation, case documentation, Python unit testing |
| [SOC Alert Triage & Investigation](projects/soc-alert-triage-investigation/) | Security event correlation, alert generation, investigation workflows, evidence-based triage |
| [Windows Security Log Analysis](projects/windows-security-log-analysis/) | Windows authentication events, failed-logon analysis, suspicious login patterns, threat hunting |
| [Linux Authentication Log Investigation](projects/linux-authentication-investigation/) | Authentication log review, failed-login investigation, Linux security fundamentals |

#### Featured SOC Project: Splunk Authentication Investigation

**Objective:** Use Splunk Cloud to investigate synthetic authentication events and identify an account with repeated login failures followed by a successful login.

**Key activities:**
- Ingest and validate a nine-event synthetic authentication dataset.
- Write Splunk Search Processing Language (SPL) queries to summarize login outcomes.
- Identify accounts with repeated failures and a subsequent successful login.
- Compare authentication outcomes by username and source IP.
- Review the suspicious account's authentication timeline.
- Document findings, limitations, and recommended investigative steps.

**Finding:** The sample data showed four failed login attempts for `j.smith` followed by one successful login from the same source IP. This pattern warrants further investigation but does not independently establish account compromise.

**Evidence and documentation:**
- [Project README](projects/splunk-authentication-investigation/README.md)
- [Detection query](projects/splunk-authentication-investigation/evidence/detection-query.spl)
- [Incident report](projects/splunk-authentication-investigation/reports/incident-report.md)
- [Authentication dataset](projects/splunk-authentication-investigation/sample-data/authentication_events.csv)
- [Splunk evidence screenshots](projects/splunk-authentication-investigation/evidence/)

The evidence folder contains the saved screenshots and detection query associated with the investigation.

---

### 2. Network Security & Traffic Analysis

Projects focused on examining network activity, understanding protocols, and investigating potentially suspicious communications.

| Project | Skills Demonstrated |
|---|---|
| [Wireshark Network Traffic Investigation](projects/network-traffic-investigation/) | Packet analysis, protocol inspection, network traffic investigation, suspicious activity review |

---

### 3. Python & Security Automation

Projects focused on scripts that analyze security data, identify suspicious patterns, automate repetitive tasks, and produce structured findings.

| Project | Skills Demonstrated |
|---|---|
| [Python Threat Detection & Log Analyzer](projects/python-threat-detection-log-analyzer/) | CSV log parsing, repeated authentication failure detection, event correlation, JSON alert reporting, automated testing |

---

## Featured Project: SIEM Alert Queue Investigation & Case Management

**Objective:** Simulate a SOC workflow for reviewing alerts, assigning investigation ownership, tracking case status, and documenting analyst findings.

**Key capabilities:**
- Load and validate a structured alert queue using Python.
- Review alerts by severity, host, status, and assigned analyst.
- Assign alerts and update case statuses.
- Preserve escalation status when reassigning a case.
- Record timestamped investigation notes in Markdown.
- Validate case-management behavior with automated unit tests.

**Validation:** Seven automated case-management tests passed in the latest verified test run.

**Technologies:** Python 3, CSV, Markdown, `argparse`, `pathlib`, `datetime`, `unittest`, Git, and GitHub.

[Explore the SIEM project and its documentation](projects/siem-alert-queue-investigation/)

---

## Tools & Technologies

| Tool or Technology | Application |
|---|---|
| Splunk Cloud | SPL searches, authentication-event analysis, detection logic, and timeline review |
| Python 3 | Log analysis, event correlation, detection logic, automation, and testing |
| Wireshark | Network packet inspection and traffic analysis |
| Git & GitHub | Version control, source code management, documentation, and portfolio development |
| macOS Terminal | Command-line workflows, script execution, testing, and Git operations |
| CSV & Markdown | Structured security data, evidence organization, and technical reporting |

I prioritize practical application, reproducible results, readable code, and clear documentation.

---

## Investigation Approach

My projects follow a structured, evidence-based investigation process:

1. **Define the objective** — Identify the security question or behavior being investigated.
2. **Collect the evidence** — Work with relevant logs, event records, or network traffic.
3. **Validate the data** — Check data quality, required fields, timestamps, and relevant indicators.
4. **Analyze activity** — Identify suspicious patterns, correlate related events, and evaluate possible explanations.
5. **Document findings** — Record observations, supporting evidence, limitations, and recommended next steps.
6. **Test the workflow** — Validate scripts and expected behavior with repeatable tests where applicable.
7. **Communicate the outcome** — Distinguish observed facts from unverified hypotheses and explain what further investigation may be needed.

The objective is not simply to generate an alert. It is to explain why an activity deserves attention, what the available evidence supports, and what should happen next.

---

## Current Learning Focus

My current focus is strengthening the skills needed for SOC and Security Operations work:

- Security event analysis and correlation
- Windows and Linux authentication investigations
- SIEM searches and detection logic
- Alert triage and case management
- Python-based detection and security automation
- Network traffic analysis
- Evidence handling and incident documentation
- Testing, validation, and reproducible security workflows

I continue to expand this portfolio as I develop my technical capabilities.

---

## Professional Goal

I am working toward an entry-level **SOC Analyst, Security Operations Analyst, or related defensive cybersecurity position**.

This portfolio demonstrates practical exercises in log analysis, authentication investigations, alert handling, Python automation, event correlation, and technical reporting. My goal is to build on these foundations through continued hands-on learning and increasingly realistic investigation scenarios.

---

## Disclaimer

This portfolio is intended for educational and professional development purposes. Synthetic datasets and simulated events are used where applicable. Projects do not represent production security monitoring, verified real-world incidents, or professional security engagements unless explicitly stated.

Findings from synthetic data do not establish that a real system or account has been compromised. Investigations are conducted using synthetic data, controlled lab environments, or appropriately authorized resources.

