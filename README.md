# Cybersecurity Portfolio

Sabrina Searles | CompTIA Security+ | Hampton Roads, VA | www.linkedin.com/in/sabrina-searles-41083215b | Brisearles@gmail.com


**Aspiring SOC Analyst | Security Operations | Defensive Security | Python Security Automation**

Welcome to my cybersecurity portfolio. This repository documents my hands-on learning, technical investigations, security automation projects, and practical exercises focused on identifying suspicious activity, analyzing security events, and documenting investigation findings.

My goal is to develop the technical and analytical skills required for an entry-level **SOC Analyst or Security Operations role** through practical projects, structured investigations, and continuous learning.

All projects are designed for educational purposes and use synthetic datasets, controlled exercises, or authorized lab environments.

---

## Skills Directory

### 1. SOC & Security Operations

Projects focused on reviewing security events, investigating suspicious activity, managing alerts, and documenting findings.

| Project | Skills Demonstrated |
|---|---|
| [SIEM Alert Queue Investigation & Case Management](projects/siem-alert-queue-investigation/) | Alert queue validation, severity tracking, analyst assignment, escalation, case documentation, Python testing |
| [Splunk Authentication Investigation](projects/splunk-authentication-investigation/) | Splunk Cloud, SPL detection queries, authentication anomaly analysis, field validation, timeline review, incident reporting |
| [SOC Alert Triage & Investigation](projects/soc-alert-triage-investigation/) | Security event correlation, alert generation, investigation workflows, evidence-based triage |
| [Windows Security Log Analysis](projects/windows-security-log-analysis/) | Windows authentication events, failed logon analysis, suspicious login patterns, threat hunting |
| [Linux Authentication Log Investigation](projects/linux-authentication-investigation/) | Authentication log review, failed login investigation, Linux security fundamentals |

### 2. Network Security & Traffic Analysis

Projects focused on examining network activity, understanding traffic patterns, and investigating potentially suspicious communications.

| Project | Skills Demonstrated |
|---|---|
| [Wireshark Network Traffic Investigation](projects/network-traffic-investigation/) | Packet analysis, protocol inspection, network traffic investigation, suspicious activity review |

### 3. Python & Security Automation

Projects focused on building scripts that analyze security data, identify suspicious patterns, and produce structured findings.

| Project | Skills Demonstrated |
|---|---|
| [Python Threat Detection & Log Analyzer](projects/python-threat-detection-log-analyzer/) | CSV log parsing, repeated authentication failure detection, event correlation, JSON alert reporting, automated testing |

---

## Featured Project: SIEM Alert Queue Investigation

**Objective:** Simulate a SOC workflow for reviewing alerts, assigning investigation ownership, tracking case status, and documenting analyst findings.

**Key capabilities:**
- Load and validate a structured alert queue using Python.
- Review alerts by severity, host, status, and assigned analyst.
- Assign alerts and update case statuses.
- Preserve existing escalation status when reassigning a case.
- Record timestamped investigation notes in Markdown.
- Test case-management behavior using Python's `unittest` framework.

**Validation:** Seven automated case-management tests passed in the latest verified run.

**Technologies:** Python 3, CSV, Markdown, `argparse`, `pathlib`, `datetime`, `unittest`, Git, and GitHub.

[Explore the SIEM project and its documentation](projects/siem-alert-queue-investigation/)

---

## Tools & Learning Platforms

| Tool or Technology | Application |
|---|---|
| Python 3 | Log analysis, event correlation, detection logic, automation, and testing |
| Wireshark | Network packet inspection and traffic analysis |
| Git & GitHub | Version control, source code management, documentation, and portfolio development |
| macOS Terminal | Command-line workflows, script execution, testing, and Git operations |

I prioritize practical application, reproducible results, readable code, and clear documentation.

---

## Investigation Approach

My projects follow a structured investigation process:

1. **Define the objective** — Identify the security question or behavior being investigated.
2. **Collect the evidence** — Work with relevant logs, event records, or network traffic.
3. **Validate the data** — Check data quality, required fields, timestamps, and relevant indicators.
4. **Analyze activity** — Identify suspicious patterns, correlate related events, and evaluate potential explanations.
5. **Document findings** — Record observations, supporting evidence, limitations, and recommended next steps.
6. **Test the workflow** — Validate scripts and expected behavior with repeatable tests where applicable.
7. **Communicate the outcome** — Produce readable reports and distinguish confirmed observations from unverified hypotheses.

The objective is not simply to generate an alert. It is to explain why an activity deserves attention, what the available evidence supports, and what should be investigated next.

---

## Current Learning Focus

My current focus is strengthening the skills needed for entry-level SOC and Security Operations work:

- Security event analysis and correlation
- Windows and Linux authentication investigations
- SIEM alert triage and case management
- Python-based detection and security automation
- Network traffic analysis
- Risk-based prioritization and investigation documentation
- Testing, validation, and reproducible security workflows

I continue to expand this portfolio as I develop my technical capabilities.

---

## Professional Goal

I am working toward an entry-level **SOC Analyst, Security Operations Analyst, or related defensive cybersecurity position**.

My portfolio demonstrates practical exercises in log analysis, alert investigation, Python automation, event correlation, and technical documentation. I aim to build on these foundations through continued hands-on learning and increasingly realistic investigation scenarios.

---

## Disclaimer

This portfolio is intended for educational and professional development purposes. Synthetic datasets and simulated events are used where applicable. Projects do not represent production security monitoring, verified real-world incidents, or authorized professional engagements unless explicitly stated.

All investigations are conducted using synthetic data, controlled lab environments, or appropriately authorized resources.

---

**Learning. Practicing. Investigating. Improving.**
