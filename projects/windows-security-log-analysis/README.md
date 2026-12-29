# Windows Security Log Analysis

## Overview
A review of synthetic Windows authentication events to identify patterns that warrant investigation.

## Findings
- Three failed logons (Event ID 4625) for `unknown_user` on `WORKSTATION-01` within 15 seconds.
- Two successful logons (Event ID 4624) for `analyst01`, with no established link to the failures.
- The pattern warrants review but does not establish malicious activity.

## Project Files
- [Sample data](data/sample_events.csv)
- [Python analysis script](analysis/analyze_logs.py)
- [Evidence log](evidence/evidence-log.md)
- [Investigation report](reports/investigation-report.md)
- [Test results](reports/test-results.md)

## Skills Demonstrated
Windows event interpretation, authentication analysis, Python scripting and evidence-based reporting.

## Limitations
The dataset is small, simplified and synthetic.




