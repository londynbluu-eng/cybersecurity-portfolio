# Evidence Log — Windows Security Log Analysis

**Case ID:** LAB-001  
**Environment:** Synthetic training dataset  
**Investigator:** Portfolio project  
**Status:** Initial review

## Evidence E-001 — Repeated Failed Logons

**Source:** `data/sample_events.csv`  
**Event ID:** 4625  
**Time range:** 2026-12-15 09:03:00–09:03:15 UTC  
**Data type:** Simulated

### Observation

Three failed logon records use the account label `unknown_user` within a 15-second interval.

### Interpretation

The repeated failures may warrant investigation. Possible explanations include incorrect credentials, user input errors, or attempted password guessing. The dataset does not establish the cause.

### Limitations

The sample contains simplified fields and does not include native Windows event details, source IP addresses, logon types, or failure status codes.

### Follow-Up

- Validate the account information.
- Review the complete event details if available.
- Examine related authentication events and source information.
- Determine whether additional evidence supports suspicious activity.

### Evidence Reference

See `data/sample_events.csv` for the illustrative records used in this analysis.

---

## Evidence Handling Notes

- Distinguish synthetic examples from evidence collected on an actual system.
- Record timestamps and sources accurately.
- Preserve relevant original records when working in an authorized environment.
- Redact sensitive information before publishing.
- Document interpretations separately from direct observations.
