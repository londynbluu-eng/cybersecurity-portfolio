# Initial SOC Alert Assessment

## Alert
- **Alert ID:** SOC-2026-001
- **Affected account:** j.smith
- **Affected host:** WS-014
- **Initial alert severity:** Medium

## Observed Evidence
- Four failed authentication events were recorded for `j.smith`.
- Three failures occurred between 09:14:02 and 09:14:31 UTC.
- A successful authentication was recorded at 09:15:04 UTC.
- A later failed authentication was recorded at 10:03:12 UTC.
- The supplied events associate the activity with source IP `192.0.2.45`.

## Initial Assessment
The repeated failures followed by a successful authentication warrant
additional investigation. Possible explanations include user error or
unauthorized password-guessing activity. The available events do not
establish which explanation is correct.

## Next Investigative Steps
1. Examine the successful logon's Windows logon type and related event fields.
2. Compare the source address, device, and login time with the account's
   established baseline.
3. Review relevant activity on WS-014 after the successful authentication.
4. Reassess severity when additional evidence and organizational escalation
   criteria are available.

## Preliminary Severity
**Medium — pending validation.**

The sequence is suspicious enough to investigate, but the supplied evidence
alone does not establish account compromise. Escalate if additional evidence
or organizational policy supports a higher severity.

## Evidence Limitations
This investigation uses synthetic data. The supplied CSV contains simplified
event fields and does not include the detailed Windows event data needed to
validate logon type or establish the account's normal login behavior.
