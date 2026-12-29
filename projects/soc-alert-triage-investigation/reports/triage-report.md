# SOC Alert Triage Report

## 1. Case Information

- **Alert ID:** SOC-2026-001
- **Alert name:** Multiple Failed Logins Followed by Successful Login
- **Affected host:** WS-014
- **Affected account:** j.smith
- **Initial alert severity:** Medium
- **Provisional analyst priority:** High — pending validation
- **Investigation status:** Open
- **Dataset:** Synthetic training data
- **Timezone:** UTC

## 2. Executive Summary

The simulated alert contains repeated authentication failures associated with account `j.smith`, followed by a successful authentication. Subsequent synthetic endpoint records include PowerShell activity, a script-related entry, and a network connection.

These observations warrant further investigation. However, the supplied dataset does not establish that the authentication was unauthorized, that the script was malicious, or that the account was compromised.

A provisional High investigation priority is assigned to ensure the sequence receives timely validation. The final severity must be determined using additional evidence and the applicable organizational severity rubric.

## 3. Key Findings

### Authentication Activity

- Four failed authentication events were recorded for `j.smith`.
- Three failures occurred between 09:14:02 and 09:14:31 UTC.
- A successful authentication was recorded at 09:15:04 UTC.
- A logoff event was recorded at 09:22:47 UTC.
- A further failed authentication was recorded at 10:03:12 UTC.

### Endpoint Activity

Following the successful authentication, the synthetic endpoint dataset records:

- `explorer.exe` and `browser.exe` process entries.
- Access to `shared_documents`.
- A `powershell.exe` process entry.
- An entry for `unknown_script.ps1`.
- A network connection entry referencing `192.0.2.90`.

These entries are investigative leads. The dataset lacks the detailed telemetry needed to establish process relationships, script execution behavior, or the purpose of the network connection.

## 4. Severity Assessment

Priority was raised from Medium to High after reviewing the endpoint activity.

Rationale:

- Repeated authentication failures were followed by a successful login.
- Additional script-related and network activity was recorded afterward.
- The relationship between these events and whether they were authorized remain unverified.

The evidence supports further investigation, not a definitive finding of malicious activity. The provisional priority should be reassessed when the successful logon's context, process details, and network destination are validated.

## 5. Recommended Investigative Actions

1. Review the complete successful-logon event, including logon type, source details, and authentication context.
2. Compare the login source, device, and timing with the account's established baseline.
3. Obtain PowerShell command-line details, parent-process information, and relevant process identifiers.
4. Identify the script's contents, location, hash, and authorization status.
5. Investigate the network connection, including destination port, protocol, and supporting network records.
6. Review relevant account and endpoint activity for evidence of unauthorized access or changes.
7. Reassess severity based on validated evidence and organizational policy.

## 6. Response Considerations

If additional evidence supports suspected account compromise, follow the organization's incident-response procedures. Depending on the findings and authorization, actions may include contacting the account owner, escalating to the incident-response team, preserving relevant logs, and containing an affected endpoint or account.

Do not isolate a host, disable an account, or take other disruptive action solely on the basis of this synthetic dataset.

## 7. Limitations

- All supplied events are synthetic.
- The authentication CSV is a simplified dataset, not a complete Windows event export.
- The endpoint CSV does not contain command lines, process identifiers, parent-child relationships, or detailed network metadata.
- No verified account baseline or approved-software inventory was supplied.
- The data does not establish a real security incident or account compromise.

## 8. Conclusion

The exercise demonstrates preliminary alert triage, timeline construction, basic data validation, and evidence-based documentation. Further validation is required before the activity can be classified as a confirmed security incident.

**Final disposition:** Open — additional investigation required.
