# SOC Alert Investigation Timeline

**Alert ID:** SOC-2026-001  
**Host:** WS-014  
**Account:** j.smith  
**Data type:** Synthetic training data  
**Timezone:** UTC

| Timestamp (UTC) | Evidence source | Observed event | Initial interpretation |
|---|---|---|---|
| 09:14:02 | Authentication CSV | Failed login for j.smith | Authentication failure; cause unknown |
| 09:14:18 | Authentication CSV | Failed login for j.smith | Repeated failure |
| 09:14:31 | Authentication CSV | Failed login for j.smith | Three failures within 29 seconds |
| 09:15:04 | Authentication CSV | Successful login for j.smith | Validate logon type and whether the login was expected |
| 09:15:10 | Endpoint CSV | explorer.exe process start | Consistent with ordinary desktop activity, but context is limited |
| 09:16:42 | Endpoint CSV | browser.exe process start | Process name alone does not establish intent |
| 09:18:05 | Endpoint CSV | Access to shared_documents | Validate whether this access was expected |
| 09:19:33 | Endpoint CSV | powershell.exe process start | Investigate command line, parent process, and user context |
| 09:20:11 | Endpoint CSV | unknown_script.ps1 process entry | Potentially noteworthy; execution details are not supplied |
| 09:21:47 | Endpoint CSV | Network connection to 192.0.2.90 | Destination and connection context require validation |
| 09:22:47 | Authentication CSV | Logoff event for j.smith | Session-end event recorded |
| 10:03:12 | Authentication CSV | Later failed login for j.smith | Separate failure; relationship to earlier activity is unconfirmed |

## Timeline Assessment

The supplied synthetic data shows three closely spaced authentication failures,
a successful login, and subsequent endpoint events. The endpoint data includes
PowerShell and a script-related entry, which merit further review.

The dataset does not include process command lines, parent-child process
relationships, file hashes, destination ports, or a verified baseline of normal
activity. It therefore does not establish that the script or network connection
was malicious or that the account was compromised.

## Next Steps

1. Validate the successful logon's type and source.
2. Obtain process command-line and parent-process details for PowerShell.
3. Identify the purpose of the script and whether it is approved.
4. Review the network destination and related connection records.
5. Reassess severity after validating these details.
