# Test Results — Windows Security Log Analysis

## Test ID: TEST-001

**Status:** Passed
**Test type:** Basic functional test
**Environment:** Local macOS Terminal
**Dataset:** Synthetic CSV sample

### Test Objective

Verify that the Python script correctly identifies failed logon events in the supplied sample dataset and counts them by account label.

### Test Procedure

Executed the following command from the project directory:

```bash
python3 analysis/analyze_logs.py
```

### Expected Result

- Three failed logon events are identified.
- All three are associated with the account label `unknown_user`.
- The script displays a reminder that repeated failures do not independently establish malicious activity.

### Actual Result

The Terminal output matched all three expected results.

### Conclusion

The basic functional test passed for the supplied synthetic dataset. This confirms that the script ran and produced the expected counts for this sample. It does not establish detection accuracy across other datasets or confirm real-world malicious activity.

### Limitations

- Only a small synthetic dataset was tested.
- The script currently filters by event ID and counts failures by account label.
- It does not establish whether events are malicious or related.
- Additional tests are needed for missing files, malformed CSV data, and other event patterns.


---

## Test ID: TEST-002 — Authentication Threat-Hunting Detection
**Status:** Passed
**Test type:** Automated unit and regression testing
**Environment:** Local macOS Terminal
**Dataset:** Synthetic authentication events

### Test Objective

Verify that the threat-hunting script detects repeated failed logons within a configured five-minute window and correlates successful logons accurately.

### Test Procedure

Executed the automated test suite from the repository root:

```bash
python3 -m unittest discover -s projects/windows-security-log-analysis/analysis -p 'test_*.py' -v
```

### Test Scenarios and Results

| Scenario | Result |
|---|---|
| Three failed logons within the detection window trigger an alert | Passed |
| Two failed logons do not trigger an alert | Passed |
| Failures outside the detection window do not trigger an alert | Passed |
| Successful logon after the failure sequence is correlated | Passed |
| Successful logon between failures is not incorrectly correlated as occurring afterward | Passed |
| Successful logon for a different account is not correlated | Passed |

**Actual result:** All six automated tests passed.

### Defect Identified and Corrected

An initial test revealed that a successful logon occurring between failed attempts could incorrectly be treated as occurring after the failure sequence. The correlation condition was corrected to require the successful logon's timestamp to be later than the last failed logon in the detected sequence.

The regression test was rerun successfully after the correction.

### Conclusion

The threat-hunting script passed all six defined test scenarios using synthetic events. These results support the expected behavior for the scenarios tested, but do not establish complete detection coverage, production readiness, or the presence of malicious activity.

### Limitations and Follow-Up Testing

- Tests use controlled synthetic events.
- Missing fields, malformed timestamps, missing files, and additional event patterns require further validation.
- Detection results require contextual investigation before any security incident is confirmed.
