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
