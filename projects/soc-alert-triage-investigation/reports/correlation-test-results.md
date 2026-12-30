
# Event Correlation Script — Test Results

## Test Summary

- **Project:** SOC Alert Triage & Investigation
- **Script tested:** `scripts/correlate_events.py`
- **Test suite:** `scripts/test_correlate_events.py`
- **Test framework:** Python `unittest`
- **Result:** 7 tests passed, 0 failures
- **Dataset:** Synthetic training data
- **Environment:** Python 3 on macOS

## Test Cases

| Test | Validation | Result |
|---|---|---|
| TEST-001 | Script exits successfully | PASS |
| TEST-002 | Failed and successful authentication counts are correct | PASS |
| TEST-003 | PowerShell/script-related entries are counted | PASS |
| TEST-004 | Expected number of correlated event records is reported | PASS |
| TEST-005 | Successful login timing and preceding failure count are correct | PASS |
| TEST-006 | Correlated events appear in chronological order | PASS |
| TEST-007 | Assessment does not claim confirmed compromise without sufficient evidence | PASS |

## Execution

Command:

```bash
python3 -m unittest projects/soc-alert-triage-investigation/scripts/test_correlate_events.py
```

Observed result:

```text
.......
----------------------------------------------------------------------
Ran 7 tests in 0.084s

OK
```

## Validation Notes

The tests verify the script's output against the known synthetic dataset. They check authentication counts, event counts, chronological ordering, timing calculations, and the evidence-based assessment.

The event correlation identifies a successful login 33 seconds after the last preceding failed login, following three failures. The available records justify further investigation but do not independently confirm unauthorized access or compromise.

## Limitations

- The dataset is synthetic and does not represent a confirmed real-world incident.
- These tests validate the current sample dataset and expected output; they do not establish detection accuracy across every possible log format or attack scenario.
- Additional tests would be needed to validate malformed input, missing files, inconsistent timestamps, and other edge cases.

## Conclusion

**All seven automated tests passed.** The event-correlation script produces the expected results for the supplied training dataset and preserves the distinction between investigative leads and confirmed findings.

