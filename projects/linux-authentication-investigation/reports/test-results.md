
# Test Results — Linux Authentication Log Investigation

## Test ID: LINUX-TEST-001

**Status:** Passed for the supplied synthetic dataset  
**Test type:** Basic functional test  
**Environment:** macOS Terminal with Python 3  
**Input:** `data/auth.log`  
**Script:** `analysis/analyze_auth_log.py`

## Objective

Verify that the Python script parses failed SSH password authentication messages, counts them by source IP and account, and identifies a source that meets the configured time-window threshold.

## Procedure

Executed from the repository root:

```bash
python3 projects/linux-authentication-investigation/analysis/analyze_auth_log.py
```

## Expected Results

- 10 total log lines.
- 6 failed-password events parsed.
- 4 failures from `198.51.100.77`.
- 2 failures from `203.0.113.44`.
- Account counts: `admin` = 3, `deploy` = 1, `test` = 2.
- A detection alert for `198.51.100.77` because four failures occur within five minutes.

## Actual Results

The script output matched the expected counts and produced an alert for `198.51.100.77`.

The reported window began at `2026-12-15 09:15:10` and ended at `2026-12-15 09:16:03`.

## Conclusion

The basic functional test passed for the supplied synthetic dataset. This verifies the script's observed behavior on this sample; it does not establish performance across other log formats or prove malicious activity.

## Limitations

- Only a small synthetic dataset was tested.
- The sample timestamps omit a year; the script assumes 2026 for this training exercise.
- The detection rule is a configurable training threshold, not a universal security standard.
- Additional testing is needed for malformed entries, missing timestamps, unexpected log formats, and boundary cases.

