
# Linux Authentication Investigation Notes

## Case Information

- **Case ID:** LINUX-AUTH-001
- **Investigation type:** Linux SSH authentication log review
- **Environment:** Synthetic training dataset
- **Evidence file:** `data/auth.log`
- **Status:** Preliminary analysis

## Investigation Objective

Review SSH authentication events to identify repeated failed logins, determine which account names were targeted, and identify activity that warrants further investigation.

## Evidence Reviewed

The file `data/auth.log` contains 10 synthetic SSH authentication events.

The dataset includes successful public-key authentication, failed password attempts, a pre-authentication connection closure, and a successful password authentication event.

## Findings

### Finding 1: Repeated failed authentication attempts

Six failed password events appear in the sample.

Source address counts:

- `198.51.100.77`: 4 failed attempts
- `203.0.113.44`: 2 failed attempts

The four attempts from `198.51.100.77` occurred between 09:15:10 and 09:16:03, spanning 53 seconds.

### Finding 2: Targeted account names

Extracted failed-password account counts:

- `admin`: 3 attempts
- `deploy`: 1 attempt
- `test`: 2 attempts

The three `admin` events explicitly identify the account as an invalid user in the log messages.

### Finding 3: No successful authentication shown for the priority source

The supplied sample contains no successful authentication event associated with `198.51.100.77`.

This statement applies only to the supplied sample. It does not prove that no successful login occurred outside the reviewed data.

## Commands Used

Count failed password events:

```bash
grep -c 'Failed password' projects/linux-authentication-investigation/data/auth.log
```

Count failed attempts by source IP:

```bash
grep 'Failed password' projects/linux-authentication-investigation/data/auth.log \
  | grep -oE 'from [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' \
  | sort \
  | uniq -c
```

Extract and count account names:

```bash
grep 'Failed password' projects/linux-authentication-investigation/data/auth.log \
  | sed -E 's/.*Failed password for (invalid user )?([^ ]+) from.*/\2/' \
  | sort \
  | uniq -c
```

Review authentication events associated with the priority source:

```bash
grep '198.51.100.77' projects/linux-authentication-investigation/data/auth.log
```

## Preliminary Assessment

The repeated failed password attempts from `198.51.100.77`, including attempts against multiple account names, warrant further investigation.

The pattern may be consistent with password guessing or account enumeration, but the synthetic sample alone is insufficient to establish intent or confirm malicious activity.

The IP addresses in this dataset belong to documentation-only ranges and must not be treated as real threat indicators.

## Recommended Follow-Up

1. Review a larger, time-correlated authentication dataset.
2. Examine SSH authentication outcomes and relevant system logs.
3. Determine whether the targeted account names correspond to valid accounts in the environment.
4. Correlate activity with authorized administrative changes and expected access patterns.
5. Preserve the original log and record any additional evidence separately.

## Limitations

- The dataset is synthetic and contains only 10 events.
- No actual server, user, or attacker was investigated.
- The sample does not provide network telemetry, account configuration, or a complete authentication history.
- The findings are a training exercise and are not a real incident determination.

