# SSH Brute Force Detector

An offline detection rule for bursts of failed OpenSSH password authentication. It reads a UTF-8 log export and emits one JSON object per alert on standard output. Python 3.11 or later is recommended. All modules are part of the standard library.

## Reproduce the sample investigation

```shell
python detector.py sample.log
python -m unittest -v
```

The synthetic sample contains six authentication records from 192.0.2.10 on gateway. Line 3 records a successful login. Lines 1, 2, 4, 5 and 6 record password failures and trigger one alert. The success remains relevant to triage even though it contributes no failure to the count.

## Detection logic

For each destination host and source IP, the detector tracks failures within an inclusive 120-second sliding window. It alerts when the count reaches five and suppresses subsequent alerts until the count falls below five. Accounts are reported together to preserve visibility across usernames. Evidence line numbers refer to the original file, starting at one. Events are ordered by timestamp before evaluation.

```shell
python detector.py sample.log --threshold 3 --window 60
```

## Input contract and limitations

Use an ISO 8601 timestamp with timezone, hostname and OpenSSH syslog message in the format shown in sample.log. IPv4 and IPv6 addresses are supported. Classic syslog month/day timestamps, JSON journal exports and other authentication methods require normalization. Unmatched lines are skipped. An invalid timestamp or address in a matched failure record produces an input error. Matching events are sorted in memory, so the tool is intended for bounded offline exports. Duplicate input records count separately.

## Analyst triage

Review the referenced lines, affected accounts and nearby successful authentications. Confirm whether the source represents a shared NAT address, a mistyped service credential or an unexpected client. A threshold crossing indicates repeated failures and does not establish compromise. Distributed or low-frequency attempts may remain below the configured threshold. The tool reads the supplied file and makes no firewall or account changes.

