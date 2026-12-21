# LogSentry

A small Python tool that reads an authentication log, turns each line into structured data, and flags brute-force login activity.

- **Week 1:** parse log lines into timestamp, user, IP and status
- **Week 2:** count failed logins and flag IPs that fail too often in a short time

## Legal and Ethical Note

Scanning or attacking systems you do not own or have written permission to test is illegal. This project uses only generated sample logs (`sample_auth.log`) with made-up users and private IP addresses. Only analyse logs from systems you own or are authorised to use.

## Log Format

```
2026-12-01 08:00:41 LOGIN SUCCESS user=alice ip=192.168.1.10
```

## Usage

```bash
python3 logsentry2.py                  # uses sample_auth2.log
python3 logsentry2.py path/to/file.log
python3 -m pytest                     # run the tests
```

## Detection Rules

| Rule | Default | Flags |
|------|---------|-------|
| Brute force | 5 failures within 2 minutes | One IP failing logins repeatedly in a short time |
| Password spraying (stretch) | 4 different usernames within 2 minutes | One IP trying many usernames |

All settings are at the top of `logsentry2.py`:

```python
FAIL_THRESHOLD = 5
WINDOW = timedelta(minutes=2)
SPRAY_USER_THRESHOLD = 4
```

Failures are sorted by time per IP and checked with a sliding window, so 5 failures spread over an hour are not flagged.

## Sample Log

`sample_auth2.log` contains normal traffic plus three things to detect:

- `192.168.1.250`: 7 failures in about 75 seconds (flagged as brute force)
- `192.168.1.77`: 5 failures spread over an hour (not flagged)
- `192.168.1.133`: 4 different usernames in 40 seconds (flagged as password spraying)

It also has a few malformed lines on purpose, which are counted and skipped.

## Tests

`tests/test_detection.py` uses small hand-made logs to check cases that should and should not be flagged: bursts, windows just inside and outside the limit, unsorted input, successful logins, mixed IPs, configurable settings, spraying, and malformed lines.

## Files

- `logsentry2.py` - parser and detection rules
- `sample_auth2.log` - generated sample data
- `tests/test_detection.py` - pytest tests
