# LogSentry

A small Python tool I wrote that reads authentication logs, flags brute-force login activity, and exports the findings.

- **Week 1:** I parse each log line into timestamp, user, IP and status.
- **Week 2:** I count failed logins and flag IPs that fail too many times in a short window.
- **Week 3:** I added Linux `auth.log` support, CSV and JSON export, a clean terminal report and safe handling of bad files.

## Legal and Ethical Note

Scanning or attacking systems you do not own or have written permission to test is illegal. I only use generated sample logs with made-up users, hostnames and private IP addresses. Only analyse logs from systems you own or are authorised to use.

**Privacy:** if you test with a real log from your own VM, replace real usernames and IPs with fake ones before committing anything. `.gitignore` blocks common real log names, but check before every push.

## Log Formats

`--format simple` (default):

```
2026-12-01 08:00:41 LOGIN SUCCESS user=alice ip=192.168.1.10
```

`--format auth` (Linux `auth.log`, sshd lines):

```
Dec  1 09:20:10 ubuntu-vm sshd[1234]: Failed password for invalid user admin from 192.168.1.250 port 52000 ssh2
```

`auth.log` has no year, so the script uses the current year. Set another one with `--year 2026`. Lines that are not sshd logins (CRON, sudo and so on) are counted as skipped.

## Usage

```bash
python3 logsentry3.py                                   # sample_auth3.log, simple format
python3 logsentry3.py sample_auth_linux.log --format auth --year 2026
python3 logsentry3.py mylog.log --out-dir results       # choose where alerts are saved
python3 logsentry3.py sample_auth3.log --follow         # keep watching for new lines
python3 -m pytest                                       # run the tests
```

To try it on your own machine, copy the log first (`sudo cp /var/log/auth.log ./mylog.log`), then anonymise it.

## Output

The terminal shows a summary table, the top IPs and users by failures, and an alert table. Alerts are also saved to `alerts.csv` and `alerts.json` with these fields: `time`, `ip`, `user`, `count`, `rule`.

## Detection Rules

| Rule | Default | What it flags |
|------|---------|---------------|
| `brute_force` | 5 failures within 2 minutes | One IP failing logins repeatedly in a short time |
| `password_spraying` | 4 different usernames within 2 minutes | One IP trying many usernames |

Settings live at the top of `logsentry3.py`:

```python
FAIL_THRESHOLD = 5
WINDOW = timedelta(minutes=2)
SPRAY_USER_THRESHOLD = 4
```

## Error Handling

The script prints a clear message and exits with code 1, with no traceback, for:

- a missing file
- an empty file
- a folder instead of a file
- a file I cannot read (with a hint about `sudo`)
- a log that does not match the chosen `--format`

Lines it cannot read are counted and skipped, and odd bytes are replaced instead of crashing the script.

## Follow Mode (stretch goal)

`--follow` analyses the file, then keeps watching it. When a new line causes a new alert, it prints the alert and updates the export files. Press Ctrl+C to stop.

## Sample Data

- `sample_auth3.log`: simple format
- `sample_auth_linux.log`: Linux `auth.log` format

Both contain a brute-force burst from `192.168.1.250`, a slow IP (`192.168.1.77`, 5 failures over an hour) that should not be flagged, and a password-spraying IP (`192.168.1.133`). All data is fake.

## Files

- `logsentry3.py` - both parsers, detection, export, follow mode
- `sample_auth3.log`, `sample_auth_linux.log` - fake sample logs
- `tests/test_detection.py` - Week 2 tests (use `logsentry2.py`)
- `tests/test_week3.py` - Week 3 tests
- `logsentry2.py` - the Week 2 version, kept for history
