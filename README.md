# LogSentry (Week 1)

A small Python tool that reads an authentication log and extracts the timestamp, username, IP address and login result from each line.

## Legal and Ethical Note

Scanning or attacking systems you do not own or have written permission to test is illegal. This project uses only generated sample logs (`sample_auth.log`) with made-up users and private IP addresses. Only analyse logs from systems you own or are authorised to use.

## Log Format

```
2026-12-01 08:00:41 LOGIN SUCCESS user=alice ip=192.168.1.10
```

## Usage

```bash
python3 logsentry.py                 # uses sample_auth.log
python3 logsentry.py path/to/file.log
```

## What it does

- Reads the file line by line with `with open(...)`
- Extracts fields using a regex with named groups
- Stores each parsed line as a dictionary in a list
- Counts and skips malformed lines instead of crashing
- Prints a summary of total, successful, failed and malformed lines

## Files

- `logsentry.py` - the parser
- `sample_auth.log` - generated sample data (includes a few malformed lines on purpose)
