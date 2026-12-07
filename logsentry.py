"""logsentry.py - parse an authentication log into structured records.

Only use this on logs from systems you own or have written permission to analyse.
"""
import argparse
import re

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"LOGIN (?P<status>SUCCESS|FAILED) "
    r"user=(?P<user>\w+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})$"
)


def parse_log(path):
    """Return (records, malformed_count) for the given log file."""
    records = []
    malformed = 0
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            match = LOG_PATTERN.match(line)
            if match:
                records.append(match.groupdict())
            else:
                malformed += 1
    return records, malformed


def main():
    parser = argparse.ArgumentParser(description="Parse an authentication log file.")
    parser.add_argument("logfile", nargs="?", default="sample_auth.log",
                        help="path to the log file (default: sample_auth.log)")
    args = parser.parse_args()

    try:
        records, malformed = parse_log(args.logfile)
    except FileNotFoundError:
        print(f"Error: file not found: {args.logfile}")
        return

    for r in records:
        print(f"{r['timestamp']} | {r['user']:<8} | {r['ip']:<15} | {r['status']}")

    success = sum(1 for r in records if r["status"] == "SUCCESS")
    failed = sum(1 for r in records if r["status"] == "FAILED")

    print("\n--- Summary ---")
    print(f"Total lines read   : {len(records) + malformed}")
    print(f"Parsed lines       : {len(records)}")
    print(f"Successful logins  : {success}")
    print(f"Failed logins      : {failed}")
    print(f"Malformed (skipped): {malformed}")


if __name__ == "__main__":
    main()
