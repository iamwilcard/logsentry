"""logsentry.py - parse an authentication log and flag suspicious failed logins.

Only use this on logs from systems you own or have written permission to analyse.
"""
import argparse
import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta

# ---------------- Detection settings (change them here) ----------------
FAIL_THRESHOLD = 5          # failures needed to flag an IP...
WINDOW = timedelta(minutes=2)   # ...within this much time
SPRAY_USER_THRESHOLD = 4    # stretch: distinct usernames failed by one IP in the window
TOP_N = 5                   # how many IPs to show in the "top failures" table
# -----------------------------------------------------------------------

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"LOGIN (?P<status>SUCCESS|FAILED) "
    r"user=(?P<user>\w+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})$"
)


def parse_log(path):
    """Return (records, malformed_count). Each record has a datetime in 'time'."""
    records = []
    malformed = 0
    with open(path, "r") as f:
        for line in f:
            match = LOG_PATTERN.match(line.strip())
            if not match:
                malformed += 1
                continue
            record = match.groupdict()
            try:
                record["time"] = datetime.strptime(record["timestamp"], TIME_FORMAT)
            except ValueError:  # e.g. month 13 - matches the regex but is not a real date
                malformed += 1
                continue
            records.append(record)
    return records, malformed


def count_failures_by_ip(records):
    """Counter of failed logins per IP."""
    return Counter(r["ip"] for r in records if r["status"] == "FAILED")


def count_failures_by_user(records):
    """Counter of failed logins per username."""
    return Counter(r["user"] for r in records if r["status"] == "FAILED")


def _failures_by_ip(records):
    """Group failure events by IP as time-sorted (time, user) lists."""
    grouped = defaultdict(list)
    for r in records:
        if r["status"] == "FAILED":
            grouped[r["ip"]].append((r["time"], r["user"]))
    for events in grouped.values():
        events.sort()
    return grouped


def find_bursts(records, threshold=FAIL_THRESHOLD, window=WINDOW):
    """Flag IPs with `threshold` or more failures inside any `window`.

    Returns {ip: {"count", "start", "end"}} using the busiest window found.
    """
    flagged = {}
    for ip, events in _failures_by_ip(records).items():
        recent = deque()
        for when, _user in events:
            recent.append(when)
            while when - recent[0] > window:   # drop failures that fell out of the window
                recent.popleft()
            if len(recent) >= threshold:
                if ip not in flagged or len(recent) > flagged[ip]["count"]:
                    flagged[ip] = {"count": len(recent), "start": recent[0], "end": when}
    return flagged


def find_spraying(records, user_threshold=SPRAY_USER_THRESHOLD, window=WINDOW):
    """Flag IPs that fail against `user_threshold` or more different usernames in `window`."""
    flagged = {}
    for ip, events in _failures_by_ip(records).items():
        recent = deque()
        for when, user in events:
            recent.append((when, user))
            while when - recent[0][0] > window:
                recent.popleft()
            users = {u for _t, u in recent}
            if len(users) >= user_threshold:
                if ip not in flagged or len(users) > len(flagged[ip]["users"]):
                    flagged[ip] = {"users": sorted(users), "start": recent[0][0], "end": when}
    return flagged


def main():
    parser = argparse.ArgumentParser(description="Parse an authentication log and flag brute-force activity.")
    parser.add_argument("logfile", nargs="?", default="sample_auth.log",
                        help="path to the log file (default: sample_auth.log)")
    args = parser.parse_args()

    try:
        records, malformed = parse_log(args.logfile)
    except FileNotFoundError:
        print(f"Error: file not found: {args.logfile}")
        return

    success = sum(1 for r in records if r["status"] == "SUCCESS")
    failed = sum(1 for r in records if r["status"] == "FAILED")

    print("--- Summary ---")
    print(f"Total lines read   : {len(records) + malformed}")
    print(f"Parsed lines       : {len(records)}")
    print(f"Successful logins  : {success}")
    print(f"Failed logins      : {failed}")
    print(f"Malformed (skipped): {malformed}")

    print(f"\n--- Top {TOP_N} IPs by failed logins ---")
    for ip, count in count_failures_by_ip(records).most_common(TOP_N):
        print(f"{ip:<16} {count}")

    print(f"\n--- Top {TOP_N} users by failed logins ---")
    for user, count in count_failures_by_user(records).most_common(TOP_N):
        print(f"{user:<16} {count}")

    window_s = int(WINDOW.total_seconds())
    print(f"\n--- ALERTS: {FAIL_THRESHOLD}+ failures within {window_s}s ---")
    bursts = find_bursts(records)
    if not bursts:
        print("None")
    for ip, info in bursts.items():
        print(f"[ALERT] {ip} had {info['count']} failed logins between "
              f"{info['start']:%H:%M:%S} and {info['end']:%H:%M:%S}")

    print(f"\n--- ALERTS: password spraying ({SPRAY_USER_THRESHOLD}+ usernames within {window_s}s) ---")
    spraying = find_spraying(records)
    if not spraying:
        print("None")
    for ip, info in spraying.items():
        print(f"[ALERT] {ip} failed against {len(info['users'])} users "
              f"({', '.join(info['users'])}) between {info['start']:%H:%M:%S} and {info['end']:%H:%M:%S}")


if __name__ == "__main__":
    main()
