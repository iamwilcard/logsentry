"""logsentry3.py - parse auth logs in two formats, flag brute-force activity,
and export alerts to CSV and JSON.

Only use this on logs from systems you own or have written permission to analyse.
"""
import argparse
import csv
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta

# ---------------- Detection settings (change them here) ----------------
FAIL_THRESHOLD = 5              # failures needed to flag an IP...
WINDOW = timedelta(minutes=2)   # ...within this much time
SPRAY_USER_THRESHOLD = 4        # distinct usernames failed by one IP in the window
TOP_N = 5                       # rows in the "top failures" tables
# -----------------------------------------------------------------------

RULE_BRUTE = "brute_force"
RULE_SPRAY = "password_spraying"
ALERT_FIELDS = ["time", "ip", "user", "count", "rule"]


class LogError(Exception):
    """A problem with the log file that we can explain to the user."""


# ------------------------------ parsers ------------------------------

SIMPLE_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"LOGIN (?P<status>SUCCESS|FAILED) "
    r"user=(?P<user>\w+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})$"
)

# Example: Dec  1 08:15:32 ubuntu-vm sshd[1234]: Failed password for invalid user admin from 192.168.1.50 port 52114 ssh2
AUTH_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<clock>\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) (?P<method>[\w-]+) for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)


def parse_simple_line(line, year):
    """Parse the project's simple format. Return a record dict, or None."""
    match = SIMPLE_PATTERN.match(line)
    if not match:
        return None
    try:
        when = datetime.strptime(match["timestamp"], "%Y-%m-%d %H:%M:%S")
    except ValueError:      # looks right but is not a real date/time
        return None
    return {"time": when, "user": match["user"], "ip": match["ip"], "status": match["status"]}


def parse_auth_line(line, year):
    """Parse a Linux auth.log (sshd) line. Return a record dict, or None.

    auth.log has no year in it, so the year comes from the --year option.
    """
    match = AUTH_PATTERN.match(line)
    if not match:
        return None
    try:
        when = datetime.strptime(
            f"{year} {match['month']} {match['day']} {match['clock']}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    status = "FAILED" if match["result"] == "Failed" else "SUCCESS"
    return {"time": when, "user": match["user"], "ip": match["ip"], "status": status}


PARSERS = {"simple": parse_simple_line, "auth": parse_auth_line}


def parse_file(path, fmt="simple", year=None):
    """Read a log file. Return (records, skipped_count).

    Raises FileNotFoundError, IsADirectoryError, PermissionError or LogError
    for problems the caller should explain.
    """
    parse_line = PARSERS[fmt]
    year = year or datetime.now().year
    records, skipped, total = [], 0, 0
    # errors="replace" means odd bytes become '?' instead of crashing the script
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            total += 1
            record = parse_line(line, year)
            if record is None:
                skipped += 1
            else:
                records.append(record)
    if total == 0:
        raise LogError(f"'{path}' is empty - there is nothing to analyse.")
    return records, skipped


# ----------------------------- detection -----------------------------

def count_failures_by_ip(records):
    return Counter(r["ip"] for r in records if r["status"] == "FAILED")


def count_failures_by_user(records):
    return Counter(r["user"] for r in records if r["status"] == "FAILED")


def _failures_by_ip(records):
    grouped = defaultdict(list)
    for r in records:
        if r["status"] == "FAILED":
            grouped[r["ip"]].append((r["time"], r["user"]))
    for events in grouped.values():
        events.sort()
    return grouped


def find_bursts(records, threshold=FAIL_THRESHOLD, window=WINDOW):
    """Flag IPs with `threshold`+ failures inside any `window`. Returns {ip: info}."""
    flagged = {}
    for ip, events in _failures_by_ip(records).items():
        recent = deque()
        for when, user in events:
            recent.append((when, user))
            while when - recent[0][0] > window:
                recent.popleft()
            if len(recent) >= threshold:
                if ip not in flagged or len(recent) > flagged[ip]["count"]:
                    flagged[ip] = {"count": len(recent), "start": recent[0][0], "end": when,
                                   "users": sorted({u for _t, u in recent})}
    return flagged


def find_spraying(records, user_threshold=SPRAY_USER_THRESHOLD, window=WINDOW):
    """Flag IPs failing against `user_threshold`+ different usernames in `window`."""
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


def build_alerts(records, threshold=FAIL_THRESHOLD, window=WINDOW,
                 user_threshold=SPRAY_USER_THRESHOLD):
    """Run all rules and return a list of alert dicts (time, ip, user, count, rule)."""
    alerts = []
    for ip, info in find_bursts(records, threshold, window).items():
        alerts.append({"time": info["start"].strftime("%Y-%m-%d %H:%M:%S"), "ip": ip,
                       "user": ",".join(info["users"]), "count": info["count"], "rule": RULE_BRUTE})
    for ip, info in find_spraying(records, user_threshold, window).items():
        alerts.append({"time": info["start"].strftime("%Y-%m-%d %H:%M:%S"), "ip": ip,
                       "user": ",".join(info["users"]), "count": len(info["users"]), "rule": RULE_SPRAY})
    alerts.sort(key=lambda a: (a["time"], a["ip"], a["rule"]))
    return alerts


# ------------------------------ output ------------------------------

def export_alerts(alerts, out_dir="."):
    """Write alerts.csv and alerts.json. Return the two paths."""
    os.makedirs(out_dir, exist_ok=True)
    csv_path = os.path.join(out_dir, "alerts.csv")
    json_path = os.path.join(out_dir, "alerts.json")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=ALERT_FIELDS)
        writer.writeheader()
        writer.writerows(alerts)
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(alerts, f, indent=2)
    return csv_path, json_path


def format_table(rows, headers):
    """Return a simple aligned text table."""
    rows = [[str(c) for c in row] for row in rows]
    widths = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h)
              for i, h in enumerate(headers)]
    line = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    out = [line, "| " + " | ".join(h.ljust(w) for h, w in zip(headers, widths)) + " |", line]
    for r in rows:
        out.append("| " + " | ".join(c.ljust(w) for c, w in zip(r, widths)) + " |")
    out.append(line)
    return "\n".join(out)


def alert_rows(alerts):
    return [[a["time"], a["ip"], a["user"], a["count"], a["rule"]] for a in alerts]


def print_report(records, skipped, alerts):
    success = sum(1 for r in records if r["status"] == "SUCCESS")
    failed = sum(1 for r in records if r["status"] == "FAILED")
    print("\n=== LogSentry Report ===")
    print(format_table([
        ["Lines read", len(records) + skipped],
        ["Parsed login events", len(records)],
        ["Successful logins", success],
        ["Failed logins", failed],
        ["Skipped lines", skipped],
        ["Alerts", len(alerts)],
    ], ["Summary", "Value"]))
    print(f"\nTop {TOP_N} IPs by failed logins")
    print(format_table(count_failures_by_ip(records).most_common(TOP_N), ["IP", "Failures"]))
    print(f"\nTop {TOP_N} users by failed logins")
    print(format_table(count_failures_by_user(records).most_common(TOP_N), ["User", "Failures"]))
    window_s = int(WINDOW.total_seconds())
    print(f"\nAlerts (brute force: {FAIL_THRESHOLD}+ failures in {window_s}s, "
          f"spraying: {SPRAY_USER_THRESHOLD}+ users in {window_s}s)")
    if alerts:
        print(format_table(alert_rows(alerts), ["Time", "IP", "User(s)", "Count", "Rule"]))
    else:
        print("No alerts.")


# ----------------------------- follow mode -----------------------------

def follow(path, fmt, year, records, seen, out_dir, interval=1.0, max_idle=None):
    """Watch `path` for new lines, print new alerts as they appear.

    Stops on Ctrl+C (or after `max_idle` seconds with no new lines, used in tests).
    """
    parse_line = PARSERS[fmt]
    print(f"\nFollowing {path} - press Ctrl+C to stop.")
    idle = 0.0
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                if max_idle is not None and idle >= max_idle:
                    break
                time.sleep(interval)
                idle += interval
                continue
            idle = 0.0
            record = parse_line(line.strip(), year)
            if record is None:
                continue
            records.append(record)
            for alert in build_alerts(records):
                key = (alert["ip"], alert["rule"])
                if key not in seen:
                    seen.add(key)
                    print(f"[ALERT] {alert['rule']} from {alert['ip']} "
                          f"(user(s): {alert['user']}, count: {alert['count']}) at {alert['time']}")
                    export_alerts(build_alerts(records), out_dir)


# -------------------------------- main --------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description="Parse authentication logs and flag brute-force activity.")
    parser.add_argument("logfile", nargs="?", default="sample_auth3.log",
                        help="path to the log file (default: sample_auth3.log)")
    parser.add_argument("--format", choices=sorted(PARSERS), default="simple",
                        help="log format: 'simple' (project format) or 'auth' (Linux auth.log)")
    parser.add_argument("--year", type=int, default=datetime.now().year,
                        help="year to use for auth.log lines, which have no year (default: this year)")
    parser.add_argument("--out-dir", default=".", help="folder for alerts.csv and alerts.json")
    parser.add_argument("--follow", action="store_true",
                        help="keep watching the file and print alerts as new lines appear")
    args = parser.parse_args(argv)

    try:
        records, skipped = parse_file(args.logfile, args.format, args.year)
    except FileNotFoundError:
        print(f"Error: file not found: '{args.logfile}'. Check the path and try again.", file=sys.stderr)
        return 1
    except IsADirectoryError:
        print(f"Error: '{args.logfile}' is a folder, not a log file.", file=sys.stderr)
        return 1
    except PermissionError:
        print(f"Error: no permission to read '{args.logfile}'. "
              "System logs like /var/log/auth.log need sudo, or copy the file first.", file=sys.stderr)
        return 1
    except LogError as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    if not records:
        print(f"Error: no lines in '{args.logfile}' matched the '{args.format}' format "
              f"({skipped} lines skipped). Did you pick the right --format?", file=sys.stderr)
        return 1

    alerts = build_alerts(records)
    print_report(records, skipped, alerts)

    try:
        csv_path, json_path = export_alerts(alerts, args.out_dir)
    except OSError as err:
        print(f"Error: could not write the export files: {err}", file=sys.stderr)
        return 1
    print(f"\nExported {len(alerts)} alert(s) to {csv_path} and {json_path}")

    if args.follow:
        seen = {(a["ip"], a["rule"]) for a in alerts}
        try:
            follow(args.logfile, args.format, args.year, records, seen, args.out_dir)
        except KeyboardInterrupt:
            print("\nStopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
