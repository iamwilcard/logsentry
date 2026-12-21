import os
import sys
from datetime import timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import logsentry


def make_log(tmp_path, lines):
    path = tmp_path / "test.log"
    path.write_text("\n".join(lines) + "\n")
    return str(path)


def fail(time, ip="192.168.1.50", user="bob"):
    return f"2026-12-01 {time} LOGIN FAILED user={user} ip={ip}"


def ok(time, ip="192.168.1.50", user="bob"):
    return f"2026-12-01 {time} LOGIN SUCCESS user={user} ip={ip}"


def load(tmp_path, lines):
    records, _bad = logsentry.parse_log(make_log(tmp_path, lines))
    return records


def test_burst_is_flagged(tmp_path):
    records = load(tmp_path, [fail("10:00:00"), fail("10:00:20"), fail("10:00:40"),
                              fail("10:01:00"), fail("10:01:20")])
    assert "192.168.1.50" in logsentry.find_bursts(records)


def test_four_failures_not_flagged(tmp_path):
    records = load(tmp_path, [fail("10:00:00"), fail("10:00:20"),
                              fail("10:00:40"), fail("10:01:00")])
    assert logsentry.find_bursts(records) == {}


def test_five_failures_over_an_hour_not_flagged(tmp_path):
    records = load(tmp_path, [fail("10:00:00"), fail("10:12:00"), fail("10:24:00"),
                              fail("10:36:00"), fail("10:48:00")])
    assert logsentry.find_bursts(records) == {}


def test_failures_on_exact_window_edge_are_flagged(tmp_path):
    records = load(tmp_path, [fail("10:00:00"), fail("10:00:30"), fail("10:01:00"),
                              fail("10:01:30"), fail("10:02:00")])
    assert "192.168.1.50" in logsentry.find_bursts(records)


def test_failures_just_outside_window_not_flagged(tmp_path):
    records = load(tmp_path, [fail("10:00:00"), fail("10:00:30"), fail("10:01:00"),
                              fail("10:01:30"), fail("10:02:01")])
    assert logsentry.find_bursts(records) == {}


def test_unsorted_log_is_still_detected(tmp_path):
    records = load(tmp_path, [fail("10:01:20"), fail("10:00:00"), fail("10:01:00"),
                              fail("10:00:40"), fail("10:00:20")])
    assert "192.168.1.50" in logsentry.find_bursts(records)


def test_successful_logins_are_ignored(tmp_path):
    records = load(tmp_path, [fail("10:00:00"), ok("10:00:10"), fail("10:00:20"),
                              ok("10:00:30"), fail("10:00:40"), ok("10:00:50")])
    assert logsentry.find_bursts(records) == {}


def test_failures_from_different_ips_are_not_combined(tmp_path):
    lines = [fail(f"10:00:{s:02d}", ip=f"192.168.1.{s}") for s in range(0, 50, 10)]
    assert logsentry.find_bursts(load(tmp_path, lines)) == {}


def test_threshold_and_window_can_be_changed(tmp_path):
    records = load(tmp_path, [fail("10:00:00"), fail("10:00:20"), fail("10:00:40")])
    assert logsentry.find_bursts(records) == {}
    assert "192.168.1.50" in logsentry.find_bursts(records, threshold=3)
    assert logsentry.find_bursts(records, threshold=3, window=timedelta(seconds=10)) == {}


def test_count_failures_by_ip(tmp_path):
    records = load(tmp_path, [fail("10:00:00"), fail("10:00:05"), fail("10:00:10", ip="192.168.1.60"),
                              ok("10:00:15")])
    counts = logsentry.count_failures_by_ip(records)
    assert counts["192.168.1.50"] == 2
    assert counts["192.168.1.60"] == 1


def test_password_spraying_is_flagged(tmp_path):
    records = load(tmp_path, [fail("10:00:00", user="alice"), fail("10:00:10", user="bob"),
                              fail("10:00:20", user="carol"), fail("10:00:30", user="dave")])
    assert "192.168.1.50" in logsentry.find_spraying(records)


def test_same_user_repeated_is_not_spraying(tmp_path):
    records = load(tmp_path, [fail(f"10:00:{s:02d}", user="bob") for s in (0, 10, 20, 30)])
    assert logsentry.find_spraying(records) == {}


def test_malformed_and_impossible_dates_are_skipped(tmp_path):
    path = make_log(tmp_path, [fail("10:00:00"), "garbage",
                               "2026-13-45 10:00:00 LOGIN FAILED user=bob ip=192.168.1.50"])
    records, malformed = logsentry.parse_log(path)
    assert len(records) == 1
    assert malformed == 2


def test_sample_log_flags_attacker_and_not_slow_ip():
    sample = os.path.join(os.path.dirname(__file__), "..", "sample_auth.log")
    records, _bad = logsentry.parse_log(sample)
    bursts = logsentry.find_bursts(records)
    assert "192.168.1.250" in bursts
    assert "192.168.1.77" not in bursts
    assert "192.168.1.133" in logsentry.find_spraying(records)

