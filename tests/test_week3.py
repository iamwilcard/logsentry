import csv
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import logsentry3 as ls

HERE = os.path.dirname(__file__)
LINUX_SAMPLE = os.path.join(HERE, "..", "sample_auth_linux.log")
SIMPLE_SAMPLE = os.path.join(HERE, "..", "sample_auth3.log")


def write(tmp_path, lines, name="test.log"):
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n")
    return str(path)


# ---------- parsers ----------

def test_auth_failed_password():
    line = "Dec  1 08:15:32 ubuntu-vm sshd[1234]: Failed password for bob from 192.168.1.50 port 52114 ssh2"
    r = ls.parse_auth_line(line, 2026)
    assert r["user"] == "bob" and r["ip"] == "192.168.1.50" and r["status"] == "FAILED"
    assert (r["time"].month, r["time"].day, r["time"].hour) == (12, 1, 8)


def test_auth_invalid_user_keeps_real_username():
    line = "Dec  1 08:15:32 ubuntu-vm sshd[1234]: Failed password for invalid user admin from 192.168.1.50 port 1 ssh2"
    assert ls.parse_auth_line(line, 2026)["user"] == "admin"


def test_auth_accepted_login():
    line = "Dec 12 08:15:32 ubuntu-vm sshd[1234]: Accepted publickey for alice from 192.168.1.10 port 22 ssh2"
    r = ls.parse_auth_line(line, 2026)
    assert r["status"] == "SUCCESS" and r["time"].day == 12


def test_auth_ignores_non_login_lines():
    assert ls.parse_auth_line("Dec  1 08:00:01 ubuntu-vm CRON[900]: session opened for user root", 2026) is None
    assert ls.parse_auth_line("garbage", 2026) is None


def test_simple_parser_still_works():
    r = ls.parse_simple_line("2026-12-01 08:00:41 LOGIN FAILED user=alice ip=192.168.1.10", 2026)
    assert r["status"] == "FAILED" and r["user"] == "alice"


def test_both_sample_files_parse():
    linux, skipped_linux = ls.parse_file(LINUX_SAMPLE, "auth", 2026)
    simple, skipped_simple = ls.parse_file(SIMPLE_SAMPLE, "simple")
    assert len(linux) > 20 and skipped_linux > 0
    assert len(simple) > 50 and skipped_simple > 0


# ---------- detection through both formats ----------

def test_linux_sample_alerts():
    records, _ = ls.parse_file(LINUX_SAMPLE, "auth", 2026)
    alerts = ls.build_alerts(records)
    by_rule = {(a["ip"], a["rule"]) for a in alerts}
    assert ("192.168.1.250", ls.RULE_BRUTE) in by_rule
    assert ("192.168.1.133", ls.RULE_SPRAY) in by_rule
    assert not any(a["ip"] == "192.168.1.77" for a in alerts)   # slow IP is not flagged


# ---------- bad input ----------

def test_missing_file_raises():
    with pytest.raises(FileNotFoundError):
        ls.parse_file("does_not_exist.log")


def test_empty_file_raises_logerror(tmp_path):
    path = write(tmp_path, [])
    (tmp_path / "test.log").write_text("")
    with pytest.raises(ls.LogError):
        ls.parse_file(path)


def test_binary_junk_does_not_crash(tmp_path):
    path = tmp_path / "junk.log"
    path.write_bytes(os.urandom(500))
    records, skipped = ls.parse_file(str(path))
    assert records == []


def test_main_missing_file_prints_message_not_traceback(capsys):
    assert ls.main(["nope.log"]) == 1
    err = capsys.readouterr().err
    assert "file not found" in err and "Traceback" not in err


def test_main_empty_file_message(tmp_path, capsys):
    path = tmp_path / "empty.log"
    path.write_text("")
    assert ls.main([str(path), "--out-dir", str(tmp_path)]) == 1
    assert "empty" in capsys.readouterr().err


def test_main_wrong_format_message(capsys, tmp_path):
    assert ls.main([SIMPLE_SAMPLE, "--format", "auth", "--out-dir", str(tmp_path)]) == 1
    assert "--format" in capsys.readouterr().err


def test_main_permission_error_message(monkeypatch, capsys):
    def deny(*a, **k):
        raise PermissionError
    monkeypatch.setattr(ls, "parse_file", deny)
    assert ls.main(["x.log"]) == 1
    assert "sudo" in capsys.readouterr().err


# ---------- export ----------

def test_export_writes_csv_and_json(tmp_path):
    records, _ = ls.parse_file(LINUX_SAMPLE, "auth", 2026)
    alerts = ls.build_alerts(records)
    csv_path, json_path = ls.export_alerts(alerts, str(tmp_path))

    with open(csv_path, newline="") as f:
        rows = list(csv.DictReader(f))
    assert list(rows[0].keys()) == ["time", "ip", "user", "count", "rule"]
    assert len(rows) == len(alerts)

    with open(json_path) as f:
        data = json.load(f)
    assert data == alerts


def test_export_with_no_alerts_still_writes_header(tmp_path):
    csv_path, json_path = ls.export_alerts([], str(tmp_path))
    assert open(csv_path).read().strip() == "time,ip,user,count,rule"
    assert json.load(open(json_path)) == []


def test_end_to_end_main(tmp_path):
    assert ls.main([LINUX_SAMPLE, "--format", "auth", "--year", "2026", "--out-dir", str(tmp_path)]) == 0
    assert (tmp_path / "alerts.csv").exists() and (tmp_path / "alerts.json").exists()
