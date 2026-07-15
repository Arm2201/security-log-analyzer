import os
import sys
import tempfile

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from parser import parse_line, parse_log


class TestCustomFormat:
    def test_parses_success_line(self):
        event = parse_line(
            "2026-07-09 09:00:12 LOGIN SUCCESS user=admin ip=192.168.1.10"
        )
        assert event == {
            "date": "2026-07-09",
            "time": "09:00:12",
            "event": "LOGIN",
            "status": "SUCCESS",
            "user": "admin",
            "ip": "192.168.1.10",
            "source_format": "custom",
        }

    def test_parses_failed_line(self):
        event = parse_line(
            "2026-07-09 09:01:05 LOGIN FAILED user=root ip=185.10.1.4"
        )
        assert event["status"] == "FAILED"
        assert event["user"] == "root"
        assert event["ip"] == "185.10.1.4"


class TestSyslogFormat:
    def test_parses_failed_password(self):
        event = parse_line(
            "Jul 14 08:22:13 web01 sshd[1234]: Failed password for root "
            "from 185.10.1.4 port 51234 ssh2"
        )
        assert event["status"] == "FAILED"
        assert event["user"] == "root"
        assert event["ip"] == "185.10.1.4"
        assert event["source_format"] == "syslog"

    def test_parses_failed_password_invalid_user(self):
        event = parse_line(
            "Jul 14 08:23:07 web01 sshd[1234]: Failed password for invalid "
            "user admin from 45.77.22.8 port 22 ssh2"
        )
        assert event["status"] == "FAILED"
        assert event["user"] == "admin"
        assert event["ip"] == "45.77.22.8"

    def test_parses_invalid_user_without_failed_password_prefix(self):
        event = parse_line(
            "Jul 14 08:23:05 web01 sshd[5678]: Invalid user test from "
            "185.10.1.4 port 51235"
        )
        assert event["status"] == "FAILED"
        assert event["user"] == "test"
        assert event["ip"] == "185.10.1.4"

    def test_parses_accepted_password(self):
        event = parse_line(
            "Jul 14 08:22:15 web01 sshd[1234]: Accepted password for "
            "ubuntu from 192.168.1.5 port 51240 ssh2"
        )
        assert event["status"] == "SUCCESS"
        assert event["user"] == "ubuntu"
        assert event["ip"] == "192.168.1.5"

    def test_parses_accepted_publickey(self):
        event = parse_line(
            "Jul 14 08:06:15 web01 sshd[1012]: Accepted publickey for "
            "deploy from 192.168.1.9 port 51260 ssh2"
        )
        assert event["status"] == "SUCCESS"
        assert event["user"] == "deploy"


class TestEdgeCases:
    def test_blank_line_returns_none(self):
        assert parse_line("") is None
        assert parse_line("   \n") is None

    def test_unrecognized_line_returns_none(self):
        assert parse_line("this is not a log line at all") is None

    def test_parse_log_skips_unrecognized_lines(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".log", delete=False
        ) as f:
            f.write("2026-07-09 09:00:12 LOGIN SUCCESS user=admin ip=192.168.1.10\n")
            f.write("### not a real log line ###\n")
            f.write("2026-07-09 09:01:05 LOGIN FAILED user=root ip=185.10.1.4\n")
            path = f.name

        try:
            events = parse_log(path)
            assert len(events) == 2
        finally:
            os.remove(path)

    def test_parse_log_handles_mixed_formats(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".log", delete=False
        ) as f:
            f.write("2026-07-09 09:00:12 LOGIN SUCCESS user=admin ip=192.168.1.10\n")
            f.write(
                "Jul 14 08:22:13 web01 sshd[1234]: Failed password for root "
                "from 185.10.1.4 port 51234 ssh2\n"
            )
            path = f.name

        try:
            events = parse_log(path)
            assert len(events) == 2
            assert events[0]["source_format"] == "custom"
            assert events[1]["source_format"] == "syslog"
        finally:
            os.remove(path)
