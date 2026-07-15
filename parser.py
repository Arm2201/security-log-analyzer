"""
Log parsing module.

Supports two input formats:

1. Custom demo format (used by sample_logs/auth.log in this repo):
   2026-07-09 09:01:05 LOGIN FAILED user=root ip=185.10.1.4

2. Real Linux authentication log format (syslog, e.g. /var/log/auth.log
   on Debian/Ubuntu systems), for OpenSSH sshd entries such as:
   Jul 14 08:22:13 web01 sshd[1234]: Failed password for root from 185.10.1.4 port 51234 ssh2
   Jul 14 08:22:15 web01 sshd[1234]: Accepted password for ubuntu from 192.168.1.5 port 51240 ssh2
   Jul 14 08:23:05 web01 sshd[5678]: Invalid user test from 185.10.1.4 port 51235 ssh2
   Jul 14 08:23:07 web01 sshd[1234]: Failed password for invalid user admin from 45.77.22.8 port 22 ssh2

The parser auto-detects which format each line is in, so a single log
file can even mix both. Lines that don't match a known pattern are
skipped rather than crashing the whole run.
"""

import re

# --- Custom demo format ---------------------------------------------------
CUSTOM_PATTERN = re.compile(
    r"^(?P<date>\S+)\s+(?P<time>\S+)\s+(?P<event>\S+)\s+(?P<status>\S+)\s+"
    r"user=(?P<user>\S+)\s+ip=(?P<ip>\S+)"
)

# --- Real Linux syslog / sshd auth.log format -----------------------------
SYSLOG_PREFIX = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd(\[\d+\])?:\s+(?P<message>.*)$"
)

SYSLOG_FAILED_PASSWORD = re.compile(
    r"^Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port \d+"
)

SYSLOG_ACCEPTED_PASSWORD = re.compile(
    r"^Accepted (password|publickey) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port \d+"
)

SYSLOG_INVALID_USER = re.compile(
    r"^Invalid user (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)( port \d+)?"
)


def _parse_custom_line(line):
    match = CUSTOM_PATTERN.match(line)
    if not match:
        return None
    return {
        "date": match.group("date"),
        "time": match.group("time"),
        "event": match.group("event"),
        "status": match.group("status").upper(),
        "user": match.group("user"),
        "ip": match.group("ip"),
        "source_format": "custom",
    }


def _parse_syslog_line(line):
    prefix = SYSLOG_PREFIX.match(line)
    if not prefix:
        return None

    message = prefix.group("message")

    failed = SYSLOG_FAILED_PASSWORD.match(message)
    if failed:
        return {
            "date": f"{prefix.group('month')} {prefix.group('day')}",
            "time": prefix.group("time"),
            "event": "LOGIN",
            "status": "FAILED",
            "user": failed.group("user"),
            "ip": failed.group("ip"),
            "source_format": "syslog",
        }

    invalid = SYSLOG_INVALID_USER.match(message)
    if invalid:
        return {
            "date": f"{prefix.group('month')} {prefix.group('day')}",
            "time": prefix.group("time"),
            "event": "LOGIN",
            "status": "FAILED",
            "user": invalid.group("user"),
            "ip": invalid.group("ip"),
            "source_format": "syslog",
        }

    accepted = SYSLOG_ACCEPTED_PASSWORD.match(message)
    if accepted:
        return {
            "date": f"{prefix.group('month')} {prefix.group('day')}",
            "time": prefix.group("time"),
            "event": "LOGIN",
            "status": "SUCCESS",
            "user": accepted.group("user"),
            "ip": accepted.group("ip"),
            "source_format": "syslog",
        }

    return None


def parse_line(line):
    """Parse a single log line into an event dict, or None if it doesn't
    match a known format (or is blank)."""
    line = line.strip()
    if not line:
        return None
    return _parse_custom_line(line) or _parse_syslog_line(line)


def parse_log(file_path):
    """Parse an entire log file (custom demo format, real Linux
    auth.log/syslog format, or a mix of both) into a list of event dicts."""
    events = []
    with open(file_path, "r") as file:
        for line in file:
            event = parse_line(line)
            if event:
                events.append(event)
    return events
