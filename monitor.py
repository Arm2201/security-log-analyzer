"""
Live log monitoring module.

Watches a log file the way `tail -f` does: seeks to the end of the
file, then polls for newly appended lines, parses each one as it
arrives, and runs the same detection thresholds as the one-shot
analyzer (5 failed attempts per IP -> brute force, 3 failed attempts
per user -> targeted account). Alerts print to the terminal the
moment they're triggered, color-coded by risk level, instead of
waiting for the whole file to be read.

Handles basic log rotation/truncation: if the file shrinks, it
reopens from the start.
"""

import os
import time

from colorama import Fore, Style, init as colorama_init

from parser import parse_line
from detector import get_risk_level

colorama_init(autoreset=True)

RISK_COLORS = {
    "CRITICAL": Fore.MAGENTA,
    "HIGH": Fore.RED,
    "MEDIUM": Fore.YELLOW,
    "LOW": Fore.CYAN,
}


def _color(risk, text):
    return f"{RISK_COLORS.get(risk, '')}{text}{Style.RESET_ALL}"


def follow(file_path, poll_interval=1.0):
    """Generator that yields new lines appended to file_path, similar to
    `tail -f`. Starts at the end of the file so only NEW activity is
    surfaced. Detects truncation/rotation and reopens from the start."""
    file = open(file_path, "r")
    file.seek(0, os.SEEK_END)

    try:
        while True:
            line = file.readline()

            if not line:
                try:
                    if os.stat(file_path).st_size < file.tell():
                        file.close()
                        file = open(file_path, "r")
                except FileNotFoundError:
                    pass

                time.sleep(poll_interval)
                continue

            yield line
    finally:
        file.close()


class LiveMonitor:
    """Tracks failed-login counts across a live session and raises each
    alert exactly once, the moment it first crosses a detection
    threshold."""

    def __init__(self):
        self.failed_by_ip = {}
        self.failed_by_user = {}
        self.alerted_ips = set()
        self.alerted_users = set()

    def process_event(self, event):
        """Feed one parsed event in; return a list of newly triggered
        alerts (empty most of the time)."""
        new_alerts = []

        if event["status"] != "FAILED":
            return new_alerts

        ip = event["ip"]
        user = event["user"]

        self.failed_by_ip[ip] = self.failed_by_ip.get(ip, 0) + 1
        self.failed_by_user[user] = self.failed_by_user.get(user, 0) + 1

        ip_attempts = self.failed_by_ip[ip]
        user_attempts = self.failed_by_user[user]

        if ip_attempts >= 5 and ip not in self.alerted_ips:
            self.alerted_ips.add(ip)
            new_alerts.append({
                "type": "Brute Force Attack",
                "ip": ip,
                "attempts": ip_attempts,
                "risk": get_risk_level(ip_attempts),
            })

        if user_attempts >= 3 and user not in self.alerted_users:
            self.alerted_users.add(user)
            new_alerts.append({
                "type": "Targeted Account",
                "user": user,
                "attempts": user_attempts,
                "risk": get_risk_level(user_attempts),
            })

        return new_alerts


def _print_alert(alert):
    risk = alert["risk"]
    print(_color(risk, f"[ALERT] {alert['type']}"))

    if "ip" in alert:
        print(f"  IP Address : {alert['ip']}")
    if "user" in alert:
        print(f"  Username   : {alert['user']}")

    print(f"  Attempts   : {alert['attempts']}")
    print(f"  Risk Level : {_color(risk, risk)}")
    print("-" * 50)


def watch_log(file_path, poll_interval=1.0):
    """Continuously monitor file_path for new login events and print
    alerts the moment they're detected. Runs until interrupted
    (Ctrl+C)."""
    print("=" * 50)
    print("   LIVE SECURITY LOG MONITOR")
    print("=" * 50)
    print(f"Watching: {file_path}")
    print("Press Ctrl+C to stop.\n")

    monitor = LiveMonitor()

    try:
        for line in follow(file_path, poll_interval=poll_interval):
            event = parse_line(line)
            if not event:
                continue

            for alert in monitor.process_event(event):
                _print_alert(alert)
    except KeyboardInterrupt:
        print("\nStopped monitoring.")
