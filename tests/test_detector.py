import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from detector import get_risk_level, detect_brute_force, detect_targeted_accounts


def make_event(status, user, ip):
    return {
        "date": "2026-07-09",
        "time": "09:00:00",
        "event": "LOGIN",
        "status": status,
        "user": user,
        "ip": ip,
    }


class TestGetRiskLevel:
    def test_low_below_three(self):
        assert get_risk_level(1) == "LOW"
        assert get_risk_level(2) == "LOW"

    def test_medium_at_three_to_four(self):
        assert get_risk_level(3) == "MEDIUM"
        assert get_risk_level(4) == "MEDIUM"

    def test_high_at_five_to_nine(self):
        assert get_risk_level(5) == "HIGH"
        assert get_risk_level(9) == "HIGH"

    def test_critical_at_ten_plus(self):
        assert get_risk_level(10) == "CRITICAL"
        assert get_risk_level(25) == "CRITICAL"


class TestDetectBruteForce:
    def test_no_alert_below_threshold(self):
        events = [make_event("FAILED", "root", "1.2.3.4") for _ in range(4)]
        assert detect_brute_force(events) == []

    def test_alert_at_threshold(self):
        events = [make_event("FAILED", "root", "1.2.3.4") for _ in range(5)]
        alerts = detect_brute_force(events)
        assert len(alerts) == 1
        assert alerts[0]["type"] == "Brute Force Attack"
        assert alerts[0]["ip"] == "1.2.3.4"
        assert alerts[0]["attempts"] == 5
        assert alerts[0]["risk"] == "HIGH"

    def test_successful_logins_are_ignored(self):
        events = [make_event("SUCCESS", "root", "1.2.3.4") for _ in range(10)]
        assert detect_brute_force(events) == []

    def test_tracks_multiple_ips_independently(self):
        events = (
            [make_event("FAILED", "root", "1.1.1.1") for _ in range(5)]
            + [make_event("FAILED", "admin", "2.2.2.2") for _ in range(2)]
        )
        alerts = detect_brute_force(events)
        assert len(alerts) == 1
        assert alerts[0]["ip"] == "1.1.1.1"


class TestDetectTargetedAccounts:
    def test_no_alert_below_threshold(self):
        events = [make_event("FAILED", "admin", "1.2.3.4") for _ in range(2)]
        assert detect_targeted_accounts(events) == []

    def test_alert_at_threshold_across_different_ips(self):
        events = [
            make_event("FAILED", "admin", "1.1.1.1"),
            make_event("FAILED", "admin", "2.2.2.2"),
            make_event("FAILED", "admin", "3.3.3.3"),
        ]
        alerts = detect_targeted_accounts(events)
        assert len(alerts) == 1
        assert alerts[0]["type"] == "Targeted Account"
        assert alerts[0]["user"] == "admin"
        assert alerts[0]["attempts"] == 3
        assert alerts[0]["risk"] == "MEDIUM"

    def test_successful_logins_are_ignored(self):
        events = [make_event("SUCCESS", "admin", "1.2.3.4") for _ in range(5)]
        assert detect_targeted_accounts(events) == []
