import sys

from parser import parse_log
from detector import detect_brute_force, detect_targeted_accounts
from report import (
    generate_report,
    save_text_report,
    save_json_report,
    save_csv_report,
)
def main():
    if len(sys.argv) != 2:
        print("Usage: python analyzer.py <log_file>")
        return

    log_file = sys.argv[1]

    events = parse_log(log_file)

    alerts = []
    alerts.extend(detect_brute_force(events))
    alerts.extend(detect_targeted_accounts(events))

    generate_report(events, alerts)
    save_text_report(events, alerts)
    save_json_report(events, alerts)
    save_csv_report(alerts)

if __name__ == "__main__":
    main()