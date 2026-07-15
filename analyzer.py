import argparse

from parser import parse_log
from detector import detect_brute_force, detect_targeted_accounts
from report import (
    generate_report,
    save_text_report,
    save_json_report,
    save_csv_report,
)
from monitor import watch_log


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="analyzer.py",
        description="Analyze authentication logs for suspicious login activity.",
    )
    parser.add_argument(
        "log_file",
        help="Path to a log file (custom demo format or real Linux "
             "auth.log/syslog format).",
    )
    parser.add_argument(
        "-w", "--watch",
        action="store_true",
        help="Live-monitor the log file for new entries (like `tail -f`) "
             "instead of doing a single one-shot analysis.",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="Polling interval in seconds when using --watch (default: 1.0).",
    )
    return parser


def run_one_shot(log_file):
    events = parse_log(log_file)

    alerts = []
    alerts.extend(detect_brute_force(events))
    alerts.extend(detect_targeted_accounts(events))

    generate_report(events, alerts)
    save_text_report(events, alerts)
    save_json_report(events, alerts)
    save_csv_report(alerts)


def main():
    args = build_arg_parser().parse_args()

    if args.watch:
        watch_log(args.log_file, poll_interval=args.interval)
    else:
        run_one_shot(args.log_file)


if __name__ == "__main__":
    main()
