import argparse
import sys
from datetime import datetime

from sshlog.detector import run_all
from sshlog.parser import parse_file
from sshlog.report import print_report, summarize, write_csv, write_json


def main():
    parser = argparse.ArgumentParser(description="Detect SSH attacks in Linux auth logs.")
    parser.add_argument("logfile", help="path to auth.log or secure log")
    parser.add_argument("--threshold", type=int, default=10, help="failed logins that count as brute force")
    parser.add_argument("--window", type=int, default=5, help="brute force time window in minutes")
    parser.add_argument("--spray-users", type=int, default=5, help="distinct usernames that count as spraying")
    parser.add_argument("--year", type=int, default=datetime.now().year, help="year for syslog timestamps")
    parser.add_argument("--json", help="save full report as JSON")
    parser.add_argument("--csv", help="save alerts as CSV")
    args = parser.parse_args()

    try:
        events = parse_file(args.logfile, args.year)
    except FileNotFoundError:
        sys.exit(f"Log file not found: {args.logfile}")

    if not events:
        sys.exit("No SSH events found in that file.")

    alerts = run_all(events, args.threshold, args.window, args.spray_users)
    summary = summarize(events, alerts)
    print_report(summary)

    if args.json:
        write_json(summary, args.json)
        print(f"JSON report saved to {args.json}")
    if args.csv:
        write_csv(alerts, args.csv)
        print(f"Alerts saved to {args.csv}")


if __name__ == "__main__":
    main()
