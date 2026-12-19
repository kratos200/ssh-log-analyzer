import csv
import json
from collections import Counter


def summarize(events, alerts):
    failed = [e for e in events if e.kind == "failed"]
    accepted = [e for e in events if e.kind == "accepted"]
    return {
        "total_events": len(events),
        "failed_attempts": len(failed),
        "successful_logins": len(accepted),
        "unique_attacker_ips": len({e.ip for e in failed}),
        "top_ips": Counter(e.ip for e in failed).most_common(10),
        "top_usernames": Counter(e.user for e in failed).most_common(10),
        "attempts_by_hour": dict(sorted(Counter(e.timestamp.hour for e in failed).items())),
        "alerts": alerts,
    }


def bar(count, biggest, width=30):
    return "#" * max(1, round(count / biggest * width)) if count else ""


def print_report(summary):
    print("=" * 60)
    print("SSH LOG ANALYSIS REPORT")
    print("=" * 60)
    print(f"Events parsed:        {summary['total_events']}")
    print(f"Failed attempts:      {summary['failed_attempts']}")
    print(f"Successful logins:    {summary['successful_logins']}")
    print(f"Unique attacker IPs:  {summary['unique_attacker_ips']}")

    print("\nTop attacking IPs")
    for ip, count in summary["top_ips"]:
        print(f"  {ip:<18} {count:>6}")

    print("\nMost targeted usernames")
    for user, count in summary["top_usernames"]:
        print(f"  {user:<18} {count:>6}")

    hours = summary["attempts_by_hour"]
    if hours:
        print("\nFailed attempts by hour")
        biggest = max(hours.values())
        for hour, count in hours.items():
            print(f"  {hour:02d}:00  {count:>5}  {bar(count, biggest)}")

    alerts = summary["alerts"]
    print(f"\nAlerts ({len(alerts)})")
    if not alerts:
        print("  None")
    for alert in alerts:
        print(f"  [{alert.severity}] {alert.kind} from {alert.ip}: {alert.detail}")
        print(f"      {alert.first_seen:%Y-%m-%d %H:%M:%S} to {alert.last_seen:%Y-%m-%d %H:%M:%S}")
    print()


def alert_rows(alerts):
    return [{
        "severity": a.severity,
        "type": a.kind,
        "ip": a.ip,
        "detail": a.detail,
        "first_seen": a.first_seen.isoformat(),
        "last_seen": a.last_seen.isoformat(),
    } for a in alerts]


def write_json(summary, path):
    output = {**summary, "alerts": alert_rows(summary["alerts"])}
    with open(path, "w", encoding="utf-8") as out:
        json.dump(output, out, indent=2)


def write_csv(alerts, path):
    rows = alert_rows(alerts)
    fields = ["severity", "type", "ip", "detail", "first_seen", "last_seen"]
    with open(path, "w", newline="", encoding="utf-8") as out:
        writer = csv.DictWriter(out, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
