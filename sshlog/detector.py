from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import timedelta


@dataclass
class Alert:
    severity: str
    kind: str
    ip: str
    detail: str
    first_seen: object
    last_seen: object


def detect_brute_force(events, threshold, window_minutes):
    window = timedelta(minutes=window_minutes)
    failures_by_ip = defaultdict(list)
    for event in events:
        if event.kind == "failed":
            failures_by_ip[event.ip].append(event.timestamp)

    alerts = []
    for ip, times in failures_by_ip.items():
        times.sort()
        recent = deque()
        peak = 0
        peak_start = peak_end = None
        for moment in times:
            recent.append(moment)
            while moment - recent[0] > window:
                recent.popleft()
            if len(recent) > peak:
                peak, peak_start, peak_end = len(recent), recent[0], moment
        if peak >= threshold:
            alerts.append(Alert(
                severity="HIGH",
                kind="brute_force",
                ip=ip,
                detail=f"{peak} failed logins within {window_minutes} min ({len(times)} total)",
                first_seen=peak_start,
                last_seen=peak_end,
            ))
    return alerts


def detect_user_spraying(events, min_users):
    users_by_ip = defaultdict(set)
    times_by_ip = defaultdict(list)
    for event in events:
        if event.kind in ("failed", "invalid_user"):
            users_by_ip[event.ip].add(event.user)
            times_by_ip[event.ip].append(event.timestamp)

    alerts = []
    for ip, users in users_by_ip.items():
        if len(users) >= min_users:
            sample = ", ".join(sorted(users)[:5])
            alerts.append(Alert(
                severity="MEDIUM",
                kind="username_spraying",
                ip=ip,
                detail=f"tried {len(users)} different usernames (e.g. {sample})",
                first_seen=min(times_by_ip[ip]),
                last_seen=max(times_by_ip[ip]),
            ))
    return alerts


def detect_success_after_failures(events, min_failures):
    failures_so_far = defaultdict(int)
    alerts = []
    for event in sorted(events, key=lambda e: e.timestamp):
        if event.kind == "failed":
            failures_so_far[event.ip] += 1
        elif event.kind == "accepted" and failures_so_far[event.ip] >= min_failures:
            alerts.append(Alert(
                severity="CRITICAL",
                kind="possible_compromise",
                ip=event.ip,
                detail=f"logged in as '{event.user}' after {failures_so_far[event.ip]} failed attempts",
                first_seen=event.timestamp,
                last_seen=event.timestamp,
            ))
    return alerts


SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}


def run_all(events, threshold=10, window_minutes=5, spray_users=5, compromise_failures=5):
    alerts = (
        detect_success_after_failures(events, compromise_failures)
        + detect_brute_force(events, threshold, window_minutes)
        + detect_user_spraying(events, spray_users)
    )
    return sorted(alerts, key=lambda a: (SEVERITY_ORDER[a.severity], a.first_seen))
