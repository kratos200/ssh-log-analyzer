import re
from dataclasses import dataclass
from datetime import datetime

SYSLOG_PREFIX = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) sshd\[\d+\]: (?P<msg>.*)$")
ISO_PREFIX = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\S* (?P<host>\S+) sshd\[\d+\]: (?P<msg>.*)$")

PATTERNS = [
    ("failed", re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")),
    ("accepted", re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")),
    ("invalid_user", re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+)(?: port (?P<port>\d+))?")),
]


@dataclass
class Event:
    timestamp: datetime
    kind: str
    user: str
    ip: str
    host: str


def parse_timestamp(raw, year):
    if "T" in raw:
        return datetime.strptime(raw, "%Y-%m-%dT%H:%M:%S")
    return datetime.strptime(f"{year} {' '.join(raw.split())}", "%Y %b %d %H:%M:%S")


def parse_line(line, year):
    line = line.strip()
    match = SYSLOG_PREFIX.match(line) or ISO_PREFIX.match(line)
    if not match:
        return None

    message = match["msg"]
    for kind, pattern in PATTERNS:
        found = pattern.search(message)
        if found:
            return Event(
                timestamp=parse_timestamp(match["ts"], year),
                kind=kind,
                user=found["user"] or "(blank)",
                ip=found["ip"],
                host=match["host"],
            )
    return None


def parse_file(path, year):
    events = []
    with open(path, encoding="utf-8", errors="replace") as log:
        for line in log:
            event = parse_line(line, year)
            if event:
                events.append(event)
    return events
