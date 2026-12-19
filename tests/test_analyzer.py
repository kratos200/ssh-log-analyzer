import unittest
from datetime import datetime, timedelta

from sshlog.detector import detect_brute_force, detect_success_after_failures, detect_user_spraying
from sshlog.parser import Event, parse_line


def make_event(kind, ip, user="root", seconds=0):
    return Event(datetime(2026, 12, 18, 3, 0) + timedelta(seconds=seconds), kind, user, ip, "host")


class ParserTests(unittest.TestCase):
    def test_failed_invalid_user(self):
        event = parse_line("Dec 18 03:14:07 web sshd[1234]: Failed password for invalid user admin from 1.2.3.4 port 5555 ssh2", 2026)
        self.assertEqual((event.kind, event.user, event.ip), ("failed", "admin", "1.2.3.4"))

    def test_accepted_publickey(self):
        event = parse_line("Dec  8 09:01:00 web sshd[99]: Accepted publickey for kwesi from 10.0.0.5 port 40000 ssh2", 2026)
        self.assertEqual((event.kind, event.user, event.timestamp.day), ("accepted", "kwesi", 8))

    def test_iso_timestamp(self):
        event = parse_line("2026-12-18T03:14:07.123456-05:00 web sshd[1]: Failed password for root from 5.6.7.8 port 22 ssh2", 2026)
        self.assertEqual(event.timestamp, datetime(2026, 12, 18, 3, 14, 7))

    def test_ignores_unrelated_lines(self):
        self.assertIsNone(parse_line("Dec 18 03:14:07 web CRON[5]: session opened for user root", 2026))


class DetectorTests(unittest.TestCase):
    def test_brute_force_inside_window(self):
        events = [make_event("failed", "9.9.9.9", seconds=i * 10) for i in range(12)]
        self.assertEqual(len(detect_brute_force(events, threshold=10, window_minutes=5)), 1)

    def test_slow_attempts_are_not_brute_force(self):
        events = [make_event("failed", "9.9.9.9", seconds=i * 600) for i in range(12)]
        self.assertEqual(detect_brute_force(events, threshold=10, window_minutes=5), [])

    def test_user_spraying(self):
        events = [make_event("failed", "8.8.8.8", user=f"user{i}") for i in range(6)]
        self.assertEqual(len(detect_user_spraying(events, min_users=5)), 1)

    def test_success_after_failures(self):
        events = [make_event("failed", "7.7.7.7", seconds=i) for i in range(6)]
        events.append(make_event("accepted", "7.7.7.7", seconds=10))
        alerts = detect_success_after_failures(events, min_failures=5)
        self.assertEqual(alerts[0].severity, "CRITICAL")


if __name__ == "__main__":
    unittest.main()
