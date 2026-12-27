import unittest
from datetime import datetime, timedelta, timezone
from analyzer import Event, parse_logs, detect_alerts

class AnalyzerTests(unittest.TestCase):
    def test_parser(self):
        lines = [
            "2026-12-20T14:00:00Z host sshd[1]: Failed password for invalid user root from 192.0.2.1 port 22 ssh2",
            "bad line",
            "2026-12-20T14:00:00Z host sshd[1]: Failed password for root from invalid port 22 ssh2",
        ]
        events, skipped = parse_logs(lines)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].user, "root")
        self.assertEqual(skipped, 2)

    def test_burst_and_success(self):
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        events = [Event(start + timedelta(seconds=i), "Failed", "admin", "192.0.2.1") for i in range(5)]
        events.append(Event(start + timedelta(seconds=6), "Accepted", "admin", "192.0.2.1"))
        self.assertEqual([a.severity for a in detect_alerts(events)], ["Medium", "High"])

    def test_spread_out_failures(self):
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        events = [Event(start + timedelta(minutes=i*10), "Failed", "admin", "192.0.2.1") for i in range(6)]
        self.assertEqual(detect_alerts(events), [])

    def test_different_user_not_compromise(self):
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        events = [Event(start + timedelta(seconds=i), "Failed", "alice", "192.0.2.1") for i in range(5)]
        events.append(Event(start + timedelta(seconds=6), "Accepted", "bob", "192.0.2.1"))
        self.assertEqual([a.severity for a in detect_alerts(events)], ["Medium"])

if __name__ == "__main__":
    unittest.main()
