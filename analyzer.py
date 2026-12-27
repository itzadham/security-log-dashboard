"""Parse ISO-8601 OpenSSH authentication events and identify suspicious activity."""
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
import ipaddress
import re

PATTERN = re.compile(
    r"^(?P<time>\S+)\s+\S+\s+sshd(?:\[\d+\])?:\s+"
    r"(?P<status>Failed|Accepted) password for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+) port \d+"
)

@dataclass(frozen=True)
class Event:
    time: datetime
    status: str
    user: str
    ip: str

@dataclass(frozen=True)
class Alert:
    time: datetime
    ip: str
    user: str
    severity: str
    reason: str

def parse_logs(lines):
    events, skipped = [], 0
    for line in lines:
        if not line.strip():
            continue
        match = PATTERN.match(line.strip())
        if not match:
            skipped += 1
            continue
        try:
            time = datetime.fromisoformat(match["time"].replace("Z", "+00:00"))
            if time.tzinfo is None:
                raise ValueError("Timezone required")
            ip = str(ipaddress.ip_address(match["ip"]))
        except ValueError:
            skipped += 1
            continue
        events.append(Event(time, match["status"], match["user"], ip))
    return sorted(events, key=lambda e: e.time), skipped

def detect_alerts(events, threshold=5, window_minutes=5):
    if threshold < 2 or window_minutes < 1:
        raise ValueError("Invalid detection settings")
    failures = defaultdict(deque)
    alerted = set()
    alerts = []
    window = timedelta(minutes=window_minutes)
    for event in sorted(events, key=lambda e: e.time):
        queue = failures[event.ip]
        while queue and event.time - queue[0].time > window:
            queue.popleft()
            if len(queue) < threshold:
                alerted.discard(event.ip)
        if event.status == "Failed":
            queue.append(event)
            if len(queue) >= threshold and event.ip not in alerted:
                alerts.append(Alert(event.time, event.ip, event.user, "Medium",
                                    f"{len(queue)} failed logins within {window_minutes} minutes"))
                alerted.add(event.ip)
        elif event.status == "Accepted":
            same_user = sum(item.user == event.user for item in queue)
            if same_user >= threshold:
                alerts.append(Alert(event.time, event.ip, event.user, "High",
                                    "Successful login after repeated failures for the same user"))
                queue.clear()
                alerted.discard(event.ip)
    return alerts
