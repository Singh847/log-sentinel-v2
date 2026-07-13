"""
parsers.py
----------
Turns raw log lines into structured Python dicts ("events").

Two real-world formats are supported:

1. Linux SSH auth log (/var/log/auth.log), e.g.
   Jul 13 02:11:43 web01 sshd[1042]: Failed password for invalid user admin
   from 203.0.113.66 port 51122 ssh2

2. Apache/Nginx "combined" access log, e.g.
   203.0.113.66 - - [13/Jul/2026:02:11:43 +0000] "GET /wp-login.php
   HTTP/1.1" 404 153 "-" "sqlmap/1.7"

Each parser returns a list of event dicts with a common shape:
   {"time": datetime, "ip": str, "kind": ..., plus format-specific fields}
Lines that don't match are skipped (real logs always contain noise).
"""

import re
from datetime import datetime

# ---------------------------------------------------------------- SSH auth

# Example: "Jul 13 02:11:43 web01 sshd[1042]: <message>"
AUTH_LINE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)

FAILED = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
ACCEPTED = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
INVALID_USER = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

MONTHS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1)}


def parse_auth_log(text: str, year: int = 2026) -> list:
    """Parse an SSH auth log into events.

    Auth logs don't include the year, so we accept it as a parameter.
    Event kinds: 'ssh_failed', 'ssh_accepted', 'ssh_invalid_user'.
    """
    events = []
    for line in text.splitlines():
        m = AUTH_LINE.match(line.strip())
        if not m:
            continue
        when = datetime(year, MONTHS[m["month"]], int(m["day"]),
                        *map(int, m["time"].split(":")))
        msg = m["msg"]

        if fm := FAILED.search(msg):
            events.append({"time": when, "ip": fm["ip"],
                           "kind": "ssh_failed", "user": fm["user"]})
        elif am := ACCEPTED.search(msg):
            events.append({"time": when, "ip": am["ip"],
                           "kind": "ssh_accepted", "user": am["user"]})
        elif im := INVALID_USER.search(msg):
            events.append({"time": when, "ip": im["ip"],
                           "kind": "ssh_invalid_user", "user": im["user"]})
    return events


# ------------------------------------------------------------- web access

ACCESS_LINE = re.compile(
    r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)[^"]*"\s+'
    r'(?P<status>\d{3})\s+\S+\s+'
    r'"[^"]*"\s+"(?P<agent>[^"]*)"'
)


def parse_access_log(text: str) -> list:
    """Parse an Apache/Nginx combined access log.

    Event kind: 'http'. Fields: method, path, status, agent.
    """
    events = []
    for line in text.splitlines():
        m = ACCESS_LINE.match(line.strip())
        if not m:
            continue
        when = datetime.strptime(m["time"].split()[0], "%d/%b/%Y:%H:%M:%S")
        events.append({"time": when, "ip": m["ip"], "kind": "http",
                       "method": m["method"], "path": m["path"],
                       "status": int(m["status"]),
                       "agent": m["agent"]})
    return events


# --------------------------------------------------- Windows Event Log

# Windows Security logs exported to CSV (the format `wevtutil` and most
# SIEM exports produce). Expected columns include an event ID, a
# timestamp, an account name and a source IP.
#
# Key Security event IDs:
#   4625 = failed logon        4624 = successful logon
#   4740 = account locked out  4672 = special privileges assigned (admin)
WIN_EVENT_IDS = {
    "4625": "win_failed",
    "4624": "win_accepted",
    "4740": "win_lockout",
    "4672": "win_admin_logon",
}


def parse_windows_csv(text: str) -> list:
    """Parse a Windows Security event log exported as CSV.

    Header row is required. Column names are matched loosely so exports
    from wevtutil, PowerShell Get-WinEvent, and most SIEMs all work.
    """
    import csv
    import io

    events = []
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return events

    def col(row, *candidates):
        """Find a value by trying several possible column names."""
        for key in row:
            if key and key.strip().lower().replace(" ", "") in candidates:
                return (row[key] or "").strip()
        return ""

    for row in reader:
        eid = col(row, "eventid", "id", "event_id")
        if eid not in WIN_EVENT_IDS:
            continue

        raw_time = col(row, "timecreated", "time", "timestamp", "date")
        when = None
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S",
                    "%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S %p",
                    "%m/%d/%Y %I:%M:%S %p"):
            try:
                when = datetime.strptime(raw_time.split(".")[0], fmt)
                break
            except ValueError:
                continue
        if when is None:
            continue

        ip = col(row, "ipaddress", "sourceip", "sourcenetworkaddress", "ip")
        if not ip or ip == "-":
            ip = "local"

        events.append({
            "time": when,
            "ip": ip,
            "kind": WIN_EVENT_IDS[eid],
            "user": col(row, "accountname", "targetusername", "user",
                        "username") or "unknown",
            "event_id": eid,
        })
    return events


def detect_format(text: str) -> str:
    """Guess whether a log is 'auth', 'access', 'windows', or 'unknown'."""
    lines = text.splitlines()
    if not lines:
        return "unknown"

    # Windows CSV: a header row naming an event-ID column
    header = lines[0].lower().replace(" ", "")
    if "," in header and ("eventid" in header or "event_id" in header):
        return "windows"

    sample = lines[:50]
    auth_hits = sum(bool(AUTH_LINE.match(l.strip())) for l in sample)
    web_hits = sum(bool(ACCESS_LINE.match(l.strip())) for l in sample)
    if auth_hits == web_hits == 0:
        return "unknown"
    return "auth" if auth_hits >= web_hits else "access"


PARSERS = {
    "auth": parse_auth_log,
    "access": parse_access_log,
    "windows": parse_windows_csv,
}


def parse_any(text: str):
    """Detect the format and parse. Returns (format_name, events)."""
    fmt = detect_format(text)
    if fmt == "unknown":
        return fmt, []
    return fmt, PARSERS[fmt](text)
