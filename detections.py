"""
detections.py
-------------
Rule-based detection over parsed log events.

Every rule is mapped to a MITRE ATT&CK technique — the industry-standard
taxonomy of adversary behaviour (attack.mitre.org). Mapping alerts to
ATT&CK is what lets a SOC say "we have detection coverage for T1110"
rather than "we have a script that counts failed logins".

Each alert:
    {"severity", "rule", "ip", "detail", "time", "count",
     "technique": {"id", "name", "url"}}
"""

from collections import defaultdict
from datetime import timedelta


# ------------------------------------------------------ MITRE ATT&CK

def _t(tid: str, name: str) -> dict:
    """Build a technique reference. Sub-techniques use the T1110.001 form,
    whose ATT&CK URL path is /techniques/T1110/001/."""
    path = tid.replace(".", "/")
    return {"id": tid, "name": name,
            "url": f"https://attack.mitre.org/techniques/{path}/"}


T_BRUTE      = _t("T1110.001", "Brute Force: Password Guessing")
T_SPRAY      = _t("T1110.003", "Brute Force: Password Spraying")
T_VALID_ACCT = _t("T1078", "Valid Accounts")
T_SCANNING   = _t("T1595.003", "Active Scanning: Wordlist Scanning")
T_TOOL       = _t("T1595.002", "Active Scanning: Vulnerability Scanning")
T_APP_INFO   = _t("T1592.002", "Gather Victim Host Information: Software")
T_UNSECURED  = _t("T1552.001", "Unsecured Credentials: Credentials In Files")
T_ACCT_LOCK  = _t("T1531", "Account Access Removal")
T_PRIV_ACCT  = _t("T1078.002", "Valid Accounts: Domain Accounts")

# --- tunable thresholds (documented so the reasoning is visible) ---
BRUTE_FORCE_FAILS = 5                        # failed logins from one IP...
BRUTE_FORCE_WINDOW = timedelta(minutes=2)    # ...within this window
SPRAY_USERS = 5              # one IP trying this many distinct usernames
SCANNER_404S = 15            # 404s from one IP => path scanning
OFF_HOURS = range(0, 5)      # 00:00-04:59 = unusual login hours

BAD_AGENTS = ("sqlmap", "nikto", "nmap", "masscan", "dirbuster",
              "gobuster", "wpscan", "hydra", "curl", "python-requests")
SENSITIVE_PATHS = ("/wp-login", "/wp-admin", "/.env", "/.git",
                   "/admin", "/phpmyadmin", "/xmlrpc.php", "/etc/passwd",
                   "/shell", "/config", "/.aws")

# Event kinds meaning "a login attempt failed / succeeded", across platforms
FAIL_KINDS = ("ssh_failed", "ssh_invalid_user", "win_failed")
OK_KINDS = ("ssh_accepted", "win_accepted")


def _sort(events):
    return sorted(events, key=lambda e: e["time"])


def brute_force(events):
    """5+ failed logins from one IP inside a 2-minute sliding window.
    Covers SSH and Windows 4625 alike."""
    alerts = []
    by_ip = defaultdict(list)
    for e in events:
        if e["kind"] in FAIL_KINDS:
            by_ip[e["ip"]].append(e["time"])
    for ip, times in by_ip.items():
        times.sort()
        for i in range(len(times)):
            window = [t for t in times[i:]
                      if t - times[i] <= BRUTE_FORCE_WINDOW]
            if len(window) >= BRUTE_FORCE_FAILS:
                alerts.append({
                    "severity": "high", "rule": "Brute force",
                    "ip": ip, "time": times[i], "count": len(times),
                    "technique": T_BRUTE,
                    "detail": f"{len(times)} failed logins "
                              f"({len(window)} within 2 min)"})
                break
    return alerts


def password_spray(events):
    """One IP attempting many different usernames = credential spraying."""
    alerts = []
    users_by_ip = defaultdict(set)
    for e in events:
        if e["kind"] in FAIL_KINDS:
            users_by_ip[e["ip"]].add(e["user"])
    for ip, users in users_by_ip.items():
        if len(users) >= SPRAY_USERS:
            sample = ", ".join(sorted(users)[:6])
            alerts.append({
                "severity": "high", "rule": "Password spraying",
                "ip": ip, "time": None, "count": len(users),
                "technique": T_SPRAY,
                "detail": f"tried {len(users)} usernames: {sample}..."})
    return alerts


def successful_after_failures(events):
    """A successful login from an IP that also brute-forced: the attacker
    got in. The highest-priority alert any SIEM can raise."""
    alerts = []
    fail_counts = defaultdict(int)
    for e in events:
        if e["kind"] in FAIL_KINDS:
            fail_counts[e["ip"]] += 1
    for e in events:
        if (e["kind"] in OK_KINDS
                and fail_counts.get(e["ip"], 0) >= BRUTE_FORCE_FAILS):
            alerts.append({
                "severity": "high",
                "rule": "Successful login after brute force",
                "ip": e["ip"], "time": e["time"], "count": 1,
                "technique": T_VALID_ACCT,
                "detail": f"user '{e['user']}' logged in after "
                          f"{fail_counts[e['ip']]} failures — possible "
                          f"compromise"})
    return alerts


def off_hours_login(events):
    """Accepted login during unusual hours (00:00-04:59)."""
    alerts = []
    for e in events:
        if e["kind"] in OK_KINDS and e["time"].hour in OFF_HOURS:
            alerts.append({
                "severity": "medium", "rule": "Off-hours login",
                "ip": e["ip"], "time": e["time"], "count": 1,
                "technique": T_VALID_ACCT,
                "detail": f"user '{e['user']}' logged in at "
                          f"{e['time'].strftime('%H:%M')}"})
    return alerts


def account_lockout(events):
    """Windows 4740: account locked out — usually the noisy side-effect of
    a brute-force attempt, and a denial of service in its own right."""
    alerts = []
    locked = defaultdict(list)
    for e in events:
        if e["kind"] == "win_lockout":
            locked[e["user"]].append(e)
    for user, evts in locked.items():
        alerts.append({
            "severity": "high", "rule": "Account lockout",
            "ip": evts[0]["ip"], "time": evts[0]["time"], "count": len(evts),
            "technique": T_ACCT_LOCK,
            "detail": f"account '{user}' locked out {len(evts)}x "
                      f"(Windows event 4740)"})
    return alerts


def admin_logon(events):
    """Windows 4672: special privileges assigned at logon = an admin-level
    session. Routine for real admins; critical when it follows an attack."""
    alerts = []
    attacker_ips = {e["ip"] for e in events if e["kind"] in FAIL_KINDS}
    for e in events:
        if e["kind"] == "win_admin_logon":
            risky = e["ip"] in attacker_ips
            alerts.append({
                "severity": "high" if risky else "low",
                "rule": "Administrator logon",
                "ip": e["ip"], "time": e["time"], "count": 1,
                "technique": T_PRIV_ACCT,
                "detail": f"'{e['user']}' granted admin privileges"
                          + (" — from an IP that also failed logins!"
                             if risky else " (Windows event 4672)")})
    return alerts


def web_scanner(events):
    """Many 404s from one IP = directory/path scanning."""
    alerts = []
    notfound = defaultdict(int)
    for e in events:
        if e["kind"] == "http" and e["status"] == 404:
            notfound[e["ip"]] += 1
    for ip, n in notfound.items():
        if n >= SCANNER_404S:
            alerts.append({
                "severity": "medium", "rule": "Web path scanning",
                "ip": ip, "time": None, "count": n,
                "technique": T_SCANNING,
                "detail": f"{n} requests returned 404 (scanning for files)"})
    return alerts


def bad_user_agent(events):
    """Requests from known attack tools (sqlmap, nikto, hydra, ...)."""
    alerts = []
    seen = defaultdict(lambda: defaultdict(int))
    for e in events:
        if e["kind"] != "http":
            continue
        agent = e["agent"].lower()
        for bad in BAD_AGENTS:
            if bad in agent:
                seen[e["ip"]][bad] += 1
    for ip, tools in seen.items():
        tool_list = ", ".join(f"{t} (x{c})" for t, c in tools.items())
        sev = "low" if set(tools) <= {"curl", "python-requests"} else "high"
        alerts.append({
            "severity": sev, "rule": "Attack tool user-agent",
            "ip": ip, "time": None, "count": sum(tools.values()),
            "technique": T_TOOL,
            "detail": f"requests from: {tool_list}"})
    return alerts


def sensitive_path(events):
    """Probes of sensitive paths. Hits on /.env, /.git or /.aws are worse:
    those files leak live credentials, so they map to a different technique."""
    alerts = []
    hits = defaultdict(list)
    for e in events:
        if e["kind"] != "http":
            continue
        for p in SENSITIVE_PATHS:
            if e["path"].lower().startswith(p):
                hits[e["ip"]].append(e["path"])
                break
    for ip, paths in hits.items():
        uniq = sorted(set(paths))
        creds = any(p.startswith(("/.env", "/.git", "/.aws", "/config"))
                    for p in uniq)
        alerts.append({
            "severity": "high" if creds else "medium",
            "rule": "Sensitive path probe",
            "ip": ip, "time": None, "count": len(paths),
            "technique": T_UNSECURED if creds else T_APP_INFO,
            "detail": f"probed {len(uniq)} sensitive paths: "
                      f"{', '.join(uniq[:5])}"
                      + (" — includes credential files!" if creds else "")})
    return alerts


RULES = [brute_force, password_spray, successful_after_failures,
         off_hours_login, account_lockout, admin_logon,
         web_scanner, bad_user_agent, sensitive_path]

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def run_all(events):
    """Run every rule and return alerts sorted by severity."""
    events = _sort(events)
    alerts = []
    for rule in RULES:
        alerts.extend(rule(events))
    alerts.sort(key=lambda a: (SEVERITY_ORDER[a["severity"]], str(a["time"])))
    return alerts


def timeline(events, buckets: int = 24):
    """Group events into time buckets for the dashboard chart.

    Splits the log's own time range into `buckets` equal slices, so the
    chart works whether the log spans an hour or a week.
    Returns [{label, total, failed, ok}, ...].
    """
    if not events:
        return []
    events = _sort(events)
    start, end = events[0]["time"], events[-1]["time"]
    span = (end - start).total_seconds() or 1
    step = span / buckets

    rows = [{"label": "", "total": 0, "failed": 0, "ok": 0}
            for _ in range(buckets)]
    for e in events:
        i = min(int((e["time"] - start).total_seconds() / step), buckets - 1)
        rows[i]["total"] += 1
        if e["kind"] in FAIL_KINDS:
            rows[i]["failed"] += 1
        elif e["kind"] in OK_KINDS:
            rows[i]["ok"] += 1

    fmt = "%H:%M" if span < 86400 else "%d %b"
    for i, r in enumerate(rows):
        r["label"] = (start + timedelta(seconds=step * i)).strftime(fmt)
    return rows


def technique_summary(alerts):
    """Count alerts per MITRE technique — the 'ATT&CK coverage' view."""
    seen = {}
    for a in alerts:
        t = a["technique"]
        entry = seen.setdefault(t["id"], {**t, "count": 0, "rules": set()})
        entry["count"] += 1
        entry["rules"].add(a["rule"])
    for e in seen.values():
        e["rules"] = ", ".join(sorted(e["rules"]))
    return sorted(seen.values(), key=lambda e: -e["count"])
