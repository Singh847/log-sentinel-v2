"""
make_sample_logs.py
-------------------
Generates realistic sample logs (with planted attacks) so the analyzer
can be demoed immediately. Writes logs/auth.log and logs/access.log.

Run:  python make_sample_logs.py
"""

import random
from datetime import datetime, timedelta
from pathlib import Path

LOGDIR = Path(__file__).parent / "logs"
LOGDIR.mkdir(exist_ok=True)

random.seed(42)
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()

NORMAL_IPS = ["192.168.1.20", "192.168.1.35", "10.0.0.14"]
ATTACKER = "203.0.113.66"
SPRAYER = "198.51.100.23"
SCANNER = "203.0.113.99"
USERS = ["deploy", "ubuntu", "admin", "root", "test", "oracle", "postgres"]


def ts(dt):
    return f"{MONTHS[dt.month-1]} {dt.day:2d} {dt:%H:%M:%S}"


def build_auth():
    lines, t = [], datetime(2026, 7, 13, 1, 0, 0)

    # normal successful logins during business hours (09:00 onward)
    t = datetime(2026, 7, 13, 9, 0, 0)
    for _ in range(6):
        t += timedelta(minutes=random.randint(20, 90))
        ip = random.choice(NORMAL_IPS)
        lines.append(f"{ts(t)} web01 sshd[{random.randint(1000,9999)}]: "
                     f"Accepted publickey for deploy from {ip} port "
                     f"{random.randint(40000,60000)} ssh2")

    # ATTACK 1: brute force — 12 rapid failures then a success (compromise)
    bt = datetime(2026, 7, 13, 2, 11, 0)
    for i in range(12):
        bt += timedelta(seconds=random.randint(3, 9))
        lines.append(f"{ts(bt)} web01 sshd[{random.randint(1000,9999)}]: "
                     f"Failed password for root from {ATTACKER} port "
                     f"{random.randint(40000,60000)} ssh2")
    bt += timedelta(seconds=8)
    lines.append(f"{ts(bt)} web01 sshd[{random.randint(1000,9999)}]: "
                 f"Accepted password for root from {ATTACKER} port "
                 f"{random.randint(40000,60000)} ssh2")

    # ATTACK 2: password spraying — one IP, many usernames
    st = datetime(2026, 7, 13, 3, 30, 0)
    for u in USERS:
        st += timedelta(seconds=random.randint(20, 60))
        lines.append(f"{ts(st)} web01 sshd[{random.randint(1000,9999)}]: "
                     f"Invalid user {u} from {SPRAYER} port "
                     f"{random.randint(40000,60000)} ssh2")

    # ATTACK 3: an off-hours legitimate-looking login at 03:58
    ot = datetime(2026, 7, 13, 3, 58, 0)
    lines.append(f"{ts(ot)} web01 sshd[{random.randint(1000,9999)}]: "
                 f"Accepted password for ubuntu from 10.0.0.14 port "
                 f"{random.randint(40000,60000)} ssh2")

    random.shuffle(lines)   # real logs are interleaved, not grouped
    (LOGDIR / "auth.log").write_text("\n".join(lines) + "\n")
    print(f"  logs/auth.log      ({len(lines)} lines)")


def build_access():
    lines = []
    base = datetime(2026, 7, 13, 2, 0, 0)

    def line(ip, dt, method, path, status, agent):
        return (f'{ip} - - [{dt:%d/%b/%Y:%H:%M:%S} +0000] '
                f'"{method} {path} HTTP/1.1" {status} {random.randint(120,4000)} '
                f'"-" "{agent}"')

    UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0"
    # normal browsing
    for _ in range(20):
        base += timedelta(seconds=random.randint(5, 40))
        lines.append(line(random.choice(NORMAL_IPS), base, "GET",
                          random.choice(["/", "/about", "/products",
                                         "/contact", "/blog/post-1"]),
                          200, UA))

    # ATTACK 4: scanner hammering random paths -> lots of 404s + sqlmap UA
    stime = datetime(2026, 7, 13, 2, 40, 0)
    for i in range(25):
        stime += timedelta(seconds=random.randint(1, 4))
        lines.append(line(SCANNER, stime, "GET",
                          f"/{random.choice(['old','bak','test','wp'])}"
                          f"/{random.randint(1,999)}.php", 404, "sqlmap/1.7"))

    # ATTACK 5: sensitive path probing
    ptime = datetime(2026, 7, 13, 2, 55, 0)
    for p in ["/wp-login.php", "/.env", "/.git/config", "/admin",
              "/phpmyadmin/", "/xmlrpc.php"]:
        ptime += timedelta(seconds=random.randint(2, 6))
        lines.append(line(ATTACKER, ptime, "GET", p,
                          random.choice([403, 404]), "python-requests/2.31"))

    lines.sort()
    (LOGDIR / "access.log").write_text("\n".join(lines) + "\n")
    print(f"  logs/access.log    ({len(lines)} lines)")


def build_windows():
    """Windows Security log exported as CSV — the format wevtutil and most
    SIEM exports produce. 4625=failed logon, 4624=success, 4740=lockout,
    4672=admin privileges assigned."""
    rows = ["TimeCreated,EventID,AccountName,IpAddress,Computer"]

    # normal domain logons during the working day
    t = datetime(2026, 7, 13, 9, 5, 0)
    for _ in range(8):
        t += timedelta(minutes=random.randint(15, 60))
        user = random.choice(["jsmith", "apatel", "mchen"])
        rows.append(f"{t:%Y-%m-%d %H:%M:%S},4624,{user},"
                    f"192.168.1.{random.randint(30,60)},DC01")

    # ATTACK: RDP brute force against the Administrator account
    bt = datetime(2026, 7, 13, 3, 5, 0)
    for _ in range(14):
        bt += timedelta(seconds=random.randint(4, 10))
        rows.append(f"{bt:%Y-%m-%d %H:%M:%S},4625,Administrator,"
                    f"91.240.118.42,DC01")
    # ...which locks the account out...
    bt += timedelta(seconds=5)
    rows.append(f"{bt:%Y-%m-%d %H:%M:%S},4740,Administrator,91.240.118.42,DC01")
    # ...then succeeds, and is granted admin privileges. Full compromise.
    bt += timedelta(minutes=12)
    rows.append(f"{bt:%Y-%m-%d %H:%M:%S},4624,Administrator,91.240.118.42,DC01")
    bt += timedelta(seconds=1)
    rows.append(f"{bt:%Y-%m-%d %H:%M:%S},4672,Administrator,91.240.118.42,DC01")

    # ATTACK: password spraying across many accounts from one host
    st = datetime(2026, 7, 13, 4, 15, 0)
    for user in ["svc_backup", "helpdesk", "guest", "sqladmin",
                 "test", "printer", "scanner"]:
        st += timedelta(seconds=random.randint(30, 90))
        rows.append(f"{st:%Y-%m-%d %H:%M:%S},4625,{user},203.0.113.7,DC01")

    (LOGDIR / "windows_security.log").write_text("\n".join(rows) + "\n")
    print(f"  logs/windows_security.log  ({len(rows)-1} events)")


if __name__ == "__main__":
    print("Generating sample logs with planted attacks:")
    build_auth()
    build_access()
    build_windows()
    print("Done. Now run:  python app.py")
