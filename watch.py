"""
watch.py
--------
Live monitoring mode: tails a log file and raises alerts as new lines
arrive — the difference between a log *analyser* and a log *monitor*.

    python watch.py logs/auth.log
    python watch.py logs/auth.log --from-start   # also scan existing lines

How it works:
    1. Seek to the end of the file (or the start with --from-start).
    2. Every second, read whatever new lines have been appended.
    3. Parse them, add them to a rolling buffer of recent events.
    4. Re-run the detection rules over the buffer.
    5. Print only alerts that haven't been printed before (deduplicated
       by rule + IP), so a continuing attack doesn't spam the console.

The rolling buffer matters: rules like "5 failures in 2 minutes" need
context from previous lines, so we can't evaluate each new line alone.

To see it work, run this in one terminal, then in another append a
failed-login line to the file:
    Add-Content logs/auth.log "Jul 13 06:00:01 web01 sshd[9]: Failed password for root from 45.61.1.9 port 1 ssh2"
"""

import argparse
import time
from collections import deque
from datetime import datetime
from pathlib import Path

import detections
from parsers import parse_any

RED, YEL, GRN, DIM, BOLD, OFF = ("\033[31m", "\033[33m", "\033[32m",
                                 "\033[90m", "\033[1m", "\033[0m")
COLOUR = {"high": RED, "medium": YEL, "low": GRN}

BUFFER_SIZE = 5000     # keep the last N events in memory for context
POLL_SECONDS = 1.0


def print_alert(a: dict) -> None:
    c = COLOUR[a["severity"]]
    now = datetime.now().strftime("%H:%M:%S")
    t = a["technique"]
    print(f"{DIM}{now}{OFF}  {c}{BOLD}[{a['severity'].upper()}]{OFF} "
          f"{BOLD}{a['rule']}{OFF} from {a['ip']}")
    print(f"          {a['detail']}")
    print(f"          {DIM}MITRE {t['id']} — {t['name']}{OFF}\n")


def watch(path: Path, from_start: bool) -> None:
    if not path.exists():
        raise SystemExit(f"No such file: {path}")

    print(f"{BOLD}Log Sentinel — watch mode{OFF}")
    print(f"Monitoring {path}  {DIM}(Ctrl+C to stop){OFF}\n")

    events = deque(maxlen=BUFFER_SIZE)
    seen_alerts = set()          # (rule, ip) pairs already reported
    header = None                # CSV header line, needed for Windows logs

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        if from_start:
            f.seek(0)
        else:
            f.seek(0, 2)         # jump to end: only react to NEW lines

        while True:
            new_lines = f.readlines()
            if new_lines:
                text = "".join(new_lines)
                # Windows CSV logs need their header to be parseable
                if header and "," in text and "sshd" not in text:
                    text = header + "\n" + text
                fmt, parsed = parse_any(text)
                if fmt == "windows" and header is None:
                    header = new_lines[0].rstrip("\n")

                if parsed:
                    events.extend(parsed)
                    for a in detections.run_all(list(events)):
                        key = (a["rule"], a["ip"])
                        if key not in seen_alerts:
                            seen_alerts.add(key)
                            print_alert(a)
                    print(f"{DIM}  ...{len(parsed)} new event(s), "
                          f"{len(events)} in buffer, "
                          f"{len(seen_alerts)} alert(s) raised{OFF}",
                          end="\r", flush=True)
            time.sleep(POLL_SECONDS)


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Tail a log file and alert on attacks in real time.")
    ap.add_argument("logfile", type=Path, help="path to the log file")
    ap.add_argument("--from-start", action="store_true",
                    help="also analyse lines already in the file")
    args = ap.parse_args()
    try:
        watch(args.logfile, args.from_start)
    except KeyboardInterrupt:
        print("\n\nStopped.")


if __name__ == "__main__":
    main()
