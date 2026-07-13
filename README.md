# Log Sentinel — a mini-SIEM in pure Python

Analyse SSH auth logs, web access logs, or Windows Security event logs.
Sentinel parses them, runs detection rules, maps every alert to a
**MITRE ATT&CK** technique, and shows prioritised alerts on a dashboard —
the first-pass triage a SOC analyst performs, automated.

It also runs in **watch mode**, tailing a live log file and alerting in
real time as new lines arrive.

## Supported log formats (auto-detected)

| Format | Example source |
|--------|----------------|
| SSH auth log | `/var/log/auth.log` |
| Apache/Nginx combined access log | `/var/log/nginx/access.log` |
| Windows Security event log (CSV) | `wevtutil` / `Get-WinEvent` export |

## Detection rules → MITRE ATT&CK

| Rule | Severity | ATT&CK technique |
|------|----------|------------------|
| Brute force (5+ failures in 2 min from one IP) | High | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing |
| Password spraying (one IP, many usernames) | High | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying |
| Successful login after brute force | High | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts |
| Account lockout (Windows 4740) | High | [T1531](https://attack.mitre.org/techniques/T1531/) Account Access Removal |
| Administrator logon (Windows 4672) | High/Low | [T1078.002](https://attack.mitre.org/techniques/T1078/002/) Domain Accounts |
| Attack-tool user-agent (sqlmap, nikto, hydra…) | High/Low | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Vulnerability Scanning |
| Web path scanning (15+ 404s) | Medium | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) Wordlist Scanning |
| Sensitive path probe (`/.env`, `/.git`, `/wp-login`…) | High/Medium | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) Credentials In Files |
| Off-hours login (00:00–04:59) | Medium | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts |

Severity is contextual, not fixed: a `/.env` probe outranks a `/wp-login`
probe because `.env` files leak live credentials, and a Windows admin logon
is Low on its own but High when it comes from an IP that just failed logins.

## Setup

```bash
python -m venv venv
venv\Scripts\activate            # Windows (source venv/bin/activate elsewhere)
pip install -r requirements.txt
python make_sample_logs.py       # creates 3 demo logs with planted attacks
```

## Dashboard

```bash
python app.py                    # http://127.0.0.1:5000
```

Click a sample log, paste lines, or upload a file. You get:

- **Stat tiles** — events parsed, unique IPs, high/medium alert counts
- **Timeline chart** — events over time, failed logins in red, successes in
  green, so an attack burst is visible at a glance
- **Alerts** — severity-ranked, each linking to its MITRE ATT&CK technique
- **ATT&CK coverage table** — which techniques this log shows evidence of
- **Export** — download all alerts as CSV or JSON for a ticketing pipeline

## Watch mode (real-time)

```bash
python watch.py logs/auth.log
python watch.py logs/auth.log --from-start   # also scan existing content
```

Tails the file and prints alerts as they happen. It keeps a rolling buffer
of recent events (rules like "5 failures in 2 minutes" need context, so each
new line can't be judged alone) and de-duplicates by rule + IP, so an ongoing
attack doesn't spam the console.

Test it: run the watcher in one terminal, then append a line in another:

```powershell
Add-Content logs\auth.log "Jul 13 06:00:01 web01 sshd[9]: Failed password for root from 45.61.1.9 port 1 ssh2"
```

Repeat five times and the brute-force alert fires live.

## The Windows sample tells a full attack story

`logs/windows_security.log` contains a complete domain compromise chain,
which the dashboard reconstructs from the raw events:

1. **4625 ×14** — RDP brute force against `Administrator` from `91.240.118.42`
2. **4740** — the account locks out
3. **4624** — the attacker eventually logs in successfully
4. **4672** — and is granted administrator privileges

Plus password spraying from a second host across seven service accounts.

## Project layout

```
log-sentinel/
├── app.py                # Flask dashboard + CSV/JSON export
├── watch.py              # real-time tail-and-alert mode
├── parsers.py            # auth / access / Windows CSV parsers
├── detections.py         # rules engine + MITRE mapping + timeline
├── make_sample_logs.py   # generates demo logs with planted attacks
├── templates/index.html  # dashboard UI
└── logs/                 # sample and user log files
```

## Extending it

Adding a rule is one function plus one line in the `RULES` list — return
alert dicts with a `technique` field and the dashboard, exports, ATT&CK table
and watch mode all pick it up automatically. Natural next steps: GeoIP
enrichment, IP reputation lookups (AbuseIPDB), a YAML config for thresholds,
and alert forwarding to a webhook.

## Note

A learning project demonstrating log parsing, rule-based detection and
ATT&CK mapping — not a production SIEM. Real deployments use Splunk, Elastic
Security or Wazuh, but the detection logic here mirrors what those tools do.
 

 #screenshot
 ![alt text](image.png)
 ![alt text](image-1.png)
 ![alt text](image-2.png)
