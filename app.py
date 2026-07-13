"""
app.py
------
Log Sentinel — a mini-SIEM web dashboard.

Upload or paste an SSH auth log, an Apache/Nginx access log, or a Windows
Security event log (CSV). The app parses it, runs the detection rules,
maps every alert to a MITRE ATT&CK technique, and shows prioritised
alerts, a timeline chart, and summary statistics.

Run:  python make_sample_logs.py   (once, to create demo logs)
      python app.py                (open http://127.0.0.1:5000)
"""

import csv
import io
import json
from collections import Counter
from pathlib import Path

from flask import Flask, Response, render_template, request, session

import detections
from parsers import parse_any

app = Flask(__name__)
app.secret_key = "log-sentinel-local-demo"   # only used for export caching
LOGDIR = Path(__file__).parent / "logs"


def analyse(text: str) -> dict:
    fmt, events = parse_any(text)
    if fmt == "unknown":
        return {"error": "Unrecognised log format. Expecting an SSH auth "
                         "log, an Apache/Nginx access log, or a Windows "
                         "Security event log (CSV with an EventID column)."}
    if not events:
        return {"error": f"Detected a {fmt} log, but no usable events were "
                         f"found in it."}

    alerts = detections.run_all(events)
    return {
        "format": fmt,
        "event_count": len(events),
        "alerts": alerts,
        "severity_counts": Counter(a["severity"] for a in alerts),
        "top_ips": Counter(e["ip"] for e in events).most_common(8),
        "unique_ips": len(set(e["ip"] for e in events)),
        "timeline": detections.timeline(events),
        "techniques": detections.technique_summary(alerts),
    }


def read_input() -> str:
    """Get log text from an uploaded file, or the textarea."""
    f = request.files.get("logfile")
    if f and f.filename:
        return f.read().decode("utf-8", errors="ignore")
    return request.form.get("logtext", "")


def samples() -> list:
    return sorted(p.name for p in LOGDIR.glob("*.log")) if LOGDIR.exists() else []


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    if request.method == "POST":
        text = read_input()
        if text.strip():
            result = analyse(text)
            if "alerts" in result:
                session["last"] = text[:200000]   # for the export routes
        else:
            result = {"error": "Paste some log lines or upload a file first."}
    return render_template("index.html", result=result, samples=samples())


@app.route("/sample/<name>", methods=["GET", "POST"])
def sample(name):
    """Analyse one of the bundled demo logs by name."""
    path = LOGDIR / name
    if not path.exists() or path.suffix != ".log":
        return render_template("index.html",
                               result={"error": "No such sample."},
                               samples=samples())
    text = path.read_text(encoding="utf-8", errors="ignore")
    session["last"] = text[:200000]
    return render_template("index.html", result=analyse(text),
                           samples=samples(), loaded=name)


def _last_alerts():
    text = session.get("last", "")
    if not text:
        return []
    r = analyse(text)
    return r.get("alerts", [])


@app.route("/export.csv")
def export_csv():
    alerts = _last_alerts()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "rule", "ip", "time", "count",
                "mitre_id", "mitre_name", "detail"])
    for a in alerts:
        w.writerow([a["severity"], a["rule"], a["ip"],
                    a["time"].isoformat() if a["time"] else "",
                    a["count"], a["technique"]["id"],
                    a["technique"]["name"], a["detail"]])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition":
                             "attachment; filename=alerts.csv"})


@app.route("/export.json")
def export_json():
    alerts = _last_alerts()
    out = [{**a, "time": a["time"].isoformat() if a["time"] else None}
           for a in alerts]
    return Response(json.dumps(out, indent=2), mimetype="application/json",
                    headers={"Content-Disposition":
                             "attachment; filename=alerts.json"})


if __name__ == "__main__":
    app.run(debug=True)
