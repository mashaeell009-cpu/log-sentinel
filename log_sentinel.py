#!/usr/bin/env python3
"""Log Sentinel: defensive SSH auth-log analyzer.

Detects brute force, password spraying, and possible account compromise
(successful login after repeated failures) from Linux auth.log files.
Findings are mapped to MITRE ATT&CK techniques.
"""
import argparse
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta

LINE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s\S+\ssshd\[\d+\]:\s"
    r"(?P<msg>(?:Failed|Accepted) \w+ for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[\d.]+))"
)

MITRE = {
    "BRUTE_FORCE": "T1110.001 Password Guessing",
    "PASSWORD_SPRAY": "T1110.003 Password Spraying",
    "POSSIBLE_COMPROMISE": "T1078 Valid Accounts",
    "ROOT_LOGIN": "T1078.003 Local Accounts",
}


def parse(path, year):
    events = []
    with open(path, errors="ignore") as f:
        for raw in f:
            m = LINE.match(raw)
            if not m:
                continue
            ts = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S")
            events.append({
                "time": ts,
                "ip": m["ip"],
                "user": m["user"],
                "ok": m["msg"].startswith("Accepted"),
            })
    return sorted(events, key=lambda e: e["time"])


def analyze(events, threshold=5, window_min=5, spray_users=4):
    findings = []
    window = timedelta(minutes=window_min)
    fails = defaultdict(list)  # ip -> [events]
    flagged = set()

    for e in events:
        if e["ok"]:
            recent = [f for f in fails[e["ip"]] if e["time"] - f["time"] <= window]
            if len(recent) >= threshold:
                findings.append(_f("POSSIBLE_COMPROMISE", "CRITICAL", e["ip"], e["time"],
                                   f"Login succeeded as '{e['user']}' after {len(recent)} failures"))
            if e["user"] == "root":
                findings.append(_f("ROOT_LOGIN", "HIGH", e["ip"], e["time"],
                                   "Direct root login accepted"))
            continue

        fails[e["ip"]].append(e)
        recent = [f for f in fails[e["ip"]] if e["time"] - f["time"] <= window]
        fails[e["ip"]] = recent
        users = {f["user"] for f in recent}

        if len(users) >= spray_users and (e["ip"], "S") not in flagged:
            flagged.add((e["ip"], "S"))
            findings.append(_f("PASSWORD_SPRAY", "HIGH", e["ip"], e["time"],
                               f"{len(users)} different usernames tried within {window_min} min"))
        elif len(recent) >= threshold and (e["ip"], "B") not in flagged:
            flagged.add((e["ip"], "B"))
            findings.append(_f("BRUTE_FORCE", "MEDIUM", e["ip"], e["time"],
                               f"{len(recent)} failed logins within {window_min} min"))
    return findings


def _f(kind, severity, ip, ts, detail):
    return {"type": kind, "severity": severity, "ip": ip,
            "time": ts.isoformat(sep=" "), "detail": detail, "mitre": MITRE[kind]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("logfile")
    p.add_argument("--year", type=int, default=datetime.now().year)
    p.add_argument("--threshold", type=int, default=5)
    p.add_argument("--window", type=int, default=5, help="minutes")
    p.add_argument("--json", action="store_true")
    a = p.parse_args()

    findings = analyze(parse(a.logfile, a.year), a.threshold, a.window)
    if a.json:
        print(json.dumps(findings, indent=2))
        return
    if not findings:
        print("No suspicious activity found.")
        return
    for f in findings:
        print(f"[{f['severity']}] {f['type']} | {f['ip']} | {f['time']}")
        print(f"   {f['detail']}  ->  {f['mitre']}")


if __name__ == "__main__":
    main()
