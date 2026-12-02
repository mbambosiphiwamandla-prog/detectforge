"""Parsers that turn raw log lines into one normalized event shape.

Every event is a dict with at least: ts (datetime), source, host, raw.
Optional fields: user, src_ip, action, outcome, path, method, status, event_id.
"""
import json
import re
from datetime import datetime, timezone

SYSLOG = re.compile(r"^(?P<mon>\w{3})\s+(?P<day>\d+)\s+(?P<time>[\d:]{8})\s+(?P<host>\S+)\s+(?P<proc>[\w\-/.]+)(?:\[\d+\])?:\s+(?P<msg>.*)$")
SSH_FAIL = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
SSH_OK = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+)")
SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.]+)")
WEB = re.compile(r'^(?P<ip>[\d.]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) (?P<size>\S+)')


def parse_auth_line(line, year):
    m = SYSLOG.match(line.strip())
    if not m:
        return None
    ts = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
    ev = {"ts": ts, "source": "auth", "host": m["host"], "raw": line.strip()}
    msg = m["msg"]
    for rx, outcome in ((SSH_FAIL, "failure"), (SSH_OK, "success"), (SSH_INVALID, "failure")):
        hit = rx.search(msg)
        if hit:
            ev.update(user=hit["user"], src_ip=hit["ip"], action="ssh_login", outcome=outcome)
            return ev
    return None


def parse_web_line(line):
    m = WEB.match(line.strip())
    if not m:
        return None
    ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
    return {"ts": ts, "source": "web", "host": "web", "src_ip": m["ip"], "method": m["method"],
            "path": m["path"], "status": int(m["status"]), "raw": line.strip()}


def parse_json_line(line):
    d = json.loads(line)
    ts = datetime.fromisoformat(d["TimeCreated"].replace("Z", "+00:00"))
    eid = int(d["EventID"])
    ev = {"ts": ts, "source": "windows", "host": d.get("Computer", "?"), "event_id": eid,
          "user": d.get("TargetUserName"), "src_ip": d.get("IpAddress"), "raw": line.strip()}
    if eid == 4625:
        ev["outcome"] = "failure"
    elif eid == 4624:
        ev["outcome"] = "success"
    return ev


def load_file(path, kind=None, year=2026):
    """Yield events from a file. kind is auth, web or windows (guessed from the name if omitted)."""
    kind = kind or ("windows" if path.endswith((".jsonl", ".json")) else "web" if "access" in path else "auth")
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                ev = parse_auth_line(line, year) if kind == "auth" else parse_web_line(line) if kind == "web" else parse_json_line(line)
            except (ValueError, KeyError):
                ev = None
            if ev:
                yield ev
