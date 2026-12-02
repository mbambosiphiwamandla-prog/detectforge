"""Detection engine: single-event match, threshold and sequence rules."""
import json
import re
from datetime import timedelta
from collections import defaultdict, deque
from pathlib import Path

SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def load_rules(directory):
    rules = []
    for p in sorted(Path(directory).glob("*.json")):
        r = json.loads(p.read_text())
        for key in ("id", "title", "severity", "technique", "tactic", "type"):
            if key not in r:
                raise ValueError(f"{p.name}: missing '{key}'")
        if r["severity"] not in SEVERITY:
            raise ValueError(f"{p.name}: bad severity {r['severity']}")
        rules.append(r)
    return rules


def matches(event, cond):
    """cond maps field -> value | {"in": [...]} | {"regex": "..."} | {"gte": n}."""
    for field, want in cond.items():
        got = event.get(field)
        if isinstance(want, dict):
            if "in" in want and got not in want["in"]:
                return False
            if "regex" in want and (got is None or not re.search(want["regex"], str(got), re.I)):
                return False
            if "gte" in want and (got is None or got < want["gte"]):
                return False
        elif got != want:
            return False
    return True


def _alert(rule, group, events):
    return {"rule_id": rule["id"], "title": rule["title"], "severity": rule["severity"],
            "tactic": rule["tactic"], "technique": rule["technique"], "group": group,
            "first_seen": events[0]["ts"].isoformat(), "last_seen": events[-1]["ts"].isoformat(),
            "count": len(events), "evidence": [e["raw"] for e in events[:3]],
            "advice": rule.get("advice", "")}


def run_match(rule, events):
    out = []
    for e in events:
        if matches(e, rule["match"]):
            out.append(_alert(rule, e.get(rule.get("group_by", "src_ip")), [e]))
    return out


def run_threshold(rule, events):
    t = rule["threshold"]
    field, window, need = rule.get("group_by", "src_ip"), timedelta(seconds=t["window_seconds"]), t["count"]
    distinct = t.get("distinct")
    buckets, alerts, quiet_until = defaultdict(deque), [], {}
    for e in events:
        if not matches(e, rule["match"]):
            continue
        g = e.get(field)
        if g is None:
            continue
        q = buckets[g]
        q.append(e)
        while e["ts"] - q[0]["ts"] > window:
            q.popleft()
        n = len({x.get(distinct) for x in q}) if distinct else len(q)
        if n >= need and (g not in quiet_until or e["ts"] >= quiet_until[g]):
            alerts.append(_alert(rule, g, list(q)))
            quiet_until[g] = e["ts"] + window  # one alert per group per window
            q.clear()
    return alerts


def run_sequence(rule, events):
    """Steps must occur in order for the same group value inside the window.

    A step may need several events ("count"), e.g. 5 failures then 1 success.
    """
    steps, field = rule["sequence"], rule.get("group_by", "src_ip")
    window = timedelta(seconds=rule["window_seconds"])
    state, alerts = {}, []  # group -> [step index, hits so far in this step, all hits]
    for e in events:
        g = e.get(field)
        if g is None:
            continue
        st = state.setdefault(g, [0, 0, []])
        if st[2] and e["ts"] - st[2][0]["ts"] > window:
            st[:] = [0, 0, []]
        if not matches(e, steps[st[0]]["match"]):
            continue
        st[1] += 1
        st[2].append(e)
        if st[1] >= steps[st[0]].get("count", 1):
            st[0] += 1
            st[1] = 0
            if st[0] == len(steps):
                alerts.append(_alert(rule, g, st[2]))
                st[:] = [0, 0, []]
    return alerts


RUNNERS = {"match": run_match, "threshold": run_threshold, "sequence": run_sequence}


def detect(events, rules):
    events = sorted(events, key=lambda e: e["ts"])
    alerts = []
    for r in rules:
        alerts.extend(RUNNERS[r["type"]](r, [dict(e) for e in events if e["source"] in r.get("sources", [e["source"]])]))
    alerts.sort(key=lambda a: (-SEVERITY[a["severity"]], a["first_seen"]))
    return alerts
