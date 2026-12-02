"""Write alerts as JSON, SARIF 2.1.0 and a self-contained HTML report."""
import html
import json
from collections import Counter

SARIF_LEVEL = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}


def to_json(alerts):
    return json.dumps({"alert_count": len(alerts), "alerts": alerts}, indent=2)


def to_sarif(alerts, rules):
    return json.dumps({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "DetectForge", "rules": [
                {"id": r["id"], "name": r["title"], "shortDescription": {"text": r["title"]},
                 "properties": {"tags": [r["technique"], r["tactic"]]}} for r in rules]}},
            "results": [{"ruleId": a["rule_id"], "level": SARIF_LEVEL[a["severity"]],
                         "message": {"text": f"{a['title']} from {a['group']} ({a['count']} events, {a['technique']})"}}
                        for a in alerts]}]}, indent=2)


def to_html(alerts):
    counts = Counter(a["severity"] for a in alerts)
    colors = {"critical": "#b00020", "high": "#e65100", "medium": "#f9a825", "low": "#2e7d32"}
    rows = []
    for a in alerts:
        ev = "<br>".join(html.escape(x) for x in a["evidence"])
        rows.append(
            f"<tr><td style='color:{colors[a['severity']]};font-weight:700'>{a['severity'].upper()}</td>"
            f"<td>{html.escape(a['title'])}<br><small>{a['rule_id']}</small></td>"
            f"<td>{html.escape(str(a['group']))}</td>"
            f"<td><a href='https://attack.mitre.org/techniques/{a['technique'].replace('.', '/')}/'>{a['technique']}</a><br><small>{html.escape(a['tactic'])}</small></td>"
            f"<td>{a['count']}</td><td><small>{html.escape(a['first_seen'])}</small></td>"
            f"<td><code>{ev}</code><br><em>{html.escape(a['advice'])}</em></td></tr>")
    summary = " | ".join(f"{k}: {counts.get(k, 0)}" for k in ("critical", "high", "medium", "low"))
    return ("<!doctype html><meta charset='utf-8'><title>DetectForge report</title>"
            "<style>body{font:14px system-ui;margin:2rem}table{border-collapse:collapse;width:100%}"
            "td,th{border:1px solid #ddd;padding:6px;vertical-align:top}th{background:#111;color:#fff}code{font-size:11px}</style>"
            f"<h1>DetectForge report</h1><p>{len(alerts)} alerts. {summary}</p>"
            "<table><tr><th>Severity</th><th>Detection</th><th>Source</th><th>ATT&amp;CK</th><th>Events</th><th>First seen (UTC)</th><th>Evidence and advice</th></tr>"
            + "".join(rows) + "</table>")
