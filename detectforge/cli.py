import argparse
import sys
from pathlib import Path

from . import __version__
from .engine import SEVERITY, detect, load_rules
from .parsers import load_file
from .report import to_html, to_json, to_sarif

DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules"


def main(argv=None):
    p = argparse.ArgumentParser(prog="detectforge", description="Detection-as-code engine for auth, web and Windows logs.")
    p.add_argument("logs", nargs="+", help="log files (.log auth, *access* web, .jsonl Windows events)")
    p.add_argument("--rules", default=str(DEFAULT_RULES), help="folder of JSON rules")
    p.add_argument("--out", default="report", help="output folder")
    p.add_argument("--year", type=int, default=2026, help="year for syslog lines, which carry none")
    p.add_argument("--fail-on", choices=list(SEVERITY), help="exit 1 if an alert at or above this severity exists")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)

    rules = load_rules(a.rules)
    events = [e for f in a.logs for e in load_file(f, year=a.year)]
    alerts = detect(events, rules)

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "alerts.json").write_text(to_json(alerts))
    (out / "alerts.sarif").write_text(to_sarif(alerts, rules))
    (out / "report.html").write_text(to_html(alerts))
    print(f"{len(events)} events, {len(rules)} rules, {len(alerts)} alerts -> {out}/")
    for al in alerts:
        print(f"  [{al['severity'].upper():8}] {al['rule_id']} {al['title']} ({al['group']}) {al['technique']}")
    if a.fail_on and any(SEVERITY[x["severity"]] >= SEVERITY[a.fail_on] for x in alerts):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
