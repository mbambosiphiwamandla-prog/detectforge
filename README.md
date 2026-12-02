# DetectForge

A small detection-as-code engine in Python. Detections are plain JSON rules, not hard-coded logic, so you can add a new one without touching the engine. It reads Linux auth logs, web access logs and Windows event logs, finds attacks, maps each finding to a MITRE ATT&CK technique and writes JSON, SARIF and HTML reports.

This is my third cybersecurity project, after an SSH brute-force detector and LogSentinel. The goal this time was to build something closer to how real detection engineering works: rules separate from code, correlation across events, tests, and CI-friendly output.

It is a learning project tested on synthetic data. It is not a replacement for a SIEM.

## What it detects

| ID | Detection | Type | ATT&CK |
|----|-----------|------|--------|
| DF-001 | SSH brute force | threshold | T1110.001 |
| DF-002 | Password spraying (many accounts from one IP) | threshold + distinct | T1110.003 |
| DF-003 | Successful login after brute force | sequence | T1078 |
| DF-004 | Web vulnerability scan (burst of 404s) | threshold | T1595.002 |
| DF-005 | SQL injection attempt | match | T1190 |
| DF-006 | Path traversal attempt | match | T1190 |
| DF-007 | Windows audit log cleared | match | T1070.001 |
| DF-008 | New account added to Administrators | sequence | T1136.001 |
| DF-009 | Windows failed-logon burst | threshold | T1110 |

## Rule types

- `match`: one event satisfies a condition (exact value, `in`, `regex`, `gte`).
- `threshold`: N matching events from the same source inside a time window, optionally counting distinct values (for example 5 different usernames from one IP). One alert per burst, so a long attack does not flood you.
- `sequence`: steps that must happen in order for the same source inside a window, for example 5 failed logins followed by a successful one.

Example rule:

```json
{"id": "DF-001", "title": "SSH brute force", "type": "threshold", "severity": "high",
 "tactic": "Credential Access", "technique": "T1110.001", "sources": ["auth"],
 "match": {"action": "ssh_login", "outcome": "failure"}, "group_by": "src_ip",
 "threshold": {"count": 6, "window_seconds": 60}}
```

## Run it

Python 3.9+, standard library only.

```bash
python scripts/generate_samples.py          # synthetic logs with hidden attacks
python -m detectforge samples/auth.log samples/access.log samples/windows.jsonl --out report
python -m unittest discover -s tests        # 15 tests
```

Output: `report/report.html` (readable), `report/alerts.json`, `report/alerts.sarif` (loads in GitHub code scanning and other tools). Use `--fail-on high` to make the command exit 1 when serious alerts exist, so it can gate a pipeline.

## Design notes

- Parsers normalise every source into one event shape, so rules work across log types.
- Sample data includes harmless noise (normal logins, a few typos) to check that rules do not fire on normal behaviour. Tests cover false positives, window limits and event order, not only detections.
- Rules are validated on load (required fields, valid severity).

## Limits and next steps

- Timestamps in syslog have no year, so `--year` is a flag.
- The Windows sample is simplified JSON, not raw EVTX.
- Ideas: Sigma rule import, GeoIP/threat-intel enrichment, EVTX parsing, a baseline mode for rare-event detection.

## About

Built by Siphiwamandla Mbambo while working through the ISC2 Certified in Cybersecurity (CC) certification. Feedback welcome.

MIT licensed.
