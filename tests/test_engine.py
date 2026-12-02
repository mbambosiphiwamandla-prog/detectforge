import json
import subprocess
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from detectforge.engine import detect, load_rules, matches  # noqa: E402
from detectforge.parsers import parse_auth_line, parse_web_line  # noqa: E402

RULES = load_rules(ROOT / "rules")
T0 = datetime(2026, 11, 20, 8, 0, tzinfo=timezone.utc)


def ssh(sec, ip, user="root", outcome="failure"):
    return {"ts": T0 + timedelta(seconds=sec), "source": "auth", "host": "h", "action": "ssh_login",
            "outcome": outcome, "user": user, "src_ip": ip, "raw": f"{sec} {ip} {user}"}


def ids(alerts):
    return {a["rule_id"] for a in alerts}


class Parsers(unittest.TestCase):
    def test_ssh_failure(self):
        e = parse_auth_line("Nov 20 08:00:01 srv sshd[1]: Failed password for invalid user bob from 1.2.3.4 port 22 ssh2", 2026)
        self.assertEqual((e["user"], e["src_ip"], e["outcome"]), ("bob", "1.2.3.4", "failure"))

    def test_web(self):
        e = parse_web_line('1.2.3.4 - - [20/Nov/2026:08:00:00 +0000] "GET /x HTTP/1.1" 404 10')
        self.assertEqual((e["status"], e["path"]), (404, "/x"))

    def test_garbage_is_ignored(self):
        self.assertIsNone(parse_auth_line("not a log line", 2026))


class Rules(unittest.TestCase):
    def test_all_rules_valid(self):
        self.assertGreaterEqual(len(RULES), 9)
        self.assertEqual(len({r["id"] for r in RULES}), len(RULES))

    def test_matcher(self):
        self.assertTrue(matches({"a": "x1"}, {"a": {"regex": "x\\d"}}))
        self.assertFalse(matches({"a": 1}, {"a": {"gte": 2}}))


class Detections(unittest.TestCase):
    def test_bruteforce_fires(self):
        self.assertIn("DF-001", ids(detect([ssh(i, "9.9.9.9") for i in range(8)], RULES)))

    def test_slow_typos_do_not_fire(self):
        self.assertNotIn("DF-001", ids(detect([ssh(i * 600, "10.0.0.1") for i in range(8)], RULES)))

    def test_one_alert_per_burst(self):
        alerts = [a for a in detect([ssh(i, "9.9.9.9") for i in range(30)], RULES) if a["rule_id"] == "DF-001"]
        self.assertLessEqual(len(alerts), 2)

    def test_spray_needs_distinct_users(self):
        same = detect([ssh(i, "9.9.9.9", "root") for i in range(8)], RULES)
        many = detect([ssh(i, "9.9.9.9", f"u{i}") for i in range(6)], RULES)
        self.assertNotIn("DF-002", ids(same))
        self.assertIn("DF-002", ids(many))

    def test_success_after_bruteforce(self):
        evs = [ssh(i, "9.9.9.9") for i in range(6)] + [ssh(30, "9.9.9.9", outcome="success")]
        self.assertIn("DF-003", ids(detect(evs, RULES)))

    def test_success_without_failures_is_quiet(self):
        self.assertNotIn("DF-003", ids(detect([ssh(1, "9.9.9.9", outcome="success")], RULES)))

    def test_success_outside_window_is_quiet(self):
        evs = [ssh(i, "9.9.9.9") for i in range(6)] + [ssh(5000, "9.9.9.9", outcome="success")]
        self.assertNotIn("DF-003", ids(detect(evs, RULES)))

    def test_sqli_and_traversal(self):
        def web(p):
            return {"ts": T0, "source": "web", "host": "w", "src_ip": "1.1.1.1", "path": p, "status": 200, "raw": p}
        a = ids(detect([web("/a?id=1 UNION SELECT x"), web("/f?x=../../etc/passwd"), web("/ok")], RULES))
        self.assertEqual(a, {"DF-005", "DF-006"})

    def test_windows_sequence_order_matters(self):
        def w(sec, eid):
            return {"ts": T0 + timedelta(seconds=sec), "source": "windows", "host": "h", "user": "svc", "event_id": eid, "raw": str(eid)}
        self.assertIn("DF-008", ids(detect([w(0, 4720), w(60, 4732)], RULES)))
        self.assertNotIn("DF-008", ids(detect([w(0, 4732), w(60, 4720)], RULES)))


class EndToEnd(unittest.TestCase):
    def test_cli_on_samples(self):
        out = ROOT / "report_test"
        r = subprocess.run([sys.executable, "-m", "detectforge", "samples/auth.log", "samples/access.log",
                            "samples/windows.jsonl", "--out", str(out), "--fail-on", "critical"],
                           cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        data = json.loads((out / "alerts.json").read_text())
        self.assertGreaterEqual(data["alert_count"], 9)
        self.assertEqual(json.loads((out / "alerts.sarif").read_text())["version"], "2.1.0")
        self.assertIn("DetectForge", (out / "report.html").read_text())


if __name__ == "__main__":
    unittest.main()
