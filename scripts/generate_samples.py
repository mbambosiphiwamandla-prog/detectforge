"""Generate synthetic logs with known attacks hidden in normal noise. No real data is used."""
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

random.seed(7)
out = Path(__file__).resolve().parent.parent / "samples"
out.mkdir(exist_ok=True)
T0 = datetime(2026, 11, 20, 8, 0, 0, tzinfo=timezone.utc)
users = ["alice", "bob", "carol", "dev"]


def sl(t, host, msg):
    return f"{t:%b} {t.day:2d} {t:%H:%M:%S} {host} sshd[{random.randint(1000, 9999)}]: {msg}"


auth = []
for i in range(60):  # normal logins
    t = T0 + timedelta(minutes=i * 7)
    auth.append((t, sl(t, "srv01", f"Accepted publickey for {random.choice(users)} from 10.0.0.{random.randint(5, 40)} port 50{i:03d} ssh2")))
for i in range(5):  # a few harmless typos
    t = T0 + timedelta(minutes=i * 83 + 3)
    auth.append((t, sl(t, "srv01", f"Failed password for alice from 10.0.0.12 port 4{i}000 ssh2")))
t = T0 + timedelta(hours=2)  # brute force that ends in a successful login
for i in range(14):
    auth.append((t + timedelta(seconds=i * 2), sl(t + timedelta(seconds=i * 2), "srv01", f"Failed password for root from 203.0.113.50 port 5{i:04d} ssh2")))
tt = t + timedelta(seconds=40)
auth.append((tt, sl(tt, "srv01", "Accepted password for root from 203.0.113.50 port 55555 ssh2")))
t = T0 + timedelta(hours=4)  # password spray: one try per account
for i, u in enumerate(["admin", "test", "oracle", "postgres", "ubuntu", "git", "deploy"]):
    tt = t + timedelta(seconds=i * 20)
    auth.append((tt, sl(tt, "srv01", f"Failed password for invalid user {u} from 198.51.100.9 port 6{i:04d} ssh2")))
auth.sort()
(out / "auth.log").write_text("\n".join(x[1] for x in auth) + "\n")

web = []
paths = ["/", "/index.html", "/about", "/api/items?id=3", "/static/app.js", "/login"]
for i in range(150):
    t = T0 + timedelta(minutes=i * 3)
    web.append((t, f'192.0.2.{random.randint(10, 60)} - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "GET {random.choice(paths)} HTTP/1.1" 200 {random.randint(200, 5000)}'))
t = T0 + timedelta(hours=3)
for i, p in enumerate(["/admin", "/.env", "/wp-login.php", "/phpmyadmin", "/backup.zip", "/.git/config"] * 4):
    tt = t + timedelta(seconds=i)
    web.append((tt, f'198.51.100.77 - - [{tt:%d/%b/%Y:%H:%M:%S} +0000] "GET {p} HTTP/1.1" 404 150'))
attacks = ["/api/items?id=1%20UNION%20SELECT%20user,pass%20FROM%20users", "/api/items?id=1'%20OR%201=1--",
           "/download?file=../../../../etc/passwd", "/view?page=%2e%2e%2f%2e%2e%2fetc/passwd"]
for i, p in enumerate(attacks):
    tt = T0 + timedelta(hours=5, minutes=i)
    web.append((tt, f'203.0.113.200 - - [{tt:%d/%b/%Y:%H:%M:%S} +0000] "GET {p} HTTP/1.1" 200 512'))
web.sort()
(out / "access.log").write_text("\n".join(x[1] for x in web) + "\n")

win = []
def w(t, eid, user, ip=None, host="WS-FINANCE-01"):
    win.append((t, json.dumps({"TimeCreated": t.isoformat().replace("+00:00", "Z"), "EventID": eid, "Computer": host, "TargetUserName": user, "IpAddress": ip})))
for i in range(40):
    w(T0 + timedelta(minutes=i * 11), 4624, random.choice(users), f"10.0.1.{random.randint(5, 30)}")
for i in range(12):
    w(T0 + timedelta(hours=6, seconds=i * 5), 4625, "administrator", "198.51.100.23")
w(T0 + timedelta(hours=7), 4720, "svc_backup2")
w(T0 + timedelta(hours=7, minutes=2), 4732, "svc_backup2")
w(T0 + timedelta(hours=7, minutes=10), 1102, "administrator", None)
win.sort()
(out / "windows.jsonl").write_text("\n".join(x[1] for x in win) + "\n")
print("samples written to", out)
