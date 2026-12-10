#!/usr/bin/env python3
"""Create SYNTHETIC sample logs in ./samples (no real data).

All IP addresses come from the documentation ranges reserved for examples
(RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
"""
import os
import random
from datetime import datetime, timedelta

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")
BASE = datetime(2026, 12, 9, 10, 0, 0)
rng = random.Random(42)


def ssh(ts, pid, msg):
    return (ts, "%s %2d %s web01 sshd[%d]: %s" % (
        ts.strftime("%b"), ts.day, ts.strftime("%H:%M:%S"), pid, msg))


def web(ts, ip, request, status, ua="Mozilla/5.0 (X11; Linux x86_64)", size=512):
    stamp = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return (ts, '%s - - [%s] "%s" %d %d "-" "%s"' % (ip, stamp, request, status, size, ua))


def make_auth():
    rows = []
    for i, (user, ip) in enumerate([("alice", "198.51.100.10"), ("bob", "198.51.100.11"),
                                    ("alice", "198.51.100.10"), ("bob", "198.51.100.11"),
                                    ("alice", "198.51.100.10")]):
        rows.append(ssh(BASE + timedelta(minutes=7 * i), 1000 + i,
                        "Accepted publickey for %s from %s port %d ssh2" % (user, ip, 50000 + i)))
    rows.append(ssh(BASE + timedelta(minutes=12), 1100,
                    "Failed password for alice from 198.51.100.10 port 50100 ssh2"))
    # brute force then success
    attacker = "203.0.113.50"
    names = ["admin", "test", "oracle", "ubuntu", "postgres", "user"]
    start = BASE + timedelta(minutes=30)
    for i in range(30):
        rows.append(ssh(start + timedelta(seconds=i), 2000 + i,
                        "Failed password for invalid user %s from %s port %d ssh2"
                        % (names[i % len(names)], attacker, 40000 + i)))
    rows.append(ssh(start + timedelta(seconds=40), 2100,
                    "Accepted password for ubuntu from %s port 40100 ssh2" % attacker))
    # slow username enumeration
    enum_users = ["jenkins", "git", "ftp", "mysql", "nagios", "tomcat", "guest",
                  "support", "deploy", "backup", "www", "info"]
    for i, name in enumerate(enum_users):
        rows.append(ssh(BASE + timedelta(minutes=45, seconds=20 * i), 3000 + i,
                        "Failed password for invalid user %s from 203.0.113.77 port %d ssh2"
                        % (name, 41000 + i)))
    # slow root attempts
    for i in range(6):
        rows.append(ssh(BASE + timedelta(minutes=55, seconds=90 * i), 4000 + i,
                        "Failed password for root from 192.0.2.99 port %d ssh2" % (42000 + i)))
    return rows


def make_access():
    rows = []
    paths = ["/", "/index.html", "/about", "/products", "/contact", "/static/app.css", "/static/app.js"]
    for i in range(60):
        ip = "198.51.100.%d" % (10 + i % 5)
        rows.append(web(BASE + timedelta(seconds=30 * i), ip,
                        "GET %s HTTP/1.1" % rng.choice(paths), rng.choice([200, 200, 200, 304])))
    start = BASE + timedelta(minutes=30)
    sqli = ["/products?id=1%27%20OR%20%271%27=%271",
            "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users--",
            "/search?q=1;%20DROP%20TABLE%20users",
            "/item?id=1%20AND%20SLEEP(5)"]
    for i, p in enumerate(sqli):
        rows.append(web(start + timedelta(seconds=5 * i), "203.0.113.50",
                        "GET %s HTTP/1.1" % p, 500, ua="curl/8.4.0"))
    for i, p in enumerate(["/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
                           "/comment?text=%3Cimg%20src=x%20onerror=alert(1)%3E"]):
        rows.append(web(start + timedelta(minutes=2, seconds=i), "203.0.113.60",
                        "GET %s HTTP/1.1" % p, 200))
    for i, p in enumerate(["/download?file=../../../../etc/passwd",
                           "/download?file=..%2f..%2f..%2fetc%2fpasswd",
                           "/static/..%5c..%5cwindows%5cwin.ini"]):
        rows.append(web(start + timedelta(minutes=3, seconds=i), "203.0.113.61",
                        "GET %s HTTP/1.1" % p, 400))
    for i, p in enumerate(["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/server-status"]):
        rows.append(web(start + timedelta(minutes=4, seconds=i), "203.0.113.62",
                        "GET %s HTTP/1.1" % p, 404 if i % 2 == 0 else 403))
    for i, p in enumerate(["/", "/login", "/products?id=1"]):
        rows.append(web(start + timedelta(minutes=5, seconds=i), "203.0.113.63",
                        "GET %s HTTP/1.1" % p, 200, ua="sqlmap/1.7.2#stable (https://sqlmap.org)"))
    for i in range(30):
        rows.append(web(start + timedelta(minutes=6, seconds=i // 2), "203.0.113.64",
                        "GET /dir%d HTTP/1.1" % i, 404))
    rows.append(web(start + timedelta(minutes=7), "203.0.113.65",
                    "GET /ping?host=127.0.0.1%3Bwhoami HTTP/1.1", 200))
    return rows


def write(name, rows):
    rows.sort(key=lambda r: r[0].replace(tzinfo=None))
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(line for _, line in rows) + "\n")
    print("wrote %s (%d lines)" % (path, len(rows)))


if __name__ == "__main__":
    write("auth.log", make_auth())
    write("access.log", make_access())
