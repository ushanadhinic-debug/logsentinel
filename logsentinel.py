#!/usr/bin/env python3
"""LogSentinel - a defensive log analyzer.

Reads SSH auth logs and web access logs (Apache/Nginx "combined" format),
detects common attack patterns and writes a text, JSON or HTML report.

Only analyse logs from systems you own or are explicitly authorised to test.
Uses the Python standard library only. The tool never executes, fetches or
modifies anything found in a log - it only reads and reports.
"""
import argparse
import html
import ipaddress
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from urllib.parse import unquote_plus

__version__ = "1.0.0"

# ---------------------------------------------------------------- limits
MAX_FILE_BYTES = 10 * 1024 * 1024   # refuse files bigger than 10 MB
MAX_LINE_LEN = 4096                 # longer lines are truncated
EXAMPLES_PER_FINDING = 3
EVIDENCE_LEN = 200

# ------------------------------------------------------------ thresholds
SSH_FAIL_THRESHOLD = 5      # failed logins ...
SSH_WINDOW_SECONDS = 60     # ... within this many seconds = brute force
SSH_ENUM_USERS = 5          # distinct usernames from one IP
SSH_ROOT_ATTEMPTS = 3       # failed root logins from one IP
WEB_ERROR_THRESHOLD = 15    # 4xx responses ...
WEB_WINDOW_SECONDS = 60     # ... within this many seconds

SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

# id: (severity, title, MITRE ATT&CK technique, recommendation)
RULES = {
    "SSH-001": ("HIGH", "SSH brute-force attempt", "T1110",
                "Block the source IP, require key-based login and enable rate limiting (e.g. fail2ban)."),
    "SSH-002": ("CRITICAL", "Successful SSH login after repeated failures", "T1110 / T1078",
                "Treat the account as compromised: reset credentials, review the session and look for persistence."),
    "SSH-003": ("MEDIUM", "Repeated attempts to log in as root", "T1110",
                "Set PermitRootLogin to no and use named accounts with sudo."),
    "SSH-004": ("MEDIUM", "Username enumeration (many different usernames tried)", "T1110",
                "Restrict SSH exposure (VPN or allow-list) and monitor the source IP."),
    "WEB-001": ("HIGH", "SQL injection attempt", "T1190",
                "Use parameterised queries, validate input and add a WAF rule for this pattern."),
    "WEB-002": ("MEDIUM", "Cross-site scripting (XSS) attempt", "T1190",
                "Encode output, set a Content-Security-Policy and validate input."),
    "WEB-003": ("HIGH", "Path traversal attempt", "T1190",
                "Normalise and validate file paths; never build paths from raw user input."),
    "WEB-004": ("HIGH", "Command injection attempt", "T1190",
                "Never pass user input to a shell; use safe APIs and strict allow-lists."),
    "WEB-005": ("MEDIUM", "Probing of sensitive paths", "T1595",
                "Remove exposed files (.env, .git, backups), restrict admin paths and monitor the source IP."),
    "WEB-006": ("MEDIUM", "Known scanner / attack-tool user-agent", "T1595",
                "Block or rate-limit the source and review what it requested."),
    "WEB-007": ("MEDIUM", "Burst of client errors (possible scanning)", "T1595",
                "Rate-limit the source IP and check whether any hidden path was found."),
}

# ------------------------------------------------------------- patterns
def _compile(patterns):
    return [re.compile(p, re.IGNORECASE) for p in patterns]


SQLI = _compile([
    r"union(?:\s|/\*[^*]*\*/)+(?:all\s+)?select",   # comment body has no '*': linear time (no ReDoS)
    r"\b(?:or|and)\s+\d+\s*=\s*\d+",
    r"'\s*(?:or|and)\s+['\d]",
    r"information_schema",
    r"\bsleep\s*\(\s*\d+\s*\)",
    r";\s*drop\s+table",
    r"xp_cmdshell",
])
XSS = _compile([
    r"<\s*script",
    r"javascript\s*:",
    r"\bon(?:error|load|click|mouseover)\s*=",
    r"<\s*(?:img|svg|iframe)\b",
])
TRAVERSAL = _compile([
    r"\.\./",
    r"\.\.\\",
    r"/etc/(?:passwd|shadow)",
    r"\b(?:boot|win)\.ini\b",
])
CMDI = _compile([
    r"(?:;|\||&&)\s*(?:cat|ls|id|whoami|wget|curl|nc|bash|sh)\b",
    r"\$\([^)]*\)",
    r"`[^`]+`",
])
WEB_RULE_PATTERNS = [("WEB-001", SQLI), ("WEB-002", XSS),
                     ("WEB-003", TRAVERSAL), ("WEB-004", CMDI)]

SENSITIVE_PATHS = ("/.env", "/.git", "/.aws", "/wp-login.php", "/wp-admin",
                   "/phpmyadmin", "/xmlrpc.php", "/server-status",
                   "/config.php", "/backup")
SCANNER_AGENTS = ("sqlmap", "nikto", "nmap", "masscan", "dirbuster",
                  "gobuster", "wfuzz", "hydra", "acunetix", "nessus", "zgrab")

SSH_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+(?P<msg>.*)$")
SSH_FAILED_RE = re.compile(
    r"^Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port \d+")
SSH_OK_RE = re.compile(
    r"^Accepted (?:password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port \d+")
WEB_RE = re.compile(
    r'^(?P<ip>[0-9a-fA-F:.]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?\s*$')


# -------------------------------------------------------------- helpers
def clean(text, limit=EVIDENCE_LEN):
    """Make log text safe to print: no control characters, bounded length."""
    text = "".join(c if c.isprintable() else "?" for c in str(text))
    return text[:limit]


def valid_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def decode(path):
    """URL-decode twice so %252e%252e style tricks are also caught."""
    for _ in range(2):
        path = unquote_plus(path)
    return path


def fmt_time(ts):
    return ts.strftime("%Y-%m-%d %H:%M:%S")


def best_window(times, window_seconds):
    """Largest number of events inside any window. Returns (count, start, end)."""
    times = sorted(times)
    best = (0, None, None)
    left = 0
    for right, t in enumerate(times):
        while (t - times[left]).total_seconds() > window_seconds:
            left += 1
        count = right - left + 1
        if count > best[0]:
            best = (count, times[left], t)
    return best


# -------------------------------------------------------------- parsing
def parse_ssh(line, year):
    m = SSH_RE.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime("%d %s" % (year, m.group("ts")), "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    msg = m.group("msg")
    for regex, kind in ((SSH_FAILED_RE, "fail"), (SSH_OK_RE, "ok")):
        hit = regex.match(msg)
        if hit:
            if not valid_ip(hit.group("ip")):
                return None
            return {"type": "ssh", "kind": kind, "ts": ts,
                    "ip": hit.group("ip"), "user": hit.group("user"), "raw": line}
    return {"type": "ssh", "kind": "other", "ts": ts, "ip": None, "user": None, "raw": line}


def parse_web(line):
    m = WEB_RE.match(line)
    if not m or not valid_ip(m.group("ip")):
        return None
    try:
        ts = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    parts = m.group("req").split(" ")
    method = parts[0]
    if not re.fullmatch(r"[A-Z]{3,10}", method):
        return None
    if len(parts) >= 3 and parts[-1].startswith("HTTP/"):
        path = " ".join(parts[1:-1])
    else:
        path = " ".join(parts[1:])
    return {"type": "web", "ts": ts, "ip": m.group("ip"), "method": method,
            "path": path, "status": int(m.group("status")),
            "ua": m.group("ua") or "", "raw": line}


def classify_request(path, user_agent):
    """Return the web rule ids that one request matches."""
    decoded = decode(path)
    hits = []
    for rule_id, patterns in WEB_RULE_PATTERNS:
        if any(p.search(decoded) for p in patterns):
            hits.append(rule_id)
    if decoded.split("?", 1)[0].lower().startswith(SENSITIVE_PATHS):
        hits.append("WEB-005")
    ua = user_agent.lower()
    if ua and any(tool in ua for tool in SCANNER_AGENTS):
        hits.append("WEB-006")
    return hits


# ------------------------------------------------------------- analysis
def make_finding(rule_id, ip, count, first, last, evidence):
    severity, title, mitre, advice = RULES[rule_id]
    return {
        "rule": rule_id, "severity": severity, "title": title, "mitre": mitre,
        "ip": ip, "count": count,
        "first_seen": fmt_time(first), "last_seen": fmt_time(last),
        "evidence": [clean(e) for e in evidence[:EXAMPLES_PER_FINDING]],
        "recommendation": advice,
    }


def analyze_lines(lines, year=None):
    year = year or datetime.now().year
    total = parsed = skipped = 0
    ip_counts = Counter()
    status_counts = Counter()
    fails = defaultdict(list)       # ip -> [(ts, user, raw)]
    oks = defaultdict(list)
    web_hits = defaultdict(list)    # (rule, ip) -> [(ts, raw)]
    errors = defaultdict(list)      # ip -> [ts]

    for line in lines:
        line = line.rstrip("\r\n")[:MAX_LINE_LEN]
        if not line.strip():
            continue
        total += 1
        event = parse_ssh(line, year) or parse_web(line)
        if event is None:
            skipped += 1
            continue
        parsed += 1
        if event["ip"]:
            ip_counts[event["ip"]] += 1
        if event["type"] == "ssh":
            if event["kind"] == "fail":
                fails[event["ip"]].append((event["ts"], event["user"], event["raw"]))
            elif event["kind"] == "ok":
                oks[event["ip"]].append((event["ts"], event["user"], event["raw"]))
        else:
            status_counts[str(event["status"])] += 1
            if 400 <= event["status"] < 500:
                errors[event["ip"]].append(event["ts"])
            for rule_id in classify_request(event["path"], event["ua"]):
                web_hits[(rule_id, event["ip"])].append((event["ts"], event["raw"]))

    findings = []

    for ip, items in fails.items():
        times = [t for t, _, _ in items]
        count, start, end = best_window(times, SSH_WINDOW_SECONDS)
        if count >= SSH_FAIL_THRESHOLD:
            findings.append(make_finding("SSH-001", ip, count, start, end,
                                         [raw for _, _, raw in sorted(items)]))
        root = [i for i in items if i[1] == "root"]
        if len(root) >= SSH_ROOT_ATTEMPTS:
            root.sort()
            findings.append(make_finding("SSH-003", ip, len(root), root[0][0],
                                         root[-1][0], [raw for _, _, raw in root]))
        if len({user for _, user, _ in items}) >= SSH_ENUM_USERS:
            items = sorted(items)
            findings.append(make_finding("SSH-004", ip, len(items), items[0][0],
                                         items[-1][0], [raw for _, _, raw in items]))

    for ip, ok_items in oks.items():
        fail_items = sorted(fails.get(ip, []))
        for ok_ts, _user, ok_raw in sorted(ok_items):
            before = [f for f in fail_items if f[0] < ok_ts]
            if len(before) >= SSH_FAIL_THRESHOLD:
                evidence = [ok_raw] + [raw for _, _, raw in before]
                findings.append(make_finding("SSH-002", ip, len(before),
                                             before[0][0], ok_ts, evidence))
                break

    for (rule_id, ip), items in web_hits.items():
        items.sort()
        findings.append(make_finding(rule_id, ip, len(items), items[0][0],
                                     items[-1][0], [raw for _, raw in items]))

    for ip, times in errors.items():
        count, start, end = best_window(times, WEB_WINDOW_SECONDS)
        if count >= WEB_ERROR_THRESHOLD:
            findings.append(make_finding("WEB-007", ip, count, start, end,
                                         ["%d client-error (4xx) responses within %d seconds"
                                          % (count, WEB_WINDOW_SECONDS)]))

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], -f["count"], f["rule"], f["ip"]))
    return {
        "tool": "LogSentinel",
        "version": __version__,
        "summary": {
            "lines_total": total, "lines_parsed": parsed, "lines_skipped": skipped,
            "unique_ips": len(ip_counts),
            "findings_by_severity": severity_counts(findings),
        },
        "top_ips": [{"ip": ip, "events": n} for ip, n in ip_counts.most_common(5)],
        "status_codes": dict(sorted(status_counts.items())),
        "findings": findings,
    }


def severity_counts(findings):
    counts = {name: 0 for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    for f in findings:
        counts[f["severity"]] += 1
    return counts


def filter_findings(result, min_severity):
    floor = SEVERITY_ORDER[min_severity]
    result["findings"] = [f for f in result["findings"]
                          if SEVERITY_ORDER[f["severity"]] >= floor]
    result["summary"]["findings_by_severity"] = severity_counts(result["findings"])
    return result


def analyze_text(text, year=None):
    return analyze_lines(text.splitlines(), year)


# ------------------------------------------------------------ file input
def read_log_file(path):
    if not os.path.isfile(path):
        raise ValueError("not a file: %s" % path)
    size = os.path.getsize(path)
    if size > MAX_FILE_BYTES:
        raise ValueError("%s is too large (%d bytes, limit %d)" % (path, size, MAX_FILE_BYTES))
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read().splitlines()


# --------------------------------------------------------------- reports
def render_json(result):
    return json.dumps(result, indent=2)


def render_text(result):
    s = result["summary"]
    sev = s["findings_by_severity"]
    out = [
        "LogSentinel v%s - analysis report" % result["version"],
        "=" * 44,
        "Lines read: %d   parsed: %d   skipped: %d" % (
            s["lines_total"], s["lines_parsed"], s["lines_skipped"]),
        "Unique IPs: %d" % s["unique_ips"],
        "Findings: CRITICAL %d | HIGH %d | MEDIUM %d | LOW %d" % (
            sev["CRITICAL"], sev["HIGH"], sev["MEDIUM"], sev["LOW"]),
        "",
    ]
    if not result["findings"]:
        out.append("No suspicious activity detected.")
    for f in result["findings"]:
        out += [
            "[%s] %s  %s" % (f["severity"], f["rule"], f["title"]),
            "  Source IP : %s" % f["ip"],
            "  Count     : %d" % f["count"],
            "  Window    : %s -> %s" % (f["first_seen"], f["last_seen"]),
            "  MITRE     : %s" % f["mitre"],
        ]
        for example in f["evidence"]:
            out.append("  Evidence  : %s" % example)
        out += ["  Fix       : %s" % f["recommendation"], ""]
    out.append("Top source IPs:")
    for item in result["top_ips"]:
        out.append("  %-40s %d events" % (item["ip"], item["events"]))
    return "\n".join(out) + "\n"


def render_html(result):
    e = html.escape
    s = result["summary"]
    sev = s["findings_by_severity"]
    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        "<meta name='viewport' content='width=device-width, initial-scale=1'>",
        "<title>LogSentinel report</title><style>",
        "body{font-family:system-ui,sans-serif;margin:1rem;background:#f4f6f9;color:#1b1f24}",
        ".card{background:#fff;border-radius:10px;padding:1rem;margin:.8rem 0;box-shadow:0 1px 6px #0002}",
        ".tag{color:#fff;border-radius:4px;padding:2px 8px;font-size:.8rem;font-weight:700}",
        ".CRITICAL{background:#b71c1c}.HIGH{background:#e65100}.MEDIUM{background:#f9a825;color:#000}.LOW{background:#2e7d32}",
        "code{display:block;background:#eef1f5;padding:4px 6px;margin:3px 0;border-radius:4px;overflow-x:auto;white-space:pre-wrap;word-break:break-all}",
        "</style></head><body>",
        "<h1>LogSentinel report</h1>",
        "<div class='card'>Lines read: %d &middot; parsed: %d &middot; skipped: %d &middot; unique IPs: %d<br>"
        "CRITICAL %d &middot; HIGH %d &middot; MEDIUM %d &middot; LOW %d</div>" % (
            s["lines_total"], s["lines_parsed"], s["lines_skipped"], s["unique_ips"],
            sev["CRITICAL"], sev["HIGH"], sev["MEDIUM"], sev["LOW"]),
    ]
    if not result["findings"]:
        parts.append("<div class='card'>No suspicious activity detected.</div>")
    for f in result["findings"]:
        parts.append(
            "<div class='card'><span class='tag %s'>%s</span> <strong>%s</strong> %s"
            "<br>Source IP: <strong>%s</strong> &middot; events: %d<br>"
            "%s &rarr; %s &middot; MITRE %s" % (
                e(f["severity"]), e(f["severity"]), e(f["rule"]), e(f["title"]),
                e(f["ip"]), f["count"], e(f["first_seen"]), e(f["last_seen"]), e(f["mitre"])))
        for example in f["evidence"]:
            parts.append("<code>%s</code>" % e(example))
        parts.append("<em>Fix: %s</em></div>" % e(f["recommendation"]))
    parts.append("<div class='card'><strong>Top source IPs</strong><br>")
    for item in result["top_ips"]:
        parts.append("%s &mdash; %d events<br>" % (e(item["ip"]), item["events"]))
    parts.append("</div></body></html>")
    return "".join(parts)


RENDERERS = {"text": render_text, "json": render_json, "html": render_html}


# ------------------------------------------------------------------- CLI
def main(argv=None):
    parser = argparse.ArgumentParser(
        description="LogSentinel - defensive SSH / web log analyzer "
                    "(use only on logs you own or are authorised to analyse).")
    parser.add_argument("files", nargs="+", help="log file(s) to analyse")
    parser.add_argument("--format", choices=sorted(RENDERERS), default="text")
    parser.add_argument("--output", help="write the report to this file")
    parser.add_argument("--year", type=int, help="year for SSH logs (they have no year)")
    parser.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="LOW",
                        help="hide findings below this severity")
    parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                        help="exit with code 1 if a finding at this severity or higher exists")
    args = parser.parse_args(argv)

    lines = []
    for path in args.files:
        try:
            lines.extend(read_log_file(path))
        except (OSError, ValueError) as err:
            print("error: %s" % err, file=sys.stderr)
            return 2

    result = filter_findings(analyze_lines(lines, args.year), args.min_severity)
    report = RENDERERS[args.format](result)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(report)
        print("Report written to %s" % args.output)
    else:
        sys.stdout.write(report)

    if args.fail_on:
        floor = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f["severity"]] >= floor for f in result["findings"]):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
