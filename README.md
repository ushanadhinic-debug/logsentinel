# LogSentinel

A defensive **log analyzer** that reads SSH authentication logs and web server access logs, detects common attack patterns, and produces text, JSON or HTML reports. It also ships with a browser dashboard that analyses logs **entirely client-side**.

> Built for the Codomax Digital Solutions Cybersecurity Capstone (Module 06).
> **Scope:** only analyse logs from systems you own or are explicitly authorised to test. All sample data in this repo is synthetic and uses the documentation-only IP ranges from RFC 5737.

**Live demo:** https://ushanadhinic-debug.github.io/logsentinel/

## What it detects

| Rule | Severity | Detects | MITRE ATT&CK |
|------|----------|---------|--------------|
| SSH-001 | HIGH | Brute force: 5+ failed logins from one IP within 60 s | T1110 |
| SSH-002 | CRITICAL | Successful login after 5+ failures from the same IP | T1110 / T1078 |
| SSH-003 | MEDIUM | 3+ failed attempts to log in as `root` | T1110 |
| SSH-004 | MEDIUM | 5+ different usernames tried from one IP | T1110 |
| WEB-001 | HIGH | SQL injection patterns | T1190 |
| WEB-002 | MEDIUM | Cross-site scripting (XSS) patterns | T1190 |
| WEB-003 | HIGH | Path traversal (`../`, `/etc/passwd`, double-encoded) | T1190 |
| WEB-004 | HIGH | Command injection patterns | T1190 |
| WEB-005 | MEDIUM | Probing of sensitive paths (`/.env`, `/.git`, `/wp-login.php` ...) | T1595 |
| WEB-006 | MEDIUM | Scanner / attack-tool user-agents (sqlmap, nikto, nmap ...) | T1595 |
| WEB-007 | MEDIUM | 15+ client errors (4xx) from one IP within 60 s | T1595 |

Every finding shows the source IP, event count, time window, example log lines (sanitised) and a remediation tip.

## Quick start (Linux, macOS, Termux on Android)

Requires Python 3.8+ and nothing else (standard library only).

```bash
git clone https://github.com/ushanadhinic-debug/logsentinel
cd logsentinel

# create synthetic sample logs in ./samples
python generate_samples.py

# analyse them (text report)
python logsentinel.py samples/auth.log samples/access.log --year 2026
```

## Usage

```bash
python logsentinel.py FILE [FILE ...] [options]

--format text|json|html     report format (default: text)
--output PATH               write the report to a file
--year YYYY                 year for SSH logs (syslog lines have no year)
--min-severity LEVEL        hide findings below LOW|MEDIUM|HIGH|CRITICAL
--fail-on LEVEL             exit code 1 if a finding at/above LEVEL exists (CI use)
```

Examples:

```bash
python logsentinel.py samples/access.log --format html --output report.html
python logsentinel.py samples/auth.log --year 2026 --min-severity HIGH
python logsentinel.py samples/auth.log samples/access.log --year 2026 --fail-on HIGH; echo $?
```

Exit codes: `0` ok, `1` findings at/above `--fail-on`, `2` input error.

## Web dashboard

`docs/index.html` is a static page (served by GitHub Pages) that runs the same rules in JavaScript.

- Upload a log or paste lines, or click **Load sample log**
- The page's Content-Security-Policy sets `connect-src 'none'`, so the browser itself blocks any network request: **your log never leaves your device**
- Log text is only ever inserted with `textContent`, never as HTML

## Run the tests

```bash
python -m unittest discover tests
```

31 tests cover every rule, thresholds, malformed input, output escaping, the CLI and a regression test for a ReDoS bug found during testing. See [documentation/TESTING_REPORT.md](documentation/TESTING_REPORT.md).

## Security design (summary)

- Input guard: files over 10 MB are refused, lines are truncated to 4096 characters
- Log content is untrusted: HTML reports escape everything and carry a strict CSP, the dashboard uses `textContent`, and control characters (e.g. ANSI escapes) are stripped from terminal output
- No `eval`, no shell, no network access, nothing in a log is ever executed or fetched
- Regexes were tested against adversarial input; one catastrophic-backtracking pattern was found and fixed (details in the testing report)

Full details: [documentation/ARCHITECTURE.md](documentation/ARCHITECTURE.md).

## Project structure

```
logsentinel.py            analyzer + CLI (parsers, 11 detection rules, reports)
generate_samples.py       creates synthetic sample logs
tests/test_logsentinel.py 31 unit tests
docs/                     web dashboard (GitHub Pages): index.html, app.js, style.css
documentation/
  ARCHITECTURE.md         security architecture, data flow, threat model
  TESTING_REPORT.md       test plan, results, findings
  DEMO_AND_POST.md        demo-video script and LinkedIn post
```

## Limitations

- Pattern-based detection: it can miss novel attacks and may flag some benign requests
- Handles OpenSSH-style auth logs and Apache/Nginx combined access logs only
- Not a replacement for a SIEM, WAF or IDS; it is a lightweight triage tool

## Ethics

LogSentinel is a defensive tool. Do not use it on logs you are not authorised to analyse.
