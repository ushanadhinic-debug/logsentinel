# Security Architecture - LogSentinel

## 1. Purpose

LogSentinel helps a defender triage authentication and web server logs quickly. It turns raw log lines into prioritised findings (severity, source IP, evidence, remediation) mapped to MITRE ATT&CK techniques.

## 2. Components and data flow

```mermaid
flowchart LR
  A["Log file or pasted text<br/>(untrusted input)"] --> B["Input guard<br/>size and line-length limits"]
  B --> C["Parsers<br/>SSH auth - Web access"]
  C --> D["Detection rules<br/>11 rules"]
  D --> E["Findings and statistics"]
  E --> F1["Text report<br/>control chars stripped"]
  E --> F2["JSON report"]
  E --> F3["HTML report<br/>escaped + CSP"]
  E --> F4["Web dashboard<br/>textContent only + CSP"]
```

| Component | File | Responsibility |
|-----------|------|----------------|
| Input guard | `logsentinel.py` (`read_log_file`, `MAX_LINE_LEN`) | Refuse files over 10 MB, truncate lines to 4096 characters |
| Parsers | `parse_ssh`, `parse_web` | Strict regex parsing, IP validation (`ipaddress`), skip malformed lines |
| Detection | `analyze_lines`, `classify_request` | Sliding-window counters per IP, pattern matching on URL-decoded (twice) requests |
| Reporting | `render_text`, `render_json`, `render_html` | Sanitised, escaped output |
| CLI | `main` | Arguments, exit codes (`--fail-on` for CI use) |
| Web dashboard | `docs/` | Same rules in JavaScript, runs fully in the browser |

## 3. Detection logic

- **SSH:** failed/accepted events are grouped per source IP. A sliding window finds bursts (SSH-001). A success preceded by 5+ failures from the same IP is escalated to CRITICAL (SSH-002) because it suggests the guessed password worked.
- **Web:** each request path is URL-decoded twice (to catch `%252e%252e%252f`) and matched against SQLi / XSS / traversal / command-injection patterns, a sensitive-path list and scanner user-agents. A per-IP sliding window flags bursts of 4xx responses.
- Thresholds are constants at the top of `logsentinel.py` and easy to tune.

## 4. Threat model of the tool itself

Logs are attacker-controlled data: an attacker can choose the text that ends up in a log (URL, username, user-agent). LogSentinel treats every log byte as hostile.

| # | Threat | Example | Mitigation |
|---|--------|---------|------------|
| T1 | HTML / script injection into the report | Request path `<script>alert(1)</script>` | HTML report escapes every value (`html.escape`) and sets a CSP with `default-src 'none'`; dashboard uses `textContent` only (no `innerHTML`/`eval`, verified by grep) |
| T2 | Terminal escape-sequence injection | Username containing `\x1b[31m...` | Non-printable characters replaced with `?` before output (`clean()`) |
| T3 | Denial of service by huge input | 5 GB log file, 1 MB single line | 10 MB file limit, 4096-char line cap, dashboard 5 MB cap |
| T4 | Regex denial of service (ReDoS) | `union` followed by thousands of `/*a*/` | Line cap + rewritten regex (see Testing Report, finding F-01); regression test |
| T5 | Data leakage of sensitive logs | Uploading a production log to a website | Dashboard analyses in-browser; CSP `connect-src 'none'` blocks all network requests |
| T6 | Malicious file path / non-file input | Passing a directory or device | `os.path.isfile` check, read-only, UTF-8 with `errors="replace"` |
| T7 | Code execution via input | Log line containing shell or Python code | No `eval`, `exec`, `subprocess` or shell anywhere; input is only matched against regexes |
| T8 | Supply-chain risk | Malicious dependency | Zero third-party dependencies; dashboard loads no external scripts, fonts or CDNs |
| T9 | Misuse against third-party systems | Analysing logs without permission | Scope statement in README and CLI help; sample data is synthetic (RFC 5737 IPs) |

## 5. Security controls summary

- **Least privilege / no side effects:** read-only analysis, never modifies or executes anything
- **Input validation:** strict regexes, IP validation, size limits
- **Output encoding:** HTML escaping, `textContent`, control-character stripping
- **Defence in depth in the browser:** strict CSP (`script-src 'self'`, `connect-src 'none'`, `base-uri 'none'`, `form-action 'none'`)
- **Secure by default:** no network access, no dependencies
- **Testability:** 31 automated tests, including adversarial inputs

## 6. Mapping

| Detection | MITRE ATT&CK | OWASP Top 10 (2021) |
|-----------|--------------|----------------------|
| SSH-001 / 003 / 004 | T1110 Brute Force | A07 Identification and Authentication Failures |
| SSH-002 | T1110 Brute Force, T1078 Valid Accounts | A07 |
| WEB-001 / 004 | T1190 Exploit Public-Facing Application | A03 Injection |
| WEB-002 | T1190 | A03 Injection |
| WEB-003 | T1190 | A01 Broken Access Control |
| WEB-005 / 006 / 007 | T1595 Active Scanning | A05 Security Misconfiguration |

## 7. Limitations and future work

- Signature/threshold based: may miss novel or heavily obfuscated attacks and can produce false positives
- Two log formats only (OpenSSH auth log, Apache/Nginx combined)
- Ideas: GeoIP enrichment, allow-lists, more log formats, alert export (email/webhook), a streaming mode for live logs
