# Testing Report - LogSentinel

## 1. Scope

Functional, security and robustness testing of `logsentinel.py` (analyzer and CLI) and of the web dashboard (`docs/app.js`). All test data is synthetic. No third-party system was tested.

## 2. Test environment

| Item | Value |
|------|-------|
| Development environment | Python 3.12, Node.js 22 (Linux) |
| Target platform | Termux on Android (Python 3) - see section 8 for my own run |
| Framework | `unittest` (standard library) |
| Command | `python -m unittest discover tests` |

## 3. Functional test cases (automated)

| ID | Area | Scenario | Expected | Result |
|----|------|----------|----------|--------|
| TC-01 | SSH-001 | 5 failed logins in 5 seconds | Brute-force finding | PASS |
| TC-02 | SSH-001 | 4 failed logins | No finding (below threshold) | PASS |
| TC-03 | SSH-001 | 5 failures spread over 8 minutes | No finding (outside window) | PASS |
| TC-04 | SSH-002 | Success after 5 failures, same IP | CRITICAL finding | PASS |
| TC-05 | SSH-002 | Success before failures | No SSH-002 | PASS |
| TC-06 | SSH-003 | 3 failed root logins | Root-attempt finding | PASS |
| TC-07 | SSH-004 | 5 different usernames from one IP | Enumeration finding | PASS |
| TC-08 | WEB-001 | 5 SQL injection variants (incl. double-encoded) | All detected | PASS |
| TC-09 | WEB-002 | `<script>` and `onerror=` payloads | Detected | PASS |
| TC-10 | WEB-003 | `../`, `..%2f`, double-encoded `%252e` traversal | All detected | PASS |
| TC-11 | WEB-004 | `;whoami` command injection | Detected | PASS |
| TC-12 | WEB-005 | `/.env`, `/.git/config`, `/wp-login.php`, `/phpmyadmin/` | All detected | PASS |
| TC-13 | WEB-006 | sqlmap and Nikto user-agents | Detected | PASS |
| TC-14 | WEB-007 | 15 x 404 within 15 s / only 5 x 404 | Flagged / not flagged | PASS |
| TC-15 | False positives | Normal browsing traffic and a normal SSH login | No findings | PASS |
| TC-16 | SQLi obfuscation | `1/**/UNION/**/SELECT/**/1,2` | Still detected | PASS |

## 4. Security and robustness test cases (automated)

| ID | Scenario | Expected | Result |
|----|----------|----------|--------|
| ST-01 | Malformed lines, blank lines, binary bytes | Skipped and counted, no crash | PASS |
| ST-02 | Invalid IP address (`999.1.1.1`) | Line skipped | PASS |
| ST-03 | 200 000-character single line | Handled (truncated) | PASS |
| ST-04 | `<script>` inside a log line, HTML report | Output contains `&lt;script&gt;`, never raw tag | PASS |
| ST-05 | ANSI escape (`\x1b[31m`) in a log line | Control character removed from output | PASS |
| ST-06 | File above size limit | Refused, exit code 2 | PASS |
| ST-07 | Missing file | Error message, exit code 2 | PASS |
| ST-08 | Adversarial regex inputs (6 patterns) | Complete in under 2 s | PASS (after fix F-01) |
| ST-09 | JSON report | Valid JSON | PASS |
| ST-10 | `--fail-on HIGH` with / without findings | Exit code 1 / 0 | PASS |
| ST-11 | `--min-severity HIGH` | Only HIGH and CRITICAL shown | PASS |
| ST-12 | Dashboard source scan | No `innerHTML`, `eval`, `document.write` | PASS |

## 5. Findings during testing

### F-01 - Regular-expression denial of service (ReDoS) - **found and fixed**

- **How found:** adversarial test with a request such as `/p?q=union` followed by 800 repetitions of `/*a*/`.
- **Impact:** the SQL-injection pattern `union(?:\s|/\*.*?\*/)+select` allowed the engine to split the comment text in exponentially many ways. One crafted log line made the analyzer run for **over 300 seconds** (test aborted) - an attacker could have frozen the analyzer simply by sending one request that ends up in the log.
- **Fix:** comment bodies may not contain `*`: `union(?:\s|/\*[^*]*\*/)+(?:all\s+)?select`. Each comment now has exactly one way to match, so matching is linear. Applied to both the Python tool and the JavaScript dashboard.
- **After fix:** the same input is processed in about **3 ms**; real obfuscated attacks (`UNION/**/SELECT`) are still detected (TC-16).
- **Regression test:** `test_adversarial_input_does_not_hang`.

## 6. Cross-implementation test

The same synthetic logs (163 lines) were analysed with the Python tool and with the dashboard's JavaScript (Node.js). Rule, IP, event count, first-seen and last-seen of all **12 findings were identical**, and so were the summary and top-IP statistics.

## 7. Performance

| Test | Result |
|------|--------|
| Throughput (54 000 web/SSH lines, development machine) | about 0.9 s, roughly 58 000 lines/s |
| Worst adversarial single line (after fix) | under 10 ms |

## 8. My own run on Android (Termux)

Date: 10 December 2026 · Device: Android phone, Termux · Python 3.13.13

```
$ python --version
Python 3.13.13
$ python -m unittest discover tests
...............................
----------------------------------------------------------------------
Ran 31 tests in 0.046s

OK
```

Screenshots of the report: see `README.md` / demo video.

## 9. Summary

| Metric | Value |
|--------|-------|
| Automated tests | 31 |
| Passed | 31 |
| Failed | 0 |
| Security findings | 1 (ReDoS), fixed with regression test |
| Known limitations | Pattern-based detection (false positives / negatives possible), two log formats |
