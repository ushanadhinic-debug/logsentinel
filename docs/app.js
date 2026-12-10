/* LogSentinel web dashboard - same detection rules as logsentinel.py.
   Pure client-side: no network requests (also enforced by the page's CSP). */
(function () {
  "use strict";

  var MAX_BYTES = 5 * 1024 * 1024;
  var MAX_LINE = 4096;
  var EXAMPLES = 3;
  var EVIDENCE_LEN = 200;
  var T = { SSH_FAIL: 5, SSH_WINDOW: 60, SSH_ENUM: 5, SSH_ROOT: 3, WEB_ERR: 15, WEB_WINDOW: 60 };
  var SEV = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };

  var RULES = {
    "SSH-001": ["HIGH", "SSH brute-force attempt", "T1110",
      "Block the source IP, require key-based login and enable rate limiting (e.g. fail2ban)."],
    "SSH-002": ["CRITICAL", "Successful SSH login after repeated failures", "T1110 / T1078",
      "Treat the account as compromised: reset credentials, review the session and look for persistence."],
    "SSH-003": ["MEDIUM", "Repeated attempts to log in as root", "T1110",
      "Set PermitRootLogin to no and use named accounts with sudo."],
    "SSH-004": ["MEDIUM", "Username enumeration (many different usernames tried)", "T1110",
      "Restrict SSH exposure (VPN or allow-list) and monitor the source IP."],
    "WEB-001": ["HIGH", "SQL injection attempt", "T1190",
      "Use parameterised queries, validate input and add a WAF rule for this pattern."],
    "WEB-002": ["MEDIUM", "Cross-site scripting (XSS) attempt", "T1190",
      "Encode output, set a Content-Security-Policy and validate input."],
    "WEB-003": ["HIGH", "Path traversal attempt", "T1190",
      "Normalise and validate file paths; never build paths from raw user input."],
    "WEB-004": ["HIGH", "Command injection attempt", "T1190",
      "Never pass user input to a shell; use safe APIs and strict allow-lists."],
    "WEB-005": ["MEDIUM", "Probing of sensitive paths", "T1595",
      "Remove exposed files (.env, .git, backups), restrict admin paths and monitor the source IP."],
    "WEB-006": ["MEDIUM", "Known scanner / attack-tool user-agent", "T1595",
      "Block or rate-limit the source and review what it requested."],
    "WEB-007": ["MEDIUM", "Burst of client errors (possible scanning)", "T1595",
      "Rate-limit the source IP and check whether any hidden path was found."]
  };

  function rx(list) { return list.map(function (p) { return new RegExp(p, "i"); }); }
  var SQLI = rx([
    "union(?:\\s|/\\*[^*]*\\*/)+(?:all\\s+)?select", "\\b(?:or|and)\\s+\\d+\\s*=\\s*\\d+",
    "'\\s*(?:or|and)\\s+['\\d]", "information_schema", "\\bsleep\\s*\\(\\s*\\d+\\s*\\)",
    ";\\s*drop\\s+table", "xp_cmdshell"]);
  var XSS = rx(["<\\s*script", "javascript\\s*:", "\\bon(?:error|load|click|mouseover)\\s*=",
    "<\\s*(?:img|svg|iframe)\\b"]);
  var TRAVERSAL = rx(["\\.\\./", "\\.\\.\\\\", "/etc/(?:passwd|shadow)", "\\b(?:boot|win)\\.ini\\b"]);
  var CMDI = rx(["(?:;|\\||&&)\\s*(?:cat|ls|id|whoami|wget|curl|nc|bash|sh)\\b",
    "\\$\\([^)]*\\)", "`[^`]+`"]);
  var WEB_RULE_PATTERNS = [["WEB-001", SQLI], ["WEB-002", XSS], ["WEB-003", TRAVERSAL], ["WEB-004", CMDI]];
  var SENSITIVE = ["/.env", "/.git", "/.aws", "/wp-login.php", "/wp-admin", "/phpmyadmin",
    "/xmlrpc.php", "/server-status", "/config.php", "/backup"];
  var SCANNERS = ["sqlmap", "nikto", "nmap", "masscan", "dirbuster", "gobuster", "wfuzz",
    "hydra", "acunetix", "nessus", "zgrab"];

  var SSH_RE = /^([A-Z][a-z]{2})\s+(\d{1,2})\s(\d{2}):(\d{2}):(\d{2})\s+\S+\s+sshd\[\d+\]:\s+(.*)$/;
  var SSH_FAILED_RE = /^Failed (?:password|publickey) for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+) port \d+/;
  var SSH_OK_RE = /^Accepted (?:password|publickey) for (\S+) from ([0-9a-fA-F:.]+) port \d+/;
  var WEB_RE = /^([0-9a-fA-F:.]+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?\s*$/;
  var MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

  function clean(text) {
    return String(text).replace(/[^\x20-\x7E\u00A0-\uFFFF]/g, "?").slice(0, EVIDENCE_LEN);
  }
  function validIp(ip) {
    var v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
    if (v4) { return v4.slice(1).every(function (n) { return Number(n) <= 255; }); }
    return ip.indexOf(":") !== -1 && ip.length <= 45 && /^[0-9a-fA-F:.]+$/.test(ip);
  }
  function decodeOnce(s) {
    return s.replace(/\+/g, " ").replace(/%([0-9a-fA-F]{2})/g, function (m, h) {
      return String.fromCharCode(parseInt(h, 16));
    });
  }
  function decode(s) { return decodeOnce(decodeOnce(s)); }
  function pad(n) { return (n < 10 ? "0" : "") + n; }
  function fmt(ms) {
    var d = new Date(ms);
    return d.getUTCFullYear() + "-" + pad(d.getUTCMonth() + 1) + "-" + pad(d.getUTCDate()) + " " +
      pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes()) + ":" + pad(d.getUTCSeconds());
  }
  function bestWindow(times, windowSeconds) {
    times = times.slice().sort(function (a, b) { return a - b; });
    var best = { count: 0, start: null, end: null }, left = 0;
    for (var right = 0; right < times.length; right++) {
      while ((times[right] - times[left]) / 1000 > windowSeconds) { left++; }
      var count = right - left + 1;
      if (count > best.count) { best = { count: count, start: times[left], end: times[right] }; }
    }
    return best;
  }

  function parseSsh(line, year) {
    var m = SSH_RE.exec(line);
    if (!m || !(m[1] in MONTHS)) { return null; }
    var ts = Date.UTC(year, MONTHS[m[1]], Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]));
    var msg = m[6], hit = SSH_FAILED_RE.exec(msg);
    if (hit) { return validIp(hit[2]) ? { type: "ssh", kind: "fail", ts: ts, user: hit[1], ip: hit[2], raw: line } : null; }
    hit = SSH_OK_RE.exec(msg);
    if (hit) { return validIp(hit[2]) ? { type: "ssh", kind: "ok", ts: ts, user: hit[1], ip: hit[2], raw: line } : null; }
    return { type: "ssh", kind: "other", ts: ts, ip: null, raw: line };
  }
  function parseWeb(line) {
    var m = WEB_RE.exec(line);
    if (!m || !validIp(m[1])) { return null; }
    var t = /^(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/.exec(m[2]);
    if (!t || !(t[2] in MONTHS)) { return null; }
    var ts = Date.UTC(Number(t[3]), MONTHS[t[2]], Number(t[1]), Number(t[4]), Number(t[5]), Number(t[6]));
    var offset = (Number(t[8]) * 60 + Number(t[9])) * 60000 * (t[7] === "-" ? -1 : 1);
    ts -= offset;
    var parts = m[3].split(" ");
    if (!/^[A-Z]{3,10}$/.test(parts[0])) { return null; }
    var path = (parts.length >= 3 && parts[parts.length - 1].indexOf("HTTP/") === 0)
      ? parts.slice(1, -1).join(" ") : parts.slice(1).join(" ");
    return { type: "web", ts: ts, ip: m[1], path: path, status: Number(m[4]), ua: m[7] || "", raw: line };
  }
  function classify(path, ua) {
    var decoded = decode(path), hits = [];
    WEB_RULE_PATTERNS.forEach(function (entry) {
      if (entry[1].some(function (p) { return p.test(decoded); })) { hits.push(entry[0]); }
    });
    var onlyPath = decoded.split("?")[0].toLowerCase();
    if (SENSITIVE.some(function (s) { return onlyPath.indexOf(s) === 0; })) { hits.push("WEB-005"); }
    var lowerUa = ua.toLowerCase();
    if (lowerUa && SCANNERS.some(function (s) { return lowerUa.indexOf(s) !== -1; })) { hits.push("WEB-006"); }
    return hits;
  }
  function finding(rule, ip, count, first, last, evidence) {
    var r = RULES[rule];
    return { rule: rule, severity: r[0], title: r[1], mitre: r[2], ip: ip, count: count,
      first_seen: fmt(first), last_seen: fmt(last),
      evidence: evidence.slice(0, EXAMPLES).map(clean), recommendation: r[3] };
  }
  function push(map, key, value) { (map[key] = map[key] || []).push(value); }
  function byTime(a, b) { return a.ts - b.ts; }

  function analyze(text, year) {
    year = year || new Date().getFullYear();
    var lines = text.split(/\r?\n/);
    var total = 0, parsed = 0, skipped = 0;
    var ipCounts = {}, statusCounts = {}, fails = {}, oks = {}, webHits = {}, errors = {};

    lines.forEach(function (raw) {
      var line = raw.slice(0, MAX_LINE);
      if (!line.trim()) { return; }
      total++;
      var ev = parseSsh(line, year) || parseWeb(line);
      if (!ev) { skipped++; return; }
      parsed++;
      if (ev.ip) { ipCounts[ev.ip] = (ipCounts[ev.ip] || 0) + 1; }
      if (ev.type === "ssh") {
        if (ev.kind === "fail") { push(fails, ev.ip, ev); }
        else if (ev.kind === "ok") { push(oks, ev.ip, ev); }
      } else {
        statusCounts[ev.status] = (statusCounts[ev.status] || 0) + 1;
        if (ev.status >= 400 && ev.status < 500) { push(errors, ev.ip, ev.ts); }
        classify(ev.path, ev.ua).forEach(function (rule) { push(webHits, rule + "|" + ev.ip, ev); });
      }
    });

    var findings = [];
    Object.keys(fails).forEach(function (ip) {
      var items = fails[ip].slice().sort(byTime);
      var w = bestWindow(items.map(function (e) { return e.ts; }), T.SSH_WINDOW);
      if (w.count >= T.SSH_FAIL) {
        findings.push(finding("SSH-001", ip, w.count, w.start, w.end, items.map(function (e) { return e.raw; })));
      }
      var root = items.filter(function (e) { return e.user === "root"; });
      if (root.length >= T.SSH_ROOT) {
        findings.push(finding("SSH-003", ip, root.length, root[0].ts, root[root.length - 1].ts,
          root.map(function (e) { return e.raw; })));
      }
      var users = {};
      items.forEach(function (e) { users[e.user] = true; });
      if (Object.keys(users).length >= T.SSH_ENUM) {
        findings.push(finding("SSH-004", ip, items.length, items[0].ts, items[items.length - 1].ts,
          items.map(function (e) { return e.raw; })));
      }
    });
    Object.keys(oks).forEach(function (ip) {
      var failItems = (fails[ip] || []).slice().sort(byTime);
      var okItems = oks[ip].slice().sort(byTime);
      for (var i = 0; i < okItems.length; i++) {
        var before = failItems.filter(function (f) { return f.ts < okItems[i].ts; });
        if (before.length >= T.SSH_FAIL) {
          findings.push(finding("SSH-002", ip, before.length, before[0].ts, okItems[i].ts,
            [okItems[i].raw].concat(before.map(function (e) { return e.raw; }))));
          break;
        }
      }
    });
    Object.keys(webHits).forEach(function (key) {
      var parts = key.split("|"), items = webHits[key].slice().sort(byTime);
      findings.push(finding(parts[0], parts[1], items.length, items[0].ts, items[items.length - 1].ts,
        items.map(function (e) { return e.raw; })));
    });
    Object.keys(errors).forEach(function (ip) {
      var w = bestWindow(errors[ip], T.WEB_WINDOW);
      if (w.count >= T.WEB_ERR) {
        findings.push(finding("WEB-007", ip, w.count, w.start, w.end,
          [w.count + " client-error (4xx) responses within " + T.WEB_WINDOW + " seconds"]));
      }
    });

    findings.sort(function (a, b) {
      return (SEV[b.severity] - SEV[a.severity]) || (b.count - a.count) ||
        (a.rule < b.rule ? -1 : a.rule > b.rule ? 1 : 0) || (a.ip < b.ip ? -1 : a.ip > b.ip ? 1 : 0);
    });
    var counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    findings.forEach(function (f) { counts[f.severity]++; });
    var top = Object.keys(ipCounts).map(function (ip) { return { ip: ip, events: ipCounts[ip] }; })
      .sort(function (a, b) { return b.events - a.events; }).slice(0, 5);
    return {
      tool: "LogSentinel", version: "1.0.0",
      summary: { lines_total: total, lines_parsed: parsed, lines_skipped: skipped,
        unique_ips: Object.keys(ipCounts).length, findings_by_severity: counts },
      top_ips: top, status_codes: statusCounts, findings: findings
    };
  }

  if (typeof module !== "undefined" && module.exports) { module.exports = { analyze: analyze }; }
  if (typeof document === "undefined") { return; }

  /* ------------------------------ browser UI ------------------------------ */
  var SAMPLE = [
    "Dec  9 10:00:01 web01 sshd[1001]: Accepted publickey for alice from 198.51.100.10 port 50122 ssh2",
    "Dec  9 10:30:00 web01 sshd[2001]: Failed password for invalid user admin from 203.0.113.50 port 40001 ssh2",
    "Dec  9 10:30:02 web01 sshd[2002]: Failed password for invalid user test from 203.0.113.50 port 40002 ssh2",
    "Dec  9 10:30:04 web01 sshd[2003]: Failed password for invalid user oracle from 203.0.113.50 port 40003 ssh2",
    "Dec  9 10:30:06 web01 sshd[2004]: Failed password for invalid user ubuntu from 203.0.113.50 port 40004 ssh2",
    "Dec  9 10:30:08 web01 sshd[2005]: Failed password for invalid user postgres from 203.0.113.50 port 40005 ssh2",
    "Dec  9 10:30:10 web01 sshd[2006]: Failed password for root from 203.0.113.50 port 40006 ssh2",
    "Dec  9 10:30:15 web01 sshd[2007]: Accepted password for ubuntu from 203.0.113.50 port 40010 ssh2",
    '198.51.100.10 - - [09/Dec/2026:10:01:00 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
    '198.51.100.11 - - [09/Dec/2026:10:01:20 +0000] "GET /about HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
    '203.0.113.50 - - [09/Dec/2026:10:31:00 +0000] "GET /products?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 500 512 "-" "curl/8.4.0"',
    '203.0.113.50 - - [09/Dec/2026:10:31:05 +0000] "GET /products?id=1%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 500 512 "-" "curl/8.4.0"',
    '203.0.113.60 - - [09/Dec/2026:10:32:00 +0000] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
    '203.0.113.61 - - [09/Dec/2026:10:33:00 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 400 512 "-" "Mozilla/5.0"',
    '203.0.113.62 - - [09/Dec/2026:10:34:00 +0000] "GET /.env HTTP/1.1" 404 512 "-" "Mozilla/5.0"',
    '203.0.113.62 - - [09/Dec/2026:10:34:01 +0000] "GET /wp-login.php HTTP/1.1" 404 512 "-" "Mozilla/5.0"',
    '203.0.113.63 - - [09/Dec/2026:10:35:00 +0000] "GET /login HTTP/1.1" 200 512 "-" "sqlmap/1.7.2#stable (https://sqlmap.org)"'
  ].join("\n");

  function $(id) { return document.getElementById(id); }
  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) { node.className = className; }
    if (text !== undefined) { node.textContent = text; } // textContent: log data is never parsed as HTML
    return node;
  }
  var lastResult = null;

  function show(result) {
    lastResult = result;
    var s = result.summary, sev = s.findings_by_severity;
    $("results").classList.remove("hidden");
    var summary = $("summary"); summary.textContent = "";
    summary.appendChild(el("div", "", "Lines read: " + s.lines_total + " \u00b7 parsed: " + s.lines_parsed +
      " \u00b7 skipped: " + s.lines_skipped + " \u00b7 unique IPs: " + s.unique_ips));
    summary.appendChild(el("div", "", "CRITICAL " + sev.CRITICAL + " \u00b7 HIGH " + sev.HIGH +
      " \u00b7 MEDIUM " + sev.MEDIUM + " \u00b7 LOW " + sev.LOW));

    var box = $("findings"); box.textContent = "";
    if (!result.findings.length) { box.appendChild(el("div", "card", "No suspicious activity detected.")); }
    result.findings.forEach(function (f) {
      var card = el("div", "card");
      var head = el("div", "");
      head.appendChild(el("span", "tag " + f.severity, f.severity));
      head.appendChild(el("strong", "", f.rule + " " + f.title));
      card.appendChild(head);
      card.appendChild(el("div", "", "Source IP: " + f.ip + " \u00b7 events: " + f.count));
      card.appendChild(el("div", "", f.first_seen + " \u2192 " + f.last_seen + " \u00b7 MITRE " + f.mitre));
      f.evidence.forEach(function (line) { card.appendChild(el("code", "evidence", line)); });
      card.appendChild(el("div", "fix", "Fix: " + f.recommendation));
      box.appendChild(card);
    });

    var top = $("topips"); top.textContent = "";
    top.appendChild(el("strong", "", "Top source IPs"));
    result.top_ips.forEach(function (item) { top.appendChild(el("div", "", item.ip + " \u2014 " + item.events + " events")); });
  }

  function run() {
    $("message").textContent = "";
    var text = $("logtext").value;
    if (!text.trim()) { $("message").textContent = "Paste a log or upload a file first."; return; }
    if (text.length > MAX_BYTES) { $("message").textContent = "Log is too large (max 5 MB)."; return; }
    show(analyze(text));
  }

  $("analyze").addEventListener("click", run);
  $("sample").addEventListener("click", function () { $("logtext").value = SAMPLE; $("message").textContent = ""; run(); });
  $("logfile").addEventListener("change", function (event) {
    var file = event.target.files[0];
    if (!file) { return; }
    if (file.size > MAX_BYTES) { $("message").textContent = "File is too large (max 5 MB)."; return; }
    var reader = new FileReader();
    reader.onload = function () { $("logtext").value = String(reader.result); run(); };
    reader.onerror = function () { $("message").textContent = "Could not read the file."; };
    reader.readAsText(file);
  });
  $("download").addEventListener("click", function () {
    if (!lastResult) { return; }
    var blob = new Blob([JSON.stringify(lastResult, null, 2)], { type: "application/json" });
    var link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "logsentinel-report.json";
    link.click();
    URL.revokeObjectURL(link.href);
  });
})();
