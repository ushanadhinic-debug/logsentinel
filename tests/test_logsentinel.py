import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import logsentinel as ls  # noqa: E402


def ssh_fail(sec, ip="203.0.113.5", user="admin", minute=0):
    return ("Dec  9 10:%02d:%02d web01 sshd[1]: Failed password for invalid user %s "
            "from %s port 4000 ssh2" % (minute, sec, user, ip))


def ssh_ok(sec, ip="203.0.113.5", user="alice", minute=0):
    return "Dec  9 10:%02d:%02d web01 sshd[1]: Accepted password for %s from %s port 4000 ssh2" % (
        minute, sec, user, ip)


def web(path, ip="203.0.113.9", status=200, ua="Mozilla/5.0", sec=0, minute=0):
    return ('%s - - [09/Dec/2026:10:%02d:%02d +0000] "GET %s HTTP/1.1" %d 100 "-" "%s"'
            % (ip, minute, sec, path, status, ua))


def rules(result):
    return {f["rule"] for f in result["findings"]}


def run(lines):
    return ls.analyze_lines(lines, year=2026)


class SshTests(unittest.TestCase):
    def test_brute_force_detected(self):
        result = run([ssh_fail(i) for i in range(5)])
        self.assertIn("SSH-001", rules(result))

    def test_four_failures_not_enough(self):
        self.assertNotIn("SSH-001", rules(run([ssh_fail(i) for i in range(4)])))

    def test_slow_failures_outside_window(self):
        lines = [ssh_fail(0, minute=m) for m in range(0, 10, 2)]
        self.assertNotIn("SSH-001", rules(run(lines)))

    def test_success_after_failures_is_critical(self):
        lines = [ssh_fail(i) for i in range(5)] + [ssh_ok(30)]
        result = run(lines)
        crit = [f for f in result["findings"] if f["rule"] == "SSH-002"]
        self.assertEqual(len(crit), 1)
        self.assertEqual(crit[0]["severity"], "CRITICAL")

    def test_success_before_failures_not_critical(self):
        lines = [ssh_ok(0)] + [ssh_fail(10 + i) for i in range(5)]
        self.assertNotIn("SSH-002", rules(run(lines)))

    def test_normal_login_is_clean(self):
        self.assertEqual(run([ssh_ok(0)])["findings"], [])

    def test_root_attempts(self):
        lines = [ssh_fail(0, user="root", minute=m) for m in (0, 5, 10)]
        self.assertIn("SSH-003", rules(run(lines)))

    def test_username_enumeration(self):
        lines = [ssh_fail(0, user="u%d" % i, minute=i * 3) for i in range(5)]
        self.assertIn("SSH-004", rules(run(lines)))


class WebTests(unittest.TestCase):
    def check(self, path, rule, ua="Mozilla/5.0"):
        self.assertIn(rule, rules(run([web(path, ua=ua)])), path)

    def test_sql_injection_variants(self):
        for path in ("/p?id=1%27%20OR%20%271%27=%271",
                     "/p?id=1%20UNION%20SELECT%20a,b%20FROM%20t",
                     "/p?id=1+AND+1=1", "/p?q=1;%20DROP%20TABLE%20users",
                     "/p?id=%2527%2520OR%2520%25271"):
            self.check(path, "WEB-001")

    def test_xss(self):
        self.check("/s?q=%3Cscript%3Ealert(1)%3C/script%3E", "WEB-002")
        self.check("/s?q=%3Cimg%20src=x%20onerror=alert(1)%3E", "WEB-002")

    def test_path_traversal(self):
        self.check("/d?f=../../etc/passwd", "WEB-003")
        self.check("/d?f=..%2f..%2fetc%2fpasswd", "WEB-003")
        self.check("/d?f=%252e%252e%252f%252e%252e%252fx", "WEB-003")

    def test_command_injection(self):
        self.check("/ping?h=1.1.1.1%3Bwhoami", "WEB-004")

    def test_sensitive_paths(self):
        for path in ("/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/"):
            self.check(path, "WEB-005")

    def test_scanner_user_agent(self):
        self.check("/", "WEB-006", ua="sqlmap/1.7")
        self.check("/", "WEB-006", ua="Nikto/2.1.6")

    def test_error_burst(self):
        lines = [web("/x%d" % i, status=404, sec=i) for i in range(15)]
        self.assertIn("WEB-007", rules(run(lines)))

    def test_few_errors_not_flagged(self):
        lines = [web("/x%d" % i, status=404, sec=i) for i in range(5)]
        self.assertNotIn("WEB-007", rules(run(lines)))

    def test_normal_traffic_is_clean(self):
        paths = ["/", "/index.html", "/products?id=42", "/search?q=coffee+beans",
                 "/static/app.css", "/about-us"]
        self.assertEqual(run([web(p) for p in paths])["findings"], [])


class RobustnessTests(unittest.TestCase):
    def test_malformed_lines_are_skipped_not_fatal(self):
        result = run(["garbage", "", "   ", "\x00\x01\x02", ssh_ok(0)])
        self.assertEqual(result["summary"]["lines_skipped"], 2)

    def test_invalid_ip_is_skipped(self):
        line = web("/", ip="999.1.1.1")
        self.assertEqual(run([line])["summary"]["lines_skipped"], 1)

    def test_huge_line_is_handled(self):
        run([web("/" + "A" * 200000)])

    def test_adversarial_input_does_not_hang(self):
        """Regression test: nested comments used to cause catastrophic backtracking."""
        import time
        nasty = [
            "/p?q=union" + "/*a*/" * 800,
            "/p?q=union" + " /*" * 1300,
            "/p?q=" + "`" * 4000,
            "/p?q=" + "$(" * 2000,
            "/p?q=or " + "1" * 4000,
            "/p?q=" + "%25" * 1300,
        ]
        start = time.perf_counter()
        run([web(p) for p in nasty])
        self.assertLess(time.perf_counter() - start, 2.0)

    def test_sql_comment_obfuscation_still_detected(self):
        self.assertIn("WEB-001", rules(run([web("/p?id=1/**/UNION/**/SELECT/**/1,2")])))

    def test_html_in_log_is_escaped_in_html_report(self):
        evil = web("/<script>alert(1)</script>?x=%3Cscript%3E", ip="203.0.113.9")
        report = ls.render_html(run([evil]))
        self.assertNotIn("<script>alert(1)</script>", report)
        self.assertIn("&lt;script&gt;", report)

    def test_control_characters_removed_from_evidence(self):
        self.assertNotIn("\x1b", ls.clean("bad \x1b[31m text"))

    def test_json_report_is_valid(self):
        import json
        data = json.loads(ls.render_json(run([ssh_fail(i) for i in range(5)])))
        self.assertEqual(data["tool"], "LogSentinel")

    def test_min_severity_filter(self):
        result = run([ssh_fail(i) for i in range(5)] + [web("/.env")])
        ls.filter_findings(result, "HIGH")
        self.assertTrue(all(f["severity"] in ("HIGH", "CRITICAL") for f in result["findings"]))


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_fail_on_exit_code(self):
        path = self.write("a.log", "\n".join(ssh_fail(i) for i in range(5)) + "\n")
        self.assertEqual(ls.main([path, "--year", "2026", "--fail-on", "HIGH",
                                  "--output", os.path.join(self.tmp.name, "r.txt")]), 1)

    def test_clean_log_exit_zero(self):
        path = self.write("a.log", ssh_ok(0) + "\n")
        self.assertEqual(ls.main([path, "--year", "2026", "--fail-on", "LOW",
                                  "--output", os.path.join(self.tmp.name, "r.txt")]), 0)

    def test_missing_file(self):
        self.assertEqual(ls.main([os.path.join(self.tmp.name, "nope.log")]), 2)

    def test_oversized_file_refused(self):
        path = self.write("big.log", "x")
        old = ls.MAX_FILE_BYTES
        ls.MAX_FILE_BYTES = 0
        try:
            self.assertEqual(ls.main([path]), 2)
        finally:
            ls.MAX_FILE_BYTES = old

    def test_html_output_written(self):
        path = self.write("a.log", web("/.env") + "\n")
        out = os.path.join(self.tmp.name, "r.html")
        self.assertEqual(ls.main([path, "--format", "html", "--output", out]), 0)
        with open(out, encoding="utf-8") as handle:
            self.assertIn("WEB-005", handle.read())


if __name__ == "__main__":
    unittest.main()
