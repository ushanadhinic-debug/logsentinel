# Demo Video Script and LinkedIn Post

## Demo video (about 2 minutes, record your phone screen)

**Before recording:** open Termux, `cd logsentinel`, run `python generate_samples.py` once. Keep the live-demo page open in Chrome.

1. **Intro (10 s)** - "This is LogSentinel, a defensive log analyzer I built for the Codomax Cybersecurity Capstone. It detects attacks in SSH and web server logs."
2. **Generate synthetic logs (10 s)** - run `python generate_samples.py`. Say: "All data is synthetic and uses documentation IP ranges, so no real system is involved."
3. **Run the analyzer (30 s)** - run `python logsentinel.py samples/auth.log samples/access.log --year 2026`. Scroll through: the CRITICAL finding (login succeeded after 30 failures), SQL injection, path traversal, scanner.
4. **HTML report and exit code (15 s)** - run with `--format html --output report.html`, then `--fail-on HIGH; echo $?` to show exit code 1 (CI use).
5. **Live website (25 s)** - open the GitHub Pages link, tap **Load sample log**, show findings. Mention: "The page's security policy blocks all network requests, so a log never leaves the browser."
6. **Tests and security (25 s)** - run `python -m unittest discover tests` (31 tests OK). Mention the ReDoS bug found during testing and fixed.
7. **Close (5 s)** - "Code, architecture, and testing report are in my GitHub repo. Thank you."

## LinkedIn post (edit it to sound like you)

> I just finished my Cybersecurity Capstone at Codomax Digital Solutions: **LogSentinel**, a defensive log analyzer. 🔐
>
> What it does:
> ✅ Detects SSH brute force, successful logins after repeated failures, and username enumeration
> ✅ Spots SQL injection, XSS, path traversal, command injection, sensitive-path probing and scanner traffic in web logs
> ✅ Maps findings to MITRE ATT&CK and gives a fix for each
> ✅ Text, JSON and HTML reports, plus a browser dashboard that analyses logs fully on your device
>
> What I learned: logs are attacker-controlled data, so the tool itself must be hardened. While testing I found a regex denial-of-service bug in my own SQL-injection rule: one crafted log line could freeze the analyzer. I fixed it and added a regression test. 31 automated tests now pass.
>
> Built with Python (standard library only) and JavaScript, and I developed it entirely on my phone with Termux and GitHub. All test data is synthetic.
>
> 🔗 Code: https://github.com/ushanadhinic-debug/logsentinel
> 🌐 Live demo: https://ushanadhinic-debug.github.io/logsentinel/
>
> Thank you Codomax Digital Solutions for the opportunity!
>
> #Cybersecurity #BlueTeam #LogAnalysis #Python #InfoSec #MITREATTACK #Internship

## Submission checklist (Module 06)

- [ ] GitHub repo is **Public** and the README renders
- [ ] GitHub Pages is on (Settings -> Pages -> branch `main`, folder `/docs`) and the live link opens
- [ ] `documentation/TESTING_REPORT.md` section 8 filled with output from your phone
- [ ] Demo video recorded (upload to YouTube/Drive and put the link in the README)
- [ ] LinkedIn post published and its link copied
- [ ] Submit: GitHub Repo link, Live Website link, LinkedIn Post link
