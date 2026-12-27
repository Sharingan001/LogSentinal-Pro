# LogSentinel Pro

[![Tests](https://github.com/Sharingan001/LogSentinal-Pro/actions/workflows/tests.yml/badge.svg)](https://github.com/Sharingan001/LogSentinal-Pro/actions/workflows/tests.yml)

Finds signs of attacks in log files, and watches logs live with a dashboard, alerts and an optional Block button.
It runs on your own computer. No cloud and no account.

It is a small tool for learning, home labs and single machines. It is not a replacement for a SIEM, an antivirus or a
security team, and it has not been reviewed by outside security experts.

![Live dashboard during a simulated attack](img/dashboard.jpg)
*The live dashboard during the simulated attack that comes with this project.*

## What it can do

- **Scan a log file** and list the threats on screen, as JSON or as a PDF report.
- **Watch logs live:** files, syslog over the network, and the Windows Event Log.
- **Send alerts** by Telegram or email when something critical or high happens.
- **Look back:** charts for the last 7 or 30 days, search in old alerts, and a PDF for any period.
- **Block an address** in the Windows firewall, after asking you, with an Unblock button.
- **Check software versions** seen in a log against 15 well-known vulnerabilities (CVEs).
- **Run as a desktop app** on Windows, in the background, with notifications.

## What it detects

It uses fixed rules, not machine learning. Each rule is mapped to a MITRE ATT&CK technique.

| Found by | Threats |
|---|---|
| Counting | Password guessing (5 failed logins in 10 minutes), a login that succeeds after it, port scans (15 ports in 60 seconds), probing a website (20 refused requests in 60 seconds) |
| Text in the log | SQL injection, cross-site scripting, path traversal, command injection, Log4Shell, reverse shells, command-and-control traffic, data theft, deleted logs, setuid changes, scanner tools |
| Windows events | Failed and suspicious logins, new accounts, new administrators, locked accounts, new services, cleared logs, malware found by Microsoft Defender, Defender turned off |
| Your own list | IP addresses that you add under Settings on the dashboard |

**Log formats:** syslog (classic, ISO and RFC 5424 timestamps), Apache and nginx access logs, and one JSON object per
line. Other formats only get the text rules, and the program tells you so.

## Install

On Windows you can also [download the desktop app](#desktop-app-windows), which needs no Python.

For everything else you need Python 3.10 or newer.

```bash
git clone https://github.com/Sharingan001/LogSentinal-Pro.git
cd LogSentinal-Pro
python -m venv venv
source venv/bin/activate      # Linux/macOS
venv\Scripts\activate         # Windows
pip install -r requirements.txt
```

## Desktop app (Windows)

![Desktop app](img/desktop_app.png)

Download `LogSentinel.exe` from the [latest release](https://github.com/Sharingan001/LogSentinal-Pro/releases/latest) and
double-click it. GitHub builds it from the code in this repository. Windows asks for administrator rights, which login alerts and the Block button
need. If you answer No, the app still opens without those two. Start it with `--no-admin` to skip the question.

It keeps watching the Windows Event Log when you close its window. Its icon stays next to the clock, maybe behind the
small arrow: a shield, or a warning sign while high or critical alerts are open. Right-click it to open the dashboard or
to quit. New high and critical alerts show a Windows notification, at most one every 30 seconds. Click it to open the
dashboard.

Tick **Start with Windows** to start it in the background when you log in. First move `LogSentinel.exe` to a folder where
it can stay. Windows asks for administrator rights at each login, and nothing is watched until you answer.

- The app is not signed, so Windows may show a "Windows protected your PC" warning.
- Set up Telegram and email alerts under Settings on the dashboard.
- To build it yourself:

  ```powershell
  pip install pyinstaller
  pyinstaller --onefile --windowed --name LogSentinel --paths src/engines --add-data "src/web;web" src/app.py
  ```

- Without building it, `python src/app.py` opens the same window, but without Start with Windows.

## Command line

```bash
python src/cli/logsentinel_main.py scan auth.log -v                  # list the threats in a file
python src/cli/logsentinel_main.py scan auth.log --json > scan.json  # save the result
python src/cli/logsentinel_main.py report auth.log --output out.pdf  # PDF from a log or a saved scan
python src/cli/logsentinel_main.py cve auth.log                      # compare software versions with known CVEs
python src/cli/logsentinel_main.py settings                          # your list of bad addresses, backup, restore
```

Without a command it opens a prompt where you can type these. On Linux and macOS, `bash logsentinel` is a shortcut.
`scan` returns exit code 1 when the risk is high or critical.

## Live monitoring

```bash
python src/cli/logsentinel_main.py live /var/log/auth.log    # follow a file
python src/cli/logsentinel_main.py live --windows            # watch this Windows PC
python src/cli/logsentinel_main.py live --udp 5144           # receive syslog from this computer
python src/cli/logsentinel_main.py live --udp 0.0.0.0:5144   # receive syslog from your network
```

The dashboard opens at http://127.0.0.1:8765 and only this computer can open it. Click an alert to see what it means
and what to do, and mark it as done when you have handled it.

Press **History** for older alerts: a chart per day, a search, and **Save as PDF** for what you see there. Alerts are kept
for one year. An alert belongs to the day it was first seen.

Syslog over UDP has no password, so anyone who can reach the port can send fake lines:
allow only your own servers in the firewall.

To try it, start `live --udp 5144` and run this in a second terminal. It only sends text, nothing is attacked:

```bash
python tools/simulate_attack.py
```

### Windows logins

Logins and accounts are in the Windows Security log, which only administrators can read. Some Windows editions do not
record failed logins until you turn that on, once, in a terminal opened with "Run as administrator":

```powershell
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
```

### Alerts

Press **Settings** on the dashboard to set up email or Telegram, and to send a test. Only critical and high threats are
sent, and at most one email a minute. Gmail needs an app password. Outlook.com does not work, because Microsoft no
longer allows password logins for mail programs.

Passwords are saved on your computer, not encrypted, in a file named `.env` in the project folder or next to
`LogSentinel.exe`. Without the dashboard, copy `.env.example` to `.env` and fill it in by hand. `live --test-email` and
`live --test-telegram` send a test.

### Bad and trusted addresses

Also under **Settings**. A bad address gives an alert each time it appears in a log. Threats from a trusted address are
not reported at all, so use that only for your own scanners or monitoring tools. `scan` and `report` use both lists too.

### Blocking an address

On Windows, as administrator, the dashboard shows a Block button next to each attacker. After you confirm, it adds
Windows firewall rules named "LogSentinel block ADDRESS" in both directions. They stay until you press Unblock. They
protect only this computer, not other servers that send their logs here.

## Known limits

- Fixed rules miss new or well-hidden attacks, and sometimes flag harmless lines. "No threats" does not prove that a
  system is safe.
- The vulnerability list has 15 entries and does not update itself. Use a real vulnerability scanner for decisions.
- `scan`, `report` and `cve` only open files up to 100 MB in your home folder, `/var/log` or `/tmp`.
- Only IP addresses from your own list are checked, not domains, hashes or URLs. The other files in the settings
  folder (detection rules, thresholds, alert channels) are not used yet.
- GitHub runs the tests on Windows and Linux with Python 3.10 and 3.15. macOS is not tested.
- Real Telegram messages, emails, firewall blocks and logins from another computer have not been tested end to end. The
  automatic tests use stand-ins for them.

## Tests

```bash
python -m unittest discover tests
```

## Project layout

```
src/app.py                Desktop app
src/cli/                  Command line
src/engines/detection.py  Log formats and rules
src/engines/              Live monitor, Windows events, alerts, blocking, PDF, CVE check
src/web/dashboard.html    Dashboard page
tools/simulate_attack.py  Sends fake attack lines for a demo
tools/check_app.py        Starts the built app and checks that it works
.github/workflows/        Tests and builds every change on GitHub
tests/                    Automatic tests
```

## License

No license has been chosen yet. Until there is one, the code is public to read, but others have no general permission
to reuse it.
