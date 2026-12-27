"""Log parsing and threat rules, shared by the file scanner and the live monitor."""

import json
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Dict, List, Optional
from urllib.parse import unquote_plus

SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
_IP = r"(?:\d{1,3}\.){3}\d{1,3}"
_IP_RE = re.compile(rf"\b{_IP}\b")
_SENDER_IP = re.compile(rf"\b(?:from|rhost=|SRC=|client:?)\s*({_IP})\b", re.I)
_SENDER = re.compile(r"\b(?:from|rhost=|SRC=|client:?)\s*(\S+)", re.I)
# Attackers choose the log text. Rules use bounded gaps ({0,200}, not *) and lines are cut here,
# so that no line can make matching slow enough to blind the monitor.
MAX_LINE = 8192


# What each threat means, and what to do. Shown on the dashboard and in the PDF report.
THREAT_INFO = {
    "ACCOUNT_COMPROMISED": ("Someone logged in after many wrong passwords from the same place. They may have guessed the password.",
                            "Change the password of this account now, end its sessions, and check what it did after the login."),
    "BRUTE_FORCE": ("Many wrong passwords came from the same place in a short time. Someone may be guessing passwords.",
                    "Block the address and check whether any of its logins succeeded."),
    "REPEATED_FAILED_LOGIN": ("Several wrong passwords were typed on this computer itself.",
                              "If it was not you or someone you know, check who had access to this computer."),
    "SSH_FAILED": ("One login with a wrong password or an unknown user name.", "One is normal. Act only when there are many from the same address."),
    "LOGIN_FAILED": ("One login to Windows with a wrong password or PIN.", "One is normal. Act only when there are many, or if it was not you."),
    "SQL_INJECTION": ("A web request contains database commands. Someone may be trying to read or change your data.",
                      "Check whether the application answered with data, and fix the page that was attacked."),
    "XSS": ("A web request contains script code that could run in the browser of your visitors.",
            "Check whether the page shows this text without escaping it."),
    "PATH_TRAVERSAL": ("A web request tries to reach files outside the website, such as password files.",
                       "Check whether the server returned the file (status 200), and fix the page that was attacked."),
    "COMMAND_INJECTION": ("A web request contains system commands.",
                          "Check whether the command ran on the server, and fix the page that was attacked."),
    "LOG4SHELL": ("The text tries to use the Log4Shell hole in the Java library Log4j.",
                  "Update Log4j to 2.17.1 or later, and check the server for programs that started at this time."),
    "REVERSE_SHELL": ("A command that gives someone else remote control of the server.",
                      "Disconnect the server from the network and look for programs that started at this time."),
    "C2_TRAFFIC": ("The log mentions contact with a server that attackers use to control computers.",
                   "This server may be controlled by an attacker. Disconnect it from the network and investigate."),
    "DATA_EXFILTRATION": ("The log mentions that data was sent out in an unusual way.", "Check which data was sent, and to whom."),
    "LOG_TAMPERING": ("A command that deletes or empties logs.",
                      "Someone may be hiding their tracks. Compare with a copy of the logs from another machine."),
    "LOG_CLEARED": ("A Windows event log was emptied.", "If nobody did this on purpose, someone may be hiding their tracks."),
    "SETUID_CHANGE": ("A program was changed so that it runs with the rights of its owner, often the administrator.",
                      "Check whether an administrator did this on purpose. If not, undo it and investigate."),
    "SUDO_COMMAND": ("A user ran a command as administrator.", "Check only if you do not recognise the user or the command."),
    "SCANNER_TOOL": ("The name of a known hacking or scanning tool appears.", "If you are not testing the server yourself, watch or block the address."),
    "PORT_SCAN": ("One address tried many ports in a short time, to find out what is running.", "Close ports that do not need to be reachable."),
    "WEB_PROBING": ("One address asked for many pages that do not exist or are not allowed.", "Watch or block the address if it goes on."),
    "WATCHLIST_IP": ("An address on your own list of bad addresses appears here.", "Check what it did."),
    "KERNEL_PANIC": ("The operating system of the server crashed.", "Check the hardware and recent updates. This is often a fault, not an attack."),
    "ACCOUNT_CREATED": ("A new Windows account was created.", "If nobody did this on purpose, disable the account."),
    "ACCOUNT_LOCKED": ("Windows locked an account after too many wrong passwords.", "Ask the user. If it was not them, look for password guessing."),
    "ADMIN_RIGHTS_GIVEN": ("An account got administrator rights.", "If nobody did this on purpose, remove the rights and investigate."),
    "SERVICE_INSTALLED": ("A new Windows service was installed. Programs do this normally, but so does malware.",
                          "Check that you know the program in the log line."),
    "MALWARE_FOUND": ("Microsoft Defender found malware.", "Open Windows Security, check that it was removed, and run a full scan."),
    "DEFENDER_OFF": ("Real-time protection of Microsoft Defender was turned off.", "Turn it on again in Windows Security, unless you did this on purpose."),
}


_SECONDS = re.compile(r"(.*?(?:[01][0-9]|2[0-3]):[0-5][0-9]:)([0-5][0-9])(?:[.,]([0-9]+))?(?![:\d])(.*)", re.S)


@lru_cache(maxsize=1024)  # neighbouring lines usually share a timestamp
def _epoch(text: str) -> Optional[float]:
    """Convert a log timestamp to epoch seconds, or None when it is unreadable."""
    if m := _SECONDS.fullmatch(text.strip()):  # reading a date is slow, so do it once a minute and add the seconds
        minute = _read_time(f"{m.group(1)}00{m.group(4)}")
        return None if minute is None else minute + int(m.group(2)) + float(f"0.{(m.group(3) or '0')[:6]}")
    return _read_time(text)


@lru_cache(maxsize=1024)
def _read_time(text: str) -> Optional[float]:
    iso = re.sub(r"[Zz]$", "+00:00", text.strip()).replace(",", ".")
    # Python before 3.11 only reads 3 or 6 fraction digits.
    iso = re.sub(r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), iso)
    try:
        return datetime.fromisoformat(iso).timestamp()
    except (ValueError, OverflowError, OSError):
        pass
    try:
        return datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        pass
    try:  # Classic syslog has no year: use the latest year that is not in the future.
        now = datetime.now()
        for year in (now.year, now.year - 1):
            when = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
            if when <= now + timedelta(days=1):
                return when.timestamp()
    except ValueError:
        pass
    return None


def _may_match(words, text: str, lower: str = "") -> bool:
    """Whether a pattern that needs one of these words can match. Much faster than the pattern itself.

    Outside ASCII the answer is always yes: patterns treat the letter \u017f as an s, and an attacker could use that to hide.
    """
    if not text.isascii():
        return True
    lower = lower or text.lower()
    for word in words:
        if word in lower:
            return True
    return False


_SENDER_WORDS = ("from", "rhost=", "src=", "client")


class LogParser:
    _PRI = re.compile(r"^<\d{1,3}>")
    _TAG = r"(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s*(.*)$"
    SYSLOG = re.compile(r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+" + _TAG)
    ISO_SYSLOG = re.compile(r"^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d\S*)\s+" + _TAG)
    RFC5424 = re.compile(r"^1\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+(?:-|(?:\[.*?\])+)\s*(.*)$")
    ACCESS = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?')

    @classmethod
    def parse(cls, line: str) -> Optional[Dict]:
        """Turn one line into an event. Unknown formats still get the text rules (format="raw")."""
        raw = line[:MAX_LINE].strip()
        if not raw:
            return None
        body = cls._PRI.sub("", raw)
        event = {"timestamp": "", "epoch": None, "hostname": "", "process": "", "pid": None,
                 "message": body, "raw": raw, "format": "raw", "status": None}

        if m := (cls.SYSLOG.match(body) or cls.ISO_SYSLOG.match(body)):
            ts, host, proc, pid, msg = m.groups()
            event.update(timestamp=ts, hostname=host, process=proc.lower(), pid=pid, message=msg, format="syslog")
        elif m := cls.RFC5424.match(body):
            ts, host, proc, pid, msg = m.groups()
            event.update(timestamp=ts, hostname=host, process=proc.lower(), pid=pid, message=msg, format="syslog")
        elif m := cls.ACCESS.match(body):
            ip, ts, request, status, agent = m.groups()
            event.update(timestamp=ts, process="web", format="access", status=int(status), source_ip=ip,
                         user_agent=agent or "",
                         # Decoded twice because attackers double-encode to slip past filters.
                         message=unquote_plus(unquote_plus(request)) + (f" UA={agent}" if agent else ""))
        elif body.startswith("{"):
            try:
                data = json.loads(body)
            except (ValueError, RecursionError):
                data = None
            if isinstance(data, dict):
                def first(*names):
                    return next((str(data[n]) for n in names if data.get(n) not in (None, "")), "")
                msg = first("message", "msg", "log", "MESSAGE")
                if msg:
                    event.update(timestamp=first("timestamp", "@timestamp", "time", "ts"), message=msg, format="json",
                                 hostname=first("hostname", "host"), process=first("process", "app", "service").lower())
        if event["timestamp"]:
            event["epoch"] = _epoch(event["timestamp"])
        if "source_ip" not in event:
            msg = event["message"]
            m = (msg.count(".") > 2 or None) and (_may_match(_SENDER_WORDS, msg) and _SENDER_IP.search(msg) or _IP_RE.search(msg))
            event["source_ip"] = (m.group(1) if m.lastindex else m.group(0)) if m else ""
        return event


def _rx(pattern: str):
    return re.compile(pattern, re.I)


# name: (pattern, MITRE ATT&CK id, severity). These judge one line at a time.
PATTERNS = {
    "SSH_FAILED": (_rx(r"Failed password for (?:invalid user )?(\S+) from (\S+)"), "T1110.001", "LOW"),
    "SQL_INJECTION": (_rx(r"\bUNION\s+(?:ALL\s+)?SELECT\b|'\s*OR\s+['\d][^=]{0,20}=|\bOR\s+(\d+)\s*=\s*\1\b"
                          r"|;\s*DROP\s+TABLE\b|\bxp_cmdshell\b|\b(?:SLEEP|BENCHMARK)\(\d"), "T1190", "CRITICAL"),
    "XSS": (_rx(r"<script\b|javascript:|<\w{1,20}[^>]{0,200}\son(?:error|load|click|mouseover)\s*="), "T1189", "HIGH"),
    "PATH_TRAVERSAL": (_rx(r"(?:\.\.[/\\]){2,}|\.\.[/\\]+(?:etc|windows)[/\\]"), "T1083", "HIGH"),
    "LOG4SHELL": (_rx(r"\$\{jndi:"), "T1190", "CRITICAL"),
    "COMMAND_INJECTION": (_rx(r"(?:;|\||&&|\$\(|`)\s*(?:cat\s+/etc/|whoami\b|id\s*(?:[;`)&|]|$)|wget\s+http|curl\s+http)"),
                          "T1059", "CRITICAL"),
    "REVERSE_SHELL": (_rx(r"\bnc(?:at)?\b.{0,200}\s-e\s|\bbash\s+-i\b|/dev/tcp/\d|reverse.?shell"), "T1059", "CRITICAL"),
    "C2_TRAFFIC": (_rx(r"\bC2\s+(?:channel|server|beacon)|cobalt.?strike"), "T1071", "CRITICAL"),
    "DATA_EXFILTRATION": (_rx(r"\bexfil"), "T1048", "HIGH"),
    "LOG_TAMPERING": (_rx(r"\brm\s+-\w+\s+/var/log|\bhistory\s+-c\b"), "T1070", "CRITICAL"),
    "SETUID_CHANGE": (_rx(r"\bchmod\s+(?:[ug]*\+s|[24]7\d\d)\b"), "T1548.001", "HIGH"),
    "SCANNER_TOOL": (_rx(r"\b(?:sqlmap|nikto|masscan|nmap|gobuster|dirbuster)\b|\bport\s*scan"), "T1046", "MEDIUM"),
    "KERNEL_PANIC": (_rx(r"\bkernel panic\b"), "T1499", "HIGH"),
}
# Every match of a pattern contains at least one of these, in lower case. Change them together with the pattern.
WORDS = {
    "SSH_FAILED": ("failed password for ",),
    "SQL_INJECTION": ("union", "=", "drop", "xp_cmdshell", "sleep(", "benchmark("),
    "XSS": ("<", "javascript:"),
    "PATH_TRAVERSAL": ("../", "..\\"),
    "LOG4SHELL": ("${jndi:",),
    "COMMAND_INJECTION": ("/etc/", "whoami", "id", "wget", "curl"),
    "REVERSE_SHELL": ("-e", "bash", "/dev/tcp/", "reverse"),
    "C2_TRAFFIC": ("c2", "cobalt"),
    "DATA_EXFILTRATION": ("exfil",),
    "LOG_TAMPERING": ("/var/log", "history"),
    "SETUID_CHANGE": ("chmod",),
    "SCANNER_TOOL": ("sqlmap", "nikto", "nmap", "gobuster", "dirbuster", "scan"),
    "KERNEL_PANIC": ("kernel panic",),
}
# Cron lines legitimately contain "; curl http..." so only web and unlabelled text is judged.
_WEB_ONLY = {"COMMAND_INJECTION"}

_SUDO = re.compile(r"COMMAND=(.+)")
_ACCEPTED = re.compile(r"Accepted (?:password|publickey|keyboard-interactive\S*) for (\S+) from (\S+)", re.I)
_REPEATED = re.compile(r"message repeated (\d+) times", re.I)
_FIREWALL = re.compile(r"\bSRC=(\S{1,45}).{0,300}?\bDPT=(\d+)", re.I)


class ThreatAnalyzer:
    """Applies the one-line rules plus rules that count events over time."""

    BRUTE_FORCE = (5, 600)    # failed logins, seconds
    PORT_SCAN = (15, 60)      # different ports, seconds
    WEB_PROBE = (20, 60)      # 401/403/404 replies, seconds
    MAX_TRACKED = 10_000      # addresses kept in memory per rule

    def __init__(self, live: bool = False, watchlist: Optional[Dict[str, Dict]] = None, trusted=()):
        self.live = live
        self.trusted = set(trusted)
        self.watchlist = watchlist or {}
        self.threats: List[Dict] = []
        self.events = 0
        self.lines = 0
        self.unknown_format = 0
        self.attackers = set()
        self._seen = {name: defaultdict(deque) for name in ("fail", "port", "web")}
        self._alerted: Dict[tuple, float] = {}

    def _record(self, rule: str, ip: str, now: float, window: int, value=None, times: int = 1) -> deque:
        table = self._seen[rule]
        if ip not in table and len(table) >= self.MAX_TRACKED:
            for old in [k for k, d in table.items() if not d or d[-1][0] < now - window]:
                del table[old]
            while len(table) >= self.MAX_TRACKED:  # still full: drop the oldest address
                del table[next(iter(table))]
        seen = table[ip]
        seen.extend([(now, value)] * min(times, 1000))
        while seen and seen[0][0] < now - window:
            seen.popleft()
        while len(seen) > 1000:
            seen.popleft()
        return seen

    def _once(self, rule: str, ip: str, now: float, window: int) -> bool:
        """True the first time a rule fires for an address, then again only after the window."""
        last = self._alerted.get((rule, ip))
        if last is not None and now - last < window:
            return False
        if len(self._alerted) >= self.MAX_TRACKED:
            self._alerted.pop(next(iter(self._alerted)))
        self._alerted[(rule, ip)] = now
        return True

    def _only_trusted(self, event: Dict) -> bool:
        """An attacker can log in as "x from 10.0.0.5" to look like a trusted address, so every sender in the text must be one."""
        if event["format"] in ("access", "windows"):  # these have a field of their own for the address
            return True
        senders = [s.strip("[](),;:") for s in _SENDER.findall(event["message"])] or _IP_RE.findall(event["message"])
        return all(s in self.trusted for s in senders)

    def process(self, event: Dict) -> List[Dict]:
        self.events += 1
        self.unknown_format += event["format"] == "raw"
        msg, proc, ip = event["message"], event["process"], event["source_ip"]
        found: List[Dict] = []
        if ip in self.trusted and self._only_trusted(event):
            return found

        def add(kind, severity, mitre, match, ip=ip):
            found.append({"type": kind, "severity": severity, "mitre": mitre, "match": str(match)[:80],
                          "source_ip": ip, "hostname": event["hostname"], "timestamp": event["timestamp"]})

        lower = msg.lower()
        for name, (pattern, mitre, severity) in PATTERNS.items():
            if not _may_match(WORDS[name], msg, lower):
                continue
            if name in _WEB_ONLY and event["format"] not in ("access", "raw", "json"):
                continue
            if name == "SSH_FAILED" and event["format"] == "windows":  # a user name can contain this text
                continue
            if m := pattern.search(msg):
                add(name, severity, mitre, m.group(0))
        if proc == "sudo" and (m := _SUDO.search(msg)):
            add("SUDO_COMMAND", "LOW", "T1548.003", m.group(1))
        if finding := event.get("finding"):  # already judged by its source, see windows_events
            add(finding["type"], finding["severity"], finding["mitre"], finding["match"])
        if ip in self.watchlist:
            severity = str(self.watchlist[ip].get("severity", "high")).upper()
            add("WATCHLIST_IP", severity if severity in SEVERITIES else "HIGH", "T1071", ip)

        # Live events use arrival time, so a sender with a wrong clock cannot hide or fake a burst.
        now = time.time() if self.live else event["epoch"]
        if event.get("login") and not event["login"]["ok"]:
            add("LOGIN_FAILED", "LOW", "T1110.001", msg)
        if now is not None:
            self._count_rules(event, now, add)

        if not self.live:  # the live monitor keeps its own bounded history
            self.attackers.update(t["source_ip"] for t in found if t["source_ip"] and t["severity"] != "LOW")
            self.threats.extend(found)
        return found

    @staticmethod
    def _ssh_login(msg: str, ip: str) -> Optional[Dict]:
        if not _may_match(("failed password for ", "accepted "), msg):
            return None
        if m := PATTERNS["SSH_FAILED"][0].search(msg):
            repeated = _REPEATED.search(msg)
            return {"ok": False, "user": m.group(1), "source": ip or m.group(2), "remote": True,
                    "times": int(repeated.group(1)) if repeated else 1}
        if m := _ACCEPTED.search(msg):
            return {"ok": True, "user": m.group(1), "source": ip or m.group(2), "remote": True, "times": 1}
        return None

    def _count_rules(self, event: Dict, now: float, add) -> None:
        msg, ip = event["message"], event["source_ip"]
        limit, window = self.BRUTE_FORCE
        login = event.get("login") or (None if event["format"] == "windows" else self._ssh_login(msg, ip))
        if login and not login["ok"]:
            source, remote = login["source"], login["remote"]
            seen = self._record("fail", source, now, window, times=login["times"])
            if len(seen) >= limit and self._once("brute", source, now, window):
                add("BRUTE_FORCE" if remote else "REPEATED_FAILED_LOGIN", "CRITICAL" if remote else "MEDIUM", "T1110.001",
                    f"{len(seen)} failed logins in {window // 60} minutes")
        elif login and login["remote"]:  # someone at the keyboard who mistypes is not a break-in
            fails = [t for t, _ in self._seen["fail"].get(login["source"], ()) if t >= now - window]
            if len(fails) >= limit:
                add("ACCOUNT_COMPROMISED", "CRITICAL", "T1078",
                    f"login as {login['user']} succeeded after {len(fails)} failures")

        if _may_match(("dpt=",), msg) and (m := _FIREWALL.search(msg)):
            limit, window = self.PORT_SCAN
            ports = {p for _, p in self._record("port", m.group(1), now, window, m.group(2))}
            if len(ports) >= limit and self._once("scan", m.group(1), now, window):
                add("PORT_SCAN", "HIGH", "T1046", f"{len(ports)} ports in {window}s", m.group(1))

        if event["status"] in (401, 403, 404) and ip:
            limit, window = self.WEB_PROBE
            if len(self._record("web", ip, now, window)) >= limit and self._once("web", ip, now, window):
                add("WEB_PROBING", "HIGH", "T1595", f"{limit}+ refused requests in {window}s")

    def summary(self) -> Dict:
        score, level = risk(self.threats)
        severity, types = defaultdict(int), defaultdict(int)
        for t in self.threats:
            severity[t["severity"]] += 1
            types[t["type"]] += 1
        return {"lines": self.lines, "events": self.events, "threats": len(self.threats),
                "severity": dict(severity), "types": dict(types), "score": score, "level": level,
                "attackers": len(self.attackers), "unknown_format": self.unknown_format}


def risk_level(score: int) -> str:
    return "CRITICAL" if score >= 75 else "HIGH" if score >= 50 else "MEDIUM" if score >= 25 else "LOW"


def risk(threats: List[Dict]) -> tuple:
    """Score 0-100. The worst severity sets the band; more of them only moves it within the band."""
    if not threats:
        return 0, "LOW"
    worst = max(SEVERITIES.index(t["severity"]) for t in threats)
    count = sum(t.get("count", 1) for t in threats if SEVERITIES.index(t["severity"]) == worst)
    score = min(100, worst * 25 + min(24, count)) if worst < 3 else min(100, 75 + 5 * min(5, count))
    return score, risk_level(score)
