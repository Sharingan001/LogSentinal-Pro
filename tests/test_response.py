"""Email alerts and blocking. The Windows firewall is always replaced by a fake here."""
import json
import os
import re
import smtplib
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent / "src" / "engines"))
import ip_blocker  # noqa: E402
from ip_blocker import BlockError, IpBlocker  # noqa: E402
from live_monitor import LiveMonitor  # noqa: E402
from smtp_alerter import SmtpAlerter  # noqa: E402
from web_dashboard import serve  # noqa: E402

ALERT = dict(type="BRUTE_FORCE", severity="CRITICAL", source_ip="45.9.148.3", hostname="web1", mitre="T1110",
             line="bad\r\nBcc: victim@example.com")
MAIL = {"SMTP_HOST": "mail.example", "SMTP_PORT": "587", "SMTP_USER": "me@example.com", "SMTP_PASS": "s3cret", "SMTP_FROM": "",
        "ALERT_EMAIL_TO": "you@example.com"}


class EmailTest(unittest.TestCase):
    def alerter(self, **changes):
        with mock.patch.dict(os.environ, {**MAIL, **changes}):
            return SmtpAlerter()

    def test_sends_encrypted_and_grouped(self):
        with mock.patch("smtplib.SMTP") as smtp:
            server = smtp.return_value
            server.__enter__.return_value = server
            email = self.alerter()
            for severity in ("CRITICAL", "LOW", "HIGH"):
                email.notify({**ALERT, "severity": severity})
            email.close()
            steps = [c[0] for c in server.method_calls]
            self.assertLess(steps.index("starttls"), steps.index("login"))
            mails = [c.args[0] for c in server.send_message.call_args_list]
            self.assertEqual({(m["To"], m["From"], m["Bcc"]) for m in mails}, {("you@example.com", "me@example.com", None)})
            self.assertEqual("".join(m.get_content() for m in mails).count("BRUTE FORCE"), 2)

    def test_no_encryption_means_no_password(self):
        with mock.patch("smtplib.SMTP") as smtp:
            server = smtp.return_value
            server.__enter__.return_value = server
            server.starttls.side_effect = smtplib.SMTPNotSupportedError()
            email = self.alerter()
            self.assertFalse(email.send_alert("x"))
            server.login.assert_not_called()
            self.assertNotIn("s3cret", email.last_error)

    def test_failed_alerts_are_kept_and_sent_later(self):
        email = self.alerter()
        email.RETRY_GAP = 0.05
        results, texts = iter([False, False, True]), []
        email.send_alert = lambda text, **k: texts.append(text) or next(results)
        email.notify(ALERT)
        end = time.time() + 5
        while len(texts) < 3 and time.time() < end:
            time.sleep(0.02)
        email.close()
        self.assertEqual(len(texts), 3)
        self.assertIn("BRUTE FORCE", texts[2])

    def test_off_until_every_setting_is_there(self):
        self.assertTrue(self.alerter().configured)
        for name in ("SMTP_HOST", "SMTP_USER", "SMTP_PASS", "ALERT_EMAIL_TO"):
            self.assertFalse(self.alerter(**{name: ""}).configured, name)


class BlockTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = Path(folder.name) / "a.db"
        self.rules, self.refuse = [], set()

        def firewall(command, **kwargs):
            action, name, rest = command[3], command[5], command[6:]
            if action in self.refuse or (rest and rest[0] in self.refuse):
                return SimpleNamespace(returncode=1)
            matching = [r for r in self.rules if r[0] == name]
            if action == "add":
                self.rules.append((name, *rest))
            elif not matching:
                return SimpleNamespace(returncode=1)
            elif action == "delete":
                self.rules = [r for r in self.rules if r[0] != name]
            return SimpleNamespace(returncode=0)

        for patch in (mock.patch.object(ip_blocker.subprocess, "run", firewall), mock.patch.object(ip_blocker.sys, "platform", "win32"),
                      mock.patch.object(ip_blocker.ctypes, "windll", create=True)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_block_and_unblock(self):
        b = IpBlocker(self.db)
        b.block("45.9.148.3")
        name = "name=LogSentinel block 45.9.148.3"
        self.assertEqual(self.rules, [(name, f"dir={way}", "action=block", "remoteip=45.9.148.3") for way in ("in", "out")])
        b.block("45.9.148.3")
        self.assertEqual(len(self.rules), 2)
        self.assertIn("45.9.148.3", IpBlocker(self.db).blocked)  # still known after a restart
        b.unblock("45.9.148.3")
        self.assertEqual((self.rules, b.blocked, IpBlocker(self.db).blocked), ([], {}, {}))

    def test_failure_leaves_nothing_behind(self):
        b = IpBlocker(self.db)
        self.refuse = {"dir=out"}
        with self.assertRaises(BlockError):
            b.block("45.9.148.3")
        self.assertEqual((self.rules, b.blocked, IpBlocker(self.db).blocked), ([], {}, {}))
        self.refuse = set()
        b.block("45.9.148.3")
        self.refuse = {"delete"}
        with self.assertRaises(BlockError):
            b.unblock("45.9.148.3")
        self.assertIn("45.9.148.3", b.blocked)

    def test_rule_removed_in_windows_is_forgotten(self):
        IpBlocker(self.db).block("45.9.148.3")
        self.rules.clear()
        self.assertEqual(IpBlocker(self.db).blocked, {})

    def test_unsafe_addresses_are_refused(self):
        b = IpBlocker(self.db)
        with mock.patch.object(ip_blocker.socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("192.168.1.20", 0))]):
            for ip in ("127.0.0.1", "::1", "0.0.0.0", "255.255.255.255", "224.0.0.1", "169.254.1.1", "192.168.1.20", "any", "",
                       "1.2.3.4/0", "0.0.0.0/0", "1.2.3.4 action=allow", "localsubnet"):
                with self.assertRaises(BlockError, msg=ip):
                    b.block(ip)
        self.assertEqual(self.rules, [])

    def test_needs_administrator(self):
        ip_blocker.ctypes.windll.shell32.IsUserAnAdmin.return_value = 0
        b = IpBlocker(self.db)
        self.assertIn("administrator", b.unavailable)
        with self.assertRaises(BlockError):
            b.block("45.9.148.3")

    def test_dashboard_requests(self):
        monitor = LiveMonitor(self.db)
        monitor.start()
        self.addCleanup(monitor.stop)
        monitor._put("test", "Apr  6 10:00:00 web1 app: UNION SELECT from 45.9.148.3")
        end = time.time() + 5
        while not monitor.received and time.time() < end:
            time.sleep(0.02)
        server = serve(monitor, 0, IpBlocker(self.db))
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_port}"
        token = re.search(r'TOKEN = "([\w-]{20,})"', urllib.request.urlopen(url).read().decode()).group(1)

        def post(path, body, **headers):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            request = urllib.request.Request(url + path, data, {"X-Token": token, **headers})
            try:
                with urllib.request.urlopen(request) as reply:
                    return json.load(reply)["ok"]
            except urllib.error.HTTPError as e:
                e.close()
                return e.code

        ip = {"ip": "45.9.148.3"}
        self.assertEqual(post("/api/block", ip, **{"X-Token": "wrong"}), 403)
        self.assertEqual(post("/api/block", ip, Host="evil.example"), 403)
        for bad in (b"{", b"[]", b"{}", b'{"ip":5}', b"x" * 2000):
            self.assertEqual(post("/api/block", bad), 400)
        self.assertIs(post("/api/block", {"ip": "8.8.8.8"}), False)  # not an attacker we have seen
        self.assertEqual(self.rules, [])
        self.assertIs(post("/api/block", ip), True)
        self.assertEqual(len(self.rules), 2)
        self.assertEqual(json.load(urllib.request.urlopen(url + "/api/state"))["blocked"][0][0], "45.9.148.3")
        self.assertIs(post("/api/unblock", ip), True)
        self.assertEqual(self.rules, [])
        for bad in ({"ids": 1, "done": True}, {"ids": ["1"], "done": True}, {"ids": [True], "done": True}, {"ids": [1]}):
            self.assertEqual(post("/api/done", bad), 400, bad)
        self.assertEqual(post("/api/done", {"ids": [1], "done": True}, **{"X-Token": "wrong"}), 403)
        self.assertEqual(monitor.snapshot()["level"], "CRITICAL")
        self.assertIs(post("/api/done", {"ids": [a["id"] for a in monitor.snapshot()["alerts"]], "done": True}), True)
        self.assertEqual(monitor.snapshot()["score"], 0)


if __name__ == "__main__":
    unittest.main()
