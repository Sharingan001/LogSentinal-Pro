"""The settings screen. Nothing is sent to a real server, and the real .env file is never touched."""
import io
import json
import os
import re
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent / "src" / "engines"))
import alert_queue  # noqa: E402
from config_manager import ConfigurationManager  # noqa: E402
from detection import LogParser, ThreatAnalyzer  # noqa: E402
from live_monitor import LiveMonitor  # noqa: E402
from live_settings import LiveSettings  # noqa: E402
from smtp_alerter import SmtpAlerter  # noqa: E402
from telegram_alerter import TelegramAlerter  # noqa: E402
from web_dashboard import serve  # noqa: E402

EMAIL = {"action": "email", "host": "smtp.gmail.com", "port": "587", "user": "me@example.com", "password": "s3cret", "from": "",
         "to": "you@example.com, two@example.com"}
TOKEN = "123456:" + "A" * 30


class SettingsTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.env = self.dir / ".env"
        self.env.write_text("# mine\nOTHER=1\n")
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("SMTP_", "TELEGRAM_", "ALERT_EMAIL"))}
        for patch in (mock.patch.dict(os.environ, clean, clear=True), mock.patch.object(alert_queue, "ENV_FILE", self.env),
                      mock.patch.object(Path, "home", return_value=self.dir)):
            patch.start()
            self.addCleanup(patch.stop)
        self.email, self.telegram = SmtpAlerter(), TelegramAlerter()
        self.config = ConfigurationManager()
        self.monitor = LiveMonitor(self.dir / "a.db")
        self.server = serve(self.monitor, 0, None, LiveSettings(self.config, self.monitor, self.email, self.telegram))
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.open = urllib.request.urlopen
        self.token = re.search(r'TOKEN = "([\w-]+)"', self.open(self.url).read().decode()).group(1)

    def post(self, body, token=None):
        request = urllib.request.Request(self.url + "/api/settings", json.dumps(body).encode(), {"X-Token": token or self.token})
        with self.open(request) as reply:
            return json.load(reply)

    def test_email_is_saved_used_and_kept_secret(self):
        for password in ("s3cret", "a b'c", "x\\y\\", 'q"#z', "${HOME}x", "\\'"):
            reply = self.post({**EMAIL, "password": password})
            self.assertTrue(reply["ok"], (password, reply))
            self.assertEqual(self.email.password, password)
            with mock.patch.dict(os.environ):  # as after a restart
                for name in [n for n in os.environ if n.startswith("SMTP_")]:
                    del os.environ[name]
                self.assertEqual(SmtpAlerter().password, password)
        self.assertTrue(self.email.configured)
        self.assertTrue(self.env.read_text(encoding="utf-8").startswith("# mine\nOTHER=1\n"))
        self.post(EMAIL)
        self.assertNotIn("s3cret", self.open(self.url + "/api/settings").read().decode() + json.dumps(self.post({**EMAIL, "password": ""})))
        self.assertTrue(self.post({"action": "email-off"})["ok"])
        self.assertFalse(self.email.configured)
        self.assertNotIn("s3cret", self.env.read_text(encoding="utf-8"))

    def test_saved_password_cannot_be_sent_to_another_server(self):
        self.post(EMAIL)
        self.assertTrue(self.post({**EMAIL, "password": "", "to": "new@example.com"})["ok"])
        for change in ({"host": "evil.example"}, {"user": "eve@example.com"}):
            self.assertFalse(self.post({**EMAIL, "password": "", **change})["ok"])
        self.assertEqual((self.email.host, self.email.to), ("smtp.gmail.com", "new@example.com"))

    def test_bad_input_changes_nothing(self):
        before = self.env.read_text()
        for change in ({"host": "a b"}, {"host": ""}, {"port": "0"}, {"port": "x"}, {"to": "nobody"}, {"to": "a@b.c\nBcc: d@e.f"},
                       {"user": "apikey"}, {"password": ""}, {"password": "a\nSMTP_HOST=evil"}, {"to": 5}, {"host": "x" * 400}):
            self.assertFalse(self.post({**EMAIL, **change})["ok"], change)
        for body in ({"action": "telegram", "token": "../x", "chat": "1"}, {"action": "telegram", "token": TOKEN, "chat": "a b"},
                     {"action": "add-bad", "ip": "1.2.3", "severity": "HIGH"}, {"action": "add-bad", "ip": "1.2.3.4", "severity": "x"},
                     {"action": "add-trusted", "ip": "0.0.0.0/0"}, {"action": "nonsense"}, {"action": ["email"]}, {}):
            self.assertFalse(self.post(body)["ok"], body)
        self.assertEqual(self.env.read_text(), before)
        with self.assertRaises(urllib.error.HTTPError) as refused:
            self.post(EMAIL, token="wrong")
        self.assertEqual(refused.exception.code, 403)
        refused.exception.close()

    def test_telegram(self):
        self.assertFalse(self.post({"action": "telegram-test"})["ok"])
        updates = {"result": [{"message": {"chat": {"id": -42, "title": "<b>Ops"}}}, {"message": {"chat": {"id": 7, "first_name": "Al"}}}, {"other": 1}]}
        with mock.patch("live_settings.urllib.request.urlopen", return_value=io.BytesIO(json.dumps(updates).encode())) as asked:
            reply = self.post({"action": "telegram-chats", "token": TOKEN})
        self.assertEqual(reply["chats"], [["-42", "<b>Ops"], ["7", "Al"]])
        self.assertEqual(asked.call_args.args[0], f"https://api.telegram.org/bot{TOKEN}/getUpdates")
        self.assertTrue(self.post({"action": "telegram", "token": TOKEN, "chat": "7"})["ok"])
        self.assertTrue(self.post({"action": "telegram", "token": "", "chat": "-42"})["ok"])
        self.assertEqual((self.telegram.bot_token, self.telegram.chat_id), (TOKEN, "-42"))
        self.assertNotIn(TOKEN, self.open(self.url + "/api/settings").read().decode())

    def test_addresses_are_used_at_once_and_after_a_restart(self):
        self.assertTrue(self.post({"action": "add-bad", "ip": "45.9.148.3", "severity": "CRITICAL"})["ok"])
        self.assertFalse(self.post({"action": "add-trusted", "ip": "45.9.148.3"})["ok"])
        reply = self.post({"action": "add-trusted", "ip": "10.0.0.5"})
        self.assertEqual((reply["settings"]["bad"], reply["settings"]["trusted"]), ([["45.9.148.3", "CRITICAL"]], ["10.0.0.5"]))
        self.assertEqual((set(self.monitor.analyzer.watchlist), self.monitor.analyzer.trusted), ({"45.9.148.3"}, {"10.0.0.5"}))
        again = ConfigurationManager()
        self.assertEqual((list(again.ip_watchlist()), again.trusted_ips()), (["45.9.148.3"], ["10.0.0.5"]))
        self.assertTrue(self.post({"action": "remove-trusted", "ip": "10.0.0.5"})["ok"])
        self.assertEqual((self.monitor.analyzer.trusted, ConfigurationManager().trusted_ips()), (set(), []))

    def test_trusted_addresses_cannot_be_faked(self):
        def kinds(*lines):
            analyzer = ThreatAnalyzer(trusted=["10.0.0.5"])
            for line in lines:
                analyzer.process(LogParser.parse(line))
            return {t["type"] for t in analyzer.threats}

        ssh = "Apr  6 10:00:0{} web1 sshd[9]: Failed password for {} port 4 ssh2"
        self.assertEqual(kinds(*(ssh.format(i, "root from 10.0.0.5") for i in range(8))), set())
        web = '{} - - [06/Apr/2026:10:00:00 +0000] "GET /?q=UNION%20SELECT%20from%2010.0.0.5 HTTP/1.1" 200 5'
        self.assertEqual(kinds(web.format("10.0.0.5")), set())
        for line in (web.format("45.9.148.3"), ssh.format(1, "invalid user x from 10.0.0.5 from 45.9.148.3"),
                     ssh.format(1, "invalid user x from 10.0.0.5 from 2001:db8::1")):
            self.assertTrue(kinds(line), line)


if __name__ == "__main__":
    unittest.main()
