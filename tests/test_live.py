import json
import os
import re
import socket
import sqlite3
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).parent.parent
sys.path[:0] = [str(ROOT / "src" / "engines"), str(ROOT / "tools")]
from detection import PATTERNS, THREAT_INFO  # noqa: E402
from live_monitor import LiveMonitor  # noqa: E402
from simulate_attack import attack_lines  # noqa: E402
from telegram_alerter import TelegramAlerter  # noqa: E402
from web_dashboard import serve  # noqa: E402

FAILED = "Apr  6 10:00:00 web1 sshd[9]: Failed password for root from 45.9.148.3 port 4 ssh2\n"


def wait_for(check, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        if check():
            return True
        time.sleep(0.05)
    return False


class LiveTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.sent = []

    def monitor(self, **start):
        m = LiveMonitor(self.dir / "alerts.db", on_alert=self.sent.append)
        m.start(**start)
        self.addCleanup(m.stop)
        return m

    def kinds(self, m):
        return {a["type"] for a in m.snapshot()["alerts"]}

    def test_simulated_attack_over_udp(self):
        m = self.monitor(udp=("127.0.0.1", 0))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for _, lines in attack_lines():
                for line in lines:
                    s.sendto(line.encode(), m.udp_address)
        expected = {"PORT_SCAN", "SQL_INJECTION", "PATH_TRAVERSAL", "BRUTE_FORCE", "ACCOUNT_COMPROMISED",
                    "LOG_TAMPERING", "REVERSE_SHELL"}
        self.assertTrue(wait_for(lambda: expected <= self.kinds(m)), expected - self.kinds(m))
        state = m.snapshot()
        self.assertEqual((state["level"], state["problem"], state["dropped"]), ("CRITICAL", "", 0))
        self.assertEqual(state["attackers"][0][0], "203.0.113.66")

    def test_updates_only_contain_what_changed(self):
        m = self.monitor()
        m._put("x", FAILED)
        m._put("x", "Apr  6 10:00:00 web1 app: UNION SELECT from 45.9.148.4")
        self.assertTrue(wait_for(lambda: m.received == 2))
        full = m.snapshot()
        self.assertEqual((full["partial"], len(full["lines"]), len(full["alerts"])), (False, 2, 2))
        nothing = m.snapshot(full["cursor"])
        self.assertEqual((nothing["partial"], nothing["lines"], nothing["alerts"], nothing["severity"]), (True, [], [], full["severity"]))
        m._put("x", FAILED)  # the same alert again
        self.assertTrue(wait_for(lambda: m.received == 3))
        update = m.snapshot(full["cursor"])
        self.assertEqual((len(update["lines"]), [(a["type"], a["count"]) for a in update["alerts"]]), (1, [("SSH_FAILED", 2)]))
        m.set_done([full["alerts"][0]["id"]], True)
        self.assertEqual([a["done"] for a in m.snapshot(update["cursor"])["alerts"]], [1])
        for other in ("1.5:0", "x", ":", f"{m.started}:x", f"{m.started}:-5"):  # another start, or nonsense
            self.assertEqual(len(m.snapshot(other)["alerts"]), 2, other)
        server = serve(m, 0)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/api/state?since={update['cursor']}") as reply:
            self.assertEqual(len(json.load(reply)["alerts"]), 1)

    def test_done_alerts(self):
        db = sqlite3.connect(self.dir / "alerts.db")  # made by the previous version
        db.execute("CREATE TABLE alerts (id INTEGER PRIMARY KEY, type TEXT, severity TEXT, mitre TEXT, match TEXT, source_ip TEXT,"
                   "hostname TEXT, line TEXT, first_seen REAL, last_seen REAL, count INTEGER)")
        db.execute("INSERT INTO alerts VALUES (7,'XSS','HIGH','T','m','1.1.1.1','h','l',?,?,1)", (time.time(),) * 2)
        db.commit()
        db.close()
        with mock.patch("time.time", return_value=time.time() + 3600):  # old, but nobody has handled it yet
            old = LiveMonitor(self.dir / "alerts.db").snapshot()
        self.assertEqual((old["score"], old["severity"]), (0, {"HIGH": 1}))
        m, attack = self.monitor(), "Apr  6 10:00:00 web1 app: UNION SELECT from 45.9.148.3"
        m._put("x", attack)
        self.assertTrue(wait_for(lambda: len(self.sent) == 1))
        m.set_done([7, self.sent[0]["id"]], True)
        self.assertEqual((m.snapshot()["score"], m.snapshot()["severity"]), (0, {}))
        m._put("x", attack)  # it goes on, so it must be reported again
        self.assertTrue(wait_for(lambda: len(self.sent) == 2))
        m.stop()
        again = LiveMonitor(self.dir / "alerts.db").snapshot()["alerts"]
        self.assertEqual([(a["type"], a["done"]) for a in again], [("SQL_INJECTION", 0), ("SQL_INJECTION", 1), ("XSS", 1)])

    def test_every_threat_is_explained(self):
        code = "".join((ROOT / "src" / "engines" / f).read_text(encoding="utf-8") for f in ("detection.py", "windows_events.py"))
        used = set(PATTERNS) | set(re.findall(r'"([A-Z0-9]+_[A-Z0-9_]+)"', code))
        self.assertIn("LOG_CLEARED", used)
        self.assertEqual(used - set(THREAT_INFO), set())

    def test_follow_file(self):
        log = self.dir / "auth.log"
        log.write_text("Apr  6 09:00:00 web1 old: UNION SELECT before start\n")
        m = self.monitor(files=[str(log)])
        self.assertTrue(wait_for(lambda: m.sources.get(str(log)) == "watching"))
        with log.open("a") as f:
            f.write(FAILED * 4 + FAILED[:30])  # the last line is only half written
        self.assertTrue(wait_for(lambda: m.received == 4))
        time.sleep(0.7)
        self.assertEqual(m.received, 4)
        with log.open("a") as f:
            f.write(FAILED[30:])
        self.assertTrue(wait_for(lambda: "BRUTE_FORCE" in self.kinds(m)))
        self.assertNotIn("SQL_INJECTION", self.kinds(m))
        # rotation: old file renamed, new one created
        log.rename(self.dir / "auth.log.1")
        log.write_text("Apr  6 11:00:00 web1 app: <script>x\n")
        self.assertTrue(wait_for(lambda: "XSS" in self.kinds(m)))

    def test_repeats_are_grouped_and_saved(self):
        m = self.monitor(udp=("127.0.0.1", 0))
        for _ in range(300):
            m._put("test", "Apr  6 10:00:00 web1 app: UNION SELECT from 45.9.148.3")
        self.assertTrue(wait_for(lambda: m.received == 300))
        m.stop()
        self.assertEqual([(a["type"], a["count"]) for a in m.snapshot()["alerts"]], [("SQL_INJECTION", 300)])
        self.assertEqual(len(self.sent), 1)
        again = LiveMonitor(self.dir / "alerts.db")
        self.assertEqual(again.snapshot()["alerts"][0]["count"], 300)

    def test_bad_alert_handler_does_not_stop_monitoring(self):
        m = LiveMonitor(self.dir / "alerts.db", on_alert=mock.Mock(side_effect=RuntimeError("no")))
        m.start()
        self.addCleanup(m.stop)
        m._put("test", "a: UNION SELECT")
        self.assertTrue(wait_for(lambda: m.problem))
        m._put("test", "a: <script>")
        self.assertTrue(wait_for(lambda: m.received == 2))

    def test_dashboard(self):
        m = self.monitor(udp=("127.0.0.1", 0))
        server = serve(m, 0)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = "http://127.0.0.1:%d" % server.server_port
        self.assertIn(b"LogSentinel live", urllib.request.urlopen(url + "/").read())
        self.assertEqual(json.load(urllib.request.urlopen(url + "/api/state"))["received"], 0)
        for path, headers, code in [("/../.env", {}, 404), ("/api/state", {"Host": "evil.example"}, 403)]:
            with self.assertRaises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(urllib.request.Request(url + path, headers=headers))
            self.assertEqual(e.exception.code, code)
            e.exception.close()

    def test_telegram(self):
        alert = dict(type="BRUTE_FORCE", severity="CRITICAL", source_ip="45.9.148.3", hostname="web1", mitre="T1110",
                     line="user_name *odd* [text")
        with mock.patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": "", "TELEGRAM_CHAT_ID": ""}), \
                mock.patch("urllib.request.urlopen") as send:
            off = TelegramAlerter()
            off.notify(alert)
            self.assertFalse(off.send_alert("x"))
            send.assert_not_called()
        with mock.patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": "1:t", "TELEGRAM_CHAT_ID": "7"}), \
                mock.patch("urllib.request.urlopen") as send:
            on = TelegramAlerter()
            for severity in ("LOW", "CRITICAL", "HIGH"):
                on.notify({**alert, "severity": severity})
            on.close()
            text = "".join(json.loads(c.args[0].data)["text"] for c in send.call_args_list)
            self.assertIn("user_name *odd* [text", text)
            self.assertEqual(text.count("BRUTE FORCE"), 2)
            send.side_effect = OSError("offline")
            self.assertFalse(on.send_alert("x"))
            self.assertNotIn("1:t", on.last_error)


if __name__ == "__main__":
    unittest.main()
