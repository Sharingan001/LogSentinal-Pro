"""Old alerts: periods, search, PDF, and acting on an alert that is no longer in the live list."""
import json
import re
import sqlite3
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent / "src" / "engines"))
import history  # noqa: E402
from live_monitor import LiveMonitor  # noqa: E402
from web_dashboard import serve  # noqa: E402

TODAY = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)


def day(ago):
    return (TODAY - timedelta(days=ago)).strftime("%Y-%m-%d")


class HistoryTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = str(Path(folder.name) / "alerts.db")
        LiveMonitor(self.db)  # makes the table
        self.add(1, 0, "SQL_INJECTION", "CRITICAL", "45.9.148.3", "GET /?q=100%_off UNION SELECT")
        self.add(2, 6, "XSS", "HIGH", "198.51.100.7", "<script>")
        self.add(3, 7, "PORT_SCAN", "MEDIUM", "198.51.100.8", "scan", second=86399)  # last second of that day
        self.add(4, 200, "SSH_FAILED", "LOW", "203.0.113.9", "Failed password", done=1)

    def add(self, number, ago, kind, severity, ip, line, second=0, done=0):
        seen = (TODAY - timedelta(days=ago) + timedelta(seconds=second)).timestamp()
        db = sqlite3.connect(self.db)
        db.execute("INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (number, kind, severity, "T1", line, ip, "web1", line, seen, seen, 3, done))
        db.commit()
        db.close()

    def ids(self, first, last, **more):
        return [a["id"] for a in history.read(self.db, {"from": day(first), "to": day(last), **more})["alerts"]]

    def test_period(self):
        week = history.read(self.db, {"from": day(6), "to": day(0)})
        self.assertEqual([d[0] for d in week["days"]], [day(n) for n in range(6, -1, -1)])
        self.assertEqual((week["days"][0][1:], week["days"][3][1:], week["days"][-1][1:]), ([0, 1, 0, 0], [0, 0, 0, 0], [1, 0, 0, 0]))
        self.assertEqual([a["id"] for a in week["alerts"]], [1, 2])
        self.assertEqual((self.ids(7, 7), self.ids(300, 100)), ([3], [4]))

    def test_search(self):
        for words, expected in {"sql inj": [1], "SQL_INJECTION": [1], "198.51.100": [2, 3], "198.51.100 high": [2], "100%_off": [1],
                                "%": [1], "' OR 1=1 --": []}.items():
            self.assertEqual(self.ids(300, 0, search=words), expected, words)
        self.assertEqual(self.ids(300, 0, severity="CRITICAL HIGH"), [1, 2])

    def test_wrong_input(self):
        good = {"from": day(1), "to": day(0)}
        for wrong in ({"from": "x"}, {"from": None}, {"to": 5}, {"from": "0001-01-01", "to": "0001-01-02"}, {"to": "9999-12-31"},
                      {"from": day(0), "to": day(1)}, {"from": day(400)}, {"severity": "x"}, {"severity": []}, {"search": 1}, {"search": "x" * 301}):
            with self.assertRaises(history.HistoryError, msg=wrong):
                history.read(self.db, {**good, **wrong})

    def test_long_history_shows_the_newest(self):
        for n in range(250):
            self.add(100 + n, 20, "XSS", "HIGH", "192.0.2.1", "x", second=n)
        found = history.read(self.db, {"from": day(20), "to": day(20)})
        self.assertEqual((found["days"], len(found["alerts"]), found["alerts"][0]["id"]), ([[day(20), 0, 250, 0, 0]], history.SHOWN, 349))

    def test_report(self):
        import reportlab.rl_config
        with mock.patch.multiple(reportlab.rl_config, pageCompression=0, useA85=0):  # readable text in the file
            pdf = history.report(self.db, {"from": day(6), "to": day(0)})
            for expected in (b"SQL INJECTION", b"45.9.148.3", b"198.51.100.7", day(6).encode(), b"What to do", b"2 still open"):
                self.assertIn(expected, pdf)
            self.assertNotIn(b"198.51.100.8", pdf)
            self.assertNotIn(b"selection", pdf)
            pdf = history.report(self.db, {"from": day(300), "to": day(0), "search": "<b>", "severity": "HIGH"})
            for expected in (b"selection", b"only high", b"Alerts: 0"):
                self.assertIn(expected, pdf)

    def test_on_the_dashboard(self):
        monitor = LiveMonitor(self.db)
        server = serve(monitor, 0)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_port}"
        with urllib.request.urlopen(url) as page:
            token = re.search(r'TOKEN = "([\w-]+)"', page.read().decode()).group(1)

        def post(path, body, token=token):
            return urllib.request.urlopen(urllib.request.Request(url + path, json.dumps(body).encode(), {"X-Token": token}))

        period = {"from": day(300), "to": day(0)}
        with post("/api/history", period) as reply:
            self.assertEqual(len(json.load(reply)["history"]["alerts"]), 4)
        with post("/api/report", period) as reply:
            self.assertEqual((reply.headers["Content-Type"], reply.read(5)), ("application/pdf", b"%PDF-"))
        with post("/api/report", {}) as reply:
            self.assertEqual(json.load(reply), {"ok": False, "message": "Choose the first and the last day."})
        for path in ("/api/history", "/api/report"):
            with self.assertRaises(urllib.error.HTTPError) as refused:
                post(path, period, "wrong")
            self.assertEqual(refused.exception.code, 403)
            refused.exception.close()

    def test_old_alerts_can_be_handled(self):
        monitor = LiveMonitor(self.db)
        monitor.alerts.clear()  # as when 500 newer ones came in
        self.assertEqual([monitor.has_attacker(ip) for ip in ("45.9.148.3", "203.0.113.9", "8.8.8.8")], [True, False, False])
        monitor.set_done([1], True)
        self.assertEqual(history.read(self.db, {"from": day(0), "to": day(0)})["alerts"][0]["done"], 1)


if __name__ == "__main__":
    unittest.main()
