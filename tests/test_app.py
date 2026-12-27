"""The desktop app's icon, notifications and startup setting. The real startup list is never touched."""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path[:0] = [str(Path(__file__).parent.parent / "src"), str(Path(__file__).parent.parent / "src" / "engines")]
if sys.platform == "win32":
    import winreg

    import app
    import windows_tray

TEST_KEY = r"Software\LogSentinel automatic test"


def alert(kind, severity="HIGH", ip="203.0.113.66"):
    return {"type": kind, "severity": severity, "source_ip": ip, "hostname": "web1"}


@unittest.skipUnless(sys.platform == "win32", "the desktop app is for Windows")
class AppTest(unittest.TestCase):
    def test_start_with_windows(self):
        self.addCleanup(winreg.DeleteKey, winreg.HKEY_CURRENT_USER, TEST_KEY)
        with mock.patch.object(app, "RUN_KEY", TEST_KEY), mock.patch.object(sys, "executable", r"C:\My Apps\LogSentinel.exe"):
            self.assertFalse(app.starts_with_windows())
            app.set_start_with_windows(False, [])  # nothing to remove is fine
            app.set_start_with_windows(True, [r"C:\logs\a b.log"])
            self.assertTrue(app.starts_with_windows())
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, TEST_KEY) as key:
                self.assertEqual(winreg.QueryValueEx(key, "LogSentinel")[0],
                                 r'"C:\My Apps\LogSentinel.exe" --background "C:\logs\a b.log"')
            with self.assertRaises(OSError):
                app.set_start_with_windows(True, ["x" * 300])
            with mock.patch.object(sys, "executable", r"C:\Other\LogSentinel.exe"):  # the program was moved
                self.assertFalse(app.starts_with_windows())
            app.set_start_with_windows(False, [])
            self.assertFalse(app.starts_with_windows())

    def test_notification_text(self):
        self.assertEqual(app.Notifier.format([alert("LOG_TAMPERING", "CRITICAL", "")]), "CRITICAL alert\nLOG TAMPERING from web1")
        many = app.Notifier.format([alert("XSS"), alert("PORT_SCAN"), alert("BRUTE_FORCE", "CRITICAL"), alert("XSS"), alert("XSS")])
        self.assertEqual(many.split("\n")[:2] + many.split("\n")[-1:], ["5 new alerts", "BRUTE FORCE from 203.0.113.66", "and 2 more"])
        for text in ("x" * 500, "\U0001f534" * 200, "\ud800" * 200):  # log text can hold anything
            self.assertLessEqual(len(windows_tray.fit(text, 64).encode("utf-16-le", "surrogatepass")), 126)

    def test_second_copy_opens_the_window_of_the_first(self):
        with mock.patch.object(windows_tray, "WINDOW_CLASS", "LogSentinelTest"):
            self.assertFalse(windows_tray.show_running_copy())
            for _ in range(2):  # the icon is made again when the user answers No to administrator rights
                tray = windows_tray.Tray()
                self.assertTrue(windows_tray.show_running_copy())
                self.assertEqual(tray.actions.get(timeout=5), "show")
                tray.update("\U0001f534" * 200, windows_tray.WARNING)
                tray.close()
                self.assertFalse(windows_tray.show_running_copy())


if __name__ == "__main__":
    unittest.main()
