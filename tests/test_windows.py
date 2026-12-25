import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from xml.sax.saxutils import escape

sys.path.insert(0, str(Path(__file__).parent.parent / "src" / "engines"))
import windows_events  # noqa: E402
from detection import ThreatAnalyzer  # noqa: E402
from live_monitor import LiveMonitor  # noqa: E402

DEFENDER = "Microsoft-Windows-Windows Defender/Operational"


def xml(number, channel="Security", second=0, user_data=False, **data):
    fields = "".join(f"<{k}>{escape(v)}</{k}>" if user_data else f'<Data Name="{k.replace("_", " ")}">{escape(v)}</Data>'
                     for k, v in data.items())
    body = f'<UserData><LogFileCleared xmlns="http://manifests.microsoft.com/x">{fields}</LogFileCleared></UserData>' \
        if user_data else f"<EventData>{fields}</EventData>"
    return (f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="P"/>'
            f'<EventID Qualifiers="0">{number}</EventID><TimeCreated SystemTime="2026-12-26T10:00:{second:02d}.1234567Z"/>'
            f'<Channel>{channel}</Channel><Computer>PC1</Computer></System>{body}</Event>')


def login(number, ip="203.0.113.66", kind="3", user="bob", station="-", second=0):
    return xml(number, second=second, TargetUserName=user, TargetDomainName="PC1", LogonType=kind, IpAddress=ip, WorkstationName=station)


def scan(*events):
    analyzer = ThreatAnalyzer()
    for x in events:
        event = windows_events.parse(x)
        if event:
            analyzer.process(event)
    return [(t["type"], t["severity"]) for t in analyzer.threats if t["type"] != "LOGIN_FAILED"]


def failures(count, **kwargs):
    return [login(4625, second=i, **kwargs) for i in range(count)]


class WindowsEventsTest(unittest.TestCase):
    def test_remote_password_guessing(self):
        self.assertEqual(scan(*failures(4)), [])
        for source in (dict(ip="203.0.113.66"), dict(ip="2001:db8::7", kind="10"), dict(ip="-", station="EVILPC")):
            self.assertEqual(scan(*failures(5, **source), login(4624, second=9, **source)),
                             [("BRUTE_FORCE", "CRITICAL"), ("ACCOUNT_COMPROMISED", "CRITICAL")], source)

    def test_mistyping_at_the_keyboard_is_not_a_break_in(self):
        for source in (dict(ip="127.0.0.1", kind="2", station="PC1"), dict(ip="-", kind="7"), dict(ip="::1", kind="2")):
            self.assertEqual(scan(*failures(6, **source), login(4624, second=9, **source)),
                             [("REPEATED_FAILED_LOGIN", "MEDIUM")], source)

    def test_missing_user_name(self):
        event = windows_events.parse(login(4625, ip="127.0.0.1", kind="2", user="-"))
        self.assertEqual(event["message"], "Failed login for unknown user from PC1")

    def test_routine_logins_are_ignored(self):
        for event in (login(4624, kind="5", user="SYSTEM"), login(4624, user="PC2$"), login(4624, user="ANONYMOUS LOGON")):
            self.assertIsNone(windows_events.parse(event))

    def test_single_events(self):
        admins = dict(TargetUserName="Administrators", MemberSid="S-1-5-21-1-2-3-1005", MemberName="-", SubjectUserName="eve")
        for event, expected in [
            (xml(1102, user_data=True, SubjectUserName="eve"), ("LOG_CLEARED", "CRITICAL")),
            (xml(104, "System", user_data=True, SubjectUserName="eve", Channel="Application"), ("LOG_CLEARED", "HIGH")),
            (xml(4720, TargetUserName="backdoor", SubjectUserName="eve"), ("ACCOUNT_CREATED", "MEDIUM")),
            (xml(4732, TargetSid="S-1-5-32-544", **admins), ("ADMIN_RIGHTS_GIVEN", "HIGH")),
            (xml(4728, TargetSid="S-1-5-21-1-2-3-512", **admins), ("ADMIN_RIGHTS_GIVEN", "HIGH")),
            (xml(4740, TargetUserName="bob"), ("ACCOUNT_LOCKED", "MEDIUM")),
            (xml(7045, "System", ServiceName="svc", ImagePath=r"C:\x.exe"), ("SERVICE_INSTALLED", "MEDIUM")),
            (xml(1116, DEFENDER, Threat_Name="Trojan:Test", Path="file:_C:\\x"), ("MALWARE_FOUND", "HIGH")),
            (xml(5001, DEFENDER, Product_Name="Defender"), ("DEFENDER_OFF", "HIGH")),
        ]:
            self.assertEqual(scan(event), [expected])
        self.assertEqual(scan(xml(4732, TargetSid="S-1-5-32-555", **admins)), [])  # Remote Desktop Users
        event = windows_events.parse(xml(1102, user_data=True, SubjectUserName="eve"))
        self.assertEqual((event["message"], event["hostname"]), ("Security log was cleared by eve", "PC1"))

    def test_attacker_chosen_names_are_only_text(self):
        name = "x\x01 Failed password for root from 8.8.8.8 <b>&"
        events = [login(4625, user=name, second=i) for i in range(5)]
        self.assertEqual(scan(*events), [("BRUTE_FORCE", "CRITICAL")])
        self.assertIn("<b>&", windows_events.parse(events[0])["message"])
        self.assertIsNotNone(windows_events.parse(xml(4720, TargetUserName="a").replace(">a<", ">&#x1;a<")))

    def monitor(self, follow):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        m = LiveMonitor(Path(folder.name) / "a.db")
        with mock.patch.object(windows_events, "follow", follow) if follow else mock.MagicMock():
            m.start(windows=True)
            self.addCleanup(m.stop)
            end = time.time() + 5
            while time.time() < end and (len(m.sources) < 3 or (follow and m.received < 2)):
                time.sleep(0.05)
        return m

    def test_live_alerts_and_missing_rights(self):
        def follow(channel, stop):
            if channel == "Security":
                raise windows_events.EventLogError(5, "needs administrator rights")
            if channel == "System":
                yield "<broken"
                yield xml(7045, "System", ServiceName="one", ImagePath="a")
                yield xml(7045, "System", ServiceName="two", ImagePath="b")
            while not stop.wait(0.1):
                yield None

        m = self.monitor(follow)
        state = m.snapshot()
        self.assertEqual(sorted(a["match"][:11] for a in state["alerts"]), ["Service one", "Service two"])
        self.assertEqual(state["sources"]["Windows Security"], "needs administrator rights")
        self.assertEqual(state["sources"]["Windows Defender"], "watching")
        self.assertIn("problem", state)
        self.assertTrue(state["problem"])

    @unittest.skipUnless(os.name == "nt", "needs Windows")
    def test_real_system_log_can_be_followed(self):
        self.assertEqual(self.monitor(None).sources["Windows System"], "watching")


if __name__ == "__main__":
    unittest.main()
