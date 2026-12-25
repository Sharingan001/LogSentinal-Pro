"""Security events from the Windows Event Log, delivered by Windows as they happen."""

import ctypes
import re
import xml.etree.ElementTree as ET
from typing import Dict, Iterator, Optional

from detection import _epoch

# Only these events are requested, so a busy log costs nothing.
CHANNELS = {
    "Security": (1102, 4624, 4625, 4720, 4728, 4732, 4740, 4756),  # needs administrator rights
    "System": (104, 7045),
    "Microsoft-Windows-Windows Defender/Operational": (1116, 5001),
}
_LOCAL = ("", "-", "127.0.0.1", "::1")
_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
# Administrators, Domain Admins, Schema Admins, Enterprise Admins
_ADMIN_GROUP = re.compile(r"^S-1-5-32-544$|^S-1-5-21-.*-(?:512|518|519)$")


class EventLogError(OSError):
    pass


def follow(channel: str, stop) -> Iterator[Optional[str]]:
    """Yield the XML of each new event, and None when idle. Raises EventLogError if the log cannot be read."""
    api = ctypes.WinDLL("wevtapi", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    handle, dword, text = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p
    api.EvtSubscribe.restype = handle
    api.EvtSubscribe.argtypes = [handle, handle, text, text, handle, handle, handle, dword]
    api.EvtNext.argtypes = [handle, dword, ctypes.POINTER(handle), dword, dword, ctypes.POINTER(dword)]
    api.EvtRender.argtypes = [handle, handle, dword, dword, handle, ctypes.POINTER(dword), ctypes.POINTER(dword)]
    api.EvtClose.argtypes = [handle]
    kernel.CreateEventW.restype = handle
    kernel.CreateEventW.argtypes = [handle, ctypes.c_int, ctypes.c_int, text]
    kernel.WaitForSingleObject.argtypes = [handle, dword]
    kernel.ResetEvent.argtypes = [handle]
    kernel.CloseHandle.argtypes = [handle]

    ids = " or ".join(f"EventID={i}" for i in CHANNELS[channel])
    signal = kernel.CreateEventW(None, True, True, None)
    subscription = None
    try:
        future_events_only = 1
        subscription = api.EvtSubscribe(None, signal, channel, f"*[System[({ids})]]", None, None, None, future_events_only)
        if not subscription:
            code = ctypes.get_last_error()
            raise EventLogError(code, {5: "needs administrator rights", 15007: "not on this computer"}.get(
                code, ctypes.FormatError(code)))
        events, count, used, props = (handle * 64)(), dword(), dword(), dword()
        while not stop.is_set():
            kernel.WaitForSingleObject(signal, 500)
            kernel.ResetEvent(signal)  # before reading, so an event that arrives meanwhile is not missed
            while api.EvtNext(subscription, len(events), events, 0, 0, ctypes.byref(count)):
                for i in range(count.value):
                    try:
                        api.EvtRender(None, events[i], 1, 0, None, ctypes.byref(used), ctypes.byref(props))
                        buffer = ctypes.create_string_buffer(used.value + 2)
                        ok = api.EvtRender(None, events[i], 1, used.value, buffer, ctypes.byref(used), ctypes.byref(props))
                    finally:
                        api.EvtClose(events[i])
                    if ok:
                        yield buffer.raw[:used.value].decode("utf-16-le", "replace").rstrip("\0")
            code = ctypes.get_last_error()
            if code not in (0, 259, 4317):  # nothing (more) to read
                raise EventLogError(code, ctypes.FormatError(code))
            yield None
    finally:
        if subscription:
            api.EvtClose(subscription)
        kernel.CloseHandle(signal)


def parse(xml: str) -> Optional[Dict]:
    """Turn event XML into an event for ThreatAnalyzer, or None when it is routine."""
    # Windows may include control characters that are not legal in XML 1.0.
    root = ET.fromstring(re.sub(r"&#x(?:[0-8bcef]|1[0-9a-f]);|[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", xml, flags=re.I))
    system = root.find(_NS + "System")
    number = int(system.findtext(_NS + "EventID"))
    channel = system.findtext(_NS + "Channel") or ""
    created = system.find(_NS + "TimeCreated").get("SystemTime", "")
    data = {}
    for part in (root.find(_NS + "EventData"), root.find(_NS + "UserData")):
        for node in part.iter() if part is not None else ():
            data[node.get("Name") or node.tag.rsplit("}", 1)[-1]] = (node.text or "").strip()

    def get(name):
        value = data.get(name, "").replace("%%", "")
        return "" if value == "-" else value  # Windows writes "-" for "not known"

    event = {"timestamp": created, "epoch": _epoch(created), "hostname": system.findtext(_NS + "Computer") or "",
             "process": system.find(_NS + "Provider").get("Name", ""), "pid": None, "format": "windows",
             "status": None, "source_ip": ""}

    def done(message, finding=None, login=None):
        event.update(message=message, raw=f"{created[:19]} {event['hostname']} {channel.split('/')[0]} {number}: {message}")
        if finding:
            kind, severity, mitre = finding
            event["finding"] = {"type": kind, "severity": severity, "mitre": mitre, "match": message}
        if login:
            event["login"] = login
        return event

    who = f"by {get('SubjectUserName') or 'unknown'}"
    if channel == "Security" and number in (4624, 4625):
        user, ok = get("TargetUserName"), number == 4624
        kind = get("LogonType")
        if ok and (kind not in ("2", "3", "7", "8", "10", "11") or user.endswith("$") or user.upper() == "ANONYMOUS LOGON"
                   or get("TargetDomainName") in ("Window Manager", "Font Driver Host")):
            return None  # services and Windows itself, not a person
        address = get("IpAddress").replace("::ffff:", "")
        station = get("WorkstationName").strip("-\\")
        remote = address not in _LOCAL or (kind in ("3", "8", "10") and address in ("", "-") and bool(station)
                                           and station.lower() != event["hostname"].split(".")[0].lower())
        event["source_ip"] = "" if address in _LOCAL else address
        source = event["source_ip"] or (station if remote else event["hostname"])
        return done(f"{'Successful' if ok else 'Failed'} login for {user or 'unknown user'} from {source}",
                    login={"ok": ok, "user": user, "source": source, "remote": remote, "times": 1})
    if channel == "Security":
        if number == 1102:
            return done(f"Security log was cleared {who}", ("LOG_CLEARED", "CRITICAL", "T1070.001"))
        if number == 4720:
            return done(f"Account {get('TargetUserName')} was created {who}", ("ACCOUNT_CREATED", "MEDIUM", "T1136.001"))
        if number == 4740:
            return done(f"Account {get('TargetUserName')} was locked after failed logins", ("ACCOUNT_LOCKED", "MEDIUM", "T1110"))
        if number in (4728, 4732, 4756) and _ADMIN_GROUP.match(get("TargetSid")):
            member = get("MemberName").strip("-") or get("MemberSid")
            return done(f"{member} was added to {get('TargetUserName')} {who}", ("ADMIN_RIGHTS_GIVEN", "HIGH", "T1098"))
    if channel == "System" and number == 7045:
        return done(f"Service {get('ServiceName')} was installed: {get('ImagePath')}", ("SERVICE_INSTALLED", "MEDIUM", "T1543.003"))
    if channel == "System" and number == 104:
        return done(f"{get('Channel') or 'A'} log was cleared {who}", ("LOG_CLEARED", "HIGH", "T1070.001"))
    if "Defender" in channel and number == 1116:
        return done(f"Defender found {get('Threat Name')} in {get('Path')}", ("MALWARE_FOUND", "HIGH", "T1204"))
    if "Defender" in channel and number == 5001:
        return done("Defender real-time protection was turned off", ("DEFENDER_OFF", "HIGH", "T1562.001"))
    return None
