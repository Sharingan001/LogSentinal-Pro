"""Blocks and unblocks addresses in the Windows firewall. Only ever called after the user confirms."""

import ctypes
import ipaddress
import os
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Dict

# Full path: this runs as administrator, so a planted netsh.exe must not be picked up.
NETSH = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "netsh.exe")


class BlockError(Exception):
    """The message is shown to the user."""


class IpBlocker:
    def __init__(self, db_path: Path):
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        self.unavailable = ("Blocking works only on Windows so far." if sys.platform != "win32" else
                            "" if ctypes.windll.shell32.IsUserAnAdmin() else
                            "To block addresses, run LogSentinel as administrator.")
        with closing(self._db()) as db:
            db.execute("CREATE TABLE IF NOT EXISTS blocked (ip TEXT PRIMARY KEY, since REAL)")
            db.commit()
            self.blocked: Dict[str, float] = dict(db.execute("SELECT ip, since FROM blocked"))
        if sys.platform == "win32":  # forget rules that were removed in Windows itself
            for ip in [ip for ip in self.blocked if not self._netsh("show", ip)]:
                self._forget(ip)

    def _db(self):
        return sqlite3.connect(self.db_path)

    def _netsh(self, action: str, ip: str, *extra: str) -> bool:
        try:
            return subprocess.run([NETSH, "advfirewall", "firewall", action, "rule", f"name=LogSentinel block {ip}", *extra],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20,
                                  creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).returncode == 0
        except (OSError, subprocess.TimeoutExpired) as e:
            raise BlockError(f"The Windows firewall did not answer: {type(e).__name__}")

    def _forget(self, ip: str) -> None:
        with closing(self._db()) as db:
            db.execute("DELETE FROM blocked WHERE ip = ?", (ip,))
            db.commit()
        self.blocked.pop(ip, None)

    @staticmethod
    def check(text: str) -> str:
        """Return the address in standard form. Refuse addresses that would cut this computer off."""
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            raise BlockError("That is not an IP address.")
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or str(ip) == "255.255.255.255":
            raise BlockError(f"{ip} is a special address and cannot be blocked.")
        try:
            own = {i[4][0].split("%")[0] for i in socket.getaddrinfo(socket.gethostname(), None)}
        except OSError:
            own = set()
        if str(ip) in own:
            raise BlockError(f"{ip} is this computer.")
        return str(ip)

    def block(self, text: str) -> str:
        if self.unavailable:
            raise BlockError(self.unavailable)
        ip = self.check(text)
        with self._lock:
            if ip in self.blocked:
                return f"{ip} is already blocked."
            now = time.time()
            with closing(self._db()) as db:  # saved first, so a rule can never exist without being listed
                db.execute("INSERT OR REPLACE INTO blocked VALUES (?, ?)", (ip, now))
                db.commit()
            self.blocked[ip] = now
            try:
                done = all(self._netsh("add", ip, f"dir={way}", "action=block", f"remoteip={ip}") for way in ("in", "out"))
            except BlockError:
                self._netsh("delete", ip)
                self._forget(ip)
                raise
            if not done:
                self._netsh("delete", ip)  # do not leave it half blocked
                self._forget(ip)
                raise BlockError(f"Windows refused to block {ip}. Nothing was changed.")
            return f"{ip} is now blocked on this computer."

    def unblock(self, text: str) -> str:
        if self.unavailable:
            raise BlockError(self.unavailable)
        with self._lock:
            if text not in self.blocked:
                raise BlockError("LogSentinel did not block that address.")
            if not self._netsh("delete", text) and self._netsh("show", text):
                raise BlockError(f"Windows refused to unblock {text}. It is still blocked.")
            self._forget(text)
            return f"{text} is no longer blocked."
