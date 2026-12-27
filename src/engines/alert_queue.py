"""Sends HIGH and CRITICAL alerts in the background. Telegram and email build on this."""

import queue
import sys
import threading
from pathlib import Path
from typing import Dict, List, Optional

from dotenv import load_dotenv

# Next to LogSentinel.exe, or in the project folder.
ENV_FILE = (Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parents[2]) / ".env"
ICONS = {"CRITICAL": "🔴", "HIGH": "🟠"}


class AlertQueue:
    MIN_GAP = 3       # seconds between messages; alerts that arrive meanwhile are sent together
    RETRY_GAP = 60    # after a failure, so a wrong password is not tried again and again

    def __init__(self):
        load_dotenv(ENV_FILE, interpolate=False)  # a password may contain ${...}
        self._sending = threading.Lock()
        self.reload()
        self._queue: "queue.Queue[Optional[Dict]]" = queue.Queue(maxsize=1000)
        self._closing = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def configured(self) -> bool:
        raise NotImplementedError

    def _read_settings(self) -> None:
        raise NotImplementedError

    def _send(self, message: str) -> bool:
        raise NotImplementedError

    def reload(self) -> None:
        """Use changed settings. Never in the middle of a message, so an old password cannot go to a new server."""
        with self._sending:
            self._read_settings()
            self.last_error = ""

    def send_alert(self, message: str) -> bool:
        """Send now. On failure, return False and explain in last_error."""
        with self._sending:
            return self._send(message)

    def notify(self, alert: Dict) -> None:
        """Queue an alert, so a slow network never delays detection."""
        if not self.configured or alert["severity"] not in ICONS:
            return
        if self._thread is None:
            self._thread = threading.Thread(target=self._send_loop, daemon=True)
            self._thread.start()
        try:
            self._queue.put_nowait(alert)
        except queue.Full:
            pass  # 1000 are already waiting to be sent; the dashboard still has every alert

    def close(self, timeout: float = 20) -> None:
        """Send what is still waiting, then stop."""
        if self._thread:
            self._closing.set()
            try:
                self._queue.put_nowait(None)  # wakes the thread; a full queue means it is awake already
            except queue.Full:
                pass
            self._thread.join(timeout)
            self._thread = None

    def _send_loop(self) -> None:
        waiting: List[Dict] = []
        while True:
            if not waiting:
                first = self._queue.get()
                waiting += [first] if first else []
            while not self._queue.empty():
                alert = self._queue.get_nowait()
                waiting += [alert] if alert else []
            closing = self._closing.is_set()
            if not self.configured:  # turned off meanwhile
                waiting = []
            sent = not waiting or self.send_alert(self.format(waiting))
            if sent:
                waiting = []
            waiting = waiting[-1000:]
            if closing:
                return
            self._closing.wait(self.MIN_GAP if sent else self.RETRY_GAP)
            if self._closing.is_set() and not waiting and self._queue.empty():
                return

    @staticmethod
    def format(alerts: List[Dict]) -> str:
        alerts = sorted(alerts, key=lambda a: a["severity"] != "CRITICAL")
        parts = [f"{ICONS[a['severity']]} {a['severity']}: {a['type'].replace('_', ' ')}\n"
                 f"From: {a['source_ip'] or 'unknown'}   Server: {a['hostname'] or 'unknown'}\n"
                 f"MITRE: {a['mitre']}\n{a['line'][:300]}" for a in alerts[:8]]
        if len(alerts) > 8:
            parts.append(f"...and {len(alerts) - 8} more. See the dashboard.")
        return "\n\n".join(parts)
