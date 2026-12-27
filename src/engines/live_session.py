"""Everything that `live` and the desktop app start and stop together."""

from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from ip_blocker import BlockError, IpBlocker
from live_monitor import LiveMonitor
from live_settings import LiveSettings
from smtp_alerter import SmtpAlerter
from telegram_alerter import TelegramAlerter
from web_dashboard import serve

DATA_DIR = Path.home() / ".local" / "share" / "LogSentinel Pro"


class SessionError(Exception):
    """The message is shown to the user."""


class LiveSession:
    def __init__(self, config, on_alert: Optional[Callable[[Dict], None]] = None):
        self.telegram, self.email = TelegramAlerter(), SmtpAlerter()
        self._on_alert = on_alert
        self.monitor = LiveMonitor(DATA_DIR / "alerts.db", config.ip_watchlist(), self._alert, config.trusted_ips())
        self._settings = LiveSettings(config, self.monitor, self.email, self.telegram)
        self._block_problem = ""
        try:
            self._blocker = IpBlocker(DATA_DIR / "alerts.db")
        except BlockError as e:
            self._blocker, self._block_problem = None, str(e)

    def _alert(self, alert: Dict) -> None:
        self.telegram.notify(alert)
        self.email.notify(alert)
        if self._on_alert:
            self._on_alert(alert)

    @property
    def problem(self) -> str:
        return self.monitor.problem or self.telegram.last_error or self.email.last_error or self._block_problem

    def start(self, files: List[str] = (), udp: Optional[Tuple[str, int]] = None, windows: bool = False, port: int = 8765) -> str:
        """Start watching and return the address of the dashboard."""
        try:
            self._server = serve(self.monitor, port, self._blocker, self._settings)
        except OSError:
            raise SessionError(f"LogSentinel is already running, or another program uses port {port}.")
        try:
            self.monitor.start(files, udp, windows)
        except OSError as e:
            self._server.shutdown()
            self._server.server_close()
            raise SessionError(f"Cannot listen on UDP {udp[0]}:{udp[1]}: {e.strerror}")
        return f"http://127.0.0.1:{self._server.server_port}/"

    def stop(self) -> None:
        self.monitor.stop()
        self.telegram.close()
        self.email.close()
        self._server.shutdown()
        self._server.server_close()
