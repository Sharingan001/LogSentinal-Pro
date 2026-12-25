"""Sends alerts to one Telegram chat, set by TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in .env."""

import json
import os
import urllib.error
import urllib.request

from alert_queue import AlertQueue


class TelegramAlerter(AlertQueue):
    def __init__(self):
        super().__init__()
        self.bot_token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
        self.chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()

    @property
    def configured(self) -> bool:
        return bool(self.bot_token and self.chat_id)

    def send_alert(self, message: str, title: str = "🚨 LOGSENTINEL ALERT") -> bool:
        """Plain text on purpose: log lines often contain characters that break Markdown."""
        if not self.configured:
            self.last_error = "TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are not set"
            return False
        body = json.dumps({"chat_id": self.chat_id, "text": f"{title}\n\n{message}"[:4000]}).encode()
        request = urllib.request.Request(f"https://api.telegram.org/bot{self.bot_token}/sendMessage", body,
                                         {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=10):
                self.last_error = ""
                return True
        except urllib.error.HTTPError as e:
            self.last_error = f"Telegram refused the message (HTTP {e.code}). Check the token and chat ID."
        except (OSError, ValueError) as e:
            self.last_error = f"Telegram could not be reached: {type(e).__name__}"
        return False
