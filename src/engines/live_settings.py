"""The settings screen of the dashboard: saves changes and uses them at once."""

import ipaddress
import json
import os
import re
import urllib.error
import urllib.request
from typing import Dict, List

from dotenv import dotenv_values, set_key

import alert_queue
from detection import SEVERITIES

_MAIL = re.compile(r"[^\s@,<>]+@[^\s@,<>]+")


class SettingsError(Exception):
    """The message is shown to the user."""


def _save_env(values: Dict[str, str]) -> None:
    """Write to the .env file. Other lines in it stay as they are."""
    path = alert_queue.ENV_FILE
    try:
        for name, value in values.items():
            set_key(str(path), name, value)
        os.chmod(path, 0o600)  # it holds passwords
        saved = dotenv_values(path, interpolate=False)
    except OSError as e:
        raise SettingsError(f"Could not save to {path}: {e.strerror}")
    if any(saved.get(name) != value for name, value in values.items()):
        raise SettingsError(f"One of these values cannot be stored in {path}.")
    os.environ.update(values)


class LiveSettings:
    def __init__(self, config, monitor, email, telegram):
        self._config, self._monitor, self._email, self._telegram = config, monitor, email, telegram
        self._actions = {"email": self._save_email, "email-off": self._email_off, "email-test": lambda body: self._test(email),
                         "telegram": self._save_telegram, "telegram-off": self._telegram_off,
                         "telegram-test": lambda body: self._test(telegram),
                         "add-bad": self._add_bad, "add-trusted": self._add_trusted,
                         "remove-bad": lambda body: self._remove("ips", body), "remove-trusted": lambda body: self._remove("trusted_ips", body)}

    def read(self) -> Dict:
        """Everything the screen shows. Passwords and tokens are never sent to the page."""
        email, telegram = self._email, self._telegram
        return {"email": {"on": email.configured, "host": email.host, "port": email.port, "user": email.user, "to": email.to,
                          "from": "" if email.sender == email.user else email.sender, "saved": bool(email.password)},
                "telegram": {"on": telegram.configured, "chat": telegram.chat_id, "saved": bool(telegram.bot_token)},
                "bad": [[ip, str(d.get("severity", "high")).upper()] for ip, d in self._config.ip_watchlist().items()],
                "trusted": sorted(self._config.trusted_ips()), "file": str(alert_queue.ENV_FILE)}

    def change(self, action, body: Dict) -> str:
        """Do what a button on the screen asks for, and return the message to show."""
        if action not in self._actions:
            raise SettingsError("Unknown action.")
        return self._actions[action](body)

    @staticmethod
    def _text(body: Dict, name: str) -> str:
        value = body.get(name, "")
        if not isinstance(value, str) or len(value) > 300 or not value.isprintable():
            raise SettingsError("One of the fields has characters that are not allowed.")
        return value.strip()

    # -- alerts ------------------------------------------------------------------
    def _save_email(self, body: Dict) -> str:
        host, port, user, password, sender, to = (self._text(body, n) for n in ("host", "port", "user", "password", "from", "to"))
        if not re.fullmatch(r"[A-Za-z0-9.-]+", host):
            raise SettingsError("Enter the mail server, for example smtp.gmail.com.")
        if not re.fullmatch(r"[0-9]{1,5}", port) or not 0 < int(port) < 65536:
            raise SettingsError("The port must be a number, usually 587.")
        if not user:
            raise SettingsError("Enter the user name.")
        if not to or not all(_MAIL.fullmatch(part.strip()) for part in to.split(",")):
            raise SettingsError("Enter the email address that should get the alerts.")
        if not _MAIL.fullmatch(sender or user):
            raise SettingsError("Enter the sender address, because the user name is not an email address.")
        if not password:
            # Otherwise someone could point LogSentinel at their own server and receive the saved password.
            if not self._email.password or (host, user) != (self._email.host, self._email.user):
                raise SettingsError("Enter the password. It is needed again when the server or user name changes.")
            password = self._email.password
        _save_env({"SMTP_HOST": host, "SMTP_PORT": port, "SMTP_USER": user, "SMTP_PASS": password, "SMTP_FROM": sender,
                   "ALERT_EMAIL_TO": to})
        self._email.reload()
        return "Saved. Email alerts are on."

    def _email_off(self, body: Dict) -> str:
        _save_env({"SMTP_PASS": "", "ALERT_EMAIL_TO": ""})
        self._email.reload()
        return "Email alerts are off, and the password is deleted."

    def _save_telegram(self, body: Dict) -> str:
        token, chat = self._text(body, "token") or self._telegram.bot_token, self._text(body, "chat")
        if not re.fullmatch(r"\d+:[\w-]{20,}", token, re.ASCII):
            raise SettingsError("Enter the bot token that @BotFather gave you.")
        if not re.fullmatch(r"-?\d+|@\w+", chat, re.ASCII):
            raise SettingsError("Enter the chat ID, or press Find my chat.")
        _save_env({"TELEGRAM_BOT_TOKEN": token, "TELEGRAM_CHAT_ID": chat})
        self._telegram.reload()
        return "Saved. Telegram alerts are on."

    def _telegram_off(self, body: Dict) -> str:
        _save_env({"TELEGRAM_BOT_TOKEN": "", "TELEGRAM_CHAT_ID": ""})
        self._telegram.reload()
        return "Telegram alerts are off, and the token is deleted."

    @staticmethod
    def _test(channel) -> str:
        if not channel.send_alert("Test message. Alerts will arrive here."):
            raise SettingsError(channel.last_error)
        return "Test message sent. Check that it arrived."

    def chats(self, body: Dict) -> List[List[str]]:
        """Who wrote to the bot lately, so the user can pick their own chat instead of looking up its number."""
        token = self._text(body, "token") or self._telegram.bot_token
        if not re.fullmatch(r"\d+:[\w-]{20,}", token, re.ASCII):
            raise SettingsError("Enter the bot token that @BotFather gave you.")
        try:
            with urllib.request.urlopen(f"https://api.telegram.org/bot{token}/getUpdates", timeout=10) as reply:
                updates = json.load(reply)["result"]
        except urllib.error.HTTPError as e:
            raise SettingsError(f"Telegram refused the token (HTTP {e.code}).")
        except (OSError, ValueError, KeyError) as e:
            raise SettingsError(f"Telegram could not be reached: {type(e).__name__}")
        found = {}
        for update in updates:
            chat = update.get("message", {}).get("chat", {})
            if "id" in chat:
                found[str(chat["id"])] = chat.get("title") or " ".join(filter(None, (chat.get("first_name"), chat.get("last_name")))) or "no name"
        if not found:
            raise SettingsError("No messages yet. Write anything to your bot in Telegram, then press Find my chat again.")
        return [[number, name] for number, name in found.items()]

    # -- addresses -----------------------------------------------------------------
    def _address(self, body: Dict) -> str:
        try:
            return str(ipaddress.ip_address(self._text(body, "ip")))
        except ValueError:
            raise SettingsError("That is not an IP address. Example: 203.0.113.66")

    def _add(self, kind: str, ip: str, details: Dict) -> None:
        self._config.add_custom_ioc(kind, ip, {"source": "dashboard", **details})
        self._use_addresses(kind, ip, True)

    def _add_bad(self, body: Dict) -> str:
        ip, severity = self._address(body), self._text(body, "severity")
        if severity not in SEVERITIES:
            raise SettingsError("Choose a severity.")
        if ip in self._config.trusted_ips():
            raise SettingsError(f"{ip} is on your trusted list. Remove it there first.")
        self._add("ips", ip, {"severity": severity.lower()})
        return f"You will get an alert when {ip} appears."

    def _add_trusted(self, body: Dict) -> str:
        ip = self._address(body)
        if ip in self._config.ip_watchlist():
            raise SettingsError(f"{ip} is on your list of bad addresses. Remove it there first.")
        self._add("trusted_ips", ip, {})
        return f"Threats from {ip} are no longer reported."

    def _remove(self, kind: str, body: Dict) -> str:
        ip = self._text(body, "ip")
        self._config.remove_custom_ioc(kind, ip)
        self._use_addresses(kind, ip, False)
        return f"{ip} was removed."

    def _use_addresses(self, kind: str, ip: str, expected: bool) -> None:
        self._monitor.set_addresses(self._config.ip_watchlist(), self._config.trusted_ips())
        try:
            saved = ip in json.loads(self._config.custom_iocs_file.read_text())[kind]
        except (OSError, ValueError, KeyError):
            saved = not expected
        if saved != expected:
            raise SettingsError("This works until you close LogSentinel, but it could not be saved.")
