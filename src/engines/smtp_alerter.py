"""Sends alerts by email through any SMTP server, set by the SMTP_ values and ALERT_EMAIL_TO in .env."""

import os
import smtplib
import ssl
from email.message import EmailMessage

from alert_queue import AlertQueue


class SmtpAlerter(AlertQueue):
    MIN_GAP = 60  # at most one email a minute, so an attack does not flood the mailbox

    def __init__(self):
        super().__init__()

        def setting(name, default=""):
            return os.environ.get(name, "").strip() or default

        self.host = setting("SMTP_HOST")
        self.port = setting("SMTP_PORT", "587")
        self.user = setting("SMTP_USER")
        self.password = setting("SMTP_PASS")
        self.sender = setting("SMTP_FROM", self.user)
        self.to = setting("ALERT_EMAIL_TO")

    @property
    def configured(self) -> bool:
        return bool(self.host and self.user and self.password and self.to)

    def send_alert(self, message: str, title: str = "LogSentinel security alert") -> bool:
        if not self.configured:
            self.last_error = "SMTP_HOST, SMTP_USER, SMTP_PASS and ALERT_EMAIL_TO are not all set"
            return False
        try:
            mail = EmailMessage()
            mail["Subject"], mail["From"], mail["To"] = title, self.sender, self.to
            mail.set_content(message)
            secure = ssl.create_default_context()  # the password is only ever sent encrypted
            if self.port == "465":
                server = smtplib.SMTP_SSL(self.host, 465, timeout=15, context=secure)
            else:
                server = smtplib.SMTP(self.host, int(self.port), timeout=15)
            with server:
                if self.port != "465":
                    server.starttls(context=secure)
                server.login(self.user, self.password)
                server.send_message(mail)
            self.last_error = ""
            return True
        except smtplib.SMTPAuthenticationError:
            self.last_error = "The mail server refused the login. Gmail and Outlook need an app password, not your normal one."
        except smtplib.SMTPNotSupportedError:
            self.last_error = "The mail server does not offer an encrypted connection, so nothing was sent."
        except (OSError, ValueError) as e:  # SMTP errors are OSErrors too
            self.last_error = f"Email could not be sent: {type(e).__name__}"
        return False
