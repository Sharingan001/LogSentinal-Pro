"""Serves the live dashboard to this computer only."""

import hmac
import json
import os
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import history
from detection import THREAT_INFO
from ip_blocker import BlockError
from live_settings import SettingsError

# _MEIPASS is where the desktop app unpacks its files.
PAGE = Path(getattr(sys, "_MEIPASS", Path(__file__).parent.parent)) / "web" / "dashboard.html"


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows, address reuse would let two dashboards share one port.
    allow_reuse_address = os.name != "nt"


def serve(monitor, port: int = 8765, blocker=None, settings=None) -> _Server:
    """Start the dashboard in the background. Raises OSError when the port is taken."""
    # Only our own page knows this, so another website cannot make the browser block an address.
    token = secrets.token_urlsafe(32)

    class Handler(BaseHTTPRequestHandler):
        def _local(self) -> bool:
            # Refuse other host names, so a website cannot read the logs through DNS tricks.
            return self.headers.get("Host", "").rsplit(":", 1)[0] in ("127.0.0.1", "localhost")

        def do_GET(self):
            if not self._local():
                return self.send_error(403)
            if self.path == "/":
                page = PAGE.read_bytes().replace(b"{{TOKEN}}", token.encode()).replace(b"{{INFO}}", json.dumps(THREAT_INFO).encode())
                return self._reply(page, "text/html; charset=utf-8")
            url = urlsplit(self.path)
            if url.path == "/api/state":
                state = monitor.snapshot(parse_qs(url.query).get("since", [""])[0])
                state["blocked"] = sorted(blocker.blocked.items(), key=lambda b: -b[1]) if blocker else []
                state["block_unavailable"] = blocker.unavailable if blocker else "Blocking is not available."
                return self._reply(json.dumps(state).encode(), "application/json")
            if self.path == "/api/settings" and settings:
                return self._reply(json.dumps(settings.read()).encode(), "application/json")
            self.send_error(404)

        def do_POST(self):
            if not self._local() or not hmac.compare_digest(self.headers.get("X-Token", "").encode(), token.encode()):
                return self.send_error(403)
            try:
                size = int(self.headers.get("Content-Length", ""))
                body = json.loads(self.rfile.read(size)) if 0 < size < 10_000 else None
            except ValueError:
                body = None
            if not isinstance(body, dict):
                return self.send_error(400)
            ip, ids = body.get("ip"), body.get("ids")
            try:
                if self.path == "/api/done":
                    if not isinstance(ids, list) or not all(type(i) is int for i in ids) or not isinstance(body.get("done"), bool):
                        return self.send_error(400)
                    monitor.set_done(ids, body["done"])
                    result = {"ok": True}
                elif self.path == "/api/history":
                    result = {"ok": True, "history": history.read(monitor.db_path, body)}
                elif self.path == "/api/report":
                    return self._reply(history.report(monitor.db_path, body), "application/pdf")
                elif settings and self.path == "/api/settings":
                    if body.get("action") == "telegram-chats":
                        result = {"ok": True, "message": "Choose your chat, then press Save.", "chats": settings.chats(body)}
                    else:
                        result = {"ok": True, "message": settings.change(body.get("action"), body), "settings": settings.read()}
                elif blocker and self.path in ("/api/block", "/api/unblock"):
                    if not isinstance(ip, str):
                        return self.send_error(400)
                    block = self.path == "/api/block"
                    # Only attackers on the dashboard: this page must not become a general firewall control.
                    if block and not monitor.has_attacker(ip):
                        raise BlockError(f"{ip} is not in any alert.")
                    result = {"ok": True, "message": blocker.block(ip) if block else blocker.unblock(ip)}
                else:
                    return self.send_error(404)
            except (BlockError, SettingsError, history.HistoryError) as e:
                result = {"ok": False, "message": str(e)}
            except Exception as e:
                result = {"ok": False, "message": f"Something went wrong: {e!r}"}
            self._reply(json.dumps(result).encode(), "application/json")

        def _reply(self, body: bytes, kind: str):
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                             "connect-src 'self'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = _Server(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
