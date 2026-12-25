"""Serves the live dashboard to this computer only."""

import hmac
import json
import os
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ip_blocker import BlockError

# _MEIPASS is where the desktop app unpacks its files.
PAGE = Path(getattr(sys, "_MEIPASS", Path(__file__).parent.parent)) / "web" / "dashboard.html"


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows, address reuse would let two dashboards share one port.
    allow_reuse_address = os.name != "nt"


def serve(monitor, port: int = 8765, blocker=None) -> _Server:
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
                return self._reply(PAGE.read_bytes().replace(b"{{TOKEN}}", token.encode()), "text/html; charset=utf-8")
            if self.path == "/api/state":
                state = monitor.snapshot()
                state["blocked"] = sorted(blocker.blocked.items(), key=lambda b: -b[1]) if blocker else []
                state["block_unavailable"] = blocker.unavailable if blocker else "Blocking is not available."
                return self._reply(json.dumps(state).encode(), "application/json")
            self.send_error(404)

        def do_POST(self):
            if not self._local() or not hmac.compare_digest(self.headers.get("X-Token", "").encode(), token.encode()):
                return self.send_error(403)
            action = {"/api/block": "block", "/api/unblock": "unblock"}.get(self.path)
            if not blocker or not action:
                return self.send_error(404)
            try:
                size = int(self.headers.get("Content-Length", ""))
                ip = json.loads(self.rfile.read(size))["ip"] if 0 < size < 1000 else None
            except (ValueError, KeyError, TypeError):
                ip = None
            if not isinstance(ip, str):
                return self.send_error(400)
            try:
                # Only attackers on the dashboard: this page must not become a general firewall control.
                if action == "block" and not monitor.has_attacker(ip):
                    raise BlockError(f"{ip} is not in the current alerts.")
                result = {"ok": True, "message": getattr(blocker, action)(ip)}
            except BlockError as e:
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
