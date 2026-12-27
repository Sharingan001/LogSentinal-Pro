"""Real-time monitoring: log files, syslog over UDP and the Windows Event Log."""

import os
import queue
import socket
import sqlite3
import threading
import time
from collections import Counter, deque
from contextlib import closing
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple, Union

import windows_events
from detection import MAX_LINE, LogParser, ThreatAnalyzer, risk

BUCKET = 5           # seconds per bar in the activity chart
BUCKETS = 60         # bars kept, so 5 minutes
REPEAT_WINDOW = 60   # the same threat from the same address within this time is one alert
RISK_WINDOW = 900    # alerts older than this no longer affect the risk score
KEEP_DAYS = 365


class LiveMonitor:
    def __init__(self, db_path: Path, watchlist: Optional[Dict] = None,
                 on_alert: Optional[Callable[[Dict], None]] = None, trusted=()):
        self.db_path = str(db_path)
        self.on_alert = on_alert
        self.analyzer = ThreatAnalyzer(live=True, watchlist=watchlist, trusted=trusted)
        self.sources: Dict[str, str] = {}
        self.problem = ""
        self.received = self.dropped = 0
        self.started = time.time()
        self.lines = deque(maxlen=100)
        self._version = 0  # goes up with every line and changed alert, so the page can ask only for what is new
        self.attackers: Counter = Counter()
        self._open: Dict[tuple, Dict] = {}
        self._rate: Dict[int, List[int]] = {}
        self._queue: "queue.Queue[Tuple[str, Union[str, Dict]]]" = queue.Queue(maxsize=10_000)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._threads: List[threading.Thread] = []
        self._udp: Optional[socket.socket] = None
        self.udp_address: Optional[Tuple[str, int]] = None

        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(self.db_path)
        db.row_factory = sqlite3.Row
        db.execute("""CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY, type TEXT, severity TEXT, mitre TEXT, match TEXT, source_ip TEXT,
            hostname TEXT, line TEXT, first_seen REAL, last_seen REAL, count INTEGER, done INTEGER DEFAULT 0)""")
        if "done" not in [column[1] for column in db.execute("PRAGMA table_info(alerts)")]:  # made by an older version
            db.execute("ALTER TABLE alerts ADD COLUMN done INTEGER DEFAULT 0")
        db.execute("DELETE FROM alerts WHERE last_seen < ?", (time.time() - KEEP_DAYS * 86400,))
        db.commit()
        rows = db.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 500").fetchall()
        db.close()
        self.alerts = deque((dict(r) for r in reversed(rows)), maxlen=500)
        self._next_id = self.alerts[-1]["id"] + 1 if self.alerts else 1

    # -- control ---------------------------------------------------------------
    def start(self, files: List[str] = (), udp: Optional[Tuple[str, int]] = None, windows: bool = False) -> None:
        """Start watching. Raises OSError when the UDP port cannot be opened."""
        if udp:
            self._udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                self._udp.bind(udp)
            except OSError:
                self._udp.close()
                raise
            self._udp.settimeout(0.5)
            self.udp_address = self._udp.getsockname()
            self._run(self._listen_udp, "udp:%s:%d" % self.udp_address)
        for path in files:
            self.follow_file(path)
        for channel in windows_events.CHANNELS if windows else ():
            self._run(self._follow_windows, channel)
        self._run(self._work)

    def follow_file(self, path: str) -> None:
        self._run(self._follow_file, str(path))

    def _run(self, target, *args) -> None:
        thread = threading.Thread(target=target, args=args, daemon=True)
        self._threads.append(thread)
        thread.start()

    def stop(self) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=5)

    # -- sources ---------------------------------------------------------------
    def _listen_udp(self, name: str) -> None:
        self.sources[name] = "listening"
        while not self._stop.is_set():
            try:
                data, sender = self._udp.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError as e:
                self.sources[name] = f"error: {e}"
                self._stop.wait(0.5)
                continue
            self.sources[name] = "receiving"
            for line in data.decode("utf-8", "replace").splitlines():
                try:
                    self._queue.put_nowait((sender[0], line[:MAX_LINE]))
                except queue.Full:  # UDP has no way to slow the sender down
                    with self._lock:
                        self.dropped += 1
        self._udp.close()

    def _follow_file(self, path: str) -> None:
        """Read lines added after start. The file is reopened each time so Windows can still rotate it."""
        # shortcut: lines written in the last half second before a rotation are missed,
        # read the renamed file too if that ever matters.
        position, inode, rest = None, None, b""
        while not self._stop.is_set():
            try:
                info = os.stat(path)
                if position is None:
                    position, inode = (info.st_size, info.st_ino) if inode is None else (0, info.st_ino)
                elif info.st_ino != inode or info.st_size < position:
                    position, inode, rest = 0, info.st_ino, b""
                self.sources[path] = "watching"
                while info.st_size > position and not self._stop.is_set():
                    with open(path, "rb") as f:
                        f.seek(position)
                        chunk = f.read(1 << 20)
                    if not chunk:
                        break
                    position += len(chunk)
                    *complete, rest = (rest + chunk).split(b"\n")
                    if len(rest) > MAX_LINE:  # a line that never ends must not fill memory
                        complete.append(rest)
                        rest = b""
                    for line in complete:
                        self._put(Path(path).name, line[:MAX_LINE].decode("utf-8", "replace"))
            except FileNotFoundError:
                self.sources[path] = "waiting for file"
                position, inode, rest = None, inode or -1, b""  # when it appears, read it from the start
            except OSError as e:
                self.sources[path] = f"error: {e.strerror or e}"
            self._stop.wait(0.5)

    def _follow_windows(self, channel: str) -> None:
        name = "Windows " + channel.split("/")[0].replace("Microsoft-Windows-Windows ", "")
        while not self._stop.is_set():
            try:
                for xml in windows_events.follow(channel, self._stop):
                    self.sources[name] = "watching"
                    if xml:
                        try:
                            event = windows_events.parse(xml)
                        except Exception as e:  # one strange event must not end monitoring
                            self.problem = f"Could not read an event from {name}: {e!r}"
                            continue
                        if event:
                            self._put(name, event)
            except windows_events.EventLogError as e:
                self.sources[name] = e.strerror
                if channel == "Security":
                    self.problem = (f"Logins are not being watched: the Windows Security log {e.strerror}. "
                                    "Run LogSentinel as administrator.")
                self._stop.wait(30)

    def _put(self, source: str, line: Union[str, Dict]) -> None:
        while not self._stop.is_set():
            try:
                return self._queue.put((source, line), timeout=0.5)
            except queue.Full:
                continue

    # -- processing ------------------------------------------------------------
    def _work(self) -> None:
        db = sqlite3.connect(self.db_path)
        try:
            while not (self._stop.is_set() and self._queue.empty()):
                try:
                    batch = [self._queue.get(timeout=0.5)]
                except queue.Empty:
                    continue
                while len(batch) < 500 and not self._queue.empty():
                    batch.append(self._queue.get_nowait())
                fresh, changed = [], {}
                for source, line in batch:
                    try:
                        with self._lock:
                            fresh += self._handle(source, line, changed)
                    except Exception as e:  # one strange line must not end monitoring
                        self.problem = f"Could not process a line: {e!r}"
                try:
                    db.executemany("INSERT OR REPLACE INTO alerts VALUES (:id,:type,:severity,:mitre,:match,"
                                   ":source_ip,:hostname,:line,:first_seen,:last_seen,:count,:done)", list(changed.values()))
                    db.commit()
                except sqlite3.Error as e:
                    self.problem = f"Alerts are not being saved: {e}"
                for alert in fresh:
                    if self.on_alert:
                        try:
                            self.on_alert(dict(alert))
                        except Exception as e:
                            self.problem = f"Alert could not be delivered: {e!r}"
        finally:
            db.close()

    def _handle(self, source: str, line: Union[str, Dict], changed: Dict[int, Dict]) -> List[Dict]:
        event = LogParser.parse(line) if isinstance(line, str) else line
        if not event:
            return []
        now = time.time()
        self.received += 1
        self._version += 1
        threats = self.analyzer.process(event)
        bucket = self._rate.setdefault(int(now // BUCKET), [0, 0])
        bucket[0] += 1
        bucket[1] += bool(threats)
        for old in [b for b in self._rate if b < now // BUCKET - BUCKETS]:
            del self._rate[old]
        self.lines.append({"time": now, "source": source, "text": event["raw"][:500], "threat": bool(threats),
                           "version": self._version})

        fresh = []
        for threat in threats:
            if threat["source_ip"] and threat["severity"] != "LOW":
                self.attackers[threat["source_ip"]] += 1
                if len(self.attackers) > 10_000:
                    self.attackers = Counter(dict(self.attackers.most_common(1000)))
            key = (threat["type"], threat["source_ip"] or threat["hostname"],
                   threat["match"] if "finding" in event else "")  # two new accounts are two alerts
            alert = self._open.get(key)
            if alert and not alert["done"] and now - alert["last_seen"] < REPEAT_WINDOW:
                alert["count"] += 1
                alert["last_seen"] = now
            else:
                alert = {**threat, "id": self._next_id, "line": event["raw"][:500],
                         "first_seen": now, "last_seen": now, "count": 1, "done": 0}
                self._next_id += 1
                if len(self._open) >= 10_000:
                    del self._open[next(iter(self._open))]
                self._open[key] = alert
                self.alerts.append(alert)
                fresh.append(alert)
            alert["version"] = self._version
            changed[alert["id"]] = alert
        return fresh

    def set_addresses(self, watchlist: Dict, trusted) -> None:
        with self._lock:
            self.analyzer.watchlist, self.analyzer.trusted = watchlist, set(trusted)

    # -- output ----------------------------------------------------------------
    def has_attacker(self, ip: str) -> bool:
        with self._lock:
            if ip in self.attackers:
                return True
        with closing(sqlite3.connect(self.db_path)) as db:  # also from an old alert on the History screen
            return db.execute("SELECT 1 FROM alerts WHERE source_ip = ? AND severity != 'LOW'", (ip,)).fetchone() is not None

    def set_done(self, ids: List[int], done: bool) -> None:
        """Mark alerts as handled. They no longer count for the risk; the same threat again makes a new alert."""
        wanted = set(ids)
        with self._lock:
            self._version += 1
            for alert in self.alerts:
                if alert["id"] in wanted:
                    alert.update(done=int(done), version=self._version)
        with closing(sqlite3.connect(self.db_path)) as db:
            db.executemany("UPDATE alerts SET done = ? WHERE id = ?", [(int(done), i) for i in wanted])
            db.commit()

    def snapshot(self, since: str = "") -> Dict:
        """What the dashboard shows. With the cursor of an earlier snapshot, only the lines and alerts that changed since then."""
        now = time.time()
        started, _, version = since.rpartition(":")
        try:
            seen = int(version[:20]) if started == str(self.started) else -1  # another start time: LogSentinel was restarted
        except ValueError:
            seen = -1
        with self._lock:
            recent = [a for a in self.alerts if now - a["last_seen"] < RISK_WINDOW and not a["done"]]
            score, level = risk(recent)
            current = int(now // BUCKET)
            return {
                "cursor": f"{self.started}:{self._version}", "partial": seen >= 0,
                "now": now, "started": self.started, "score": score, "level": level,
                "received": self.received, "dropped": self.dropped, "problem": self.problem,
                "unknown_format": self.analyzer.unknown_format,
                "sources": dict(self.sources),
                "severity": dict(Counter(a["severity"] for a in self.alerts if not a["done"])),  # open, however old
                "attackers": self.attackers.most_common(8),
                "attacker_count": len(self.attackers),
                "rate": [[b * BUCKET, *self._rate.get(b, (0, 0))] for b in range(current - BUCKETS + 1, current + 1)],
                "alerts": [dict(a) for a in list(self.alerts)[-200:][::-1] if a.get("version", 0) > seen],
                "lines": [line for line in self.lines if line["version"] > seen],
            }
