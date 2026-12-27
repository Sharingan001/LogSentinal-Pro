"""Old alerts for the History screen: a period of whole days, a search, and the same as a PDF."""

import sqlite3
from contextlib import closing
from datetime import date, datetime, timedelta
from typing import Dict, List, Tuple

from detection import SEVERITIES

MAX_DAYS = 366
SHOWN = 200
_TEXT = ("type || ' ' || replace(type, '_', ' ') || ' ' || severity || ' ' || source_ip || ' ' || hostname || ' ' || mitre "
         "|| ' ' || line")


class HistoryError(Exception):
    """The message is shown to the user."""


def _filter(body: Dict) -> Tuple[date, date, str, List]:
    """Check what the page asks for and turn it into SQL. An alert belongs to the day it was first seen."""
    try:
        first, last = (datetime.strptime(body[name], "%Y-%m-%d") for name in ("from", "to"))
        start, end = first.timestamp(), (last + timedelta(days=1)).timestamp()
    except (KeyError, TypeError, ValueError, OSError, OverflowError):
        raise HistoryError("Choose the first and the last day.")
    if first > last:
        raise HistoryError("The first day must not be after the last day.")
    if (last - first).days >= MAX_DAYS:
        raise HistoryError("Choose at most one year.")
    severity, search = body.get("severity", ""), body.get("search", "")
    if not isinstance(severity, str) or not set(severity.split()) <= set(SEVERITIES):
        raise HistoryError("Choose a severity.")
    if not isinstance(search, str) or len(search) > 300:
        raise HistoryError("The search is too long.")
    where, values = ["first_seen >= ?", "first_seen < ?"], [start, end]
    if severity.split():
        where.append(f"severity IN ({','.join('?' * len(severity.split()))})")
        values += severity.split()
    for word in search.split():
        where.append(f"instr(lower({_TEXT}), lower(?))")
        values.append(word)
    return first.date(), last.date(), " AND ".join(where), values


def _rows(db_path: str, sql: str, values: List) -> List[Dict]:
    with closing(sqlite3.connect(db_path)) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute(sql, values)]


def read(db_path: str, body: Dict) -> Dict:
    """Alerts per day as [day, critical, high, medium, low], and the newest alerts themselves."""
    first, last, where, values = _filter(body)
    days = {str(first + timedelta(days=n)): [0] * len(SEVERITIES) for n in range((last - first).days + 1)}
    order = list(reversed(SEVERITIES))
    for row in _rows(db_path, "SELECT date(first_seen, 'unixepoch', 'localtime') AS day, severity, COUNT(*) AS number "
                              f"FROM alerts WHERE {where} GROUP BY day, severity", values):
        days[row["day"]][order.index(row["severity"])] = row["number"]
    alerts = _rows(db_path, f"SELECT * FROM alerts WHERE {where} ORDER BY first_seen DESC, id DESC LIMIT {SHOWN}", values)
    return {"days": [[day, *counts] for day, counts in days.items()], "alerts": alerts}


def report(db_path: str, body: Dict) -> bytes:
    """The same period and search as a PDF."""
    from professional_pdf_reporter import generate_history_report  # only when needed: it makes the app start slower
    first, last, where, values = _filter(body)
    # shortcut: reads the whole period into memory, let SQL do the grouping when someone has more than 100,000 alerts
    alerts = _rows(db_path, "SELECT type, severity, match, source_ip, hostname, first_seen, count, done FROM alerts "
                            f"WHERE {where} ORDER BY first_seen DESC", values)
    chosen = [f"only {body['severity'].lower().replace(' ', ', ')}" if body.get("severity") else "",
              f"search: {body['search']}" if body.get("search", "").strip() else ""]
    return generate_history_report(alerts, f"{first} to {last}", "; ".join(filter(None, chosen)))
