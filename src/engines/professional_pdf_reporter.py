"""Writes the PDF reports: what was found, from which address, and what to do about it."""

from collections import Counter
from datetime import datetime
from io import BytesIO
from typing import Callable, Dict, List, Optional
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from detection import SEVERITIES, THREAT_INFO

MAX_ROWS = 500
COLORS = {"CRITICAL": "#b91c1c", "HIGH": "#b45309", "MEDIUM": "#1d4ed8", "LOW": "#475569"}
STYLES = getSampleStyleSheet()
BODY, HEADING = STYLES["BodyText"], STYLES["Heading2"]
SMALL = BODY.clone("small", fontSize=8, leading=10)


def _text(value, style=SMALL, color=None) -> Paragraph:
    # Log text is written by attackers: never let it act as markup.
    clean = escape("".join(c if c.isprintable() else " " for c in str(value)))
    return Paragraph(f'<font color="{color}"><b>{clean}</b></font>' if color else clean, style)


def _severity(item: Dict) -> Paragraph:
    return _text(item["severity"], color=COLORS[item["severity"]])


def _table(titles, rows: List[List], widths: List[float]) -> Table:
    t = Table([[_text(title) for title in titles], *rows], colWidths=[w * cm for w in widths], repeatRows=1, hAlign="LEFT")
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("LINEBELOW", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1"))]))
    return t


def _counts(severity: Dict) -> str:
    return ", ".join(f"{severity[s]:,} {s.lower()}" for s in reversed(SEVERITIES) if severity.get(s))


def _findings(items: List[Dict], first_title: str, first: Callable[[Dict], object]) -> List:
    """One row for each kind of threat, and what to do about it. The items must be sorted, the most severe first."""
    groups: Dict[str, List[Dict]] = {}
    for item in items:
        groups.setdefault(item["type"], []).append(item)
    rows = []
    for kind, found in groups.items():
        sources = list(dict.fromkeys(t["source_ip"] for t in found if t["source_ip"]))
        more = f" and {len(sources) - 3} more" if len(sources) > 3 else ""
        rows.append([_severity(found[0]), _text(kind.replace("_", " ")), _text(f"{sum(t.get('count', 1) for t in found):,}"),
                     _text(min(first(t) for t in found)), _text(", ".join(sources[:3]) + more or "unknown")])
    advice = [_text(f"{kind.replace('_', ' ')}: {THREAT_INFO[kind][1]}", BODY) for kind in groups if kind in THREAT_INFO]
    return [Paragraph("What was found", HEADING),
            _table(("Severity", "Threat", "Times", first_title, "From"), rows, [2.2, 4.8, 1.6, 2.8, 5.6]),
            *([Paragraph("What to do", HEADING), *advice] if advice else [])]


def _write(target, title: str, story: List) -> None:
    def footer(canvas, doc):
        canvas.setFont("Helvetica", 8)
        canvas.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"Page {doc.page}")

    SimpleDocTemplate(target, pagesize=A4, title=title, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=2 * cm, bottomMargin=2 * cm).build(
        [Paragraph(title, STYLES["Title"]), *story, Spacer(1, 1)], onFirstPage=footer, onLaterPages=footer)


def generate_threat_report(results: Dict, filename: Optional[str] = None) -> str:
    """Write the result of a scan (see `scan --json`) to a PDF and return its name."""
    filename = filename or f"logsentinel_threat_analysis_{datetime.now():%Y%m%d_%H%M%S}.pdf"
    summary, counts = results["basic_summary"], _counts(results["basic_summary"]["severity"])
    story = [_text(f"File: {results['file']}", BODY), _text(f"Report made: {datetime.now():%Y-%m-%d %H:%M}", BODY),
             _text(f"Lines read: {summary['lines']:,}", BODY),
             _text(f"Risk: {summary['score']}/100, {summary['level']}", HEADING, COLORS[summary["level"]]),
             _text(f"Threats found: {summary['threats']:,}" + (f" ({counts})" if counts else ""), BODY)]
    if summary["unknown_format"]:
        story.append(_text(f"{summary['unknown_format']:,} of {summary['events']:,} lines are in an unknown format. Attacks that "
                           "need timestamps, such as password guessing, cannot be found in them.", BODY))
    threats = sorted(results["threats"], key=lambda t: (-SEVERITIES.index(t["severity"]), t["line_number"]))
    if threats:
        rows = [[_text(t["line_number"]), _text(t["timestamp"]), _severity(t), _text(t["type"].replace("_", " ")),
                 _text(t["source_ip"]), _text(t["match"])] for t in threats[:MAX_ROWS]]
        story += [*_findings(threats, "First line", lambda t: t["line_number"]), Paragraph("Every threat", HEADING),
                  _table(("Line", "Time in log", "Severity", "Threat", "From", "Matched text"), rows, [1.3, 2.8, 2, 3.3, 2.6, 5])]
        if len(threats) > MAX_ROWS:
            story.append(_text(f"The {len(threats) - MAX_ROWS:,} least severe are left out. `scan --json` lists all of them."))
    else:
        story.append(_text("No known attack pattern was found. This does not prove that nothing happened.", BODY))
    _write(filename, "LogSentinel scan report", story)
    return filename


def generate_history_report(alerts: List[Dict], period: str, chosen: str = "") -> bytes:
    """The saved alerts of a period as a PDF. `chosen` says which alerts were left out on purpose."""
    def seen(alert: Dict, form: str = "%Y-%m-%d %H:%M") -> str:
        return datetime.fromtimestamp(alert["first_seen"]).strftime(form)

    counts = _counts(Counter(a["severity"] for a in alerts))
    story = [_text(f"Period: {period}", BODY), _text(f"Report made: {datetime.now():%Y-%m-%d %H:%M}", BODY),
             *([_text(f"This report shows a selection. {chosen}", BODY)] if chosen else []),
             _text(f"Alerts: {len(alerts):,}" + (f" ({counts}), {sum(not a['done'] for a in alerts):,} still open" if counts else ""), HEADING),
             _text("LogSentinel only sees attacks while it is running, so a day without alerts is not proof of a quiet day.", BODY)]
    if alerts:
        days: Dict[str, Counter] = {}
        for a in alerts:
            days.setdefault(seen(a, "%Y-%m-%d"), Counter())[a["severity"]] += 1
        order = list(reversed(SEVERITIES))
        ordered = sorted(alerts, key=lambda a: -SEVERITIES.index(a["severity"]))  # stays newest first inside a severity
        rows = [[_text(seen(a)), _severity(a), _text(a["type"].replace("_", " ")), _text(a["source_ip"] or a["hostname"]),
                 _text(f"{a['count']:,}"), _text("done" if a["done"] else "open"), _text(a["match"])] for a in ordered[:MAX_ROWS]]
        story += [*_findings(ordered, "First seen", seen), Paragraph("Alerts per day", HEADING),
                  _table(("Day", *(s.capitalize() for s in order)), [[_text(day), *(_text(f"{n[s]:,}") for s in order)] for day, n in sorted(days.items())],
                         [3, 2.4, 2.4, 2.4, 2.4]),
                  Paragraph("Every alert", HEADING),
                  _table(("First seen", "Severity", "Threat", "From", "Times", "Status", "Matched text"), rows, [2.6, 2, 3.2, 2.8, 1.3, 1.3, 3.8])]
        if len(ordered) > MAX_ROWS:
            story.append(_text(f"The {len(ordered) - MAX_ROWS:,} least severe are left out. Choose a shorter period to see them."))
    target = BytesIO()
    _write(target, "LogSentinel history report", story)
    return target.getvalue()
