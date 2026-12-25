"""Writes the PDF report: what was found, where, from which address, and what to do about it."""

from datetime import datetime
from typing import Dict, List, Optional
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from detection import SEVERITIES

MAX_ROWS = 500
COLORS = {"CRITICAL": "#b91c1c", "HIGH": "#b45309", "MEDIUM": "#1d4ed8", "LOW": "#475569"}
ADVICE = {
    "ACCOUNT_COMPROMISED": "Change the password of this account now, end its sessions, and check what it did after the login.",
    "BRUTE_FORCE": "Block the address and check whether any of its logins succeeded.",
    "REVERSE_SHELL": "Disconnect the server from the network and look for programs that started at this time.",
    "LOG_TAMPERING": "Someone may be hiding their tracks. Compare with a copy of the logs from another machine.",
    "SQL_INJECTION": "Check whether the application answered with data, and fix the page that was attacked.",
    "COMMAND_INJECTION": "Check whether the command ran on the server, and fix the page that was attacked.",
    "LOG4SHELL": "Update Log4j to 2.17.1 or later, and check the server for programs that started at this time.",
    "C2_TRAFFIC": "This server may be controlled by an attacker. Disconnect it from the network and investigate.",
    "DATA_EXFILTRATION": "Check which data was sent, and to whom.",
    "XSS": "Check whether the page shows this text without escaping it.",
    "PATH_TRAVERSAL": "Check whether the server returned the file (status 200), and fix the page that was attacked.",
    "PORT_SCAN": "Close ports that do not need to be reachable.",
    "WATCHLIST_IP": "An address on your own list of bad addresses appears here. Check what it did.",
}


def generate_threat_report(results: Dict, filename: Optional[str] = None) -> str:
    """Write the result of a scan (see `scan --json`) to a PDF and return its name."""
    filename = filename or f"logsentinel_threat_analysis_{datetime.now():%Y%m%d_%H%M%S}.pdf"
    summary, threats = results["basic_summary"], results["threats"]
    styles = getSampleStyleSheet()
    small = styles["BodyText"].clone("small", fontSize=8, leading=10)

    def text(value, style=small, color=None):
        # Log text is written by attackers: never let it act as markup.
        clean = escape("".join(c if c.isprintable() else " " for c in str(value)))
        return Paragraph(f'<font color="{color}"><b>{clean}</b></font>' if color else clean, style)

    def table(rows: List[List], widths: List[float]) -> Table:
        t = Table(rows, colWidths=[w * cm for w in widths], repeatRows=1, hAlign="LEFT")
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("LINEBELOW", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1"))]))
        return t

    counts = ", ".join(f"{summary['severity'][s]} {s.lower()}" for s in reversed(SEVERITIES) if summary["severity"].get(s))
    story = [Paragraph("LogSentinel scan report", styles["Title"]),
             text(f"File: {results['file']}", styles["BodyText"]),
             text(f"Report made: {datetime.now():%Y-%m-%d %H:%M}", styles["BodyText"]),
             text(f"Lines read: {summary['lines']:,}", styles["BodyText"]),
             text(f"Risk: {summary['score']}/100, {summary['level']}", styles["Heading2"], COLORS[summary["level"]]),
             text(f"Threats found: {summary['threats']:,}" + (f" ({counts})" if counts else ""), styles["BodyText"])]
    if summary["unknown_format"]:
        story.append(text(f"{summary['unknown_format']:,} of {summary['events']:,} lines are in an unknown format. Attacks that "
                          "need timestamps, such as password guessing, cannot be found in them.", styles["BodyText"]))
    if not threats:
        story.append(text("No known attack pattern was found. This does not prove that nothing happened.", styles["BodyText"]))

    groups: Dict[str, List[Dict]] = {}
    for threat in sorted(threats, key=lambda t: (-SEVERITIES.index(t["severity"]), t["line_number"])):
        groups.setdefault(threat["type"], []).append(threat)
    if groups:
        rows = [[text(h) for h in ("Severity", "Threat", "Times", "First line", "From")]]
        for kind, found in groups.items():
            sources = list(dict.fromkeys(t["source_ip"] for t in found if t["source_ip"]))
            more = f" and {len(sources) - 3} more" if len(sources) > 3 else ""
            rows.append([text(found[0]["severity"], color=COLORS[found[0]["severity"]]), text(kind.replace("_", " ")), text(len(found)),
                         text(min(t["line_number"] for t in found)), text(", ".join(sources[:3]) + more or "unknown")])
        story += [Paragraph("What was found", styles["Heading2"]), table(rows, [2.2, 5, 1.6, 2, 6.2])]

        advice = [text(f"{kind.replace('_', ' ')}: {ADVICE[kind]}", styles["BodyText"]) for kind in groups if kind in ADVICE]
        if advice:
            story += [Paragraph("What to do", styles["Heading2"]), *advice]

        rows = [[text(h) for h in ("Line", "Time in log", "Severity", "Threat", "From", "Matched text")]]
        ordered = [t for found in groups.values() for t in found]
        for t in ordered[:MAX_ROWS]:
            rows.append([text(t["line_number"]), text(t["timestamp"]), text(t["severity"], color=COLORS[t["severity"]]),
                         text(t["type"].replace("_", " ")), text(t["source_ip"]), text(t["match"])])
        story += [Paragraph("Every threat", styles["Heading2"]), table(rows, [1.3, 2.8, 2, 3.3, 2.6, 5])]
        if len(ordered) > MAX_ROWS:
            story.append(text(f"The {len(ordered) - MAX_ROWS:,} least severe are left out. `scan --json` lists all of them."))

    def footer(canvas, doc):
        canvas.setFont("Helvetica", 8)
        canvas.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"Page {doc.page}")

    SimpleDocTemplate(filename, pagesize=A4, title="LogSentinel scan report", leftMargin=2 * cm, rightMargin=2 * cm,
                      topMargin=2 * cm, bottomMargin=2 * cm).build(story + [Spacer(1, 1)], onFirstPage=footer, onLaterPages=footer)
    return filename
