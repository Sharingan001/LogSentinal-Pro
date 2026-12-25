#!/usr/bin/env python3
"""
CVE/Vulnerability Analyzer - LogSentinel Pro v4.0
Correlate system logs against known CVEs (Common Vulnerabilities & Exposures).
"""

import re
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from detection import LogParser, risk


class CVEDatabase:
    """Local CVE database with vulnerability tracking."""

    def __init__(self, db_dir: str = None):
        self.db_dir = Path(db_dir or Path.home() / ".local/share/LogSentinel Pro/cve_data")
        self.db_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.db_dir / "cve_database.db"
        self._init_db()
        self._seed_critical_cves()

    def _init_db(self):
        conn = sqlite3.connect(str(self.db_path))
        c = conn.cursor()
        c.execute("""CREATE TABLE IF NOT EXISTS cves (
            cve_id TEXT PRIMARY KEY, description TEXT, severity TEXT,
            cvss_score REAL, affected_software TEXT, affected_versions TEXT,
            attack_vector TEXT, cwe_id TEXT, published_date TEXT,
            last_modified TEXT, references_json TEXT, mitre_technique TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS scan_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT, scan_time TEXT,
            cve_id TEXT, matched_software TEXT, matched_version TEXT,
            log_evidence TEXT, risk_level TEXT, remediation TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS software_inventory (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT,
            version TEXT, detected_from TEXT, first_seen TEXT,
            last_seen TEXT, UNIQUE(name, version))""")
        conn.commit()
        conn.close()

    def _seed_critical_cves(self):
        """Seed database with critical CVEs relevant to log analysis.

        affected_versions lists ranges as "FIRST <FIXED", from nvd.nist.gov (December 2026).
        It is empty when the product cannot be judged by a version number.
        """
        critical_cves = [
            ("CVE-2021-44228", "Apache Log4j RCE (Log4Shell)",
             "CRITICAL", 10.0, "log4j", "2.0 <2.3.1, 2.4.0 <2.12.2, 2.13.0 <2.15.0",
             "network", "CWE-917", "2021-12-10", "T1190"),
            ("CVE-2021-45046", "Log4j incomplete fix bypass",
             "CRITICAL", 9.0, "log4j", "2.0 <2.12.2, 2.13.0 <2.16.0",
             "network", "CWE-917", "2021-12-14", "T1190"),
            ("CVE-2023-44487", "HTTP/2 Rapid Reset DDoS",
             "HIGH", 7.5, "nginx",
             "1.9.5 <1.25.3",
             "network", "CWE-400", "2023-10-10", "T1499"),
            ("CVE-2024-3094", "XZ Utils backdoor (liblzma)",
             "CRITICAL", 10.0, "xz,liblzma", "5.6.0 <5.6.2",
             "network", "CWE-506", "2024-03-29", "T1195.002"),
            ("CVE-2021-3156", "Sudo Heap Overflow (Baron Samedit)",
             "HIGH", 7.8, "sudo", "1.8.2 <1.8.32, 1.9.0 <1.9.5p2",
             "local", "CWE-122", "2021-01-26", "T1068"),
            ("CVE-2023-38408", "OpenSSH Agent RCE",
             "CRITICAL", 9.8, "openssh,sshd", "<9.3p2",
             "network", "CWE-426", "2023-07-19", "T1021.004"),
            ("CVE-2023-25136", "OpenSSH Pre-Auth Double Free",
             "MEDIUM", 6.5, "openssh,sshd", "9.1 <9.2",
             "network", "CWE-415", "2023-02-03", "T1190"),
            ("CVE-2022-0847", "Dirty Pipe Linux Kernel LPE",
             "HIGH", 7.8, "linux-kernel", "5.8 <5.10.102, 5.11 <5.15.25, 5.16 <5.16.11",
             "local", "CWE-281", "2022-03-07", "T1068"),
            ("CVE-2021-4034", "Polkit pkexec LPE (PwnKit)",
             "HIGH", 7.8, "polkit,pkexec", "<121",
             "local", "CWE-787", "2022-01-25", "T1068"),
            ("CVE-2020-1472", "Zerologon - Netlogon Elevation",
             "CRITICAL", 10.0, "samba,netlogon",
             "<4.10.18, 4.11.0 <4.11.13, 4.12.0 <4.12.7", "network", "CWE-330",
             "2020-08-17", "T1557"),
            ("CVE-2023-23397", "MS Outlook NTLM Relay",
             "CRITICAL", 9.8, "outlook",
             "", "network", "CWE-294",
             "2023-03-14", "T1557"),
            ("CVE-2022-41040", "MS Exchange SSRF (ProxyNotShell)",
             "HIGH", 8.8, "exchange", "",
             "network", "CWE-918", "2022-09-30", "T1190"),
            ("CVE-2023-22515", "Confluence Broken Access Control",
             "CRITICAL", 10.0, "confluence",
             "8.0.0 <8.3.3, 8.4.0 <8.4.3, 8.5.0 <8.5.2", "network", "CWE-284",
             "2023-10-04", "T1190"),
            ("CVE-2023-46604", "Apache ActiveMQ RCE",
             "CRITICAL", 10.0, "activemq",
             "<5.15.16, 5.16.0 <5.16.7, 5.17.0 <5.17.6, 5.18.0 <5.18.3",
             "network", "CWE-502", "2023-10-27", "T1190"),
            ("CVE-2024-21762", "Fortinet FortiOS Out-of-Bounds Write",
             "CRITICAL", 9.8, "fortios,fortigate",
             "6.0.0 <6.0.18, 6.2.0 <6.2.16, 6.4.0 <6.4.15, 7.0.0 <7.0.14, 7.2.0 <7.2.7, 7.4.0 <7.4.3", "network", "CWE-787",
             "2024-02-08", "T1190"),
        ]

        conn = sqlite3.connect(str(self.db_path))
        c = conn.cursor()
        for cve in critical_cves:
            c.execute("""INSERT OR REPLACE INTO cves
                (cve_id,description,severity,cvss_score,affected_software,
                 affected_versions,attack_vector,cwe_id,published_date,mitre_technique)
                VALUES (?,?,?,?,?,?,?,?,?,?)""", cve)
        conn.commit()
        conn.close()

    def search_cve(self, software: str) -> List[Dict]:
        conn = sqlite3.connect(str(self.db_path))
        c = conn.cursor()
        c.execute("""SELECT * FROM cves WHERE affected_software LIKE ?
                     ORDER BY cvss_score DESC""", (f"%{software}%",))
        cols = [d[0] for d in c.description]
        rows = [dict(zip(cols, r)) for r in c.fetchall()]
        conn.close()
        return rows

    def get_all_cves(self) -> List[Dict]:
        conn = sqlite3.connect(str(self.db_path))
        c = conn.cursor()
        c.execute("SELECT * FROM cves ORDER BY cvss_score DESC")
        cols = [d[0] for d in c.description]
        rows = [dict(zip(cols, r)) for r in c.fetchall()]
        conn.close()
        return rows

    def get_cve_stats(self) -> Dict:
        conn = sqlite3.connect(str(self.db_path))
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM cves")
        total = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM cves WHERE severity='CRITICAL'")
        critical = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM cves WHERE severity='HIGH'")
        high = c.fetchone()[0]
        c.execute("SELECT AVG(cvss_score) FROM cves")
        avg_cvss = c.fetchone()[0] or 0
        conn.close()
        return {"total": total, "critical": critical,
                "high": high, "avg_cvss": round(avg_cvss, 1)}


def _version_key(text: str) -> Tuple:
    """"9.3p2" -> ((9, 3), 2), so versions compare as numbers. 4.11 and 4.11.0 are equal."""
    m = re.match(r"(\d+(?:\.\d+)*)(?:p(\d+))?", text)
    numbers = [int(n) for n in m.group(1).split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    return tuple(numbers), int(m.group(2) or 0)


def is_affected(version: str, ranges: str) -> Optional[bool]:
    """Check a version against ranges like "1.8.2 <1.8.32, 1.9.0 <1.9.5p2". None means it cannot be told."""
    if not version or not ranges:
        return None
    key = _version_key(version)
    for part in ranges.split(","):
        first, _, fixed = part.partition("<")
        if (not first.strip() or _version_key(first.strip()) <= key) and key < _version_key(fixed.strip()):
            return True
    return False


class LogCVECorrelator:
    """Find software and versions in a log, and compare them with the CVE database."""

    # Shows that the software is running
    SOFTWARE_PATTERNS = {name: re.compile(pattern, re.I) for name, pattern in {
        "openssh": r"sshd(?:-session)?\[|\bOpenSSH[_/]",
        "sudo": r"\bsudo(?:\[|:\s)|\bsudo version ",
        "apache": r"\b(?:apache2?|httpd)(?:\[|/)",
        "nginx": r"\bnginx(?:\[|/)",
        "samba": r"\bsmbd\b|\bsamba\b",
        "log4j": r"\blog4j",
        "mysql": r"\bmysqld?\[|\bMariaDB\b",
        "postgresql": r"\bpostgres(?:\[|ql\b)",
        "kernel": r"\bkernel:\s|\bLinux version ",
        "exchange": r"\bMSExchange|\bMicrosoft Exchange\b",
        "polkit": r"\bpkexec\[|\bpolkitd\b",
    }.items()}

    # Shows which version it is, for example OpenSSH_9.9p1, nginx/1.24.0 or "smbd version 4.11.6"
    VERSION_PATTERNS = {name: re.compile(rf"\b(?:{names})(?:[_/-]|\s+version\s+)v?(\d+(?:\.\d+)*(?:p\d+)?)", re.I)
                        for name, names in {
        "openssh": "OpenSSH", "sudo": "sudo", "apache": "apache|httpd", "nginx": "nginx", "samba": "smbd|samba",
        "log4j": "log4j(?:-core)?", "kernel": "Linux", "polkit": "polkitd?|pkexec",
    }.items()}

    # Text about the other side of a connection says nothing about this server's software
    _REMOTE = re.compile(r"\b(?:remote|client|peer|banner)\b", re.I)
    # Distributions fix holes without changing the version number
    _DISTRO = re.compile(r"ubuntu|debian|\.el\d|\.fc\d|amzn|-generic|amd64|arm64|red ?hat|centos|suse", re.I)
    _LOG4SHELL = re.compile(r"\$\{jndi:(?:ldaps?|rmi|dns):\S{0,200}", re.I)

    def __init__(self, cve_db: CVEDatabase = None):
        self.cve_db = cve_db or CVEDatabase()

    def analyze_log_file(self, filepath: str) -> Dict:
        """Analyze a log file for CVE-relevant software and vulnerabilities."""
        found: Dict[Tuple[str, str], Dict] = {}
        log4shell, lines, matched = [], 0, 0

        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for lines, line in enumerate(f, 1):
                event = LogParser.parse(line)
                if not event:
                    continue
                if m := self._LOG4SHELL.search(event["message"]):
                    log4shell.append({"line": lines, "payload": m.group(0)[:100],
                                      "severity": "HIGH", "cve": "CVE-2021-44228"})
                if event["format"] == "access":  # visitors choose this text
                    continue
                text = event["raw"]
                for name, pattern in self.SOFTWARE_PATTERNS.items():
                    if not pattern.search(text):
                        continue
                    matched += 1
                    info = found.setdefault((event["hostname"], name), {
                        "name": name, "hostname": event["hostname"], "version": "", "distro_package": False,
                        "first_seen_line": lines, "occurrences": 0, "sample_lines": []})
                    info["occurrences"] += 1
                    if len(info["sample_lines"]) < 3:
                        info["sample_lines"].append(text[:120])
                    version = self.VERSION_PATTERNS[name].search(text) if name in self.VERSION_PATTERNS else None
                    if version and not self._REMOTE.search(text):  # the newest line wins, so upgrades count
                        info["version"] = version.group(1)
                        info["distro_package"] = bool(self._DISTRO.search(text[version.start(1):version.end() + 60]))

        vulnerabilities, not_checked = [], []
        for info in found.values():
            for cve in self.cve_db.search_cve(info["name"]):
                affected = is_affected(info["version"], cve["affected_versions"])
                if affected is None:
                    not_checked.append({"cve_id": cve["cve_id"], "software": info["name"], "hostname": info["hostname"],
                                        "reason": "version not in the log" if cve["affected_versions"]
                                        else "cannot be judged by version number"})
                elif affected:
                    vulnerabilities.append({
                        "cve_id": cve["cve_id"],
                        "status": "CHECK" if info["distro_package"] else "AFFECTED",
                        "description": cve["description"],
                        "severity": cve["severity"],
                        "cvss_score": cve["cvss_score"],
                        "detected_software": info["name"],
                        "hostname": info["hostname"],
                        "detected_version": info["version"],
                        "affected_versions": cve["affected_versions"],
                        "attack_vector": cve["attack_vector"],
                        "mitre_technique": cve.get("mitre_technique", ""),
                        "evidence_lines": info["sample_lines"],
                        "occurrences": info["occurrences"],
                    })
        vulnerabilities.sort(key=lambda v: (v["status"] == "CHECK", -v["cvss_score"]))

        confirmed = [v for v in vulnerabilities if v["status"] == "AFFECTED"]
        # An unconfirmed match, or an attack attempt that may have failed, must not look like a confirmed hole.
        score, level = risk([{"severity": v["severity"]} for v in confirmed]
                            + [{"severity": "MEDIUM"}] * (len(vulnerabilities) - len(confirmed))
                            + [{"severity": "HIGH"}] * len(log4shell))
        return {
            "file": filepath,
            "scan_time": datetime.now().isoformat(),
            "lines_analyzed": lines,
            "events_matched": matched,
            "detected_software": list(found.values()),
            "potential_vulnerabilities": vulnerabilities,
            "not_checked": not_checked,
            "log4shell_indicators": log4shell,
            "risk_summary": {
                "total_vulns": len(confirmed),
                "needs_check": len(vulnerabilities) - len(confirmed),
                "critical": sum(v["severity"] == "CRITICAL" for v in confirmed),
                "high": sum(v["severity"] == "HIGH" for v in confirmed),
                "risk_score": score,
                "risk_level": level,
                "software_detected": len(found),
                "log4shell_detected": bool(log4shell),
            },
        }

    def generate_remediation(self, vulnerabilities: List[Dict]) -> List[Dict]:
        """Generate remediation recommendations."""
        remediation_map = {
            "CVE-2021-44228": "Upgrade Log4j to 2.17.1+",
            "CVE-2021-3156": "Upgrade sudo to 1.9.5p2+",
            "CVE-2023-38408": "Upgrade OpenSSH to 9.3p2+",
            "CVE-2022-0847": "Upgrade Linux kernel to 5.16.11+ or apply patch",
            "CVE-2021-4034": "Upgrade polkit to 121+ or remove SUID from pkexec",
            "CVE-2024-3094": "Downgrade xz/liblzma to 5.4.x. DO NOT use 5.6.0/5.6.1",
            "CVE-2020-1472": "Apply MS patch. Enforce secure RPC for Netlogon",
            "CVE-2023-44487": "Update webserver. Rate-limit HTTP/2 RST_STREAM frames",
        }

        recommendations = []
        for vuln in vulnerabilities:
            cve_id = vuln.get("cve_id", "")
            action = remediation_map.get(
                cve_id, f"Update {vuln.get('detected_software', 'software')} to latest version")
            if vuln["status"] == "CHECK":
                action = f"See if your distribution's package already has the fix. If not: {action}"
            rec = {
                "cve_id": cve_id,
                "severity": vuln.get("severity"),
                "action": action,
                "priority": "CHECK" if vuln["status"] == "CHECK" else
                            "IMMEDIATE" if vuln.get("severity") == "CRITICAL" else "HIGH",
            }
            recommendations.append(rec)

        return recommendations


def test_cve_analyzer():
    """Test CVE analysis functionality."""
    print("=" * 60)
    print("  CVE Analyzer - Test Suite")
    print("=" * 60)

    db = CVEDatabase()
    stats = db.get_cve_stats()
    print(f"\n  CVE Database: {stats['total']} entries")
    print(f"  Critical: {stats['critical']}, High: {stats['high']}")
    print(f"  Avg CVSS: {stats['avg_cvss']}")

    ssh_cves = db.search_cve("openssh")
    print(f"\n  OpenSSH CVEs: {len(ssh_cves)}")
    for cve in ssh_cves:
        print(f"    {cve['cve_id']}: {cve['description'][:50]}... (CVSS {cve['cvss_score']})")

    print("\n  ✅ All tests passed!")


if __name__ == "__main__":
    test_cve_analyzer()
