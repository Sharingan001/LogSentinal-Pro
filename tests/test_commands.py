"""Runs the real program in a separate process with a throwaway home folder."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

CLI = Path(__file__).parent.parent / "src" / "cli"
sys.path.insert(0, str(CLI.parent / "engines"))
from professional_pdf_reporter import generate_threat_report  # noqa: E402

ATTACK = "".join(f"Apr  6 10:00:{i:02d} web1 sshd[9]: Failed password for root from 45.9.148.3 port 4 ssh2\n" for i in range(10))

# Answers prompts from a list, then runs the program as a user would.
RUN = """
import sys
sys.path.insert(0, sys.argv.pop(1))
answers = iter(sys.argv.pop(1).split("|"))
import logsentinel_main as main
main.console.input = lambda *a, **k: next(answers)
sys.exit(main.main())
"""


class CommandTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name).resolve()
        (self.home / "attack.log").write_text(ATTACK)

    def run_cli(self, *args, answers=""):
        env = {**os.environ, "HOME": str(self.home), "USERPROFILE": str(self.home), "PYTHONUTF8": "1"}
        return subprocess.run([sys.executable, "-c", RUN, str(CLI), answers, *args], cwd=self.home, env=env,
                              capture_output=True, encoding="utf-8", timeout=60)

    def test_json_output_is_only_json(self):
        r = self.run_cli("scan", "attack.log" if os.name != "nt" else str(self.home / "attack.log"), "-vj")
        self.assertEqual(json.loads(r.stdout)["basic_summary"]["level"], "CRITICAL", r.stderr)
        self.assertEqual(r.returncode, 1)
        threat = next(t for t in json.loads(r.stdout)["threats"] if t["type"] == "BRUTE_FORCE")
        self.assertEqual((threat["line_number"], threat["source_ip"]), (5, "45.9.148.3"))
        cve = self.run_cli("cve", str(self.home / "attack.log"), "--json")
        self.assertIn("potential_vulnerabilities", json.loads(cve.stdout))

    def test_saved_json_makes_the_same_report(self):
        scan = self.run_cli("scan", str(self.home / "attack.log"), "--json")
        (self.home / "scan.json").write_text(scan.stdout, encoding="utf-8")
        r = self.run_cli("report", str(self.home / "scan.json"), "--output", "mine.pdf")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertTrue((self.home / "mine.pdf").read_bytes().startswith(b"%PDF"))
        self.assertEqual([p.name for p in self.home.glob("*.pdf")], ["mine.pdf"])

    def test_report_lists_the_threats(self):
        import reportlab.rl_config
        with mock.patch.multiple(reportlab.rl_config, pageCompression=0, useA85=0):  # readable text in the file
            name = str(self.home / "r.pdf")
            threat = {"type": "SQL_INJECTION", "severity": "CRITICAL", "mitre": "T1190", "match": "<b>&\x00 UNION" + "x" * 80,
                      "source_ip": "45.9.148.3", "hostname": "", "timestamp": "", "line_number": 7}
            summary = {"lines": 9, "events": 9, "threats": 600, "severity": {"CRITICAL": 600}, "score": 100, "level": "CRITICAL",
                       "unknown_format": 0}
            generate_threat_report({"file": "<i>.log", "basic_summary": summary, "threats": [dict(threat) for _ in range(600)]}, name)
            text = Path(name).read_bytes()
            for expected in (b"SQL INJECTION", b"45.9.148.3", b"(& UNION", b"100 least severe"):
                self.assertIn(expected, text)
            empty = {**summary, "threats": 0, "severity": {}, "score": 0, "level": "LOW"}
            generate_threat_report({"file": "a.log", "basic_summary": empty, "threats": []}, name)

    def test_report_refuses_other_json(self):
        (self.home / "x.json").write_text('{"a": 1}')
        r = self.run_cli("report", str(self.home / "x.json"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("not a saved scan", r.stdout)

    def test_settings_reset(self):
        config = self.home / ".local/share/LogSentinel Pro/config"
        self.run_cli("settings", "--show")
        path = config / "thresholds.json"
        changed = json.loads(path.read_text())
        changed["risk_score"]["critical"] = 5
        path.write_text(json.dumps(changed))
        self.assertIn("cancelled", self.run_cli("settings", "--reset", answers="n").stdout)
        self.assertEqual(json.loads(path.read_text())["risk_score"]["critical"], 5)
        r = self.run_cli("settings", "--reset", answers="y")
        self.assertEqual(json.loads(path.read_text())["risk_score"]["critical"], 80, r.stdout)
        backup, = config.glob("backup_*.json")
        self.assertEqual(json.loads(backup.read_text())["thresholds"]["risk_score"]["critical"], 5)

    def test_shell_works_without_a_license(self):
        r = self.run_cli(answers=f"help|scan {self.home / 'attack.log'} -v|scan --help|nonsense|settings|0|exit")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("BRUTE_FORCE", r.stdout)
        self.assertIn("invalid choice: 'nonsense'", r.stderr)
        self.assertTrue(r.stdout.rstrip().endswith("Goodbye!"))

    def test_help_needs_no_setup(self):
        r = self.run_cli("--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("live", r.stdout)


if __name__ == "__main__":
    unittest.main()
