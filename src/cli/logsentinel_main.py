#!/usr/bin/env python3
"""LogSentinel Pro: log scanning, real-time monitoring, PDF reports and CVE checks."""

import argparse
import json
import re
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, Tuple

sys.path.append(str(Path(__file__).parent.parent / "engines"))
from config_manager import ConfigurationManager
from detection import SEVERITIES, LogParser, ThreatAnalyzer
from professional_pdf_reporter import generate_threat_report

CVE_ANALYZER_AVAILABLE = False
CVE_DB = None
CVE_CORRELATOR = None

try:
    from cve_analyzer import CVEDatabase, LogCVECorrelator
    CVE_ANALYZER_AVAILABLE = True
except ImportError:
    pass

try:
    from rich.console import Console
    from rich.markup import escape
    from rich.table import Table
    from rich.panel import Panel
    from rich.box import DOUBLE, ROUNDED, HEAVY
    from rich.align import Align
    RICH = True
except ImportError:
    RICH = False

# With --json, everything except the JSON goes to stderr, so the output can be piped or saved.
JSON_OUTPUT = any(re.match(r"--j|-[a-z]*j", a) for a in sys.argv[1:])
console = Console(stderr=JSON_OUTPUT) if RICH else None

# ═══════════════════════════════════════════════════════════════════════════════
#  CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════════

class Config:
    VERSION = "4.0.0"
    APP_NAME = "LogSentinel Pro"
    MAX_FILE_SIZE = 100 * 1024 * 1024
    ALLOWED_PATHS = ["/var/log", "/tmp", str(Path.home())]

# ═══════════════════════════════════════════════════════════════════════════════
#  START-UP
# ═══════════════════════════════════════════════════════════════════════════════

CONFIG_MANAGER = ConfigurationManager()

if CVE_ANALYZER_AVAILABLE:
    try:
        CVE_DB = CVEDatabase()
        CVE_CORRELATOR = LogCVECorrelator(CVE_DB)
    except Exception as e:
        if RICH:
            console.print(f"[dim red]⚠ CVE analyzer error: {e}[/dim red]")

# ═══════════════════════════════════════════════════════════════════════════════
#  BANNER
# ═══════════════════════════════════════════════════════════════════════════════

BANNER = """[bold cyan]
██╗      ██████╗  ██████╗ ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗     
██║     ██╔═══██╗██╔════╝ ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║     
██║     ██║   ██║██║  ███╗███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║     
██║     ██║   ██║██║   ██║╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║     
███████╗╚██████╔╝╚██████╔╝███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗
╚══════╝ ╚═════╝  ╚═════╝ ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
[/bold cyan][bold green]
                        ██████╗ ██████╗  ██████╗ 
                        ██╔══██╗██╔══██╗██╔═══██╗
                        ██████╔╝██████╔╝██║   ██║
                        ██╔═══╝ ██╔══██╗██║   ██║
                        ██║     ██║  ██║╚██████╔╝
                        ╚═╝     ╚═╝  ╚═╝ ╚═════╝ [/bold green]"""

MINI_BANNER = """[bold cyan]╔═══════════════════════════════════════════════════════════════════╗
║[/bold cyan] [bold white]🛡️  LOGSENTINEL PRO[/bold white] [dim]v4.0.0[/dim]  [bold green]Log scanner and monitor [/bold green]           [bold cyan]║
╚═══════════════════════════════════════════════════════════════════╝[/bold cyan]"""

# ═══════════════════════════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════════════════════════


def success(msg: str):
    console.print(f"[bold green]✅ {msg}[/bold green]") if RICH else print(f"✅ {msg}")

def error(msg: str):
    console.print(f"[bold red]❌ {msg}[/bold red]") if RICH else print(f"❌ {msg}")

def warning(msg: str):
    console.print(f"[bold yellow]⚠️  {msg}[/bold yellow]") if RICH else print(f"⚠️  {msg}")


# ═══════════════════════════════════════════════════════════════════════════════
#  FILE VALIDATION
# ═══════════════════════════════════════════════════════════════════════════════

def validate_file(filepath: str) -> Tuple[bool, str]:
    path = Path(filepath)
    if not path.exists():
        return False, "File not found"
    try:
        real = path.resolve()
    except:
        return False, "Cannot resolve path"
    
    if not any(str(real).startswith(p) for p in Config.ALLOWED_PATHS):
        return False, "Path not allowed"
    if ".." in str(filepath):
        return False, "Path traversal detected"
    if not real.is_file():
        return False, "Not a file"
    
    size = real.stat().st_size
    if size > Config.MAX_FILE_SIZE:
        return False, f"Too large: {size//1024//1024}MB"
    if size == 0:
        return False, "Empty file"
    return True, "OK"

# ═══════════════════════════════════════════════════════════════════════════════
#  COMMANDS
# ═══════════════════════════════════════════════════════════════════════════════


def scan_file(path: str) -> Dict:
    """The result that the screen, --json and the PDF report all show."""
    analyzer = ThreatAnalyzer(watchlist=CONFIG_MANAGER.ip_watchlist(), trusted=CONFIG_MANAGER.trusted_ips())
    with open(path, encoding="utf-8", errors="replace") as f:
        for number, line in enumerate(f, 1):
            analyzer.lines = number
            event = LogParser.parse(line)
            for threat in analyzer.process(event) if event else ():
                threat["line_number"] = number
    return {"file": path, "basic_summary": analyzer.summary(), "threats": analyzer.threats}


def cmd_scan(args):
    """Scan a log file for threats."""
    if RICH:
        console.print(MINI_BANNER)
    ok, msg = validate_file(args.file)
    if not ok:
        error(msg)
        return 1

    if RICH:
        with console.status("Scanning..."):
            results = scan_file(args.file)
    else:
        results = scan_file(args.file)
    s, threats = results["basic_summary"], results["threats"]

    if RICH:
        colors = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "blue", "LOW": "green"}
        c = colors[s["level"]]
        bar = "█" * (s["score"] // 5) + "░" * (20 - s["score"] // 5)
        console.print(Panel(
            f"[bold {c}]{bar}[/bold {c}]\n\n[bold]Risk:[/bold] [{c}]{s['score']}/100 {s['level']}[/{c}]\n"
            f"[bold]File:[/bold] {escape(args.file)}\n[bold]Lines read:[/bold] {s['lines']:,}\n"
            f"[bold]Threats found:[/bold] {s['threats']:,}\n[bold]Attacking addresses:[/bold] {s['attackers']:,}",
            title="Scan result", border_style=c, box=HEAVY
        ))
        if threats and args.verbose:
            worst = sorted(threats, key=lambda t: -SEVERITIES.index(t["severity"]))[:20]
            table = Table(title=f"The {len(worst)} most severe of {len(threats):,} threats", box=ROUNDED, border_style="red")
            table.add_column("Line", justify="right", style="dim")
            table.add_column("Severity")
            table.add_column("Type", style="bold")
            table.add_column("From")
            table.add_column("MITRE")
            table.add_column("Match", max_width=30)
            for t in worst:
                c = colors[t["severity"]]
                table.add_row(str(t["line_number"]), f"[{c}]{t['severity']}[/{c}]", t["type"], escape(t["source_ip"] or "-"),
                              t["mitre"], escape(t["match"][:30]))
            console.print(table)
    else:
        print(f"\nRisk: {s['score']}/100 ({s['level']}), threats: {s['threats']}")

    if args.report:
        success(f"Report saved: {generate_threat_report(results)}")
    if args.json:
        print(json.dumps(results, indent=2))

    if s["unknown_format"] > s["events"] / 2:
        warning(f"{s['unknown_format']} of {s['events']} lines are in an unknown format. "
                "Attacks that need timestamps (brute force, port scans) cannot be detected in them.")
    return 0 if s["level"] in ("LOW", "MEDIUM") else 1


def add_live_arguments(sub):
    live = sub.add_parser("live", help="Watch logs in real time, with a web dashboard")
    live.add_argument("files", nargs="*", metavar="FILE", help="Log files to follow")
    live.add_argument("--udp", metavar="[HOST:]PORT",
                      help="Receive syslog over UDP. Host defaults to this computer only; use 0.0.0.0:PORT for your network")
    live.add_argument("--windows", action="store_true",
                      help="Watch this PC's Windows Event Logs (logins need a terminal run as administrator)")
    live.add_argument("--port", type=int, default=8765, help="Dashboard port (default: 8765)")
    live.add_argument("--no-browser", action="store_true", help="Do not open the dashboard")
    live.add_argument("--test-telegram", action="store_true", help="Send one test message and exit")
    live.add_argument("--test-email", action="store_true", help="Send one test email and exit")
    live.set_defaults(func=cmd_live)


def cmd_live(args):
    """Monitor files and network logs until Ctrl+C."""
    import webbrowser
    from live_session import LiveSession, SessionError
    from smtp_alerter import SmtpAlerter
    from telegram_alerter import TelegramAlerter

    for wanted, kind, name in ((args.test_telegram, TelegramAlerter, "Telegram message"), (args.test_email, SmtpAlerter, "Email")):
        if wanted:
            channel = kind()
            if channel.send_alert("Test message. Alerts will arrive here."):
                success(f"{name} sent")
                return 0
            error(channel.last_error)
            return 1

    if args.windows and sys.platform != "win32":
        error("--windows only works on Windows")
        return 1
    udp = None
    if args.udp or not (args.files or args.windows):
        host, _, port = (args.udp or "5144").rpartition(":")
        if not port.isdigit() or not 0 < int(port) < 65536:
            error(f"Invalid UDP address: {args.udp}")
            return 1
        udp = (host or "127.0.0.1", int(port))

    def show(alert):
        if alert["severity"] == "LOW":
            return
        text = (f"{datetime.now():%H:%M:%S} {alert['severity']:<8} {alert['type']:<20} "
                f"{alert['source_ip'] or '-':<15} {alert['match']}")
        if RICH:  # markup off: log text may contain [brackets]
            console.print(text, style={"CRITICAL": "bold red", "HIGH": "yellow"}.get(alert["severity"], "blue"),
                          markup=False, highlight=False)
        else:
            print(text)

    session = LiveSession(CONFIG_MANAGER, show)
    try:
        url = session.start(args.files, udp, args.windows, args.port)
    except SessionError as e:
        error(str(e))
        return 1

    success(f"Live dashboard: {url}")
    print("Watching: " + ", ".join([*args.files, *([f"UDP {udp[0]}:{udp[1]}"] if udp else []),
                                   *(["Windows Event Logs"] if args.windows else [])]))
    print("Telegram alerts: " + ("on" if session.telegram.configured else "off (see Settings on the dashboard)"))
    print("Email alerts: " + (f"on, to {session.email.to}" if session.email.configured else "off (see Settings on the dashboard)"))
    print("Press Ctrl+C to stop\n")
    if not args.no_browser:
        webbrowser.open(url)
    reported = ""
    try:
        while True:
            time.sleep(1)
            problem = session.problem
            if problem and problem != reported:
                warning(problem)
            reported = problem
    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        session.stop()
    success(f"Stopped. Read {session.monitor.received:,} lines. Alerts are kept in {session.monitor.db_path}")
    return 0


def cmd_version(args):
    """Show version."""
    if RICH:
        console.print(BANNER)
        console.print(Align.center("[bold]v4.0.0[/bold] • [dim]Log scanner and monitor[/dim]"))
        console.print()
    else:
        print(f"\nLogSentinel Pro v{Config.VERSION}\n")
    return 0


def cmd_generate_report(args):
    """Create a PDF report from a log file or a saved scan."""
    ok, msg = validate_file(args.input_file)
    if not ok:
        error(msg)
        return 1
    if args.input_file.endswith(".json"):
        try:
            # From bytes: PowerShell saves redirected output as UTF-16 or with a byte order mark
            results = json.loads(Path(args.input_file).read_bytes())
            results["basic_summary"], results["threats"]
        except (ValueError, KeyError, TypeError):
            error("This file is not a saved scan. Make one with: scan LOGFILE --json > scan.json")
            return 1
    else:
        results = scan_file(args.input_file)
    success(f"Report saved: {generate_threat_report(results, args.output)}")
    return 0


# ═══════════════════════════════════════════════════════════════════════════════
#  SETTINGS
# ═══════════════════════════════════════════════════════════════════════════════

def cmd_settings(args):
    """Manage configuration settings."""
    if RICH:
        console.print(MINI_BANNER)
    
    if args.show:
        if RICH:
            console.print()
            console.print(Panel("⚙️  Configuration Management", style="cyan", box=DOUBLE))
            
            # Configuration summary
            summary = CONFIG_MANAGER.get_configuration_summary()
            
            config_table = Table(title="📋 Configuration Summary", box=ROUNDED)
            config_table.add_column("Category", style="bold")
            config_table.add_column("Details")
            
            config_table.add_row("Detection Rules", f"{summary['detection_rules']['categories']} categories, {summary['detection_rules']['total_rules']} rules")
            config_table.add_row("Custom IOCs", f"{summary['custom_iocs']['total']} total indicators")
            config_table.add_row("Thresholds", f"{summary['thresholds']['categories']} threshold categories")
            config_table.add_row("Alert Channels", f"{summary['alert_channels']['enabled']}/{summary['alert_channels']['configured']} enabled")
            config_table.add_row("Last Modified", datetime.fromtimestamp(summary['last_modified']).strftime("%Y-%m-%d %H:%M:%S"))
            
            console.print(config_table)
            
            # Show validation status
            issues = CONFIG_MANAGER.validate_configuration()
            if issues:
                console.print()
                console.print(Panel(
                    "\n".join([f"• {issue}" for issue in issues]),
                    title="⚠️  Configuration Issues", border_style="yellow"
                ))
            else:
                console.print()
                console.print(Panel("[green]✓ Configuration is valid[/green]", title="✅ Status", border_style="green"))
        else:
            print("Configuration Summary:")
            summary = CONFIG_MANAGER.get_configuration_summary()
            for key, value in summary.items():
                print(f"  {key}: {value}")
        
        return 0
    
    if args.export:
        try:
            export_path = CONFIG_MANAGER.export_configuration(args.export)
            success(f"Configuration exported to: {export_path}")
        except Exception as e:
            error(f"Export failed: {e}")
            return 1
        
        return 0
    
    if args.import_file:
        try:
            CONFIG_MANAGER.import_configuration(args.import_file)
            success("Configuration imported successfully")
        except Exception as e:
            error(f"Import failed: {e}")
            return 1
        
        return 0
    
    if args.validate:
        issues = CONFIG_MANAGER.validate_configuration()
        if issues:
            warning("Configuration issues found:")
            for issue in issues:
                print(f"  - {issue}")
            return 1
        else:
            success("Configuration is valid")
            return 0
    
    if args.reset:
        if RICH:
            console.print("[yellow]This will reset all configuration to defaults, including custom IOCs. Continue? \\[y/N][/yellow]")
            confirm = console.input().lower()
        else:
            confirm = input("Reset to defaults? [y/N]: ").lower()
        
        if confirm == 'y':
            backup = CONFIG_MANAGER.reset()
            success(f"Configuration reset to defaults. The old settings are in {backup}")
        else:
            warning("Reset cancelled")
        
        return 0
    
    # Show interactive settings menu
    if RICH:
        return interactive_settings_menu()
    else:
        error("Interactive settings requires Rich library")
        return 1


def interactive_settings_menu():
    """Interactive settings configuration menu."""
    while True:
        console.print()
        console.print(Panel(
            "[bold white]SETTINGS & CONFIGURATION[/bold white]\n\n"
            "[bold green]1.[/bold green] [cyan]Custom IOCs[/cyan]        [dim]Your list of known bad addresses[/dim]\n"
            "[bold green]2.[/bold green] [cyan]Import/Export[/cyan]      [dim]Backup and restore config[/dim]\n\n"
            "[bold yellow]0.[/bold yellow] [yellow]Back to Main Menu[/yellow]",
            title="⚙️  Configuration", border_style="cyan"
        ))
        
        choice = console.input("\n[bold cyan]Settings>[/bold cyan] ").strip()
        
        if choice == "0" or choice.lower() in ["exit", "back", "quit"]:
            return 0
        elif choice == "1":
            manage_custom_iocs()
        elif choice == "2":
            manage_import_export()
        else:
            console.print("[red]Invalid choice. Please enter 0-2.[/red]")


def manage_custom_iocs():
    """Manage custom indicators of compromise."""
    while True:
        console.print()
        summary = CONFIG_MANAGER.get_configuration_summary()
        ioc_counts = summary.get('custom_iocs', {}).get('by_type', {})
        
        console.print(Panel(
            f"[bold white]CUSTOM IOC MANAGEMENT[/bold white]\n\n"
            f"[dim]Current IOCs:[/dim]\n"
            f"  • IPs: {ioc_counts.get('ips', 0)} [dim](scans check only these so far)[/dim]\n"
            f"  • Domains: {ioc_counts.get('domains', 0)}\n"  
            f"  • Hashes: {ioc_counts.get('hashes', 0)}\n"
            f"  • URLs: {ioc_counts.get('urls', 0)}\n\n"
            f"[bold green]1.[/bold green] Add IOC    [bold green]2.[/bold green] Remove IOC    [bold green]3.[/bold green] List All    [bold green]0.[/bold green] Back",
            title="🎯 IOC Database", border_style="red"
        ))
        
        choice = console.input("\n[bold red]IOC>[/bold red] ").strip()
        
        if choice == "0":
            return 0
        elif choice == "1":
            add_custom_ioc()
        elif choice == "2":
            remove_custom_ioc()
        elif choice == "3":
            list_custom_iocs()
        else:
            console.print("[red]Invalid choice.[/red]")


def add_custom_ioc():
    """Add a custom IOC."""
    console.print("\n[bold]Add Custom IOC[/bold]")
    
    ioc_type = console.input("IOC Type (ip/domain/hash/url): ").strip().lower()
    if ioc_type not in ["ip", "domain", "hash", "url"]:
        console.print("[red]Invalid IOC type[/red]")
        return
    
    indicator = console.input("Indicator value: ").strip()
    if not indicator:
        console.print("[red]Indicator cannot be empty[/red]")
        return
    
    threat_type = console.input("Threat type (malware/botnet/c2/phishing): ").strip()
    severity = console.input("Severity (low/medium/high/critical): ").strip().lower()
    description = console.input("Description: ").strip()
    
    metadata = {
        "type": threat_type,
        "severity": severity, 
        "description": description,
        "source": "manual_entry"
    }
    
    plural_type = "hashes" if ioc_type == "hash" else ioc_type + "s"
    success = CONFIG_MANAGER.add_custom_ioc(plural_type, indicator, metadata)
    
    if success:
        console.print(f"[green]✓ Added {ioc_type}: {indicator}[/green]")
    else:
        console.print(f"[red]✗ Failed to add IOC[/red]")


def remove_custom_ioc():
    """Remove a custom IOC."""
    console.print("\n[bold]Remove Custom IOC[/bold]")
    
    ioc_type = console.input("IOC Type (ip/domain/hash/url): ").strip().lower()
    if ioc_type not in ["ip", "domain", "hash", "url"]:
        console.print("[red]Invalid IOC type[/red]")
        return
    
    indicator = console.input("Indicator to remove: ").strip()
    
    plural_type = "hashes" if ioc_type == "hash" else ioc_type + "s"
    success = CONFIG_MANAGER.remove_custom_ioc(plural_type, indicator)
    
    if success:
        console.print(f"[green]✓ Removed {ioc_type}: {indicator}[/green]")
    else:
        console.print(f"[red]✗ IOC not found or removal failed[/red]")


def list_custom_iocs():
    """List all custom IOCs."""
    console.print("\n[bold]Custom IOC Database[/bold]")
    
    for ioc_type in ["ips", "domains", "hashes", "urls"]:
        iocs = CONFIG_MANAGER.custom_iocs.get(ioc_type, {})
        if iocs:
            console.print(f"\n[bold cyan]{ioc_type.upper()}:[/bold cyan]")
            for indicator, data in list(iocs.items())[:5]:  # Show first 5
                severity = data.get('metadata', {}).get('severity', 'unknown')
                description = data.get('metadata', {}).get('description', 'No description')[:50]
                console.print(f"  • {indicator} [{severity}] - {description}")
            
            if len(iocs) > 5:
                console.print(f"  [dim]... and {len(iocs) - 5} more[/dim]")
    
    console.input("\nPress Enter to continue...")


def manage_import_export():
    """Manage configuration import/export."""
    console.print("\n[bold]Configuration Backup & Restore[/bold]")
    
    console.print("\n[bold green]1.[/bold green] Export Configuration")
    console.print("[bold green]2.[/bold green] Import Configuration")
    console.print("[bold green]0.[/bold green] Back")
    
    choice = console.input("\nChoice: ").strip()
    
    if choice == "1":
        filename = console.input("Export filename [config_backup.json]: ").strip()
        if not filename:
            filename = "config_backup.json"
        
        try:
            export_path = CONFIG_MANAGER.export_configuration(filename)
            console.print(f"[green]✓ Configuration exported to: {export_path}[/green]")
        except Exception as e:
            console.print(f"[red]✗ Export failed: {e}[/red]")
    
    elif choice == "2":
        filename = console.input("Import filename: ").strip()
        if not filename:
            console.print("[red]Filename required[/red]")
            return
        
        try:
            CONFIG_MANAGER.import_configuration(filename)
            console.print("[green]✓ Configuration imported successfully[/green]")
        except Exception as e:
            console.print(f"[red]✗ Import failed: {e}[/red]")


# ═══════════════════════════════════════════════════════════════════════════════
#  CVE ANALYSIS COMMAND
# ═══════════════════════════════════════════════════════════════════════════════

def cmd_cve(args):
    """CVE vulnerability analysis against log files."""
    if not CVE_ANALYZER_AVAILABLE or not CVE_CORRELATOR:
        error("CVE analyzer not available. Check installation.")
        return 1

    if RICH:
        console.print(MINI_BANNER)

    ok, msg = validate_file(args.file)
    if not ok:
        error(msg)
        return 1

    correlator = LogCVECorrelator(CVE_DB)
    try:
        results = correlator.analyze_log_file(args.file)
    except OSError as e:
        error(f"Cannot read {args.file}: {e.strerror}")
        return 1

    if RICH:
        console.print()
        risk = results.get("risk_summary", {})
        rc = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "blue", "LOW": "green"}.get(
            risk.get("risk_level", "LOW"), "white")

        # Summary panel
        console.print(Panel(
            f"[bold]Lines Analyzed:[/bold] {results.get('lines_analyzed', 0):,}\n"
            f"[bold]Software Detected:[/bold] {risk.get('software_detected', 0)}\n"
            f"[bold]Vulnerable versions:[/bold] [red]{risk.get('total_vulns', 0)}[/red]\n"
            f"[bold]Need a package check:[/bold] [yellow]{risk.get('needs_check', 0)}[/yellow]\n"
            f"[bold]Critical:[/bold] [red]{risk.get('critical', 0)}[/red]  "
            f"[bold]High:[/bold] [yellow]{risk.get('high', 0)}[/yellow]\n"
            f"[bold]Log4Shell attack attempts:[/bold] {'[red]⚠ DETECTED[/red]' if risk.get('log4shell_detected') else '[green]Not Found[/green]'}\n"
            f"[bold]Risk Score:[/bold] [{rc}]{risk.get('risk_score', 0)}/100 {risk.get('risk_level', 'LOW')}[/{rc}]",
            title="🔍 CVE Analysis Summary", border_style=rc, box=HEAVY
        ))

        # Detected software table
        sw_list = results.get("detected_software", [])
        if sw_list:
            sw_table = Table(title="📦 Detected Software", box=ROUNDED)
            sw_table.add_column("Software", style="bold cyan")
            sw_table.add_column("Server")
            sw_table.add_column("Version")
            sw_table.add_column("Occurrences", justify="right")
            sw_table.add_column("First Seen Line", justify="right")
            for sw in sw_list:
                sw_table.add_row(sw["name"], escape(sw["hostname"]) or "-", sw["version"] or "unknown",
                                str(sw["occurrences"]), str(sw["first_seen_line"]))
            console.print(sw_table)

        # Vulnerability table
        vulns = results.get("potential_vulnerabilities", [])
        if vulns:
            vuln_table = Table(title="🚨 Potential Vulnerabilities", box=ROUNDED, border_style="red")
            vuln_table.add_column("CVE ID", style="bold red")
            vuln_table.add_column("Severity")
            vuln_table.add_column("CVSS", justify="right")
            vuln_table.add_column("Software")
            vuln_table.add_column("Description", max_width=35)
            vuln_table.add_column("Affected versions", max_width=30)
            vuln_table.add_column("Status")

            for v in vulns[:20]:
                sc = {"CRITICAL": "red", "HIGH": "yellow"}.get(v["severity"], "white")
                vuln_table.add_row(
                    v["cve_id"], f"[{sc}]{v['severity']}[/{sc}]",
                    str(v["cvss_score"]), f"{v['detected_software']} {v['detected_version']}",
                    v["description"][:35], v["affected_versions"], v["status"]
                )
            console.print(vuln_table)
            if risk.get("needs_check"):
                warning("CHECK: this version number is affected, but Linux distributions often fix holes "
                        "without changing it. Look at your package's security notes.")
        if results["not_checked"]:
            names = sorted({f"{n['software']} ({n['reason']})" for n in results["not_checked"]})
            warning(f"{len(results['not_checked'])} known CVEs could not be checked: {', '.join(names)}")

        # Remediation
        if vulns and args.verbose:
            recs = correlator.generate_remediation(vulns)
            rec_table = Table(title="🔧 Remediation Recommendations", box=ROUNDED, border_style="green")
            rec_table.add_column("CVE", style="bold")
            rec_table.add_column("Priority")
            rec_table.add_column("Action", max_width=50)
            for r in recs[:10]:
                rec_table.add_row(r["cve_id"], f"[red]{r['priority']}[/red]", r["action"])
            console.print(rec_table)

        # Log4Shell indicators
        l4s = results.get("log4shell_indicators", [])
        if l4s:
            console.print(Panel(
                "\n".join([f"[red]Line {i['line']}:[/red] {escape(i['payload'])}" for i in l4s[:5]]),
                title="⚠️  LOG4SHELL ATTACK ATTEMPTS", border_style="red", box=HEAVY
            ))

        console.print()

    if args.json:
        print(json.dumps(results, indent=2, default=str))

    return 0


# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════════════


def build_parser() -> argparse.ArgumentParser:
    """The commands, shared by the command line and the interactive shell."""
    parser = argparse.ArgumentParser(prog="logsentinel", description="LogSentinel Pro - log scanning and real-time monitoring")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Scan a log file for threats")
    scan.add_argument("file", help="Log file path")
    scan.add_argument("-v", "--verbose", action="store_true", help="Show each threat")
    scan.add_argument("-j", "--json", action="store_true", help="JSON output")
    scan.add_argument("-r", "--report", "--pdf", action="store_true", help="Also create a PDF report")
    scan.set_defaults(func=cmd_scan)

    add_live_arguments(sub)

    report = sub.add_parser("report", help="Create a PDF report from a log file or a saved JSON scan")
    report.add_argument("input_file", help="Log file, or the saved output of `scan --json`")
    report.add_argument("--output", metavar="FILE", help="Output filename (auto-generated if not specified)")
    report.set_defaults(func=cmd_generate_report)

    if CVE_ANALYZER_AVAILABLE:
        cve = sub.add_parser("cve", help="Compare software versions in a log with known CVEs")
        cve.add_argument("file", help="Log file path")
        cve.add_argument("-v", "--verbose", action="store_true", help="Show remediation recommendations")
        cve.add_argument("-j", "--json", action="store_true", help="JSON output")
        cve.set_defaults(func=cmd_cve)

    settings = sub.add_parser("settings", help="Manage custom IOCs, backup and restore")
    settings.add_argument("--show", action="store_true", help="Show current configuration")
    settings.add_argument("--export", metavar="FILE", help="Export configuration to file")
    settings.add_argument("--import", metavar="FILE", dest="import_file", help="Import configuration from file")
    settings.add_argument("--reset", action="store_true", help="Reset to default configuration")
    settings.add_argument("--validate", action="store_true", help="Validate current configuration")
    settings.set_defaults(func=cmd_settings)

    version = sub.add_parser("version", help="Show version")
    version.set_defaults(func=cmd_version)
    return parser


def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")  # Windows would otherwise fail on symbols when output is redirected
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args) if args.command else interactive_shell(parser)


def interactive_shell(parser: argparse.ArgumentParser):
    """Interactive command shell."""
    if RICH:
        console.print(MINI_BANNER)
    print("Type a command, for example: scan /var/log/auth.log -v")
    print("Type 'help' for all commands, 'COMMAND --help' for its options, 'exit' to quit.")
    while True:
        try:
            command = (console.input("\n[bold cyan]LogSentinel>[/bold cyan] ") if RICH else input("LogSentinel> ")).strip()
        except (KeyboardInterrupt, EOFError):
            command = "exit"
        if command.lower() in ("exit", "quit"):
            print("Goodbye!")
            return 0
        if command.lower() == "help":
            parser.print_help()
            continue
        try:
            args = parser.parse_args(command.split())
            if args.command:
                args.func(args)
        except (SystemExit, KeyboardInterrupt):
            pass  # argparse has already printed the help or the mistake; Ctrl+C only ends the command
        except Exception as e:
            error(f"{type(e).__name__}: {e}")


if __name__ == "__main__":
    sys.exit(main())
