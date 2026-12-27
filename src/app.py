"""LogSentinel desktop app: watches this Windows PC, also when its window is closed."""

import ctypes
import os
import subprocess
import sys
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Dict, List

if sys.platform != "win32":
    sys.exit("The desktop app is for Windows. Use: python src/cli/logsentinel_main.py live FILE")
import winreg  # noqa: E402

sys.path.append(str(Path(__file__).parent / "engines"))
from alert_queue import AlertQueue  # noqa: E402
from config_manager import ConfigurationManager  # noqa: E402
from live_session import LiveSession, SessionError  # noqa: E402
from windows_tray import INFO_SOUND, SHIELD, WARNING, Tray, show_running_copy  # noqa: E402

EDGE = Path(os.environ.get("ProgramFiles(x86)", "")) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"  # programs that start when this user logs in


def is_admin() -> bool:
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def open_as_admin(files) -> bool:
    """Let Windows ask the user for administrator rights. True when a new copy was started with them."""
    os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"  # the new copy must unpack its own files
    script = [] if getattr(sys, "frozen", False) else [str(Path(__file__).resolve())]
    arguments = subprocess.list2cmdline([*script, *files])
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, arguments, None, 1) > 32


def starts_with_windows() -> bool:
    # shortcut: does not see that the user turned it off in Task Manager, read StartupApproved when that confuses someone
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            return winreg.QueryValueEx(key, "LogSentinel")[0].startswith(subprocess.list2cmdline([sys.executable]))
    except OSError:
        return False


def set_start_with_windows(on: bool, files) -> None:
    """Uses the normal startup list, not a task with administrator rights: whoever replaced the program file would get those too."""
    command = subprocess.list2cmdline([sys.executable, "--background", *(os.path.abspath(f) for f in files)])
    if on and len(command) > 260:
        raise OSError("Windows allows 260 characters here. Move LogSentinel to a folder with a shorter path, or watch fewer files.")
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
        if on:
            winreg.SetValueEx(key, "LogSentinel", 0, winreg.REG_SZ, command)
        elif starts_with_windows():
            winreg.DeleteValue(key, "LogSentinel")


class Notifier(AlertQueue):
    """Windows notifications. Alerts that arrive close together become one."""
    MIN_GAP = 30
    configured = True

    def __init__(self, tray: Tray):
        self._tray = tray
        super().__init__()

    def _read_settings(self) -> None:
        pass

    def _send(self, message: str) -> bool:
        return self._tray.notify(*message.split("\n", 1))

    @staticmethod
    def format(alerts: List[Dict]) -> str:
        alerts = sorted(alerts, key=lambda a: a["severity"] != "CRITICAL")
        lines = [f"{a['type'].replace('_', ' ')} from {a['source_ip'] or a['hostname'] or 'this computer'}" for a in alerts]
        title = f"{alerts[0]['severity']} alert" if len(alerts) == 1 else f"{len(alerts)} new alerts"
        return "\n".join([title, *lines[:3], *([f"and {len(lines) - 3} more"] if len(lines) > 3 else [])])


class App:
    def __init__(self, root: tk.Tk, files):
        self.root, self.files = root, list(files)
        root.title("LogSentinel")
        root.resizable(False, False)
        root.protocol("WM_DELETE_WINDOW", self.close_window)
        self.told = False
        box = ttk.Frame(root, padding=20)
        box.grid()
        self.risk = ttk.Label(box, font=("Segoe UI", 18, "bold"))
        self.detail = ttk.Label(box, wraplength=420)
        self.problem = ttk.Label(box, wraplength=420, foreground="#b45309")
        buttons = ttk.Frame(box)
        for row, widget in enumerate((self.risk, self.detail, self.problem, buttons)):
            widget.grid(row=row, sticky="w", pady=(0, 12))
        actions = [("Open dashboard", self.open_dashboard), ("Watch a log file...", self.add_file)]
        if not is_admin():
            actions.append(("Restart as administrator", self.restart_as_admin))
        actions.append(("Quit", self.quit))
        for column, (label, action) in enumerate(actions):
            ttk.Button(buttons, text=label, command=action).grid(row=0, column=column, padx=(0, 8))
        self.autostart = tk.BooleanVar(value=starts_with_windows())
        self.autostart_box = ttk.Checkbutton(box, text="Start with Windows", variable=self.autostart, command=self.save_autostart)
        if getattr(sys, "frozen", False):  # from source it would open a console window at every login
            self.autostart_box.grid(row=4, sticky="w", pady=(0, 12))
        self.hint = ttk.Label(box, foreground="#64748b")
        self.hint.grid(row=5, sticky="w")
        self.start()

    def start(self) -> None:
        self.tray = Tray()
        self.notifier = Notifier(self.tray)
        self.session = LiveSession(ConfigurationManager(), self.notifier.notify)
        try:
            self.url = self.session.start(self.files, windows=True)
        except SessionError:
            self.tray.close()
            raise
        self.hint["text"] = ("If you close this window, LogSentinel keeps watching. Its icon is next to the clock."
                             if self.tray.visible else "Closing this window stops the monitoring.")
        self.refresh()
        self.poll()

    def poll(self) -> None:
        """Do what the user chose on the icon. tkinter only allows that from this thread."""
        self.poll_timer = self.root.after(200, self.poll)
        if not self.tray.actions.empty():
            {"dashboard": self.open_dashboard, "show": self.show, "quit": self.quit}[self.tray.actions.get()]()

    def show(self) -> None:
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def close_window(self) -> None:
        if not self.tray.visible:  # nothing would be left to open it again
            return self.quit()
        self.root.withdraw()
        if not self.told:
            self.told = self.tray.notify("LogSentinel keeps watching", "To stop it, right-click its icon next to the clock and choose Quit.",
                                         INFO_SOUND)

    def save_autostart(self) -> None:
        try:
            set_start_with_windows(self.autostart.get(), self.files)
        except OSError as e:
            messagebox.showerror("LogSentinel", f"This could not be changed. {e}")
        self.autostart.set(starts_with_windows())

    def refresh(self) -> None:
        state = self.session.monitor.snapshot()
        self.risk["text"] = f"Risk: {state['level']} ({state['score']}/100)"
        names = ", ".join(Path(s).name for s, status in sorted(state["sources"].items()) if status == "watching")
        alerts = state["severity"].get("HIGH", 0) + state["severity"].get("CRITICAL", 0)
        self.detail["text"] = (f"Watching: {names or 'starting...'}\nEvents read: {state['received']:,}\n"
                               f"Open high and critical alerts: {alerts}")
        self.tray.update(f"LogSentinel\nOpen high and critical alerts: {alerts}", WARNING if alerts else SHIELD)
        self.problem["text"] = self.session.problem
        self.timer = self.root.after(1000, self.refresh)

    def open_dashboard(self) -> None:
        if EDGE.exists():
            subprocess.Popen([str(EDGE), f"--app={self.url}"])  # a window of its own, without browser bars
        else:
            webbrowser.open(self.url)

    def add_file(self) -> None:
        path = filedialog.askopenfilename(title="Choose a log file to watch")
        if path and path not in self.files:
            self.files.append(path)
            self.session.monitor.follow_file(path)
            if self.autostart.get():
                self.save_autostart()  # so this file is watched after the next login too

    def stop(self) -> None:
        self.root.after_cancel(self.timer)
        self.root.after_cancel(self.poll_timer)
        self.detail["text"] = "Stopping..."
        self.root.update()
        self.session.stop()
        self.notifier.close()
        self.tray.close()

    def restart_as_admin(self) -> None:
        self.stop()  # frees the dashboard port and the icon for the new copy
        if open_as_admin(self.files):
            self.root.destroy()
        else:  # the user said no to Windows
            self.start()

    def quit(self) -> None:
        self.stop()
        self.root.destroy()


def main() -> int:
    if show_running_copy():
        return 0
    files = [a for a in sys.argv[1:] if a not in ("--no-admin", "--background")]
    background = [a for a in sys.argv[1:] if a == "--background"]
    if "--no-admin" not in sys.argv and not is_admin() and open_as_admin([*background, *files]):
        return 0  # the copy with administrator rights takes over; after a "No" this one goes on without them
    ctypes.windll.shcore.SetProcessDpiAwareness(1)  # sharp text on high-resolution screens
    root = tk.Tk()
    root.withdraw()
    try:
        app = App(root, files)
    except SessionError as e:
        messagebox.showerror("LogSentinel", str(e))
        return 1
    if not background or not app.tray.visible:
        root.deiconify()
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
