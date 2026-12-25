"""LogSentinel desktop app: watches this Windows PC for as long as its window is open."""

import ctypes
import os
import subprocess
import sys
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

sys.path.append(str(Path(__file__).parent / "engines"))
from config_manager import ConfigurationManager  # noqa: E402
from live_session import LiveSession, SessionError  # noqa: E402

EDGE = Path(os.environ.get("ProgramFiles(x86)", "")) / "Microsoft" / "Edge" / "Application" / "msedge.exe"


def is_admin() -> bool:
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def open_as_admin(files) -> bool:
    """Let Windows ask the user for administrator rights. True when a new copy was started with them."""
    os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"  # the new copy must unpack its own files
    script = [] if getattr(sys, "frozen", False) else [str(Path(__file__).resolve())]
    arguments = subprocess.list2cmdline([*script, *files])
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, arguments, None, 1) > 32


class App:
    def __init__(self, root: tk.Tk, files):
        self.root, self.files = root, list(files)
        root.title("LogSentinel")
        root.resizable(False, False)
        root.protocol("WM_DELETE_WINDOW", self.quit)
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
        for column, (label, action) in enumerate(actions):
            ttk.Button(buttons, text=label, command=action).grid(row=0, column=column, padx=(0, 8))
        ttk.Label(box, text="Closing this window stops the monitoring.", foreground="#64748b").grid(row=4, sticky="w")
        self.start()

    def start(self) -> None:
        self.session = LiveSession(ConfigurationManager().ip_watchlist())
        self.url = self.session.start(self.files, windows=True)
        self.refresh()

    def refresh(self) -> None:
        state = self.session.monitor.snapshot()
        self.risk["text"] = f"Risk: {state['level']} ({state['score']}/100)"
        names = ", ".join(Path(s).name for s, status in sorted(state["sources"].items()) if status == "watching")
        self.detail["text"] = (f"Watching: {names or 'starting...'}\nEvents read: {state['received']:,}\n"
                               f"High and critical alerts in the last 15 minutes: "
                               f"{state['severity'].get('HIGH', 0) + state['severity'].get('CRITICAL', 0)}")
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

    def stop(self) -> None:
        self.root.after_cancel(self.timer)
        self.detail["text"] = "Stopping..."
        self.root.update()
        self.session.stop()

    def restart_as_admin(self) -> None:
        self.stop()  # frees the dashboard port for the new copy
        if open_as_admin(self.files):
            self.root.destroy()
        else:  # the user said no to Windows
            self.start()

    def quit(self) -> None:
        self.stop()
        self.root.destroy()


def main() -> int:
    if sys.platform != "win32":
        print("The desktop app is for Windows. Use: python src/cli/logsentinel_main.py live FILE")
        return 1
    files = [a for a in sys.argv[1:] if a != "--no-admin"]
    if "--no-admin" not in sys.argv and not is_admin() and open_as_admin(files):
        return 0  # the copy with administrator rights takes over; after a "No" this one goes on without them
    ctypes.windll.shcore.SetProcessDpiAwareness(1)  # sharp text on high-resolution screens
    root = tk.Tk()
    try:
        App(root, files)
    except SessionError as e:
        root.withdraw()
        messagebox.showerror("LogSentinel", str(e))
        return 1
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
