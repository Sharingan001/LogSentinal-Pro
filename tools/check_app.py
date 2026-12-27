"""Starts the built desktop app with an empty home folder and checks that it works: python tools/check_app.py dist/LogSentinel.exe"""

import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import date

URL = "http://127.0.0.1:8765"


def main() -> int:
    try:
        urllib.request.urlopen(URL, timeout=1)
        print("LogSentinel is already running. Quit it first.")
        return 1
    except OSError:
        pass
    home = tempfile.mkdtemp()
    app = subprocess.Popen([os.path.abspath(sys.argv[1]), "--no-admin", "--background"], env={**os.environ, "USERPROFILE": home, "HOME": home})
    try:
        for _ in range(60):
            try:
                page = urllib.request.urlopen(URL, timeout=1).read().decode()
                break
            except OSError:
                time.sleep(0.5)
        else:
            print("The app did not start within 30 seconds.")
            return 1
        token, today = re.search(r'TOKEN = "([\w-]+)"', page).group(1), str(date.today())
        body = json.dumps({"from": today, "to": today}).encode()
        pdf = urllib.request.urlopen(urllib.request.Request(URL + "/api/report", body, {"X-Token": token})).read()
        if not pdf.startswith(b"%PDF"):
            print(f"The app could not make a PDF: {pdf[:300]!r}")
            return 1
        time.sleep(2)  # the event logs are opened in the background
        sources = json.load(urllib.request.urlopen(URL + "/api/state"))["sources"]
        print(f"The app works. Watching: {sources}")
        return 0 if sources.get("Windows System") == "watching" else 1
    finally:
        subprocess.run(["taskkill", "/PID", str(app.pid), "/T", "/F"], capture_output=True)


if __name__ == "__main__":
    sys.exit(main())
