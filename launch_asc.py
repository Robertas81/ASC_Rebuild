"""Desktop launcher for Advanced SystemCare Studio (ASC_Rebuild).

Starts the authenticated localhost backend on an ephemeral port and opens the
hardware-accelerated native desktop window via Microsoft Edge App Mode (--app=),
falling back to the default system browser if Edge is not installed.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from pathlib import Path

from asc_app import __app_name__, __version__
from asc_app.server import ASCBackend, create_server


def find_edge_executable() -> str | None:
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        shutil.which("msedge"),
        shutil.which("chrome"),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Launch {__app_name__} v{__version__}")
    parser.add_argument("--port", type=int, default=0, help="Localhost port (0 = automatic)")
    parser.add_argument("--headless", action="store_true", help="Start API server only without opening window")
    parser.add_argument("--data-dir", type=str, default=None, help="Override portable data directory")
    args = parser.parse_args()

    backend = ASCBackend(data_dir=args.data_dir)
    httpd = create_server(backend, host="127.0.0.1", port=args.port)
    actual_port = httpd.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/?token={backend.token}"

    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()

    print(f"{__app_name__} v{__version__}")
    print(f"Server running at: http://127.0.0.1:{actual_port}")

    if args.headless:
        print(f"URL (with session token): {url}")
        try:
            while not backend.shutdown_event.is_set():
                time.sleep(0.3)
        except KeyboardInterrupt:
            pass
        httpd.shutdown()
        return 0

    edge = find_edge_executable()
    if edge:
        # Dedicated lightweight app profile keeps window isolated as a true desktop app
        profile_dir = Path(tempfile.gettempdir()) / "asc_rebuild_app_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        proc = subprocess.Popen([
            edge,
            f"--app={url}",
            "--window-size=1200,780",
            f"--user-data-dir={profile_dir}",
            "--no-first-run",
            "--no-default-browser-check",
        ])
        try:
            while proc.poll() is None and not backend.shutdown_event.is_set():
                time.sleep(0.4)
        except KeyboardInterrupt:
            pass
    else:
        webbrowser.open(url)
        try:
            while not backend.shutdown_event.is_set():
                time.sleep(0.4)
        except KeyboardInterrupt:
            pass

    httpd.shutdown()
    backend.store.log("Application closed cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
