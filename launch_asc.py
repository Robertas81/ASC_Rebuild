"""Desktop launcher for Advanced SystemCare Studio (ASC_Rebuild).

Starts the authenticated localhost backend on an ephemeral port and opens the
hardware-accelerated native desktop window via Microsoft Edge App Mode (--app=)
with an isolated per-instance profile so Edge never hands off and exits early,
and registers the host browser PID so the app's own window is excluded from
user-browser detection.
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

    profile_dir: str | None = None
    proc: subprocess.Popen | None = None

    try:
        if args.headless:
            print(f"URL (with session token): {url}")
            while not backend.shutdown_event.is_set():
                time.sleep(0.3)
            return 0

        edge = find_edge_executable()
        if edge:
            profile_dir = tempfile.mkdtemp(prefix="asc_rebuild_profile_")
            proc = subprocess.Popen([
                edge,
                f"--app={url}",
                "--window-size=1200,780",
                f"--user-data-dir={profile_dir}",
                "--disable-background-mode",
                "--no-first-run",
                "--no-default-browser-check",
            ])
            # Exclude this Edge app host process tree from running-browser warnings/locks
            os.environ["ASC_APP_BROWSER_PID"] = str(proc.pid)
            started_at = time.monotonic()
            while proc.poll() is None and not backend.shutdown_event.is_set():
                time.sleep(0.4)
            # If Edge handed off to an existing process within <2s, stay alive until Ctrl+C or /api/shutdown
            if proc.poll() is not None and (time.monotonic() - started_at) < 2.0 and not backend.shutdown_event.is_set():
                print("Desktop window attached to existing browser host. Press Ctrl+C to stop backend.")
                while not backend.shutdown_event.is_set():
                    time.sleep(0.4)
        else:
            webbrowser.open(url)
            while not backend.shutdown_event.is_set():
                time.sleep(0.4)
    except KeyboardInterrupt:
        pass
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
        os.environ.pop("ASC_APP_BROWSER_PID", None)
        httpd.shutdown()
        httpd.server_close()
        if profile_dir:
            shutil.rmtree(profile_dir, ignore_errors=True)
        backend.store.log("Application closed cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
