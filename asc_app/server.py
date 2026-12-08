"""Authenticated localhost HTTP API server for ASC Rebuild."""

from __future__ import annotations

import json
import mimetypes
import secrets
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import __app_name__, __version__
from .config_store import PortableStore
from .engines.care_engine import CARE_MODULES, CareEngine
from .engines.custom_clean import CustomCleanEngine
from .engines.monitor_engine import MonitorEngine
from .engines.protect_engine import ProtectEngine
from .engines.speedup_engine import SpeedUpEngine
from .engines.updater_engine import SoftwareUpdaterEngine
from .win_native import is_admin, open_in_explorer

MAX_BODY_BYTES = 4 * 1024 * 1024


class ASCBackend:
    """Holds all engine instances and shared PortableStore."""

    def __init__(self, data_dir: str | Path | None = None) -> None:
        self.store = PortableStore(data_dir)
        self.care = CareEngine(self.store)
        self.custom_clean = CustomCleanEngine(self.store)
        self.speedup = SpeedUpEngine(self.store)
        self.protect = ProtectEngine(self.store)
        self.updater = SoftwareUpdaterEngine(self.store)
        self.monitor = MonitorEngine(self.store)
        self.token = secrets.token_urlsafe(24)
        self.shutdown_event = threading.Event()
        self.store.log(f"{__app_name__} v{__version__} started (admin={is_admin()})")


def create_server(
    backend: ASCBackend,
    host: str = "127.0.0.1",
    port: int = 0,
) -> ThreadingHTTPServer:
    web_dir = Path(__file__).resolve().parent / "web"

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _add_security_headers(self, is_html: bool = False) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            if is_html:
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; script-src 'self'; connect-src 'self'",
                )

        def _check_host(self) -> bool:
            host_hdr = (self.headers.get("Host") or "").strip().lower()
            actual_port = self.server.server_address[1]
            allowed = {
                f"127.0.0.1:{actual_port}",
                f"localhost:{actual_port}",
                "127.0.0.1",
                "localhost",
            }
            return host_hdr in allowed

        def _send_json(self, payload: Any, status: int = 200, close: bool = False) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            if close:
                self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if close:
                self.send_header("Connection", "close")
            self._add_security_headers(is_html=False)
            self.end_headers()
            self.wfile.write(raw)

        def _send_file(self, file_path: Path) -> None:
            if not file_path.exists() or not file_path.is_file():
                self._send_json({"error": "Not found"}, 404)
                return
            data = file_path.read_bytes()
            ctype, _ = mimetypes.guess_type(str(file_path))
            is_html = False
            if file_path.suffix == ".js":
                ctype = "application/javascript; charset=utf-8"
            elif file_path.suffix == ".css":
                ctype = "text/css; charset=utf-8"
            elif file_path.suffix == ".html":
                ctype = "text/html; charset=utf-8"
                is_html = True
            self.send_response(200)
            self.send_header("Content-Type", ctype or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self._add_security_headers(is_html=is_html)
            self.end_headers()
            self.wfile.write(data)

        def _check_auth(self) -> bool:
            hdr = self.headers.get("X-ASC-Token", "")
            return bool(hdr) and secrets.compare_digest(hdr, backend.token)

        def _read_json_body(self) -> tuple[dict[str, Any] | None, int, str]:
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            try:
                length = int(raw_len)
            except ValueError:
                return None, 400, "Invalid Content-Length header"
            if length < 0:
                return None, 400, "Negative Content-Length"
            if length > MAX_BODY_BYTES:
                return None, 413, "Request body too large"
            if length == 0:
                return {}, 200, ""
            raw = self.rfile.read(length)
            try:
                val = json.loads(raw.decode("utf-8"))
                if not isinstance(val, dict):
                    return None, 400, "JSON body must be an object"
                return val, 200, ""
            except Exception:
                return None, 400, "Malformed JSON body"

        def do_GET(self) -> None:
            if not self._check_host():
                self._send_json({"error": "Forbidden host"}, 403, close=True)
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)

            if path in ("/", "/index.html"):
                self._send_file(web_dir / "index.html")
                return
            if path in ("/styles.css", "/app.js", "/favicon.svg"):
                self._send_file(web_dir / path.lstrip("/"))
                return

            if not path.startswith("/api/"):
                self._send_json({"error": "Not found"}, 404)
                return

            if not self._check_auth():
                self._send_json({"error": "Unauthorized"}, 401)
                return

            try:
                if path == "/api/bootstrap":
                    self._send_json({
                        "app_name": __app_name__,
                        "version": __version__,
                        "is_admin": is_admin(),
                        "config": backend.store.get_config(),
                        "care_modules": CARE_MODULES,
                        "care_state": backend.care.get_state(),
                        "ignores": backend.store.get_ignores(),
                        "rescue_count": len(backend.store.list_rescue_snapshots()),
                    })
                elif path == "/api/care/state":
                    self._send_json(backend.care.get_state())
                elif path == "/api/custom-clean/drives":
                    self._send_json(backend.custom_clean.get_drives())
                elif path == "/api/speedup/overview":
                    self._send_json(backend.speedup.get_overview())
                elif path == "/api/speedup/startup":
                    self._send_json({"items": backend.speedup.list_startup_items()})
                elif path == "/api/speedup/deep":
                    self._send_json({"items": backend.speedup.list_deep_optimizations()})
                elif path == "/api/protect/status":
                    self._send_json(backend.protect.get_status())
                elif path == "/api/updater/check":
                    self._send_json(backend.updater.check_outdated())
                elif path == "/api/updater/installed":
                    apps = backend.updater.list_installed_apps()
                    self._send_json({"count": len(apps), "installed": apps})
                elif path == "/api/monitor/snapshot":
                    inc_t = (query.get("thermals") or ["0"])[0] == "1"
                    self._send_json(backend.monitor.get_snapshot(include_thermals=inc_t))
                elif path == "/api/rescue/list":
                    self._send_json({"snapshots": backend.store.list_rescue_snapshots()})
                elif path == "/api/settings":
                    self._send_json({
                        "config": backend.store.get_config(),
                        "ignores": backend.store.get_ignores(),
                        "history": backend.store.get_history(),
                        "logs": backend.store.get_logs(200),
                    })
                else:
                    self._send_json({"error": f"Unknown endpoint: {path}"}, 404)
            except Exception as exc:
                backend.store.log(f"API GET {path} error: {exc}")
                self._send_json({"error": str(exc)}, 500)

        def do_POST(self) -> None:
            if not self._check_host():
                self._send_json({"error": "Forbidden host"}, 403, close=True)
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if not self._check_auth():
                self._send_json({"error": "Unauthorized"}, 401, close=True)
                return

            body, err_code, err_msg = self._read_json_body()
            if body is None:
                self._send_json({"error": err_msg}, err_code, close=(err_code == 413))
                return

            try:
                if path == "/api/care/scan":
                    res = backend.care.start_scan(
                        mode=str(body.get("mode", "ai")),
                        selected_modules=body.get("selected_modules"),
                    )
                    self._send_json(res)
                elif path == "/api/care/stop":
                    self._send_json({"ok": True, "state": backend.care.stop()})
                elif path == "/api/care/reset":
                    self._send_json({"ok": True, "state": backend.care.reset_to_idle()})
                elif path == "/api/care/fix":
                    res = backend.care.start_fix(selected_item_ids=body.get("item_ids"))
                    self._send_json(res)
                elif path == "/api/custom-clean/large":
                    res = backend.custom_clean.scan_large_files(
                        root_path=str(body.get("root", "")),
                        min_size_mb=float(body.get("min_size_mb", 50)),
                    )
                    self._send_json(res)
                elif path == "/api/custom-clean/duplicates":
                    res = backend.custom_clean.scan_duplicate_files(
                        root_path=str(body.get("root", "")),
                        min_size_kb=int(body.get("min_size_kb", 10)),
                    )
                    self._send_json(res)
                elif path == "/api/custom-clean/delete":
                    paths = body.get("paths") or []
                    if not isinstance(paths, list):
                        self._send_json({"error": "paths must be a list"}, 400)
                        return
                    self._send_json(backend.custom_clean.delete_files_safe(paths))
                elif path == "/api/speedup/turbo":
                    res = backend.speedup.toggle_turbo_boost(
                        enable=bool(body.get("enable", False)),
                        mode=str(body.get("mode", "work")),
                    )
                    self._send_json(res)
                elif path == "/api/speedup/ram-clean":
                    self._send_json(backend.speedup.clean_ram())
                elif path == "/api/speedup/startup/toggle":
                    res = backend.speedup.set_startup_enabled(
                        hive_name=str(body.get("hive", "HKCU")),
                        subkey=str(body.get("subkey", "")),
                        name=str(body.get("name", "")),
                        enabled=bool(body.get("enabled", True)),
                    )
                    self._send_json(res)
                elif path == "/api/speedup/deep/apply":
                    res = backend.speedup.apply_deep_optimizations(body.get("tweak_ids"))
                    self._send_json(res)
                elif path == "/api/protect/reinforce/apply":
                    self._send_json(backend.protect.apply_reinforce(body.get("rule_ids")))
                elif path == "/api/protect/browser/clean":
                    self._send_json(backend.protect.clean_browser_cache(str(body.get("browser", ""))))
                elif path == "/api/protect/shred":
                    self._send_json(backend.protect.shred_file(str(body.get("path", ""))))
                elif path == "/api/updater/upgrade":
                    self._send_json(backend.updater.upgrade_package(str(body.get("package_id", ""))))
                elif path == "/api/monitor/end-task":
                    self._send_json(backend.monitor.end_task(int(body.get("pid", 0))))
                elif path == "/api/rescue/restore":
                    self._send_json(backend.store.restore_rescue_snapshot(str(body.get("id", ""))))
                elif path == "/api/rescue/delete":
                    ok = backend.store.delete_rescue_snapshot(str(body.get("id", "")))
                    self._send_json({"ok": ok})
                elif path == "/api/settings/update":
                    cfg = backend.store.update_config(body)
                    self._send_json({"ok": True, "config": cfg})
                elif path == "/api/settings/reset":
                    cfg = backend.store.reset_config()
                    self._send_json({"ok": True, "config": cfg})
                elif path == "/api/ignore/add":
                    mod = str(body.get("module", ""))
                    tgt = str(body.get("target", ""))
                    lbl = str(body.get("label", ""))
                    entry = backend.store.add_ignore(module=mod, target=tgt, label=lbl)
                    backend.care.remove_ignored_from_state(mod, tgt)
                    self._send_json({"ok": True, "entry": entry})
                elif path == "/api/ignore/remove":
                    ok = backend.store.remove_ignore(str(body.get("id", "")))
                    self._send_json({"ok": ok})
                elif path == "/api/logs/clear":
                    backend.store.clear_logs()
                    self._send_json({"ok": True})
                elif path == "/api/open-location":
                    ok = open_in_explorer(str(body.get("path", "")))
                    self._send_json({"ok": ok})
                elif path == "/api/shutdown":
                    self._send_json({"ok": True})
                    backend.shutdown_event.set()
                else:
                    self._send_json({"error": f"Unknown endpoint: {path}"}, 404)
            except Exception as exc:
                backend.store.log(f"API POST {path} error: {exc}")
                self._send_json({"error": str(exc)}, 500)

    return ThreadingHTTPServer((host, port), Handler)
