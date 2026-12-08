"""Care Tab — 12-module weighted multi-module scan & safe fix engine.

Mirrors ASC.exe's FUN_008028b0 weighted scan orchestrator and TForm_ASC state machine:
  wsIdle -> wsScanning -> wsScanFinished -> wsFixing -> wsFixed
"""

from __future__ import annotations

import copy
import os
import threading
import time
import uuid
import winreg
from pathlib import Path
from typing import Any

from ..config_store import PortableStore, local_now_str
from ..win_native import (
    clean_ram_working_sets,
    format_bytes,
    get_logical_drives,
    get_memory_status,
    get_running_browsers,
    run_powershell_json,
    secure_shred_dod,
    send_to_recycle_bin,
)

# Module metadata matching ASC.exe Care checklist & weighted progress model
CARE_MODULES: list[dict[str, Any]] = [
    {"id": "privacy", "name": "Privacy Sweep", "group": "clean", "weight": 10, "hint": "Erase browser cache, history, and activity traces"},
    {"id": "junk", "name": "Junk File Clean", "group": "clean", "weight": 20, "hint": "Clean Windows & user temp files, crash dumps, and logs"},
    {"id": "shortcuts", "name": "Shortcut Fix", "group": "clean", "weight": 7, "hint": "Scan and fix broken .lnk shortcuts"},
    {"id": "registry", "name": "Registry Clean", "group": "clean", "weight": 15, "hint": "Identify orphaned HKCU application paths and stale entries"},
    {"id": "sys_opt", "name": "System Optimization", "group": "optimize", "weight": 8, "hint": "Optimize Windows UI responsiveness and shutdown speed"},
    {"id": "internet", "name": "Internet Boost", "group": "optimize", "weight": 7, "hint": "Optimize TCP/IP parameters for faster throughput"},
    {"id": "startup", "name": "Startup Optimization", "group": "optimize", "weight": 7, "hint": "Detect high-impact startup entries slowing boot"},
    {"id": "disk_health", "name": "Disk Optimization", "group": "optimize", "weight": 6, "hint": "Check drive free space and SSD/HDD optimization status"},
    {"id": "antivirus", "name": "Antivirus Protection", "group": "security", "weight": 5, "hint": "Verify active antivirus protection via SecurityCenter2"},
    {"id": "firewall", "name": "Firewall Protection", "group": "security", "weight": 5, "hint": "Verify Windows Defender Firewall profiles"},
    {"id": "reinforce", "name": "Security Reinforce", "group": "security", "weight": 5, "hint": "Audit RemoteRegistry, Admin Shares, UAC, and password policies"},
    {"id": "memory_check", "name": "Memory & Spyware Check", "group": "security", "weight": 5, "hint": "Inspect active memory load and suspicious unsigned startup/temp executables"},
]

MODULE_MAP = {m["id"]: m for m in CARE_MODULES}


def _env_path(var_name: str, default: str = "") -> Path | None:
    """Return a Path only if the environment variable is non-empty (prevents Path('') -> CWD)."""
    raw = (os.environ.get(var_name) or default).strip()
    if not raw:
        return None
    p = Path(raw)
    return p if p.exists() and p.is_dir() else None


def _read_reg(hive: int, subkey: str, name: str) -> tuple[bool, Any, int | None]:
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as k:
            val, rtype = winreg.QueryValueEx(k, name)
            return True, val, rtype
    except Exception:
        return False, None, None


def _scan_dir_files(
    directory: Path,
    min_age_days: int = 0,
    max_files: int = 400,
    skip_exts: tuple[str, ...] = (),
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    if not directory.exists() or not directory.is_dir():
        return items
    cutoff = time.time() - (min_age_days * 86400) if min_age_days > 0 else None
    try:
        for root, _, files in os.walk(directory):
            for fn in files:
                if len(items) >= max_files:
                    return items
                if skip_exts and fn.lower().endswith(skip_exts):
                    continue
                fp = os.path.join(root, fn)
                try:
                    if os.path.islink(fp):
                        continue
                    st = os.stat(fp)
                    if cutoff is not None and st.st_mtime > cutoff:
                        continue
                    items.append({"path": fp, "size": int(st.st_size), "name": fn})
                except OSError:
                    continue
    except OSError:
        pass
    return items


class CareEngine:
    """Thread-safe Care scan & fix orchestrator with per-run isolation and cancellation."""

    def __init__(self, store: PortableStore) -> None:
        self.store = store
        self._lock = threading.RLock()
        self._run_id: int = 0
        self._cancel_event = threading.Event()
        self._worker: threading.Thread | None = None
        self._state: dict[str, Any] = self._idle_state()

    def _idle_state(self) -> dict[str, Any]:
        return {
            "status": "wsIdle",  # wsIdle | wsScanning | wsScanFinished | wsFixing | wsFixed
            "mode": self.store.get_config().get("care_mode", "ai"),
            "progress": 0,
            "current_module": None,
            "current_module_name": "",
            "current_detail": "",
            "running_browsers": [],
            "started_at": None,
            "finished_at": None,
            "duration_sec": 0.0,
            "modules": {},
            "summary": {
                "total_issues": 0,
                "clean_issues": 0,
                "clean_bytes": 0,
                "clean_bytes_fmt": "0 B",
                "optimize_issues": 0,
                "security_issues": 0,
                "health_score": 100,
                "health_label": "GOOD",
            },
            "fix_result": None,
        }

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._state)

    def reset_to_idle(self) -> dict[str, Any]:
        with self._lock:
            self._cancel_event.set()
            self._run_id += 1
            self._state = self._idle_state()
            return copy.deepcopy(self._state)

    def stop(self) -> dict[str, Any]:
        """Request cooperative cancellation; worker writes the final consistent state."""
        with self._lock:
            self._cancel_event.set()
            if self._state["status"] == "wsScanning":
                self._state["current_detail"] = "Stopping scan..."
            elif self._state["status"] == "wsFixing":
                self._state["current_detail"] = "Stopping fix..."
            return copy.deepcopy(self._state)

    def remove_ignored_from_state(self, module: str, target: str) -> None:
        """Keep active scan results in sync when a user ignores an item."""
        norm = target.strip().lower()
        with self._lock:
            mod = self._state["modules"].get(module)
            if not mod:
                return
            mod["items"] = [
                it for it in mod["items"]
                if it.get("target", "").strip().lower() != norm
            ]
            mod["count"] = len(mod["items"])
            total_b = sum(int(it.get("bytes", 0)) for it in mod["items"])
            mod["bytes"] = total_b
            mod["bytes_fmt"] = format_bytes(total_b)
            self._recompute_summary_locked()

    def start_scan(self, mode: str = "ai", selected_modules: list[str] | None = None) -> dict[str, Any]:
        with self._lock:
            if self._state["status"] in ("wsScanning", "wsFixing"):
                return {"ok": False, "error": "An operation is already in progress", "state": self.get_state()}

            cfg = self.store.get_config()
            if mode == "ai":
                mod_ids = [m["id"] for m in CARE_MODULES]
            else:
                raw_selected = cfg["selected_modules"] if selected_modules is None else selected_modules
                mod_ids = [m for m in raw_selected if m in MODULE_MAP]
                if not mod_ids:
                    return {"ok": False, "error": "Please select at least one item to scan."}

            self.store.update_config({"care_mode": mode, "selected_modules": mod_ids})
            self._run_id += 1
            run_id = self._run_id
            cancel_event = threading.Event()
            self._cancel_event = cancel_event

            self._state = self._idle_state()
            self._state["status"] = "wsScanning"
            self._state["mode"] = mode
            self._state["started_at"] = local_now_str()
            self._state["running_browsers"] = get_running_browsers()
            for mid in mod_ids:
                meta = MODULE_MAP[mid]
                self._state["modules"][mid] = {
                    "id": mid,
                    "name": meta["name"],
                    "group": meta["group"],
                    "status": "pending",
                    "count": 0,
                    "bytes": 0,
                    "bytes_fmt": "0 B",
                    "items": [],
                }
            snap = copy.deepcopy(self._state)

        self.store.log(f"Care Scan started (mode={mode}, modules={len(mod_ids)})")
        self._worker = threading.Thread(
            target=self._run_scan_worker,
            args=(run_id, cancel_event, mod_ids),
            daemon=True,
        )
        self._worker.start()
        return {"ok": True, "state": snap}

    def _run_scan_worker(self, run_id: int, cancel_event: threading.Event, mod_ids: list[str]) -> None:
        t0 = time.perf_counter()
        total_weight = sum(MODULE_MAP[m]["weight"] for m in mod_ids) or 1
        done_weight = 0
        was_stopped = False

        try:
            for mid in mod_ids:
                if cancel_event.is_set():
                    was_stopped = True
                    break
                meta = MODULE_MAP[mid]
                with self._lock:
                    if self._run_id != run_id:
                        return
                    self._state["current_module"] = mid
                    self._state["current_module_name"] = meta["name"]
                    self._state["current_detail"] = f"Scanning {meta['name']}..."
                    self._state["modules"][mid]["status"] = "scanning"

                try:
                    items = self._scan_single_module(mid)
                except Exception as exc:
                    items = []
                    self.store.log(f"Care Scan error in {mid}: {exc}")

                if cancel_event.is_set():
                    was_stopped = True
                    break

                filtered = [it for it in items if not self.store.is_ignored(mid, it.get("target", it.get("id", "")))]
                total_b = sum(int(it.get("bytes", 0)) for it in filtered)

                done_weight += meta["weight"]
                pct = min(99, int((done_weight / total_weight) * 100))

                with self._lock:
                    if self._run_id != run_id:
                        return
                    self._state["modules"][mid].update({
                        "status": "done",
                        "count": len(filtered),
                        "bytes": total_b,
                        "bytes_fmt": format_bytes(total_b),
                        "items": filtered,
                    })
                    self._state["progress"] = pct
                    self._recompute_summary_locked()
        except Exception as exc:
            self.store.log(f"Care Scan fatal worker error: {exc}")
        finally:
            elapsed = round(time.perf_counter() - t0, 2)
            summary = None
            mode_val = "ai"
            with self._lock:
                if self._run_id == run_id:
                    for mod in self._state["modules"].values():
                        if mod["status"] == "scanning":
                            mod["status"] = "skipped"
                    self._state["progress"] = 100 if not was_stopped else self._state["progress"]
                    self._state["status"] = "wsScanFinished"
                    self._state["finished_at"] = local_now_str()
                    self._state["duration_sec"] = elapsed
                    self._state["current_module"] = None
                    self._state["current_detail"] = "Scan stopped by user" if was_stopped else "Scan complete"
                    self._recompute_summary_locked()
                    summary = copy.deepcopy(self._state["summary"])
                    mode_val = self._state["mode"]

            if summary is not None:
                self.store.update_config({
                    "last_scan_at": local_now_str(),
                    "last_health_score": summary["health_score"],
                })
                self.store.add_history({
                    "type": "scan",
                    "mode": mode_val,
                    "stopped": was_stopped,
                    "issues_found": summary["total_issues"],
                    "clean_bytes": summary["clean_bytes"],
                    "clean_bytes_fmt": summary["clean_bytes_fmt"],
                    "health_score": summary["health_score"],
                    "duration_sec": elapsed,
                })
                self.store.log(
                    f"Care Scan {'stopped' if was_stopped else 'finished'} in {elapsed}s: "
                    f"{summary['total_issues']} items, {summary['clean_bytes_fmt']} reclaimable, "
                    f"health={summary['health_score']}"
                )

    def _compute_health_from_modules_locked(self, exclude_fixed: bool = False) -> tuple[int, str, dict[str, Any]]:
        clean_issues = 0
        clean_bytes = 0
        opt_issues = 0
        sec_issues = 0
        for mod in self._state["modules"].values():
            items = [it for it in mod["items"] if not (exclude_fixed and it.get("fixed"))]
            cnt = len(items)
            b = sum(int(it.get("bytes", 0)) for it in items)
            if mod["group"] == "clean":
                clean_issues += cnt
                clean_bytes += b
            elif mod["group"] == "optimize":
                opt_issues += cnt
            else:
                sec_issues += cnt
        total = clean_issues + opt_issues + sec_issues
        penalty = min(
            35,
            clean_issues // 15
            + (10 if clean_bytes > 200 * 1024 * 1024 else 4 if clean_bytes > 20 * 1024 * 1024 else 0),
        )
        penalty += min(25, opt_issues * 4)
        penalty += min(40, sec_issues * 12)
        score = max(15, 100 - penalty)
        label = "GOOD" if score >= 80 else ("FAIR" if score >= 55 else "AT RISK")
        counts = {
            "total_issues": total,
            "clean_issues": clean_issues,
            "clean_bytes": clean_bytes,
            "clean_bytes_fmt": format_bytes(clean_bytes),
            "optimize_issues": opt_issues,
            "security_issues": sec_issues,
            "health_score": score,
            "health_label": label,
        }
        return score, label, counts

    def _recompute_summary_locked(self) -> None:
        _, _, summary = self._compute_health_from_modules_locked(exclude_fixed=False)
        self._state["summary"] = summary

    # --- Individual Scanners ---

    def _scan_single_module(self, mid: str) -> list[dict[str, Any]]:
        if mid == "junk":
            return self._scan_junk_files()
        if mid == "privacy":
            return self._scan_privacy_traces()
        if mid == "shortcuts":
            return self._scan_invalid_shortcuts()
        if mid == "registry":
            return self._scan_registry_entries()
        if mid == "sys_opt":
            return self._scan_system_optimization()
        if mid == "internet":
            return self._scan_internet_boost()
        if mid == "startup":
            return self._scan_startup_impact()
        if mid == "disk_health":
            return self._scan_disk_health()
        if mid == "antivirus":
            return self._scan_antivirus()
        if mid == "firewall":
            return self._scan_firewall()
        if mid == "reinforce":
            return self._scan_security_reinforce()
        if mid == "memory_check":
            return self._scan_memory_and_temp_procs()
        return []

    def _scan_junk_files(self) -> list[dict[str, Any]]:
        cfg = self.store.get_config()
        keep_days = int(cfg.get("temp_keep_days", 1))
        local_app = _env_path("LOCALAPPDATA")
        temp_dir = _env_path("TEMP")
        win_dir = _env_path("WINDIR", r"C:\Windows")

        locations: list[tuple[str, Path, int]] = []
        if temp_dir:
            locations.append(("User Temporary Files", temp_dir, keep_days))
        if win_dir:
            locations.append(("Windows Temporary Files", win_dir / "Temp", keep_days))
        if local_app:
            locations.extend([
                ("Crash Dumps", local_app / "CrashDumps", keep_days),
                ("Windows Error Reporting", local_app / "Microsoft" / "Windows" / "WER", 0),
                ("Thumbnail & Icon Cache", local_app / "Microsoft" / "Windows" / "Explorer", 0),
                ("DirectX Shader Cache", local_app / "D3DSCache", 0),
            ])

        results: list[dict[str, Any]] = []
        for label, path, age in locations:
            if not path.exists():
                continue
            files = _scan_dir_files(path, min_age_days=age, max_files=250)
            if not files:
                continue
            total_b = sum(f["size"] for f in files)
            if total_b <= 0:
                continue
            results.append({
                "id": f"junk_{uuid.uuid4().hex[:8]}",
                "module": "junk",
                "name": f"{label} ({len(files)} files)",
                "target": str(path),
                "detail": f"{format_bytes(total_b)} in {path}",
                "recommendation": "Clean temporary files",
                "bytes": total_b,
                "bytes_fmt": format_bytes(total_b),
                "file_paths": [f["path"] for f in files],
                "selected": True,
                "fixable": True,
                "action": "delete_files",
            })
        return results

    def _scan_privacy_traces(self) -> list[dict[str, Any]]:
        local_app = _env_path("LOCALAPPDATA")
        roaming = _env_path("APPDATA")
        browser_caches: list[tuple[str, Path]] = []

        if local_app:
            browser_caches.extend([
                ("Microsoft Edge Cache", local_app / "Microsoft" / "Edge" / "User Data" / "Default" / "Cache" / "Cache_Data"),
                ("Microsoft Edge Code Cache", local_app / "Microsoft" / "Edge" / "User Data" / "Default" / "Code Cache"),
                ("Google Chrome Cache", local_app / "Google" / "Chrome" / "User Data" / "Default" / "Cache" / "Cache_Data"),
                ("Google Chrome Code Cache", local_app / "Google" / "Chrome" / "User Data" / "Default" / "Code Cache"),
                ("Brave Browser Cache", local_app / "BraveSoftware" / "Brave-Browser" / "User Data" / "Default" / "Cache" / "Cache_Data"),
            ])
            ff_root = local_app / "Mozilla" / "Firefox" / "Profiles"
            if ff_root.exists():
                for prof in ff_root.iterdir():
                    c2 = prof / "cache2" / "entries"
                    if c2.exists():
                        browser_caches.append((f"Firefox Cache ({prof.name})", c2))
        if roaming:
            browser_caches.append(("Windows Recent Items", roaming / "Microsoft" / "Windows" / "Recent"))

        results: list[dict[str, Any]] = []
        for label, path in browser_caches:
            if not path.exists():
                continue
            files = _scan_dir_files(path, min_age_days=0, max_files=250)
            if not files:
                continue
            total_b = sum(f["size"] for f in files)
            results.append({
                "id": f"priv_{uuid.uuid4().hex[:8]}",
                "module": "privacy",
                "name": f"{label} ({len(files)} traces)",
                "target": str(path),
                "detail": f"{format_bytes(total_b)} in {path}",
                "recommendation": "Sweep cache & activity traces",
                "bytes": total_b,
                "bytes_fmt": format_bytes(total_b),
                "file_paths": [f["path"] for f in files],
                "selected": True,
                "fixable": True,
                "action": "delete_files",
            })
        return results

    def _scan_invalid_shortcuts(self) -> list[dict[str, Any]]:
        """Scan Desktop & Start Menu .lnk files for missing targets (mirrors LinkScan @ 0x800700)."""
        ps = r"""
$ws = New-Object -ComObject WScript.Shell
$roots = @()
if ($env:USERPROFILE) { $roots += "$env:USERPROFILE\Desktop" }
if ($env:APPDATA) { $roots += "$env:APPDATA\Microsoft\Windows\Start Menu\Programs" }
$broken = @()
foreach ($r in $roots) {
  if (Test-Path $r) {
    Get-ChildItem -Path $r -Filter *.lnk -Recurse -ErrorAction SilentlyContinue | Select-Object -First 150 | ForEach-Object {
      try {
        $sc = $ws.CreateShortcut($_.FullName)
        $t = $sc.TargetPath
        if ($t -and ($t -match '^[A-Za-z]:\\') -and -not (Test-Path $t)) {
          $broken += [PSCustomObject]@{ Name = $_.Name; Path = $_.FullName; Target = $t }
        }
      } catch {}
    }
  }
}
$broken | ConvertTo-Json -Compress
"""
        data = run_powershell_json(ps, timeout=10)
        if not data:
            return []
        if isinstance(data, dict):
            data = [data]
        results: list[dict[str, Any]] = []
        for row in data:
            p = row.get("Path", "")
            tgt = row.get("Target", "")
            if not p:
                continue
            sz = os.path.getsize(p) if os.path.exists(p) else 0
            results.append({
                "id": f"lnk_{uuid.uuid4().hex[:8]}",
                "module": "shortcuts",
                "name": row.get("Name", os.path.basename(p)),
                "target": p,
                "detail": f"Missing target: {tgt}",
                "recommendation": "Move broken shortcut to Recycle Bin",
                "bytes": sz,
                "bytes_fmt": format_bytes(sz),
                "selected": True,
                "fixable": True,
                "action": "recycle_file",
            })
        return results

    def _scan_registry_entries(self) -> list[dict[str, Any]]:
        """Safely scan HKCU MUI Cache and AppCompat Store for orphaned non-existent executables."""
        results: list[dict[str, Any]] = []
        mui_subkey = r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, mui_subkey, 0, winreg.KEY_READ) as k:
                i = 0
                while len(results) < 40:
                    try:
                        name, val, rtype = winreg.EnumValue(k, i)
                        i += 1
                    except OSError:
                        break
                    exe_path = name.split(".FriendlyAppName")[0].split(".ApplicationCompany")[0]
                    if len(exe_path) > 3 and exe_path[1:3] == ":\\" and not os.path.exists(exe_path):
                        results.append({
                            "id": f"reg_{uuid.uuid4().hex[:8]}",
                            "module": "registry",
                            "name": f"MUI Cache: {os.path.basename(exe_path)}",
                            "target": f"HKCU\\{mui_subkey}\\{name}",
                            "detail": f"Orphaned reference to missing file: {exe_path}",
                            "recommendation": "Remove obsolete MUI Cache entry (backed up in Rescue Center)",
                            "bytes": 0,
                            "bytes_fmt": "—",
                            "selected": True,
                            "fixable": True,
                            "action": "delete_reg_value",
                            "hive": "HKCU",
                            "subkey": mui_subkey,
                            "value_name": name,
                        })
        except OSError:
            pass

        compat_subkey = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, compat_subkey, 0, winreg.KEY_READ) as k:
                i = 0
                while len(results) < 60:
                    try:
                        name, val, rtype = winreg.EnumValue(k, i)
                        i += 1
                    except OSError:
                        break
                    if len(name) > 3 and name[1:3] == ":\\" and not os.path.exists(name):
                        results.append({
                            "id": f"reg_{uuid.uuid4().hex[:8]}",
                            "module": "registry",
                            "name": f"AppCompat Store: {os.path.basename(name)}",
                            "target": f"HKCU\\{compat_subkey}\\{name}",
                            "detail": f"Missing application: {name}",
                            "recommendation": "Clean orphaned AppCompat entry (REG_BINARY backed up in Rescue Center)",
                            "bytes": 0,
                            "bytes_fmt": "—",
                            "selected": True,
                            "fixable": True,
                            "action": "delete_reg_value",
                            "hive": "HKCU",
                            "subkey": compat_subkey,
                            "value_name": name,
                        })
        except OSError:
            pass

        return results

    def _scan_system_optimization(self) -> list[dict[str, Any]]:
        """Check reversible HKCU Windows interface & responsiveness parameters (matches M_SysOptimization)."""
        tweaks = [
            {
                "id": "opt_menu_delay",
                "name": "Speed up menu display (MenuShowDelay)",
                "hive": "HKCU",
                "subkey": r"Control Panel\Desktop",
                "value_name": "MenuShowDelay",
                "reg_type": winreg.REG_SZ,
                "recommended": "100",
                "check": lambda exists, val: (not exists) or (str(val).isdigit() and int(val) > 150),
            },
            {
                "id": "opt_hung_timeout",
                "name": "End hung applications faster (HungAppTimeout)",
                "hive": "HKCU",
                "subkey": r"Control Panel\Desktop",
                "value_name": "HungAppTimeout",
                "reg_type": winreg.REG_SZ,
                "recommended": "2000",
                "check": lambda exists, val: (not exists) or (str(val).isdigit() and int(val) > 3000),
            },
            {
                "id": "opt_kill_timeout",
                "name": "Make system shutdown faster (WaitToKillAppTimeout)",
                "hive": "HKCU",
                "subkey": r"Control Panel\Desktop",
                "value_name": "WaitToKillAppTimeout",
                "reg_type": winreg.REG_SZ,
                "recommended": "3000",
                "check": lambda exists, val: (not exists) or (str(val).isdigit() and int(val) > 5000),
            },
            {
                "id": "opt_auto_end_tasks",
                "name": "Automatically close frozen apps at shutdown (AutoEndTasks)",
                "hive": "HKCU",
                "subkey": r"Control Panel\Desktop",
                "value_name": "AutoEndTasks",
                "reg_type": winreg.REG_SZ,
                "recommended": "1",
                "check": lambda exists, val: (not exists) or str(val) != "1",
            },
            {
                "id": "opt_thumb_hover",
                "name": "Accelerate taskbar thumbnail preview (ExtendedUIHoverTime)",
                "hive": "HKCU",
                "subkey": r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                "value_name": "ExtendedUIHoverTime",
                "reg_type": winreg.REG_DWORD,
                "recommended": 150,
                "check": lambda exists, val: (not exists) or (isinstance(val, int) and val > 250),
            },
        ]
        results: list[dict[str, Any]] = []
        for t in tweaks:
            exists, cur, _ = _read_reg(winreg.HKEY_CURRENT_USER, t["subkey"], t["value_name"])
            if t["check"](exists, cur):
                results.append({
                    "id": t["id"],
                    "module": "sys_opt",
                    "name": t["name"],
                    "target": f"{t['hive']}\\{t['subkey']}\\{t['value_name']}",
                    "current_value": str(cur) if exists else "Default (Not Set)",
                    "detail": f"Current: {cur if exists else 'Default'} → Recommended: {t['recommended']}",
                    "recommendation": f"Set to {t['recommended']}",
                    "bytes": 0,
                    "bytes_fmt": "—",
                    "selected": True,
                    "fixable": True,
                    "action": "set_reg_value",
                    "hive": t["hive"],
                    "subkey": t["subkey"],
                    "value_name": t["value_name"],
                    "reg_type": t["reg_type"],
                    "new_value": t["recommended"],
                })
        return results

    def _scan_internet_boost(self) -> list[dict[str, Any]]:
        """Inspect TCP/IP parameters observed in ASC.exe @ 0x7dbcc0..0x895a9c."""
        tcp_key = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
        checks = [
            ("net_tcp_wait", "Optimize TCPTimedWaitDelay", "TcpTimedWaitDelay", 30, lambda e, v: (not e) or (isinstance(v, int) and v > 60)),
            ("net_max_port", "Expand ephemeral TCP port pool (MaxUserPort)", "MaxUserPort", 65534, lambda e, v: (not e) or (isinstance(v, int) and v < 32768)),
            ("net_ttl", "Optimize DefaultTTL for broadband/LAN", "DefaultTTL", 64, lambda e, v: (not e) or (isinstance(v, int) and v not in (64, 128))),
        ]
        results: list[dict[str, Any]] = []
        for cid, label, vname, rec, pred in checks:
            exists, cur, _ = _read_reg(winreg.HKEY_LOCAL_MACHINE, tcp_key, vname)
            if pred(exists, cur):
                results.append({
                    "id": cid,
                    "module": "internet",
                    "name": label,
                    "target": f"HKLM\\{tcp_key}\\{vname}",
                    "current_value": str(cur) if exists else "Windows Default",
                    "detail": f"Current: {cur if exists else 'Default'} → Recommended: {rec} (Admin required to apply)",
                    "recommendation": f"Set {vname} = {rec}",
                    "bytes": 0,
                    "bytes_fmt": "—",
                    "selected": True,
                    "fixable": True,
                    "requires_admin": True,
                    "action": "set_reg_value",
                    "hive": "HKLM",
                    "subkey": tcp_key,
                    "value_name": vname,
                    "reg_type": winreg.REG_DWORD,
                    "new_value": rec,
                })
        return results

    def _scan_startup_impact(self) -> list[dict[str, Any]]:
        """Detect non-essential HKCU Run startup entries (mirrors Startup Optimizer)."""
        run_key = r"Software\Microsoft\Windows\CurrentVersion\Run"
        safe_system = {"securityhealth", "onedrive", "windowsdefender"}
        results: list[dict[str, Any]] = []
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, run_key, 0, winreg.KEY_READ) as k:
                i = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(k, i)
                        i += 1
                    except OSError:
                        break
                    if name.lower() in safe_system:
                        continue
                    results.append({
                        "id": f"st_{uuid.uuid4().hex[:8]}",
                        "module": "startup",
                        "name": f"Startup item: {name}",
                        "target": f"HKCU\\{run_key}\\{name}",
                        "detail": str(val),
                        "recommendation": "Review or disable in Speed Up → Startup Optimizer",
                        "bytes": 0,
                        "bytes_fmt": "—",
                        "selected": False,
                        "fixable": True,
                        "action": "delete_reg_value",
                        "hive": "HKCU",
                        "subkey": run_key,
                        "value_name": name,
                    })
        except OSError:
            pass
        return results

    def _scan_disk_health(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for drv in get_logical_drives():
            if drv["used_pct"] >= 85.0:
                results.append({
                    "id": f"disk_{drv['drive'][0]}",
                    "module": "disk_health",
                    "name": f"Low free space on Local Disk ({drv['drive']})",
                    "target": drv["root"],
                    "detail": f"{drv['used_pct']}% used ({drv['free_fmt']} free of {drv['total_fmt']})",
                    "recommendation": "Use Custom Clean → Large File Finder to reclaim space",
                    "bytes": 0,
                    "bytes_fmt": "—",
                    "selected": False,
                    "fixable": False,
                    "action": "advisory",
                })
        return results

    def _scan_antivirus(self) -> list[dict[str, Any]]:
        """Query WMI root\\SecurityCenter2 AntiVirusProduct (matches ASC.exe @ 0x86a368)."""
        ps = r"Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | Select-Object displayName, productState | ConvertTo-Json -Compress"
        data = run_powershell_json(ps, timeout=8)
        if not data:
            return [{
                "id": "av_missing",
                "module": "antivirus",
                "name": "Antivirus status could not be verified",
                "target": "root\\SecurityCenter2\\AntiVirusProduct",
                "detail": "No active antivirus registered in SecurityCenter2",
                "recommendation": "Open Windows Security to verify real-time protection",
                "bytes": 0,
                "bytes_fmt": "—",
                "selected": False,
                "fixable": False,
                "action": "advisory",
            }]
        items = [data] if isinstance(data, dict) else data
        active = any(((int(av.get("productState", 0)) >> 12) & 0xF) == 1 for av in items)
        if not active:
            names = ", ".join(str(a.get("displayName", "Unknown")) for a in items)
            return [{
                "id": "av_disabled",
                "module": "antivirus",
                "name": "Antivirus real-time protection is OFF",
                "target": names,
                "detail": f"Installed products ({names}) report inactive state",
                "recommendation": "Enable antivirus protection in Windows Security",
                "bytes": 0,
                "bytes_fmt": "—",
                "selected": False,
                "fixable": False,
                "action": "advisory",
            }]
        return []

    def _scan_firewall(self) -> list[dict[str, Any]]:
        ps = r"Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled | ConvertTo-Json -Compress"
        data = run_powershell_json(ps, timeout=8)
        if not data:
            return []
        profiles = [data] if isinstance(data, dict) else data
        results: list[dict[str, Any]] = []
        for prof in profiles:
            if prof.get("Enabled") in (False, 0, "False"):
                pname = prof.get("Name", "Unknown")
                results.append({
                    "id": f"fw_{pname.lower()}",
                    "module": "firewall",
                    "name": f"Windows Firewall ({pname} profile) is OFF",
                    "target": f"Firewall\\{pname}",
                    "detail": f"The {pname} firewall profile is currently disabled",
                    "recommendation": "Enable Windows Defender Firewall",
                    "bytes": 0,
                    "bytes_fmt": "—",
                    "selected": False,
                    "fixable": False,
                    "action": "advisory",
                })
        return results

    def _scan_security_reinforce(self) -> list[dict[str, Any]]:
        """Audit RemoteRegistry, LimitBlankPasswordUse, UAC (ASC.exe @ 0x9029f0..0x902d48)."""
        results: list[dict[str, Any]] = []
        ex, val, _ = _read_reg(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\RemoteRegistry", "Start")
        if ex and val != 4:
            results.append({
                "id": "sec_remotereg",
                "module": "reinforce",
                "name": "Remote Registry service is not disabled",
                "target": r"HKLM\SYSTEM\CurrentControlSet\Services\RemoteRegistry\Start",
                "detail": f"Current Start={val} (Recommended: 4 / Disabled)",
                "recommendation": "Disable Remote Registry service",
                "bytes": 0,
                "bytes_fmt": "—",
                "selected": True,
                "fixable": True,
                "requires_admin": True,
                "action": "set_reg_value",
                "hive": "HKLM",
                "subkey": r"SYSTEM\CurrentControlSet\Services\RemoteRegistry",
                "value_name": "Start",
                "reg_type": winreg.REG_DWORD,
                "new_value": 4,
            })

        ex, val, _ = _read_reg(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Lsa", "LimitBlankPasswordUse")
        if not ex or val != 1:
            results.append({
                "id": "sec_blankpwd",
                "module": "reinforce",
                "name": "Remote login with blank password is not restricted",
                "target": r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse",
                "detail": f"Current={val if ex else 'Not Set'} (Recommended: 1)",
                "recommendation": "Restrict blank-password network logons",
                "bytes": 0,
                "bytes_fmt": "—",
                "selected": True,
                "fixable": True,
                "requires_admin": True,
                "action": "set_reg_value",
                "hive": "HKLM",
                "subkey": r"SYSTEM\CurrentControlSet\Control\Lsa",
                "value_name": "LimitBlankPasswordUse",
                "reg_type": winreg.REG_DWORD,
                "new_value": 1,
            })

        ex, val, _ = _read_reg(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")
        if ex and val != 1:
            results.append({
                "id": "sec_uac",
                "module": "reinforce",
                "name": "User Account Control (UAC) is disabled",
                "target": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA",
                "detail": "EnableLUA=0 weakens privilege separation",
                "recommendation": "Enable User Account Control",
                "bytes": 0,
                "bytes_fmt": "—",
                "selected": False,
                "fixable": False,
                "action": "advisory",
            })

        return results

    def _scan_memory_and_temp_procs(self) -> list[dict[str, Any]]:
        mem = get_memory_status()
        results: list[dict[str, Any]] = []
        if mem["load_pct"] >= 60:
            results.append({
                "id": "mem_pressure",
                "module": "memory_check",
                "name": f"High Physical Memory Usage ({mem['load_pct']}%)",
                "target": "Windows Working Sets",
                "detail": f"{mem['used_fmt']} used of {mem['total_fmt']} ({mem['avail_fmt']} free)",
                "recommendation": "Trim process working sets (EmptyWorkingSet) to free RAM",
                "bytes": 0,
                "bytes_fmt": "—",
                "selected": True,
                "fixable": True,
                "action": "clean_ram",
            })
        return results

    # --- Fix Orchestrator ---

    def start_fix(self, selected_item_ids: list[str] | None = None) -> dict[str, Any]:
        with self._lock:
            if self._state["status"] != "wsScanFinished":
                return {"ok": False, "error": "Run a Care scan before fixing."}
            self._run_id += 1
            run_id = self._run_id
            cancel_event = threading.Event()
            self._cancel_event = cancel_event
            self._state["status"] = "wsFixing"
            self._state["progress"] = 0
            self._state["current_detail"] = "Preparing Rescue Center backup..."
            self._state["fix_result"] = None
            snap = copy.deepcopy(self._state)

        id_set = set(selected_item_ids) if selected_item_ids is not None else None
        self._worker = threading.Thread(
            target=self._run_fix_worker,
            args=(run_id, cancel_event, id_set),
            daemon=True,
        )
        self._worker.start()
        return {"ok": True, "state": snap}

    def _run_fix_worker(self, run_id: int, cancel_event: threading.Event, id_set: set[str] | None) -> None:
        t0 = time.perf_counter()
        cfg = self.store.get_config()
        use_dod = bool(cfg.get("secure_delete_dod", False))

        items_to_fix: list[dict[str, Any]] = []
        with self._lock:
            if self._run_id != run_id:
                return
            for mod in self._state["modules"].values():
                for it in mod["items"]:
                    if not it.get("fixable"):
                        continue
                    if self.store.is_ignored(it.get("module", ""), it.get("target", "")):
                        continue
                    if id_set is not None:
                        if it["id"] in id_set:
                            items_to_fix.append(copy.deepcopy(it))
                    elif it.get("selected"):
                        items_to_fix.append(copy.deepcopy(it))

        backup_actions: list[dict[str, Any]] = []
        fixed_ids: set[str] = set()
        fixed_clean = 0
        fixed_opt = 0
        fixed_sec = 0
        bytes_freed = 0
        ram_freed = 0
        skipped: list[str] = []
        was_stopped = False

        total = max(1, len(items_to_fix))

        try:
            for idx, it in enumerate(items_to_fix):
                if cancel_event.is_set():
                    was_stopped = True
                    break
                with self._lock:
                    if self._run_id != run_id:
                        return
                    self._state["current_detail"] = f"Fixing: {it['name']}"
                    self._state["progress"] = int((idx / total) * 100)

                act = it.get("action")
                try:
                    if act == "delete_files":
                        freed_here = 0
                        deleted_here = 0
                        for fp in it.get("file_paths", []):
                            if cancel_event.is_set():
                                was_stopped = True
                                break
                            if not os.path.exists(fp):
                                continue
                            try:
                                sz = os.path.getsize(fp)
                                if use_dod:
                                    res = secure_shred_dod(fp, allow_windows_temp=True)
                                    if res.get("ok"):
                                        freed_here += sz
                                        deleted_here += 1
                                else:
                                    os.remove(fp)
                                    freed_here += sz
                                    deleted_here += 1
                            except OSError:
                                continue
                        if deleted_here > 0:
                            fixed_clean += deleted_here
                            bytes_freed += freed_here
                            fixed_ids.add(it["id"])
                        elif not was_stopped:
                            skipped.append(f"{it['name']} (files in use)")
                    elif act == "recycle_file":
                        sz = int(it.get("bytes", 0))
                        if send_to_recycle_bin(it["target"]):
                            fixed_clean += 1
                            bytes_freed += sz
                            fixed_ids.add(it["id"])
                        else:
                            skipped.append(f"{it['name']} (could not recycle)")
                    elif act == "delete_reg_value":
                        hive = winreg.HKEY_CURRENT_USER if it["hive"] == "HKCU" else winreg.HKEY_LOCAL_MACHINE
                        ex, old_val, old_type = _read_reg(hive, it["subkey"], it["value_name"])
                        if ex:
                            with winreg.OpenKey(hive, it["subkey"], 0, winreg.KEY_SET_VALUE) as k:
                                winreg.DeleteValue(k, it["value_name"])
                            # Record Rescue backup ONLY after deletion succeeds
                            backup_actions.append({
                                "kind": "registry_value",
                                "label": it["name"],
                                "hive": it["hive"],
                                "subkey": it["subkey"],
                                "name": it["value_name"],
                                "existed": True,
                                "old_value": old_val,
                                "reg_type": old_type,
                            })
                            if it["module"] == "registry":
                                fixed_clean += 1
                            else:
                                fixed_opt += 1
                            fixed_ids.add(it["id"])
                    elif act == "set_reg_value":
                        hive = winreg.HKEY_CURRENT_USER if it["hive"] == "HKCU" else winreg.HKEY_LOCAL_MACHINE
                        ex, old_val, old_type = _read_reg(hive, it["subkey"], it["value_name"])
                        with winreg.CreateKeyEx(hive, it["subkey"], 0, winreg.KEY_SET_VALUE) as k:
                            winreg.SetValueEx(k, it["value_name"], 0, it["reg_type"], it["new_value"])
                        # Record Rescue backup ONLY after write succeeds
                        backup_actions.append({
                            "kind": "registry_value",
                            "label": it["name"],
                            "hive": it["hive"],
                            "subkey": it["subkey"],
                            "name": it["value_name"],
                            "existed": ex,
                            "old_value": old_val,
                            "reg_type": old_type if ex else it["reg_type"],
                        })
                        if it["module"] == "reinforce":
                            fixed_sec += 1
                        else:
                            fixed_opt += 1
                        fixed_ids.add(it["id"])
                    elif act == "clean_ram":
                        res = clean_ram_working_sets()
                        ram_freed += int(res.get("released_bytes", 0))
                        fixed_opt += 1
                        fixed_ids.add(it["id"])
                except PermissionError:
                    skipped.append(f"{it['name']} (Administrator privileges required)")
                except Exception as exc:
                    skipped.append(f"{it['name']} ({exc})")
        except Exception as exc:
            self.store.log(f"Care Fix fatal worker error: {exc}")
            skipped.append(f"Unexpected error: {exc}")
        finally:
            snap_id = None
            if backup_actions:
                try:
                    snap = self.store.create_rescue_snapshot(
                        title=f"Care Fix ({len(backup_actions)} registry/system settings)",
                        category="Care Fix",
                        actions=backup_actions,
                    )
                    snap_id = snap["id"]
                except Exception as exc:
                    self.store.log(f"Rescue snapshot error: {exc}")
                    skipped.append(f"Rescue backup warning: {exc}")

            elapsed = round(time.perf_counter() - t0, 2)
            total_fixed = fixed_clean + fixed_opt + fixed_sec

            fix_summary = None
            with self._lock:
                if self._run_id == run_id:
                    for mod in self._state["modules"].values():
                        for orig_it in mod["items"]:
                            if orig_it["id"] in fixed_ids:
                                orig_it["fixed"] = True
                    post_score, post_label, _ = self._compute_health_from_modules_locked(exclude_fixed=True)
                    fix_summary = {
                        "stopped": was_stopped,
                        "total_fixed": total_fixed,
                        "fixed_clean": fixed_clean,
                        "fixed_optimize": fixed_opt,
                        "fixed_security": fixed_sec,
                        "bytes_freed": bytes_freed,
                        "bytes_freed_fmt": format_bytes(bytes_freed),
                        "ram_freed_bytes": ram_freed,
                        "ram_freed_fmt": format_bytes(ram_freed),
                        "skipped": skipped,
                        "rescue_snapshot_id": snap_id,
                        "duration_sec": elapsed,
                        "health_score": post_score,
                        "health_label": post_label,
                    }
                    self._state["progress"] = 100
                    self._state["status"] = "wsFixed"
                    self._state["current_detail"] = "Fix stopped by user" if was_stopped else "Fix completed!"
                    self._state["fix_result"] = fix_summary
                    self._state["summary"]["health_score"] = post_score
                    self._state["summary"]["health_label"] = post_label

            if fix_summary is not None:
                self.store.update_config({
                    "last_fix_at": local_now_str(),
                    "last_health_score": fix_summary["health_score"],
                })
                self.store.add_history({
                    "type": "fix",
                    "stopped": was_stopped,
                    "total_fixed": total_fixed,
                    "bytes_freed": bytes_freed,
                    "bytes_freed_fmt": format_bytes(bytes_freed),
                    "rescue_snapshot_id": snap_id,
                    "duration_sec": elapsed,
                })
                self.store.log(
                    f"Care Fix {'stopped' if was_stopped else 'complete'} in {elapsed}s: "
                    f"fixed={total_fixed}, freed={format_bytes(bytes_freed)}, "
                    f"skipped={len(skipped)}, rescue={snap_id}"
                )
