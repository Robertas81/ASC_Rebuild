"""Portable configuration, ignore list, activity logs, and Rescue Center store."""

from __future__ import annotations

import base64
import copy
import json
import os
import re
import shutil
import subprocess
import threading
import uuid
import winreg
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CREATE_NO_WINDOW = 0x08000000
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

DEFAULT_CONFIG: dict[str, Any] = {
    "theme": "dark",            # "dark" | "light"
    "font_size": "normal",      # "normal" | "large" | "huge"
    "care_mode": "ai",          # "ai" | "manual"
    "sys_opt_profile": "daily", # "basic" | "daily" | "performance" | "office" | "server"
    "net_opt_profile": "lan",   # "basic" | "dsl" | "lan" | "fios" | "wireless"
    "reinforce_level": "deep",  # "basic" | "deep"
    "temp_keep_days": 1,
    "recycle_keep_days": 0,
    "secure_delete_dod": False,
    "auto_ram_clean": False,
    "auto_ram_threshold_pct": 80,
    "turbo_mode": "work",       # "work" | "game" | "economy"
    "turbo_active": False,
    "last_power_guid": None,
    "selected_modules": [
        "privacy",
        "junk",
        "shortcuts",
        "registry",
        "sys_opt",
        "internet",
        "antivirus",
        "firewall",
        "disk_health",
        "reinforce",
        "startup",
        "memory_check",
    ],
    "last_scan_at": None,
    "last_fix_at": None,
    "last_health_score": None,
}

ENUM_VALIDATORS: dict[str, set[str]] = {
    "theme": {"dark", "light"},
    "font_size": {"normal", "large", "huge"},
    "care_mode": {"ai", "manual"},
    "sys_opt_profile": {"basic", "daily", "performance", "office", "server"},
    "net_opt_profile": {"basic", "dsl", "lan", "fios", "wireless"},
    "reinforce_level": {"basic", "deep"},
    "turbo_mode": {"work", "game", "economy"},
}

INT_BOUNDS: dict[str, tuple[int, int]] = {
    "temp_keep_days": (0, 365),
    "recycle_keep_days": (0, 365),
    "auto_ram_threshold_pct": (30, 99),
    "last_health_score": (0, 100),
}

BOOL_KEYS = {"secure_delete_dod", "auto_ram_clean", "turbo_active"}

HIVE_MAP = {
    "HKCU": winreg.HKEY_CURRENT_USER,
    "HKLM": winreg.HKEY_LOCAL_MACHINE,
    "HKCR": winreg.HKEY_CLASSES_ROOT,
    "HKU": winreg.HKEY_USERS,
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def local_now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def encode_reg_value(val: Any) -> Any:
    """Make registry values (including REG_BINARY bytes) JSON-safe."""
    if isinstance(val, (bytes, bytearray)):
        return {"__b64__": base64.b64encode(bytes(val)).decode("ascii")}
    return val


def decode_reg_value(val: Any) -> Any:
    """Restore JSON-encoded registry values (including REG_BINARY bytes)."""
    if isinstance(val, dict) and set(val.keys()) == {"__b64__"} and isinstance(val["__b64__"], str):
        return base64.b64decode(val["__b64__"].encode("ascii"))
    return val


def _sanitize_config_updates(updates: dict[str, Any]) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for k, v in updates.items():
        if k not in DEFAULT_CONFIG:
            continue
        if k in ENUM_VALIDATORS:
            if isinstance(v, str) and v in ENUM_VALIDATORS[k]:
                clean[k] = v
        elif k in INT_BOUNDS:
            if v is None and k == "last_health_score":
                clean[k] = None
            else:
                try:
                    iv = int(v)
                    lo, hi = INT_BOUNDS[k]
                    clean[k] = max(lo, min(hi, iv))
                except (TypeError, ValueError):
                    continue
        elif k in BOOL_KEYS:
            clean[k] = bool(v)
        elif k == "selected_modules":
            if isinstance(v, list):
                clean[k] = [str(x) for x in v if isinstance(x, str)]
        elif k == "last_power_guid":
            if v is None or (isinstance(v, str) and GUID_RE.match(v)):
                clean[k] = v
        elif k in ("last_scan_at", "last_fix_at"):
            if v is None or isinstance(v, str):
                clean[k] = v
    return clean


class PortableStore:
    """Thread-safe portable JSON storage for config, ignore list, logs, and Rescue Center."""

    def __init__(self, base_dir: str | Path | None = None) -> None:
        if base_dir is None:
            base_dir = Path(__file__).resolve().parent.parent / "data"
        self.base_dir = Path(base_dir)
        self.rescue_dir = self.base_dir / "rescue"
        self.logs_dir = self.base_dir / "logs"
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.rescue_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)

        self.config_path = self.base_dir / "config.json"
        self.ignore_path = self.base_dir / "ignore_list.json"
        self.history_path = self.base_dir / "scan_history.json"
        self.log_path = self.logs_dir / "activity.log"
        self._lock = threading.RLock()

        raw_cfg = self._load_json(self.config_path, {})
        if not isinstance(raw_cfg, dict):
            raw_cfg = {}
        merged = copy.deepcopy(DEFAULT_CONFIG)
        merged.update(_sanitize_config_updates(raw_cfg))
        self._config = merged
        self._save_json(self.config_path, self._config)

        raw_ign = self._load_json(self.ignore_path, [])
        self._ignores: list[dict[str, Any]] = raw_ign if isinstance(raw_ign, list) else []
        raw_hist = self._load_json(self.history_path, [])
        self._history: list[dict[str, Any]] = raw_hist if isinstance(raw_hist, list) else []

    def _load_json(self, path: Path, default: Any) -> Any:
        if not path.exists():
            return copy.deepcopy(default)
        try:
            with path.open("r", encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return copy.deepcopy(default)

    def _save_json(self, path: Path, data: Any) -> None:
        tmp = path.with_suffix(path.suffix + ".tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        os.replace(tmp, path)

    # --- Config ---
    def get_config(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._config)

    def update_config(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            clean = _sanitize_config_updates(updates)
            self._config.update(clean)
            self._save_json(self.config_path, self._config)
            return copy.deepcopy(self._config)

    def reset_config(self) -> dict[str, Any]:
        with self._lock:
            self._config = copy.deepcopy(DEFAULT_CONFIG)
            self._save_json(self.config_path, self._config)
            self.log("Settings reset to recommended defaults")
            return copy.deepcopy(self._config)

    # --- Ignore List ---
    def get_ignores(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._ignores)

    def is_ignored(self, module: str, target: str) -> bool:
        norm = target.strip().lower()
        with self._lock:
            for item in self._ignores:
                if item.get("module") == module and item.get("target", "").strip().lower() == norm:
                    return True
            return False

    def add_ignore(self, module: str, target: str, label: str = "") -> dict[str, Any]:
        with self._lock:
            norm = target.strip().lower()
            for item in self._ignores:
                if item.get("module") == module and item.get("target", "").strip().lower() == norm:
                    return copy.deepcopy(item)
            entry = {
                "id": uuid.uuid4().hex[:10],
                "module": module,
                "target": target,
                "label": label or target,
                "added_at": local_now_str(),
            }
            self._ignores.append(entry)
            self._save_json(self.ignore_path, self._ignores)
            self.log(f"Added to Ignore List [{module}]: {target}")
            return copy.deepcopy(entry)

    def remove_ignore(self, ignore_id: str) -> bool:
        with self._lock:
            before = len(self._ignores)
            self._ignores = [i for i in self._ignores if i.get("id") != ignore_id]
            if len(self._ignores) != before:
                self._save_json(self.ignore_path, self._ignores)
                self.log(f"Removed Ignore List entry: {ignore_id}")
                return True
            return False

    # --- Activity Logs & History ---
    def log(self, message: str) -> None:
        line = f"[{local_now_str()}] {message}\n"
        with self._lock:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line)

    def get_logs(self, limit: int = 200) -> list[str]:
        with self._lock:
            if not self.log_path.exists():
                return []
            lines = self.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            return lines[-limit:]

    def clear_logs(self) -> None:
        with self._lock:
            if self.log_path.exists():
                self.log_path.write_text("", encoding="utf-8")

    def add_history(self, record: dict[str, Any]) -> None:
        with self._lock:
            rec = copy.deepcopy(record)
            rec.setdefault("id", uuid.uuid4().hex[:10])
            rec.setdefault("timestamp", local_now_str())
            self._history.insert(0, rec)
            self._history = self._history[:50]
            self._save_json(self.history_path, self._history)

    def get_history(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._history)

    # --- Rescue Center (Backup & Restore) ---
    def create_rescue_snapshot(
        self,
        title: str,
        category: str,
        actions: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Persist a reversible Rescue Center snapshot (including base64 REG_BINARY values)."""
        encoded_actions: list[dict[str, Any]] = []
        for act in actions:
            item = dict(act)
            if "old_value" in item:
                item["old_value"] = encode_reg_value(item["old_value"])
            encoded_actions.append(item)

        snap_id = f"rc_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        snapshot = {
            "id": snap_id,
            "title": title,
            "category": category,
            "created_at": local_now_str(),
            "restored_at": None,
            "action_count": len(encoded_actions),
            "actions": encoded_actions,
        }
        snap_path = self.rescue_dir / f"{snap_id}.json"
        with self._lock:
            self._save_json(snap_path, snapshot)
        self.log(f"Rescue Center snapshot created: {snap_id} ({title}, {len(encoded_actions)} items)")
        return copy.deepcopy(snapshot)

    def list_rescue_snapshots(self) -> list[dict[str, Any]]:
        snaps: list[dict[str, Any]] = []
        with self._lock:
            for p in sorted(self.rescue_dir.glob("rc_*.json"), reverse=True):
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    snaps.append({
                        "id": data["id"],
                        "title": data["title"],
                        "category": data["category"],
                        "created_at": data["created_at"],
                        "restored_at": data.get("restored_at"),
                        "action_count": data.get("action_count", len(data.get("actions", []))),
                    })
                except Exception:
                    continue
        return snaps

    def get_rescue_snapshot(self, snap_id: str) -> dict[str, Any] | None:
        safe = "".join(c for c in snap_id if c.isalnum() or c in ("_", "-"))
        if not safe:
            return None
        with self._lock:
            p = self.rescue_dir / f"{safe}.json"
            if not p.exists():
                return None
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                return None

    def restore_rescue_snapshot(self, snap_id: str) -> dict[str, Any]:
        """Revert registry/startup/service/power-plan actions recorded in a Rescue Center snapshot."""
        safe = "".join(c for c in snap_id if c.isalnum() or c in ("_", "-"))
        with self._lock:
            snap = self.get_rescue_snapshot(safe)
            if not snap:
                return {"ok": False, "error": "Snapshot not found"}

            restored = 0
            failed: list[str] = []

            for act in reversed(snap.get("actions", [])):
                kind = act.get("kind")
                try:
                    if kind == "registry_value":
                        hive = HIVE_MAP[act["hive"]]
                        subkey = act["subkey"]
                        name = act["name"]
                        existed = act.get("existed", False)
                        with winreg.CreateKeyEx(hive, subkey, 0, winreg.KEY_SET_VALUE) as k:
                            if existed:
                                val = decode_reg_value(act["old_value"])
                                winreg.SetValueEx(k, name, 0, act["reg_type"], val)
                            else:
                                try:
                                    winreg.DeleteValue(k, name)
                                except FileNotFoundError:
                                    pass
                        restored += 1
                    elif kind == "file_backup":
                        src = Path(act["backup_path"])
                        dst = Path(act["original_path"])
                        if src.exists():
                            dst.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(src, dst)
                            restored += 1
                    elif kind == "power_plan":
                        guid = str(act.get("old_guid") or "")
                        if not GUID_RE.match(guid):
                            raise ValueError(f"Invalid power plan GUID: {guid}")
                        proc = subprocess.run(
                            ["powercfg", "/setactive", guid],
                            capture_output=True,
                            text=True,
                            timeout=10,
                            creationflags=CREATE_NO_WINDOW,
                        )
                        if proc.returncode != 0:
                            raise RuntimeError(proc.stderr.strip() or f"powercfg exited with {proc.returncode}")
                        restored += 1
                except Exception as exc:
                    failed.append(f"{act.get('label', kind)}: {exc}")

            if restored > 0 or not failed:
                snap["restored_at"] = local_now_str()
                self._save_json(self.rescue_dir / f"{safe}.json", snap)

        self.log(f"Rescue Center restore {safe}: {restored} restored, {len(failed)} failed")
        return {
            "ok": len(failed) == 0,
            "restored": restored,
            "failed": failed,
            "snapshot": snap,
        }

    def delete_rescue_snapshot(self, snap_id: str) -> bool:
        safe = "".join(c for c in snap_id if c.isalnum() or c in ("_", "-"))
        if not safe:
            return False
        with self._lock:
            p = self.rescue_dir / f"{safe}.json"
            if p.exists():
                p.unlink()
                self.log(f"Rescue Center snapshot deleted: {safe}")
                return True
        return False
