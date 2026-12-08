"""Portable configuration, ignore list, activity logs, and Rescue Center store."""

from __future__ import annotations

import json
import os
import shutil
import threading
import uuid
import winreg
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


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

        self._config = self._load_json(self.config_path, DEFAULT_CONFIG)
        merged = dict(DEFAULT_CONFIG)
        merged.update(self._config)
        self._config = merged
        self._save_json(self.config_path, self._config)

        self._ignores: list[dict[str, Any]] = self._load_json(self.ignore_path, [])
        self._history: list[dict[str, Any]] = self._load_json(self.history_path, [])

    def _load_json(self, path: Path, default: Any) -> Any:
        if not path.exists():
            return default if not isinstance(default, (dict, list)) else json.loads(json.dumps(default))
        try:
            with path.open("r", encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return default if not isinstance(default, (dict, list)) else json.loads(json.dumps(default))

    def _save_json(self, path: Path, data: Any) -> None:
        tmp = path.with_suffix(path.suffix + ".tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        os.replace(tmp, path)

    # --- Config ---
    def get_config(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._config)

    def update_config(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            for k, v in updates.items():
                if k in DEFAULT_CONFIG:
                    self._config[k] = v
            self._save_json(self.config_path, self._config)
            return dict(self._config)

    def reset_config(self) -> dict[str, Any]:
        with self._lock:
            self._config = dict(DEFAULT_CONFIG)
            self._save_json(self.config_path, self._config)
            self.log("Settings reset to recommended defaults")
            return dict(self._config)

    # --- Ignore List ---
    def get_ignores(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._ignores)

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
                    return item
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
            return entry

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
            rec = dict(record)
            rec.setdefault("id", uuid.uuid4().hex[:10])
            rec.setdefault("timestamp", local_now_str())
            self._history.insert(0, rec)
            self._history = self._history[:50]
            self._save_json(self.history_path, self._history)

    def get_history(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._history)

    # --- Rescue Center (Backup & Restore) ---
    def create_rescue_snapshot(
        self,
        title: str,
        category: str,
        actions: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Persist a reversible Rescue Center snapshot before modifying registry/settings/startup."""
        snap_id = f"rc_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        snapshot = {
            "id": snap_id,
            "title": title,
            "category": category,
            "created_at": local_now_str(),
            "restored_at": None,
            "action_count": len(actions),
            "actions": actions,
        }
        snap_path = self.rescue_dir / f"{snap_id}.json"
        with self._lock:
            self._save_json(snap_path, snapshot)
        self.log(f"Rescue Center snapshot created: {snap_id} ({title}, {len(actions)} items)")
        return snapshot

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
        p = self.rescue_dir / f"{safe}.json"
        if not p.exists():
            return None
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return None

    def restore_rescue_snapshot(self, snap_id: str) -> dict[str, Any]:
        """Revert registry/startup/service actions recorded in a Rescue Center snapshot."""
        snap = self.get_rescue_snapshot(snap_id)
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
                            winreg.SetValueEx(k, name, 0, act["reg_type"], act["old_value"])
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
                    guid = act.get("old_guid")
                    if guid:
                        import subprocess
                        subprocess.run(
                            ["powercfg", "/setactive", guid],
                            capture_output=True,
                            timeout=10,
                            creationflags=0x08000000,
                        )
                        restored += 1
            except Exception as exc:
                failed.append(f"{act.get('label', kind)}: {exc}")

        snap["restored_at"] = local_now_str()
        safe = "".join(c for c in snap_id if c.isalnum() or c in ("_", "-"))
        with self._lock:
            self._save_json(self.rescue_dir / f"{safe}.json", snap)
        self.log(f"Rescue Center restore {snap_id}: {restored} restored, {len(failed)} failed")
        return {
            "ok": len(failed) == 0,
            "restored": restored,
            "failed": failed,
            "snapshot": snap,
        }

    def delete_rescue_snapshot(self, snap_id: str) -> bool:
        safe = "".join(c for c in snap_id if c.isalnum() or c in ("_", "-"))
        p = self.rescue_dir / f"{safe}.json"
        if p.exists():
            p.unlink()
            self.log(f"Rescue Center snapshot deleted: {safe}")
            return True
        return False
