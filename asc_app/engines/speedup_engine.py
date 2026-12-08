"""Speed Up Tab — Turbo Boost, Startup Optimizer, Deep Optimization, and RAM Clean.

Grounded in ASC.exe Ghidra findings:
- PowerConfig.dll power plan switching (0x962e84)
- psapi.dll!EmptyWorkingSet RAM cleaner (0x586f20)
- Startup Optimizer registry/folder enumeration + WOW6432Node Run32 support
- Deep Optimization Windows UI / NTFS / TCP-IP parameters (M_SysOptimization)
"""

from __future__ import annotations

import os
import threading
import winreg
from pathlib import Path
from typing import Any

from ..config_store import PortableStore
from ..win_native import (
    clean_ram_working_sets,
    get_memory_status,
    get_power_plans,
    set_power_plan,
)

POWER_SCHEMES = {
    "work": "381b4222-f694-41f0-9685-ff5bb260df2e",      # Balanced
    "game": "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c",      # High Performance
    "economy": "a1841308-3541-4fab-bc81-f71556f20b4a",   # Power Saver
}

HIGH_IMPACT_HINTS = {
    "steam", "epicgames", "discord", "spotify", "teams", "skype", "slack",
    "onedrive", "dropbox", "adobe", "ccxprocess", "opera", "chrome", "edge",
    "utorrent", "qbittorrent", "docker", "zoom", "twitch", "riot", "eaapp",
}

ESSENTIAL_HINTS = {
    "securityhealth", "windowsdefender", "realtek", "igfx", "nvbackend",
    "amd", "synaptics", "elan", "audio", "razer", "logi",
}

DEEP_TWEAKS = [
    {
        "id": "deep_menu_delay",
        "group": "System Speedup",
        "name": "Speed up Start Menu & popup responsiveness (MenuShowDelay)",
        "hive": "HKCU",
        "subkey": r"Control Panel\Desktop",
        "value_name": "MenuShowDelay",
        "reg_type": winreg.REG_SZ,
        "recommended": "100",
    },
    {
        "id": "deep_hung_app",
        "group": "System Speedup",
        "name": "End unresponsive applications faster (HungAppTimeout)",
        "hive": "HKCU",
        "subkey": r"Control Panel\Desktop",
        "value_name": "HungAppTimeout",
        "reg_type": winreg.REG_SZ,
        "recommended": "2000",
    },
    {
        "id": "deep_kill_timeout",
        "group": "System Speedup",
        "name": "Accelerate Windows shutdown (WaitToKillAppTimeout)",
        "hive": "HKCU",
        "subkey": r"Control Panel\Desktop",
        "value_name": "WaitToKillAppTimeout",
        "reg_type": winreg.REG_SZ,
        "recommended": "3000",
    },
    {
        "id": "deep_auto_restart_shell",
        "group": "System Speedup",
        "name": "Auto-restart Explorer shell after crash (AutoRestartShell)",
        "hive": "HKLM",
        "subkey": r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "value_name": "AutoRestartShell",
        "reg_type": winreg.REG_DWORD,
        "recommended": 1,
        "requires_admin": True,
    },
    {
        "id": "deep_thumb_hover",
        "group": "System Speedup",
        "name": "Accelerate taskbar thumbnail previews (ExtendedUIHoverTime)",
        "hive": "HKCU",
        "subkey": r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "value_name": "ExtendedUIHoverTime",
        "reg_type": winreg.REG_DWORD,
        "recommended": 150,
    },
    {
        "id": "deep_tcp_wait",
        "group": "Network Speedup",
        "name": "Reduce TCP TIME_WAIT delay (TcpTimedWaitDelay)",
        "hive": "HKLM",
        "subkey": r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        "value_name": "TcpTimedWaitDelay",
        "reg_type": winreg.REG_DWORD,
        "recommended": 30,
        "requires_admin": True,
    },
    {
        "id": "deep_tcp_ports",
        "group": "Network Speedup",
        "name": "Increase dynamic TCP port capacity (MaxUserPort)",
        "hive": "HKLM",
        "subkey": r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        "value_name": "MaxUserPort",
        "reg_type": winreg.REG_DWORD,
        "recommended": 65534,
        "requires_admin": True,
    },
    {
        "id": "deep_ntfs_8dot3",
        "group": "Hard Disk Speedup",
        "name": "Disable legacy 8.3 NTFS short-name creation (NtfsDisable8dot3NameCreation)",
        "hive": "HKLM",
        "subkey": r"SYSTEM\CurrentControlSet\Control\FileSystem",
        "value_name": "NtfsDisable8dot3NameCreation",
        "reg_type": winreg.REG_DWORD,
        "recommended": 1,
        "requires_admin": True,
    },
]


def _read_reg(hive_name: str, subkey: str, name: str) -> tuple[bool, Any, int | None]:
    hive = winreg.HKEY_CURRENT_USER if hive_name == "HKCU" else winreg.HKEY_LOCAL_MACHINE
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as k:
            val, rtype = winreg.QueryValueEx(k, name)
            return True, val, rtype
    except Exception:
        return False, None, None


class SpeedUpEngine:
    def __init__(self, store: PortableStore) -> None:
        self.store = store
        self._lock = threading.Lock()
        self._last_boost_stats: dict[str, Any] = {}

    def get_overview(self) -> dict[str, Any]:
        cfg = self.store.get_config()
        mem = get_memory_status()
        plans = get_power_plans()
        startup = self.list_startup_items()
        tweaks = self.list_deep_optimizations()
        unoptimized_tweaks = sum(1 for t in tweaks if not t["is_optimized"])
        enabled_high = sum(1 for s in startup if s["enabled"] and s["impact"] == "High")
        return {
            "turbo_active": bool(cfg.get("turbo_active", False)),
            "turbo_mode": cfg.get("turbo_mode", "work"),
            "last_boost_stats": dict(self._last_boost_stats),
            "power_plans": plans,
            "memory": mem,
            "startup_total": len(startup),
            "startup_high_impact": enabled_high,
            "deep_opt_pending": unoptimized_tweaks,
            "auto_ram_clean": bool(cfg.get("auto_ram_clean", False)),
        }

    # --- Turbo Boost ---
    def toggle_turbo_boost(self, enable: bool, mode: str = "work") -> dict[str, Any]:
        mode = mode if mode in POWER_SCHEMES else "work"
        with self._lock:
            cfg = self.store.get_config()
            plans = get_power_plans()
            cur_guid = plans.get("active_guid")
            available_guids = {p["guid"].lower(): p["name"] for p in plans.get("plans", [])}

            if enable:
                prev_guid = cfg.get("last_power_guid") or cur_guid
                target_guid = POWER_SCHEMES[mode]
                plan_switched = False
                plan_note = "Current power plan retained"
                if target_guid.lower() in available_guids:
                    plan_switched = set_power_plan(target_guid)
                    if plan_switched:
                        plan_note = f"Switched to {available_guids[target_guid.lower()]}"
                ram_res = clean_ram_working_sets()
                if cur_guid and plan_switched:
                    self.store.create_rescue_snapshot(
                        title=f"Turbo Boost ({mode.title()} Mode)",
                        category="Turbo Boost",
                        actions=[{"kind": "power_plan", "label": "Restore previous Power Plan", "old_guid": cur_guid}],
                    )
                self._last_boost_stats = {
                    "mode": mode,
                    "ram_released_fmt": ram_res["released_fmt"],
                    "ram_released_bytes": ram_res["released_bytes"],
                    "processes_trimmed": ram_res["processes_trimmed"],
                    "plan_note": plan_note,
                }
                self.store.update_config({
                    "turbo_active": True,
                    "turbo_mode": mode,
                    "last_power_guid": prev_guid,
                })
                self.store.log(f"Turbo Boost ON ({mode}): {ram_res['released_fmt']} RAM released, {plan_note}")
                return {"ok": True, "turbo_active": True, "mode": mode, "stats": dict(self._last_boost_stats)}
            else:
                restored_plan = False
                saved_guid = cfg.get("last_power_guid")
                if saved_guid:
                    restored_plan = set_power_plan(saved_guid)
                self.store.update_config({"turbo_active": False, "last_power_guid": None})
                self.store.log(f"Turbo Boost OFF (power plan restored={restored_plan})")
                return {"ok": True, "turbo_active": False, "restored_plan": restored_plan}

    def clean_ram(self) -> dict[str, Any]:
        res = clean_ram_working_sets()
        self.store.log(
            f"RAM Clean (EmptyWorkingSet): trimmed {res['processes_trimmed']} processes, "
            f"released {res['released_fmt']} ({res['before_pct']}% -> {res['after_pct']}%)"
        )
        return res

    # --- Startup Optimizer ---
    def _read_startup_approved(self, hive: int, subkey: str) -> dict[str, bool]:
        """Windows 10/11 StartupApproved binary state: byte0 even (0x02/0x06)=enabled, odd (0x03/0x07)=disabled."""
        result: dict[str, bool] = {}
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as k:
                i = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(k, i)
                        i += 1
                    except OSError:
                        break
                    if isinstance(val, (bytes, bytearray)) and len(val) >= 1:
                        result[name.lower()] = (val[0] % 2 == 0)
        except OSError:
            pass
        return result

    def list_startup_items(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        hkcu_approved = self._read_startup_approved(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        )
        hklm_approved = self._read_startup_approved(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        )
        hklm_approved_32 = self._read_startup_approved(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        )

        sources = [
            ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", hkcu_approved),
            ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", hklm_approved),
            ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", hklm_approved_32),
        ]

        for hive_name, hive, subkey, approved in sources:
            try:
                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as k:
                    i = 0
                    while True:
                        try:
                            name, val, _ = winreg.EnumValue(k, i)
                            i += 1
                        except OSError:
                            break
                        cmd = str(val)
                        low = (name + " " + cmd).lower()
                        if any(h in low for h in ESSENTIAL_HINTS):
                            impact = "Low"
                            recommendation = "Keep Enabled"
                        elif any(h in low for h in HIGH_IMPACT_HINTS):
                            impact = "High"
                            recommendation = "Recommended to Disable"
                        else:
                            impact = "Medium"
                            recommendation = "Optional"
                        enabled = approved.get(name.lower(), True)
                        items.append({
                            "id": f"{hive_name}|{subkey}|{name}",
                            "name": name,
                            "command": cmd,
                            "location": f"{hive_name}\\{subkey}",
                            "hive": hive_name,
                            "subkey": subkey,
                            "enabled": enabled,
                            "impact": impact,
                            "recommendation": recommendation,
                            "can_toggle": hive_name == "HKCU",
                        })
            except OSError:
                continue

        appdata = (os.environ.get("APPDATA") or "").strip()
        if appdata:
            startup_dir = Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
            if startup_dir.exists():
                for p in startup_dir.iterdir():
                    if p.name.lower() == "desktop.ini":
                        continue
                    items.append({
                        "id": f"FOLDER|{p}",
                        "name": p.stem,
                        "command": str(p),
                        "location": "Startup Folder",
                        "hive": "FOLDER",
                        "subkey": str(startup_dir),
                        "enabled": True,
                        "impact": "Medium",
                        "recommendation": "Optional",
                        "can_toggle": False,
                    })

        return items

    def set_startup_enabled(self, hive_name: str, subkey: str, name: str, enabled: bool) -> dict[str, Any]:
        """Enable/Disable a Run startup item via StartupApproved\\Run (or Run32 for WOW6432Node) with Rescue backup."""
        if not name or not name.strip():
            return {"ok": False, "error": "Startup item name is required."}
        if hive_name not in ("HKCU", "HKLM"):
            return {"ok": False, "error": f"Unsupported startup hive: {hive_name}"}

        hive = winreg.HKEY_CURRENT_USER if hive_name == "HKCU" else winreg.HKEY_LOCAL_MACHINE
        is_wow64 = "wow6432node" in (subkey or "").lower()
        if hive_name == "HKCU":
            approved_subkey = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
        elif is_wow64:
            approved_subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"
        else:
            approved_subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"

        ex, old_val, old_type = _read_reg(hive_name, approved_subkey, name)
        new_bytes = bytes([0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]) if enabled else bytes([0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        try:
            with winreg.CreateKeyEx(hive, approved_subkey, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, name, 0, winreg.REG_BINARY, new_bytes)
            snap = self.store.create_rescue_snapshot(
                title=f"Startup {'Enabled' if enabled else 'Disabled'}: {name}",
                category="Startup Optimizer",
                actions=[{
                    "kind": "registry_value",
                    "label": f"StartupApproved: {name}",
                    "hive": hive_name,
                    "subkey": approved_subkey,
                    "name": name,
                    "existed": ex,
                    "old_value": old_val,
                    "reg_type": old_type if ex else winreg.REG_BINARY,
                }],
            )
            self.store.log(f"Startup item '{name}' ({hive_name}) set to {'Enabled' if enabled else 'Disabled'}")
            return {"ok": True, "name": name, "enabled": enabled, "rescue_snapshot_id": snap["id"]}
        except PermissionError:
            return {"ok": False, "error": "Administrator privileges required to modify HKLM startup items."}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    # --- Deep Optimization ---
    def list_deep_optimizations(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for t in DEEP_TWEAKS:
            ex, cur, _ = _read_reg(t["hive"], t["subkey"], t["value_name"])
            rec = t["recommended"]
            is_opt = ex and str(cur) == str(rec)
            out.append({
                "id": t["id"],
                "group": t["group"],
                "name": t["name"],
                "hive": t["hive"],
                "subkey": t["subkey"],
                "value_name": t["value_name"],
                "current": str(cur) if ex else "Default",
                "recommended": str(rec),
                "is_optimized": is_opt,
                "requires_admin": bool(t.get("requires_admin", False)),
            })
        return out

    def apply_deep_optimizations(self, tweak_ids: list[str] | None = None) -> dict[str, Any]:
        selected = [t for t in DEEP_TWEAKS if (tweak_ids is None or t["id"] in tweak_ids)]
        backup_actions: list[dict[str, Any]] = []
        applied = 0
        failed: list[str] = []

        for t in selected:
            hive = winreg.HKEY_CURRENT_USER if t["hive"] == "HKCU" else winreg.HKEY_LOCAL_MACHINE
            ex, old_val, old_type = _read_reg(t["hive"], t["subkey"], t["value_name"])
            try:
                with winreg.CreateKeyEx(hive, t["subkey"], 0, winreg.KEY_SET_VALUE) as k:
                    winreg.SetValueEx(k, t["value_name"], 0, t["reg_type"], t["recommended"])
                backup_actions.append({
                    "kind": "registry_value",
                    "label": t["name"],
                    "hive": t["hive"],
                    "subkey": t["subkey"],
                    "name": t["value_name"],
                    "existed": ex,
                    "old_value": old_val,
                    "reg_type": old_type if ex else t["reg_type"],
                })
                applied += 1
            except PermissionError:
                failed.append(f"{t['name']} (Admin required)")
            except Exception as exc:
                failed.append(f"{t['name']} ({exc})")

        snap_id = None
        if backup_actions:
            snap = self.store.create_rescue_snapshot(
                title=f"Deep Optimization ({applied} tweaks)",
                category="Deep Optimization",
                actions=backup_actions,
            )
            snap_id = snap["id"]

        self.store.log(f"Deep Optimization applied={applied}, failed={len(failed)}, rescue={snap_id}")
        return {
            "ok": applied > 0 or len(failed) == 0,
            "applied": applied,
            "failed": failed,
            "rescue_snapshot_id": snap_id,
            "items": self.list_deep_optimizations(),
        }
