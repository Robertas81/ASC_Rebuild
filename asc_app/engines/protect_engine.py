"""Protect Tab — Antivirus/Firewall Status, Security Reinforce, Browser Privacy, and DoD 5220.22-M Shredder.

Grounded in ASC.exe Ghidra findings:
- root\\SecurityCenter2 WMI check (0x86a368)
- RemoteRegistry / LimitBlankPasswordUse / AutoShareWks hardening (0x9029f0..0x902d48)
- Browser running-state check (0x798468..0x7987f4)
- Secure Deletion DOD 5220.22-M (English.lng line 270)
"""

from __future__ import annotations

import os
import winreg
from pathlib import Path
from typing import Any

from ..config_store import PortableStore
from ..win_native import (
    format_bytes,
    get_running_browsers,
    run_powershell_json,
    secure_shred_dod,
)


REINFORCE_RULES = [
    {
        "id": "sec_remotereg",
        "name": "Disable Windows Remote Registry Service",
        "desc": "Prevents remote users from modifying Windows Registry over the network.",
        "hive": "HKLM",
        "subkey": r"SYSTEM\CurrentControlSet\Services\RemoteRegistry",
        "value_name": "Start",
        "reg_type": winreg.REG_DWORD,
        "recommended": 4,
        "safe_check": lambda ex, v: ex and v == 4,
    },
    {
        "id": "sec_blankpwd",
        "name": "Restrict Remote Login Without Password",
        "desc": "Blocks network logons for local accounts with blank passwords (LimitBlankPasswordUse=1).",
        "hive": "HKLM",
        "subkey": r"SYSTEM\CurrentControlSet\Control\Lsa",
        "value_name": "LimitBlankPasswordUse",
        "reg_type": winreg.REG_DWORD,
        "recommended": 1,
        "safe_check": lambda ex, v: ex and v == 1,
    },
    {
        "id": "sec_autoshare",
        "name": "Disable Hidden Administrative Disk Shares",
        "desc": "Disables default administrative shares such as C$ and ADMIN$ (AutoShareWks=0).",
        "hive": "HKLM",
        "subkey": r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "value_name": "AutoShareWks",
        "reg_type": winreg.REG_DWORD,
        "recommended": 0,
        "safe_check": lambda ex, v: ex and v == 0,
    },
    {
        "id": "sec_uac",
        "name": "User Account Control (UAC) Enabled",
        "desc": "Ensures administrative privilege prompts remain enforced (EnableLUA=1).",
        "hive": "HKLM",
        "subkey": r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "value_name": "EnableLUA",
        "reg_type": winreg.REG_DWORD,
        "recommended": 1,
        "safe_check": lambda ex, v: ex and v == 1,
    },
    {
        "id": "sec_autoplay",
        "name": "Disable AutoPlay for Removable Drives",
        "desc": "Prevents automatic execution from USB/removable media (NoDriveTypeAutoRun=0xFF).",
        "hive": "HKCU",
        "subkey": r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        "value_name": "NoDriveTypeAutoRun",
        "reg_type": winreg.REG_DWORD,
        "recommended": 255,
        "safe_check": lambda ex, v: ex and v == 255,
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


def _dir_stats(path: Path, max_files: int = 400) -> tuple[int, int]:
    count = 0
    total = 0
    if not path.exists():
        return 0, 0
    try:
        for root, _, files in os.walk(path):
            for fn in files:
                count += 1
                try:
                    total += os.path.getsize(os.path.join(root, fn))
                except OSError:
                    pass
                if count >= max_files:
                    return count, total
    except OSError:
        pass
    return count, total


class ProtectEngine:
    def __init__(self, store: PortableStore) -> None:
        self.store = store

    def get_status(self) -> dict[str, Any]:
        av_raw = run_powershell_json(
            r"Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | Select-Object displayName, productState | ConvertTo-Json -Compress",
            timeout=8,
        )
        av_list: list[dict[str, Any]] = []
        if av_raw:
            rows = [av_raw] if isinstance(av_raw, dict) else av_raw
            for r in rows:
                st = int(r.get("productState", 0))
                enabled = ((st >> 12) & 0xF) == 1
                updated = ((st >> 4) & 0xF) == 0
                av_list.append({
                    "name": r.get("displayName", "Unknown AV"),
                    "enabled": enabled,
                    "up_to_date": updated,
                    "raw_state": hex(st),
                })

        fw_raw = run_powershell_json(
            r"Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled | ConvertTo-Json -Compress",
            timeout=8,
        )
        fw_list: list[dict[str, Any]] = []
        if fw_raw:
            rows = [fw_raw] if isinstance(fw_raw, dict) else fw_raw
            for r in rows:
                fw_list.append({
                    "profile": r.get("Name", "Unknown"),
                    "enabled": bool(r.get("Enabled") in (True, 1, "True")),
                })

        reinforce = self.audit_reinforce()
        browsers = self.inspect_browsers()

        av_ok = any(a["enabled"] for a in av_list)
        fw_ok = bool(fw_list) and all(f["enabled"] for f in fw_list)
        weak_count = sum(1 for r in reinforce if not r["protected"])

        return {
            "antivirus": {"ok": av_ok, "products": av_list},
            "firewall": {"ok": fw_ok, "profiles": fw_list},
            "reinforce": reinforce,
            "weakness_count": weak_count,
            "browsers": browsers,
            "running_browsers": get_running_browsers(),
        }

    def audit_reinforce(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for rule in REINFORCE_RULES:
            ex, cur, _ = _read_reg(rule["hive"], rule["subkey"], rule["value_name"])
            ok = rule["safe_check"](ex, cur)
            out.append({
                "id": rule["id"],
                "name": rule["name"],
                "desc": rule["desc"],
                "hive": rule["hive"],
                "target": f"{rule['hive']}\\{rule['subkey']}\\{rule['value_name']}",
                "current": str(cur) if ex else "Not Set",
                "recommended": str(rule["recommended"]),
                "protected": ok,
                "requires_admin": rule["hive"] == "HKLM",
            })
        return out

    def apply_reinforce(self, rule_ids: list[str] | None = None) -> dict[str, Any]:
        targets = [r for r in REINFORCE_RULES if (rule_ids is None or r["id"] in rule_ids)]
        backup_actions: list[dict[str, Any]] = []
        applied = 0
        failed: list[str] = []

        for r in targets:
            hive = winreg.HKEY_CURRENT_USER if r["hive"] == "HKCU" else winreg.HKEY_LOCAL_MACHINE
            ex, old_val, old_type = _read_reg(r["hive"], r["subkey"], r["value_name"])
            try:
                with winreg.CreateKeyEx(hive, r["subkey"], 0, winreg.KEY_SET_VALUE) as k:
                    winreg.SetValueEx(k, r["value_name"], 0, r["reg_type"], r["recommended"])
                backup_actions.append({
                    "kind": "registry_value",
                    "label": r["name"],
                    "hive": r["hive"],
                    "subkey": r["subkey"],
                    "name": r["value_name"],
                    "existed": ex,
                    "old_value": old_val,
                    "reg_type": old_type if ex else r["reg_type"],
                })
                applied += 1
            except PermissionError:
                failed.append(f"{r['name']} (Administrator privileges required)")
            except Exception as exc:
                failed.append(f"{r['name']} ({exc})")

        snap_id = None
        if backup_actions:
            snap = self.store.create_rescue_snapshot(
                title=f"Security Reinforce ({applied} policies)",
                category="Security Reinforce",
                actions=backup_actions,
            )
            snap_id = snap["id"]

        self.store.log(f"Security Reinforce applied={applied}, failed={len(failed)}, rescue={snap_id}")
        return {
            "ok": applied > 0 or len(failed) == 0,
            "applied": applied,
            "failed": failed,
            "rescue_snapshot_id": snap_id,
            "reinforce": self.audit_reinforce(),
        }

    def inspect_browsers(self) -> list[dict[str, Any]]:
        raw_local = (os.environ.get("LOCALAPPDATA") or "").strip()
        if not raw_local:
            return []
        local_app = Path(raw_local)
        if not local_app.exists():
            return []

        running = set(get_running_browsers())
        candidates: list[tuple[str, str, list[Path]]] = [
            ("Microsoft Edge", "Microsoft Edge", [local_app / "Microsoft" / "Edge" / "User Data" / "Default" / "Cache" / "Cache_Data"]),
            ("Google Chrome", "Google Chrome", [local_app / "Google" / "Chrome" / "User Data" / "Default" / "Cache" / "Cache_Data"]),
            ("Brave", "Brave", [local_app / "BraveSoftware" / "Brave-Browser" / "User Data" / "Default" / "Cache" / "Cache_Data"]),
            ("Opera", "Opera", [local_app / "Opera Software" / "Opera Stable" / "Cache"]),
        ]
        ff_root = local_app / "Mozilla" / "Firefox" / "Profiles"
        if ff_root.exists():
            ff_caches = [prof / "cache2" / "entries" for prof in ff_root.iterdir() if (prof / "cache2" / "entries").exists()]
            if ff_caches:
                candidates.append(("Mozilla Firefox", "Mozilla Firefox", ff_caches))

        rows: list[dict[str, Any]] = []
        for name, running_key, cache_dirs in candidates:
            existing_parents = [c for c in cache_dirs if c.parent.exists()]
            if not existing_parents:
                continue
            total_cnt = 0
            total_sz = 0
            for cdir in existing_parents:
                cnt, sz = _dir_stats(cdir)
                total_cnt += cnt
                total_sz += sz
            rows.append({
                "name": name,
                "installed": True,
                "running": running_key in running,
                "cache_paths": [str(c) for c in existing_parents],
                "trace_count": total_cnt,
                "cache_bytes": total_sz,
                "cache_fmt": format_bytes(total_sz),
            })
        return rows

    def clean_browser_cache(self, browser_name: str) -> dict[str, Any]:
        browsers = self.inspect_browsers()
        target = next((b for b in browsers if b["name"].lower() == browser_name.lower()), None)
        if not target:
            return {"ok": False, "error": "Browser profile not found"}
        if target["running"]:
            return {"ok": False, "error": f"{target['name']} is currently running. Close it first to sweep completely."}
        deleted = 0
        freed = 0
        for cp in target.get("cache_paths", []):
            cache_dir = Path(cp)
            if not cache_dir.exists():
                continue
            for root, _, files in os.walk(cache_dir):
                for fn in files:
                    fp = os.path.join(root, fn)
                    try:
                        if os.path.islink(fp):
                            continue
                        sz = os.path.getsize(fp)
                        os.remove(fp)
                        deleted += 1
                        freed += sz
                    except OSError:
                        continue
        self.store.log(f"Browser Privacy Sweep ({target['name']}): {deleted} files, {format_bytes(freed)} freed")
        return {"ok": True, "browser": target["name"], "deleted": deleted, "freed_fmt": format_bytes(freed)}

    def shred_file(self, path: str) -> dict[str, Any]:
        res = secure_shred_dod(path, allow_windows_temp=False)
        if res.get("ok"):
            self.store.log(f"File Shredder (DoD 5220.22-M 3-pass): shredded {path} ({format_bytes(res.get('bytes_shredded', 0))})")
        return res
