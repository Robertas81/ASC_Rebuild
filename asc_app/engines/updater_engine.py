"""Software Updater Tab — Installed software registry inventory + winget outdated check & update.

Mirrors ASC 20's Software Updater (AppsUpdater.exe / SoftwareUpdater_M).
"""

from __future__ import annotations

import re
import shutil
import subprocess
import winreg
from typing import Any

from ..config_store import PortableStore
from ..win_native import CREATE_NO_WINDOW

# Strict winget package ID allowlist (prevents leading-hyphen flag injection or control chars)
WINGET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,127}$")
SEP_LINE_RE = re.compile(r"^[\-\u2500]{10,}$")


class SoftwareUpdaterEngine:
    def __init__(self, store: PortableStore) -> None:
        self.store = store

    def list_installed_apps(self) -> list[dict[str, Any]]:
        roots = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ]
        seen: set[str] = set()
        apps: list[dict[str, Any]] = []
        for hive, subkey in roots:
            try:
                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as k:
                    i = 0
                    while True:
                        try:
                            sk_name = winreg.EnumKey(k, i)
                            i += 1
                        except OSError:
                            break
                        try:
                            with winreg.OpenKey(k, sk_name, 0, winreg.KEY_READ) as app_k:
                                name, _ = winreg.QueryValueEx(app_k, "DisplayName")
                                name = str(name).strip()
                                if not name or name.lower() in seen:
                                    continue
                                seen.add(name.lower())
                                try:
                                    ver = str(winreg.QueryValueEx(app_k, "DisplayVersion")[0]).strip()
                                except OSError:
                                    ver = ""
                                try:
                                    pub = str(winreg.QueryValueEx(app_k, "Publisher")[0]).strip()
                                except OSError:
                                    pub = ""
                                try:
                                    dt = str(winreg.QueryValueEx(app_k, "InstallDate")[0]).strip()
                                except OSError:
                                    dt = ""
                                apps.append({
                                    "name": name,
                                    "version": ver or "—",
                                    "publisher": pub or "Unknown",
                                    "install_date": dt or "—",
                                })
                        except OSError:
                            continue
            except OSError:
                continue
        apps.sort(key=lambda x: x["name"].lower())
        return apps

    def check_outdated(self) -> dict[str, Any]:
        """Use built-in Windows winget CLI to detect outdated third-party packages."""
        installed = self.list_installed_apps()
        winget = shutil.which("winget")
        outdated: list[dict[str, Any]] = []
        note = ""

        if not winget:
            note = "winget CLI not found on PATH; showing local installed software inventory only."
            return {
                "ok": True,
                "winget_available": False,
                "note": note,
                "outdated": [],
                "installed_count": len(installed),
                "installed": installed,
            }

        try:
            proc = subprocess.run(
                [winget, "upgrade", "--accept-source-agreements", "--disable-interactivity"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=25,
                creationflags=CREATE_NO_WINDOW,
            )
            # Strip carriage-return spinner frames before parsing
            raw_lines = [ln.split("\r")[-1].rstrip() for ln in proc.stdout.splitlines()]
            lines = [ln for ln in raw_lines if ln.strip()]

            sep_idx = -1
            for idx, ln in enumerate(lines):
                if SEP_LINE_RE.match(ln.strip()):
                    sep_idx = idx
                    break

            if sep_idx >= 1:
                header = lines[sep_idx - 1]
                # Try English columns first, fallback to whitespace-separated header tokens
                id_col = header.find("Id")
                ver_col = header.find("Version")
                avail_col = header.find("Available")
                src_col = header.find("Source")

                if id_col > 0 and ver_col > id_col and avail_col > ver_col:
                    for ln in lines[sep_idx + 1 :]:
                        low = ln.lower()
                        if "upgrades available" in low or low.startswith("the following") or ln.startswith("-"):
                            break
                        name = ln[:id_col].strip()
                        pkg_id = ln[id_col:ver_col].strip()
                        cur_ver = ln[ver_col:avail_col].strip()
                        avail_ver = (ln[avail_col:src_col] if src_col > avail_col else ln[avail_col:]).strip()
                        if pkg_id and WINGET_ID_RE.match(pkg_id) and avail_ver and not self.store.is_ignored("updater", pkg_id):
                            outdated.append({
                                "name": name or pkg_id,
                                "id": pkg_id,
                                "current_version": cur_ver or "—",
                                "available_version": avail_ver,
                            })
                else:
                    # Locale-independent fallback: parse right-aligned tokens (Id Version Available [Source])
                    for ln in lines[sep_idx + 1 :]:
                        parts = re.split(r"\s{2,}", ln.strip())
                        if len(parts) >= 4 and WINGET_ID_RE.match(parts[1]):
                            name, pkg_id, cur_ver, avail_ver = parts[0], parts[1], parts[2], parts[3]
                            if not self.store.is_ignored("updater", pkg_id):
                                outdated.append({
                                    "name": name,
                                    "id": pkg_id,
                                    "current_version": cur_ver,
                                    "available_version": avail_ver,
                                })
        except subprocess.TimeoutExpired:
            note = "winget check timed out; try refreshing."
        except Exception as exc:
            note = f"winget check error: {exc}"

        self.store.log(f"Software Updater checked: {len(installed)} installed, {len(outdated)} outdated")
        return {
            "ok": True,
            "winget_available": True,
            "note": note,
            "outdated": outdated,
            "installed_count": len(installed),
            "installed": installed,
        }

    def upgrade_package(self, package_id: str) -> dict[str, Any]:
        winget = shutil.which("winget")
        if not winget:
            return {"ok": False, "error": "winget is not installed"}
        if not isinstance(package_id, str) or not WINGET_ID_RE.match(package_id):
            return {"ok": False, "error": "Invalid package ID format"}
        try:
            proc = subprocess.run(
                [
                    winget, "upgrade", "--id", package_id, "--exact", "--silent",
                    "--accept-package-agreements", "--accept-source-agreements",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
                creationflags=CREATE_NO_WINDOW,
            )
            ok = proc.returncode == 0
            self.store.log(f"Software Updater upgrade {package_id}: exit={proc.returncode}")
            return {
                "ok": ok,
                "package_id": package_id,
                "output": (proc.stdout or proc.stderr)[-600:],
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
