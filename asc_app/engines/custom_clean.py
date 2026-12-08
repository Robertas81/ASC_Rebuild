"""Custom Clean Tab — Duplicate File Finder, Large File Finder, and App/System Junk Inspector.

Mirrors ASC 20's TFrmClean / TfrmClonedFilesScannerMain (History.txt v20.0 + ASC.log).
"""

from __future__ import annotations

import hashlib
import os
from collections import defaultdict
from pathlib import Path
from typing import Any

from ..config_store import PortableStore
from ..win_native import (
    format_bytes,
    get_logical_drives,
    is_protected_system_path,
    send_to_recycle_bin,
)

SKIP_DIRS = {
    "windows",
    "$recycle.bin",
    "system volume information",
    "program files",
    "program files (x86)",
    "programdata",
    "appdata",
    ".git",
    "node_modules",
}


def _file_hash(path: str, limit_bytes: int | None = None) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            remaining = limit_bytes
            while True:
                chunk_size = 65536 if remaining is None else min(65536, remaining)
                if chunk_size <= 0:
                    break
                data = fh.read(chunk_size)
                if not data:
                    break
                h.update(data)
                if remaining is not None:
                    remaining -= len(data)
        return h.hexdigest()
    except OSError:
        return None


class CustomCleanEngine:
    def __init__(self, store: PortableStore) -> None:
        self.store = store

    def get_drives(self) -> dict[str, Any]:
        drives = get_logical_drives()
        user_home = (os.environ.get("USERPROFILE") or "").strip()
        quick_folders: list[dict[str, str]] = []
        if user_home and os.path.isdir(user_home):
            for name in ("Downloads", "Documents", "Desktop", "Pictures", "Videos"):
                p = os.path.join(user_home, name)
                if os.path.isdir(p):
                    quick_folders.append({"name": name, "path": p})
        return {"drives": drives, "quick_folders": quick_folders}

    def scan_large_files(
        self,
        root_path: str,
        min_size_mb: float = 50.0,
        max_results: int = 150,
    ) -> dict[str, Any]:
        if not root_path or not root_path.strip():
            return {"ok": False, "error": "Target folder path is required."}
        root = Path(root_path.strip())
        if not root.exists() or not root.is_dir():
            return {"ok": False, "error": f"Folder not found: {root_path}"}
        min_bytes = int(max(1.0, min_size_mb) * 1024 * 1024)
        found: list[dict[str, Any]] = []
        scanned_files = 0
        max_scan = 25000
        capped = False

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIRS]
            for fn in filenames:
                scanned_files += 1
                if scanned_files > max_scan:
                    capped = True
                    break
                fp = os.path.join(dirpath, fn)
                try:
                    if os.path.islink(fp):
                        continue
                    st = os.stat(fp)
                    if st.st_size >= min_bytes:
                        found.append({
                            "name": fn,
                            "path": fp,
                            "ext": os.path.splitext(fn)[1].lower() or "(none)",
                            "size": int(st.st_size),
                            "size_fmt": format_bytes(st.st_size),
                            "modified": int(st.st_mtime),
                        })
                except OSError:
                    continue
            if capped:
                break

        found.sort(key=lambda x: x["size"], reverse=True)
        found = found[:max_results]
        total_bytes = sum(x["size"] for x in found)
        self.store.log(f"Custom Clean Large Files ({root_path}, >={min_size_mb}MB): {len(found)} files ({format_bytes(total_bytes)})")
        return {
            "ok": True,
            "root": str(root),
            "scanned_files": min(scanned_files, max_scan),
            "capped": capped,
            "count": len(found),
            "total_bytes": total_bytes,
            "total_fmt": format_bytes(total_bytes),
            "items": found,
        }

    def scan_duplicate_files(
        self,
        root_path: str,
        min_size_kb: int = 10,
        max_groups: int = 100,
    ) -> dict[str, Any]:
        """Multi-pass duplicate finder: exact size -> 16KB prefix SHA-256 -> full SHA-256 (skips hardlinks)."""
        if not root_path or not root_path.strip():
            return {"ok": False, "error": "Target folder path is required."}
        root = Path(root_path.strip())
        if not root.exists() or not root.is_dir():
            return {"ok": False, "error": f"Folder not found: {root_path}"}
        min_bytes = max(1, min_size_kb) * 1024
        by_size: dict[int, list[str]] = defaultdict(list)
        seen_inodes: set[tuple[int, int]] = set()
        scanned = 0
        max_scan = 20000
        capped = False

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIRS]
            for fn in filenames:
                scanned += 1
                if scanned > max_scan:
                    capped = True
                    break
                fp = os.path.join(dirpath, fn)
                try:
                    if os.path.islink(fp):
                        continue
                    st = os.stat(fp)
                    if st.st_size < min_bytes:
                        continue
                    if st.st_ino:
                        key = (int(st.st_dev), int(st.st_ino))
                        if key in seen_inodes:
                            continue
                        seen_inodes.add(key)
                    by_size[int(st.st_size)].append(fp)
                except OSError:
                    continue
            if capped:
                break

        # Pass 2: 16KB prefix hash
        by_partial: dict[tuple[int, str], list[str]] = defaultdict(list)
        for sz, paths in by_size.items():
            if len(paths) < 2:
                continue
            for fp in paths:
                ph = _file_hash(fp, limit_bytes=16384)
                if ph:
                    by_partial[(sz, ph)].append(fp)

        # Pass 3: full SHA-256
        by_full: dict[str, list[str]] = defaultdict(list)
        sizes_map: dict[str, int] = {}
        for (sz, _), paths in by_partial.items():
            if len(paths) < 2:
                continue
            for fp in paths:
                fh = _file_hash(fp)
                if fh:
                    by_full[fh].append(fp)
                    sizes_map[fh] = sz

        groups: list[dict[str, Any]] = []
        for digest, paths in by_full.items():
            if len(paths) < 2:
                continue
            paths.sort()
            sz = sizes_map[digest]
            wasted = sz * (len(paths) - 1)
            groups.append({
                "sha256": digest[:16],
                "size": sz,
                "size_fmt": format_bytes(sz),
                "wasted_bytes": wasted,
                "wasted_fmt": format_bytes(wasted),
                "files": [
                    {
                        "path": p,
                        "name": os.path.basename(p),
                        "recommended_keep": idx == 0,
                    }
                    for idx, p in enumerate(paths)
                ],
            })

        groups.sort(key=lambda g: g["wasted_bytes"], reverse=True)
        groups = groups[:max_groups]
        wasted_bytes = sum(g["wasted_bytes"] for g in groups)
        self.store.log(f"Custom Clean Duplicates ({root_path}): {len(groups)} groups, {format_bytes(wasted_bytes)} reclaimable")
        return {
            "ok": True,
            "root": str(root),
            "scanned_files": min(scanned, max_scan),
            "capped": capped,
            "group_count": len(groups),
            "wasted_bytes": wasted_bytes,
            "wasted_fmt": format_bytes(wasted_bytes),
            "groups": groups,
        }

    def delete_files_safe(self, paths: list[str]) -> dict[str, Any]:
        deleted = 0
        freed = 0
        failed: list[str] = []
        for p in paths:
            if not isinstance(p, str):
                continue
            blocked, reason = is_protected_system_path(p, allow_windows_temp=False)
            if blocked:
                failed.append(f"{p} ({reason})")
                continue
            if not os.path.isfile(p):
                failed.append(f"{p} (not a regular file)")
                continue
            sz = os.path.getsize(p)
            if send_to_recycle_bin(p):
                deleted += 1
                freed += sz
            else:
                failed.append(p)
        self.store.log(f"Custom Clean recycled {deleted} files ({format_bytes(freed)}), failed={len(failed)}")
        return {
            "ok": len(failed) == 0,
            "deleted": deleted,
            "freed_bytes": freed,
            "freed_fmt": format_bytes(freed),
            "failed": failed,
        }
