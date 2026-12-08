"""Direct Windows Win32 / ctypes helpers matching ASC.exe native capabilities.

Covers:
- GlobalMemoryStatusEx (RAM telemetry)
- GetSystemTimes (CPU usage)
- GetLogicalDriveStringsW & GetDiskFreeSpaceExW (Multi-drive Disk telemetry)
- iphlpapi.GetIfTable (Network Rx/Tx octets with transient-error protection)
- psapi.EmptyWorkingSet (RAM Cleaner, matching ASC.exe @ 0x586f20)
- SHFileOperationW (Safe deletion to Recycle Bin with explicit x86/x64 packing)
- Protected system-path & symlink/reparse-point safety guards
- Process enumeration, termination, and self-excluding running browser detection
- Power plan get/set (matching PowerConfig.dll)
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import json
import os
import re
import subprocess
import time
from typing import Any

CREATE_NO_WINDOW = 0x08000000
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)
iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)


# --- Structures ---

class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wintypes.DWORD),
        ("dwMemoryLoad", wintypes.DWORD),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


class FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", wintypes.DWORD),
        ("dwHighDateTime", wintypes.DWORD),
    ]


class SHFILEOPSTRUCTW(ctypes.Structure):
    # Windows SDK uses pshpack1.h on 32-bit x86 only; x64 uses default 8-byte alignment
    if ctypes.sizeof(ctypes.c_void_p) == 4:
        _pack_ = 1
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("wFunc", wintypes.UINT),
        ("pFrom", wintypes.LPCWSTR),
        ("pTo", wintypes.LPCWSTR),
        ("fFlags", ctypes.c_uint16),
        ("fAnyOperationsAborted", wintypes.BOOL),
        ("hNameMappings", ctypes.c_void_p),
        ("lpszProgressTitle", wintypes.LPCWSTR),
    ]


class MIB_IFROW(ctypes.Structure):
    _fields_ = [
        ("wszName", ctypes.c_wchar * 256),
        ("dwIndex", wintypes.DWORD),
        ("dwType", wintypes.DWORD),
        ("dwMtu", wintypes.DWORD),
        ("dwSpeed", wintypes.DWORD),
        ("dwPhysAddrLen", wintypes.DWORD),
        ("bPhysAddr", ctypes.c_ubyte * 8),
        ("dwAdminStatus", wintypes.DWORD),
        ("dwOperStatus", wintypes.DWORD),
        ("dwLastChange", wintypes.DWORD),
        ("dwInOctets", wintypes.DWORD),
        ("dwInUcastPkts", wintypes.DWORD),
        ("dwInNUcastPkts", wintypes.DWORD),
        ("dwInDiscards", wintypes.DWORD),
        ("dwInErrors", wintypes.DWORD),
        ("dwInUnknownProtos", wintypes.DWORD),
        ("dwOutOctets", wintypes.DWORD),
        ("dwOutUcastPkts", wintypes.DWORD),
        ("dwOutNUcastPkts", wintypes.DWORD),
        ("dwOutDiscards", wintypes.DWORD),
        ("dwOutErrors", wintypes.DWORD),
        ("dwOutQLen", wintypes.DWORD),
        ("dwDescrLen", wintypes.DWORD),
        ("bDescr", ctypes.c_char * 256),
    ]


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


# Explicit Win32 signatures (prevents 64-bit pointer/return truncation)
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32FirstW.restype = wintypes.BOOL
kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.restype = wintypes.BOOL
kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.TerminateProcess.restype = wintypes.BOOL
kernel32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(MEMORYSTATUSEX)]
kernel32.GlobalMemoryStatusEx.restype = wintypes.BOOL
kernel32.GetSystemTimes.argtypes = [
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
]
kernel32.GetSystemTimes.restype = wintypes.BOOL
kernel32.GetLogicalDriveStringsW.argtypes = [wintypes.DWORD, wintypes.LPWSTR]
kernel32.GetLogicalDriveStringsW.restype = wintypes.DWORD
kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
kernel32.GetDriveTypeW.restype = wintypes.UINT
kernel32.GetDiskFreeSpaceExW.argtypes = [
    wintypes.LPCWSTR,
    ctypes.POINTER(ctypes.c_uint64),
    ctypes.POINTER(ctypes.c_uint64),
    ctypes.POINTER(ctypes.c_uint64),
]
kernel32.GetDiskFreeSpaceExW.restype = wintypes.BOOL
kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
kernel32.GetFileAttributesW.restype = wintypes.DWORD

psapi.EmptyWorkingSet.argtypes = [wintypes.HANDLE]
psapi.EmptyWorkingSet.restype = wintypes.BOOL
psapi.GetProcessMemoryInfo.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
    wintypes.DWORD,
]
psapi.GetProcessMemoryInfo.restype = wintypes.BOOL

shell32.IsUserAnAdmin.argtypes = []
shell32.IsUserAnAdmin.restype = wintypes.BOOL
shell32.SHFileOperationW.argtypes = [ctypes.POINTER(SHFILEOPSTRUCTW)]
shell32.SHFileOperationW.restype = ctypes.c_int

iphlpapi.GetIfTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL]
iphlpapi.GetIfTable.restype = wintypes.DWORD


def is_admin() -> bool:
    try:
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def format_bytes(num_bytes: int | float) -> str:
    val = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.1f} TB"


def _is_reparse_point(path: str) -> bool:
    attrs = kernel32.GetFileAttributesW(path)
    if attrs == INVALID_FILE_ATTRIBUTES:
        return False
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def is_protected_system_path(path: str, allow_windows_temp: bool = False) -> tuple[bool, str]:
    """Validate whether a target path is unsafe to delete or shred.

    Blocks empty paths, UNC/device paths, drive roots, symlinks/reparse points,
    and Windows/Program Files/ProgramData trees (optionally permitting %WINDIR%\\Temp).
    """
    if not path or not path.strip():
        return True, "Empty file path"
    raw = path.strip()
    if raw.startswith("\\\\"):
        return True, "UNC and Win32 device paths are not permitted"
    if os.path.islink(raw) or _is_reparse_point(raw):
        return True, "Symlinks and junction/reparse points are not permitted"

    real = os.path.normcase(os.path.realpath(raw))
    if real.startswith("\\\\"):
        return True, "Resolved path points to a UNC or device location"

    # Reject drive root (e.g. C:\)
    drive, tail = os.path.splitdrive(real)
    if not drive or tail in ("", "\\", "/"):
        return True, "Drive root paths cannot be modified"

    windir = os.path.normcase(os.path.realpath(os.environ.get("WINDIR") or r"C:\Windows"))
    win_temp = os.path.normcase(os.path.join(windir, "Temp"))
    if allow_windows_temp and (real.startswith(win_temp + os.sep)):
        return False, ""

    protected_roots = [windir]
    for env_key in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"):
        val = (os.environ.get(env_key) or "").strip()
        if val:
            protected_roots.append(os.path.normcase(os.path.realpath(val)))

    for root in protected_roots:
        if real == root or real.startswith(root + os.sep):
            return True, f"Refusing to modify files inside protected system directory: {root}"

    return False, ""


def get_memory_status() -> dict[str, Any]:
    ms = MEMORYSTATUSEX()
    ms.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    kernel32.GlobalMemoryStatusEx(ctypes.byref(ms))
    used = ms.ullTotalPhys - ms.ullAvailPhys
    return {
        "load_pct": int(ms.dwMemoryLoad),
        "total_bytes": int(ms.ullTotalPhys),
        "avail_bytes": int(ms.ullAvailPhys),
        "used_bytes": int(used),
        "total_fmt": format_bytes(ms.ullTotalPhys),
        "used_fmt": format_bytes(used),
        "avail_fmt": format_bytes(ms.ullAvailPhys),
    }


def _ft_to_int(ft: FILETIME) -> int:
    return (ft.dwHighDateTime << 32) | ft.dwLowDateTime


def get_system_cpu_times() -> tuple[int, int, int]:
    idle = FILETIME()
    kernel = FILETIME()
    user = FILETIME()
    kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user))
    return _ft_to_int(idle), _ft_to_int(kernel), _ft_to_int(user)


def get_logical_drives() -> list[dict[str, Any]]:
    """Enumerate all fixed and removable Windows drives via GetLogicalDriveStringsW."""
    buf_len = 256
    buf = ctypes.create_unicode_buffer(buf_len)
    length = kernel32.GetLogicalDriveStringsW(buf_len - 1, buf)
    if length >= buf_len:
        buf_len = length + 2
        buf = ctypes.create_unicode_buffer(buf_len)
        length = kernel32.GetLogicalDriveStringsW(buf_len - 1, buf)
    if length == 0:
        return []
    # Slice the underlying c_wchar array directly (buf.value stops at the first NUL!)
    drives_raw = buf[:length].split("\x00")
    result: list[dict[str, Any]] = []
    for drv in drives_raw:
        if not drv:
            continue
        dtype = kernel32.GetDriveTypeW(drv)
        if dtype not in (2, 3):  # DRIVE_REMOVABLE=2, DRIVE_FIXED=3
            continue
        free_avail = ctypes.c_uint64(0)
        total_bytes = ctypes.c_uint64(0)
        total_free = ctypes.c_uint64(0)
        ok = kernel32.GetDiskFreeSpaceExW(
            drv,
            ctypes.byref(free_avail),
            ctypes.byref(total_bytes),
            ctypes.byref(total_free),
        )
        if not ok or total_bytes.value == 0:
            continue
        used = total_bytes.value - total_free.value
        pct = round((used / total_bytes.value) * 100.0, 1)
        result.append({
            "drive": drv.rstrip("\\"),
            "root": drv,
            "type": "Fixed" if dtype == 3 else "Removable",
            "total_bytes": int(total_bytes.value),
            "free_bytes": int(total_free.value),
            "used_bytes": int(used),
            "used_pct": pct,
            "total_fmt": format_bytes(total_bytes.value),
            "free_fmt": format_bytes(total_free.value),
            "used_fmt": format_bytes(used),
        })
    return result


def get_network_octets() -> tuple[int, int] | None:
    """Return total (rx_bytes, tx_bytes) across operational non-loopback interfaces, or None on error."""
    ERROR_INSUFFICIENT_BUFFER = 122
    size = wintypes.DWORD(0)
    iphlpapi.GetIfTable(None, ctypes.byref(size), False)
    if size.value == 0:
        return None
    for _ in range(2):
        buf = ctypes.create_string_buffer(size.value)
        res = iphlpapi.GetIfTable(buf, ctypes.byref(size), False)
        if res == 0:
            break
        if res != ERROR_INSUFFICIENT_BUFFER or size.value == 0:
            return None
    else:
        return None

    num_entries = ctypes.c_uint32.from_buffer(buf, 0).value
    row_size = ctypes.sizeof(MIB_IFROW)
    rx = 0
    tx = 0
    for i in range(num_entries):
        offset = 4 + i * row_size
        if offset + row_size > len(buf):
            break
        row = MIB_IFROW.from_buffer(buf, offset)
        # Skip loopback (24), tunnel (131), and non-operational adapters
        if row.dwType in (24, 131) or row.dwOperStatus < 4:
            continue
        rx += int(row.dwInOctets)
        tx += int(row.dwOutOctets)
    return rx, tx


def list_processes() -> list[dict[str, Any]]:
    """Enumerate running processes with PID, PPID, name, threads, and WorkingSet RAM."""
    TH32CS_SNAPPROCESS = 0x00000002
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_VM_READ = 0x0010

    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == wintypes.HANDLE(-1).value or not snap:
        return []
    procs: list[dict[str, Any]] = []
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if not kernel32.Process32FirstW(snap, ctypes.byref(pe)):
            return []
        while True:
            pid = int(pe.th32ProcessID)
            ppid = int(pe.th32ParentProcessID)
            name = pe.szExeFile
            ram_bytes = 0
            if pid > 4:
                h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid)
                if not h:
                    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                if h:
                    try:
                        pmc = PROCESS_MEMORY_COUNTERS()
                        pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
                        if psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
                            ram_bytes = int(pmc.WorkingSetSize)
                    finally:
                        kernel32.CloseHandle(h)
            procs.append({
                "pid": pid,
                "ppid": ppid,
                "name": name,
                "threads": int(pe.cntThreads),
                "ram_bytes": ram_bytes,
                "ram_fmt": format_bytes(ram_bytes),
            })
            if not kernel32.Process32NextW(snap, ctypes.byref(pe)):
                break
    finally:
        kernel32.CloseHandle(snap)
    return procs


def _collect_descendant_pids(procs: list[dict[str, Any]], root_pid: int) -> set[int]:
    children: dict[int, list[int]] = {}
    for p in procs:
        children.setdefault(p["ppid"], []).append(p["pid"])
    excluded = {root_pid}
    stack = [root_pid]
    while stack:
        cur = stack.pop()
        for child in children.get(cur, ()):
            if child not in excluded:
                excluded.add(child)
                stack.append(child)
    return excluded


def get_running_browsers() -> list[str]:
    """Detect running user browsers (ASC.exe @ 0x798468..0x7987f4), excluding this app's own Edge host."""
    targets = {
        "chrome.exe": "Google Chrome",
        "msedge.exe": "Microsoft Edge",
        "firefox.exe": "Mozilla Firefox",
        "opera.exe": "Opera",
        "vivaldi.exe": "Vivaldi",
        "brave.exe": "Brave",
        "waterfox.exe": "Waterfox",
        "palemoon.exe": "Pale Moon",
    }
    procs = list_processes()
    excluded_pids: set[int] = set()
    app_browser_pid_raw = (os.environ.get("ASC_APP_BROWSER_PID") or "").strip()
    if app_browser_pid_raw.isdigit():
        excluded_pids = _collect_descendant_pids(procs, int(app_browser_pid_raw))

    found: set[str] = set()
    for p in procs:
        if p["pid"] in excluded_pids:
            continue
        key = p["name"].lower()
        if key in targets:
            found.add(targets[key])
    return sorted(found)


def clean_ram_working_sets() -> dict[str, Any]:
    """Trim working sets of accessible processes via psapi.EmptyWorkingSet (ASC.exe @ 0x586f20)."""
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_SET_QUOTA = 0x0100

    before = get_memory_status()
    trimmed_count = 0
    my_pid = os.getpid()

    for p in list_processes():
        pid = p["pid"]
        if pid <= 4 or pid == my_pid:
            continue
        h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA, False, pid)
        if not h:
            continue
        try:
            if psapi.EmptyWorkingSet(h):
                trimmed_count += 1
        finally:
            kernel32.CloseHandle(h)

    time.sleep(0.15)
    after = get_memory_status()
    released = max(0, after["avail_bytes"] - before["avail_bytes"])
    return {
        "ok": True,
        "processes_trimmed": trimmed_count,
        "before_used_bytes": before["used_bytes"],
        "after_used_bytes": after["used_bytes"],
        "released_bytes": released,
        "released_fmt": format_bytes(released),
        "before_pct": before["load_pct"],
        "after_pct": after["load_pct"],
    }


def terminate_process(pid: int) -> dict[str, Any]:
    PROTECTED = {"system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe", "explorer.exe"}
    if pid <= 4 or pid == os.getpid():
        return {"ok": False, "error": "Cannot terminate protected system or self process"}
    for p in list_processes():
        if p["pid"] == pid and p["name"].lower() in PROTECTED:
            return {"ok": False, "error": f"Refusing to terminate protected Windows process: {p['name']}"}
    PROCESS_TERMINATE = 0x0001
    h = kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if not h:
        return {"ok": False, "error": "Access denied (elevated privilege required)"}
    try:
        ok = bool(kernel32.TerminateProcess(h, 1))
        return {"ok": ok, "error": None if ok else "TerminateProcess failed"}
    finally:
        kernel32.CloseHandle(h)


def send_to_recycle_bin(path: str) -> bool:
    """Move file to Windows Recycle Bin safely via SHFileOperationW."""
    FO_DELETE = 3
    FOF_ALLOWUNDO = 0x0040
    FOF_NOCONFIRMATION = 0x0010
    FOF_SILENT = 0x0004
    FOF_NOERRORUI = 0x0400

    blocked, _ = is_protected_system_path(path, allow_windows_temp=True)
    if blocked:
        return False
    abs_path = os.path.realpath(path)
    if not os.path.isfile(abs_path):
        return False
    op = SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    op.pFrom = abs_path + "\0\0"
    op.pTo = None
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    res = shell32.SHFileOperationW(ctypes.byref(op))
    return res == 0 and not op.fAnyOperationsAborted


def secure_shred_dod(path: str, allow_windows_temp: bool = False) -> dict[str, Any]:
    """DoD 5220.22-M 3-pass overwrite (0x00, 0xFF, random) + unlink."""
    blocked, reason = is_protected_system_path(path, allow_windows_temp=allow_windows_temp)
    if blocked:
        return {"ok": False, "error": reason}
    abs_path = os.path.realpath(path)
    if not os.path.isfile(abs_path):
        return {"ok": False, "error": "Target is not a regular file"}
    try:
        size = os.path.getsize(abs_path)
        chunk = 65536
        with open(abs_path, "r+b", buffering=0) as fh:
            for pass_idx in range(3):
                fh.seek(0)
                remaining = size
                while remaining > 0:
                    n = min(chunk, remaining)
                    if pass_idx == 0:
                        fh.write(b"\x00" * n)
                    elif pass_idx == 1:
                        fh.write(b"\xff" * n)
                    else:
                        fh.write(os.urandom(n))
                    remaining -= n
                fh.flush()
                os.fsync(fh.fileno())
        os.remove(abs_path)
        return {"ok": True, "bytes_shredded": size, "passes": 3}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def open_in_explorer(path: str) -> bool:
    if not path or not path.strip():
        return False
    abs_path = os.path.abspath(path.strip())
    try:
        if os.path.isfile(abs_path):
            subprocess.Popen(["explorer.exe", f"/select,{abs_path}"])
        elif os.path.isdir(abs_path):
            subprocess.Popen(["explorer.exe", abs_path])
        else:
            parent = os.path.dirname(abs_path)
            if parent and os.path.isdir(parent):
                subprocess.Popen(["explorer.exe", parent])
            else:
                return False
        return True
    except Exception:
        return False


def run_powershell_json(script: str, timeout: int = 12) -> Any:
    """Run a bounded read-only PowerShell snippet returning JSON."""
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
        out = proc.stdout.strip()
        if not out:
            return None
        return json.loads(out)
    except Exception:
        return None


def get_power_plans() -> dict[str, Any]:
    """Query active and available Windows power plans via powercfg."""
    try:
        proc = subprocess.run(
            ["powercfg", "/list"],
            capture_output=True,
            text=True,
            timeout=8,
            creationflags=CREATE_NO_WINDOW,
        )
        plans: list[dict[str, Any]] = []
        active_guid = None
        for line in proc.stdout.splitlines():
            if "GUID:" in line:
                parts = line.split("GUID:")[1].strip()
                guid = parts.split()[0].strip()
                name = parts[parts.find("(") + 1 : parts.rfind(")")] if "(" in parts and ")" in parts else guid
                active = line.strip().endswith("*")
                if active:
                    active_guid = guid
                plans.append({"guid": guid, "name": name, "active": active})
        return {"active_guid": active_guid, "plans": plans}
    except Exception:
        return {"active_guid": None, "plans": []}


def set_power_plan(guid: str) -> bool:
    if not GUID_RE.match(guid or ""):
        return False
    try:
        proc = subprocess.run(
            ["powercfg", "/setactive", guid],
            capture_output=True,
            text=True,
            timeout=8,
            creationflags=CREATE_NO_WINDOW,
        )
        return proc.returncode == 0
    except Exception:
        return False
