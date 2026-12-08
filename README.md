# Advanced SystemCare Studio (`ASC_Rebuild`)

Clean-room Windows desktop reconstruction of **Advanced SystemCare 20 (`ASC.exe`)**, built from static REA + Ghidra 12.2 analysis (`docs/blueprint.md`).

## Standalone Native App (`ASC_Studio.exe`) — Recommended
**Zero browser. Zero Python. Zero external DLLs or installers.**

`ASC_Studio.exe` (~150 KB) is a single self-contained native Windows Forms executable compiled directly against Windows' built-in .NET Framework 4.x and Win32 APIs (`psapi.dll`, `shell32.dll`, `iphlpapi.dll`, `kernel32.dll`, WMI `root\SecurityCenter2`).

### Quick Start (Standalone)
- **Normal Launch:** Double-click `ASC_Studio.exe`
- **Start Minimized to System Tray:**
  ```powershell
  .\ASC_Studio.exe --minimized
  ```
- **Run Automatically on Windows Startup (Minimized to Tray):**
  Open **Settings & Startup** inside `ASC_Studio.exe` (or right-click the **System Tray icon** -> **Run at Windows Startup**). This registers `"<path>\ASC_Studio.exe" --minimized` in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\ASC_Studio`.
- **Single-Instance & System Tray:** Closing or minimizing the window tucks it quietly into the Windows System Tray. Double-clicking the tray icon (or launching `ASC_Studio.exe` again) immediately restores the existing window.

### Rebuilding `ASC_Studio.exe` from Source (Zero SDK Needed)
Uses the C# compiler built into every Windows 10 / 11 machine (`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`):

```powershell
.\standalone\build.bat
```

### Standalone Self-Tests
```powershell
.\ASC_Studio.exe --self-test
```

> **Note on Privileges:** Most features (Care Scan, Temp/Privacy cleaning, Duplicate/Large File Finder, RAM Clean, HKCU Registry/Startup/UI tweaks, Run at Startup, Software Updater, Performance Monitor, Rescue Center) work as a standard user. Run `ASC_Studio.exe` as **Administrator** if you also want to apply `HKLM` TCP/IP or Security Reinforce policies (`RemoteRegistry`, `LimitBlankPasswordUse`, `AutoShareWks`).

## Included Capabilities
1. **Care (AI Mode & Manual Mode)**: 12-module weighted scan & fix engine (Privacy Sweep, Junk File Clean, Shortcut Fix, Registry Clean, System Optimization, Internet Boost, Startup Optimization, Disk Optimization, Antivirus Protection via `root\SecurityCenter2`, Firewall Protection, Security Reinforce, Memory Check) with live GDI+ radar orb, running-browser detection, and Rescue Center auto-backup.
2. **Custom Clean**: SHA-256 verified Duplicate File Finder and Large File Finder across all fixed/removable drives with safe Recycle Bin deletion.
3. **Speed Up**: Turbo Boost (Work / Game / Economy power plans + `psapi.dll!EmptyWorkingSet` RAM cleaner), Startup Optimizer (`StartupApproved\Run` & `Run32`), Deep Optimization, and 1-Click RAM Clean.
4. **Protect**: Live Antivirus/Firewall status, Security Reinforce hardening, Browser Privacy cache sweeper (Edge, Chrome, Brave, Opera, Firefox), and 3-pass DoD 5220.22-M File Shredder.
5. **Software Updater**: Windows Uninstall Registry inventory + `winget upgrade` outdated detection & 1-click package updates.
6. **Monitor & Rescue Center**: Real-time CPU % sparkline, RAM %, Network Down/Up speed, multi-drive & thermal status, Top Processes manager, and 1-click Rescue Center restore (including full `REG_BINARY` Base64 round-trip).
7. **Settings, Startup & Logs**: Native **Run at Windows Startup**, **Start Minimized to System Tray**, **Minimize to Tray on close**, Dark/Light theme, Ignore List, and Activity Logs.

## Portable Data & Recovery
All standalone settings, ignore lists, logs, and Rescue Center snapshots are stored portably in `ASC_Studio_Data\` next to `ASC_Studio.exe`:
- `ASC_Studio_Data\config.json` — startup, tray, theme, and scan preferences
- `ASC_Studio_Data\ignore_list.json` — ignored targets
- `ASC_Studio_Data\rescue\rc_*.json` — reversible Rescue Center registry & power-plan backups
- `ASC_Studio_Data\logs\activity.log` — timestamped action log

---

## Alternative: Python + Browser Edition (Legacy)
The original Python standard-library + Edge app-mode build is still available in `asc_app/` and `launch_asc.py`:

```powershell
python launch_asc.py
python -m unittest discover -s tests -v
```
