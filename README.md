# Advanced SystemCare Studio (`ASC_Rebuild`)

Clean-room Windows desktop reconstruction of **Advanced SystemCare 20 (`ASC.exe`)**, built from static REA + Ghidra 12.2 analysis (`docs/rea/asc-portable/blueprint.md` and `evidence-bundle.json`).

## Prerequisites
- Windows 10 / 11
- Python 3.10+ (tested on Python 3.14 — standard library only, zero external packages)
- Microsoft Edge (or Chrome / default browser) for the native desktop window

## Quick Start
Double-click `ASC_Rebuild.bat` or run from PowerShell:

```powershell
cd ASC_Rebuild
python launch_asc.py
```

For headless server mode (prints the authenticated localhost URL):

```powershell
python launch_asc.py --headless --port 8765
```

> **Note on Privileges:** Most features (Care Scan, Temp/Privacy cleaning, Duplicate/Large File Finder, RAM Clean, HKCU Registry/Startup/UI tweaks, Software Updater, Performance Monitor, Rescue Center) work as a standard user. Run `ASC_Rebuild.bat` as **Administrator** if you also want to apply `HKLM` TCP/IP or Security Reinforce policies (`RemoteRegistry`, `LimitBlankPasswordUse`, `AutoShareWks`).

## Included Capabilities
1. **Care (AI Mode & Manual Mode)**: 12-module weighted scan & fix engine (Privacy Sweep, Junk File Clean, Shortcut Fix, Registry Clean, System Optimization, Internet Boost, Startup Optimization, Disk Optimization, Antivirus Protection via `root\SecurityCenter2`, Firewall Protection, Security Reinforce, Memory Check) with live radar gauge, running-browser detection, and Rescue Center auto-backup.
2. **Custom Clean**: SHA-256 verified Duplicate File Finder and Large File Finder with safe Recycle Bin deletion.
3. **Speed Up**: Turbo Boost (Work / Game / Economy power plans + `psapi.dll!EmptyWorkingSet` RAM cleaner), Startup Optimizer, Deep Optimization, and 1-Click RAM Clean.
4. **Protect**: Live Antivirus/Firewall status, Security Reinforce hardening, Browser Privacy cache sweeper, and 3-pass DoD 5220.22-M File Shredder.
5. **Software Updater**: Windows Uninstall Registry inventory + `winget upgrade` outdated detection & 1-click package updates.
6. **Monitor & Rescue Center**: Real-time CPU %, RAM %, Network Down/Up speed, Storage/Thermal status, Top Processes manager, and 1-click Rescue Center backup restore.

## Running Automated Tests

```powershell
python -m unittest discover -s tests -v
```

## Portable Data & Recovery
All settings, ignore lists, logs, and Rescue Center snapshots are stored portably in `ASC_Rebuild/data/`:
- `data/config.json` — theme, font size, scan preferences
- `data/ignore_list.json` — ignored targets
- `data/rescue/rc_*.json` — reversible Rescue Center registry & power-plan backups
- `data/logs/activity.log` — timestamped action log
