# Advanced SystemCare 20 (`ASC.exe`) — REA + Ghidra Analysis & Reconstruction Blueprint

## 1. Resolved Working Brief

| Field | Value | Classification | Basis |
| --- | --- | --- | --- |
| Subject & Primary Binary | `ASC.exe` (`Advanced SystemCare`, v20.0.1.256, IObit) inside `ASC_Portable/` | **Explicit / Observed** | User clarification (`main app is ASC.exe`) + PE VersionInfo |
| Primary Artifact SHA-256 | `420cec52df1d64815841c5045898c9cac92f035a7a97c1cfebd77a8214652ac4` (12,026,824 B, PE32 x86) | **Observed** | `ev_9b7da620...`, `ev_fa9e8037...` |
| Mode | **Investigate and Build** | **Explicit** | User request: "check how this application works and make exactly working app" |
| Target Platform | Windows 10 / 11 desktop (portable local folder, zero cloud/paid dependencies) | **Observed / Proposed** | Matches host OS & portable suite intent |
| Reconstruction Location | `ASC_Rebuild/` | **Proposed** | Clean-room implementation kept strictly separate from `ASC_Portable/` |
| Evidence Bundle | `docs/rea/asc-portable/evidence-bundle.json` | **Observed** | Exported from REA 6.9.0 + Ghidra 12.2 session |

---

## 2. Observed Architecture of Original `ASC.exe` (Ghidra + REA Evidence)

### 2.1 Binary & Runtime Composition
- **Main GUI Executable (`ASC.exe`)**: 32-bit x86 Delphi VCL application (`17,938` Ghidra-analyzed procedures, `29,191` strings, `11` PE segments including 7.2 MB `.text` and 4.1 MB `.rsrc` — `ev_fa9e80374f785066ac925efa1514dac47c31da432eda9eca96b2f95544c4da05`).
- **Modular Helper Architecture**: `ASC.exe` coordinates native worker DLLs and out-of-process helper executables:
  - **In-Process DLLs**:
    - `Scan.dll` (`ev_57e74389...`): exports `CreateScanObj`, `CreateScanThreadObj`, `CreateRepairObj`, `CreateEnumObj`, `CreateDbObj`, `CreateScanConfigObj`, `CreateCacheObj`.
    - `Scanner.dll` (`ev_33e7cf3c...`): exports `InitScan`, `SetParams`, `StartScan`, `UpdateScan`, `StopScan`, `KillScan`.
    - `PowerConfig.dll` (`ev_659970e4...`, ref at `0x962e84` `ev_9f0ffdec...`): exports `GetCurrentPwrCFG`, `SetPwrCFG`, `SetGamePwrCFG`, `DeleteGamePwrCFG`, `SetSleepTimeValue`, `SetDisplayTimeValue`.
    - `DiskScan.dll` (`ev_76952661...`): exports `DiskExplorer_ScanLocalDrive`, `DiskExplorer_GetFolderSize`, `DiskExplorer_IsValidShortCut`, etc.
    - `sdcore.dll` (`ev_d9157052...`) + `dataexchange.dll` (`ev_0b74fefc...`): disk defrag engine (`SDAPI_Defrag`, `SDAPI_GetFragmentInfo`) and IPC exchange (`DCAPI_*`).
    - `datastate.dll` (`0x8004f0`, `0xa8cd50`, `ev_f6e28edd...`): cross-process IPC callback hub (`UDataState.Server(DATA_STATE_NAME, @DataStateCallback)`).
  - **Out-of-Process Helpers**:
    - `Monitor.exe` (`0x9fd1f0`, `ev_f1938712...`): Performance Monitor (uses `HardwareLib.dll` `ev_a2aa9256...` for CPU/GPU/MBD/FAN telemetry).
    - `RescueCenter.exe` (`0x9ecc78`, `ev_dbae7a4c...`): Backup & Restore Center.
    - `DiskScan.exe` (`0x7ba9c0`, `ev_f24f96e7...`): invoked via `CreateProcess` with `TDiskScan.WndProc` message callbacks.
    - `AppsUpdater.exe` (`0x951d90`, `ev_d8449696...`), `CustomClean.exe`, `AutoCare.exe`, `AutoRamClean.exe`, `BrowserCleaner.exe`, `PrivacyShield.exe`, `StartupInfo.exe`, `ASCTray.exe`, `ASCService.exe`.

### 2.2 Decompiled Core Workflows (Ghidra Findings)

| Finding ID | Subsystem / Address | Observed Behavior (Ghidra / REA) | Evidence ID |
| --- | --- | --- | --- |
| **F-01** | `TForm_ASC` Lifecycle (`0xabe0f8..0xabec24`, `0xa8c776`) | `FormCreate` (1..6) -> `InitVariables` (1..7, starts `datastate.dll` IPC server) -> `InitScanModule` (1..6) -> `FormShow` (1..7 + scan animation) -> `Timer_DelayTimer` -> `Timer_Delay_LoadTabModuleTimer` lazy-creates tabs (`CreateCustomClean`, `CreateSpeedUp`, `CreateProtect`, `CreateSoftwareUpdater`, `CreateActionCenter`, `CreateToolbox`). | `ev_0da241e1...`, `ev_f6e28edd...`, `ev_17ad24f6...` |
| **F-02** | Multi-Module Scan Orchestrator (`FUN_008028b0`) | Allocates `CreateScanThreadObj` (`self+0x105c`), registers scanner instances by profile (`param_2` in `{1, 0xc, 0xd, 0xe, 0xf}`), attaches callback (`self+0x108c`) and config (`self+0x1020`), and sums module progress weights (`+7`, `+40`, `+10`, `+30`, `+10`). | `ev_0c9a2dd1...`, step 129 |
| **F-03** | Individual Scan Modules (`FUN_00800700`, `0x8007fc`, `0x801314`, `0x801d08`, `0x8027c0`) | Decompiled COM-like vtable registrations to `Scan.dll`: `LinkScan` (weight 7), `RegScan` (weight 30), `CookieScan` (`COOKIE`, weight 10), File/Path Scan (83 `%WINDIR%`/system path templates at `0x00b14da8`, weight 40), and `MemScan` (weight 10). | steps 128, 166–169 |
| **F-04** | Working State Machine (`0xa870a8`, `0xa8e0c8`, `0xac23fc`, `0xa94c84`) | Explicit states: `wsIdle` -> `wsScanning` -> `wsScanFinished` -> `wsFixing` -> `wsFixed`, with stop/skip support and `WMShutdownAfterFix` post-fix power actions (shutdown, force shutdown, restart, hibernate, sleep). | `ev_0da241e1...` |
| **F-05** | Browser Running Detection (`0x798468..0x7987f4`) | Explicitly checks whether `chrome.exe`, `msedge.exe`, `firefox.exe`, `opera.exe`, `vivaldi.exe`, `waterfox.exe`, `palemoon.exe` are running before cleaning privacy traces/caches. | step 75 |
| **F-06** | RAM Cleaner (`0x586f20`) | Dynamically resolves `psapi.dll!EmptyWorkingSet` to trim process working sets and release physical RAM. | `ev_b596853d...` |
| **F-07** | Internet Boost (`0x7dbcc0..0x895a9c`) | Reads & tunes `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` (`TcpTimedWaitDelay`, per-interface keys) across network profiles (Basic, DSL, LAN, Dial-Up, FIOS, Wireless). | `ev_782fcc50...`, `ev_8824d778...` |
| **F-08** | Antivirus & Firewall Check (`0x86a368..0x8b9f2c`) | Queries WMI `root\SecurityCenter2` for Antivirus and Firewall status. | `ev_2b943a62...` |
| **F-09** | Security Reinforce (`0x9029f0..0x902d48`) | Checks & hardens `SYSTEM\CurrentControlSet\Services\RemoteRegistry`, `LimitBlankPasswordUse`, and `AutoShareWks`. | `ev_6857a713...`, `ev_b7cd5c4f...`, `ev_db70ba05...` |
| **F-10** | Startup Optimizer Databases | Uses SQLite 3 databases: `startupBlack.db` (`blackList`), `startupWhite.db` (`whiteList`, `signatureList`), `StartupDRate.db` (`disableRate`), plus UTF-16LE INI `startupService.db` and plaintext `ActiveBoost.db`. Encrypted `.dbd` containers (`Opt.dbd`, `Reg.dbd`, `PriTemp.dbd`, `TurboBoostGame.dbd`, `Prishield.dbd`) use a 24-byte proprietary header. | `ev_3ceb30b5...`, `ev_50949a76...`, `ev_9bf33b32...`, `ev_c97bf053...` |

### 2.3 Explicit Exclusions & Intentional Clean-Room Improvements
- **Excluded (Non-functional / Commercial / Out-of-Scope)**: Licensing/DRM (`Register.exe`, activation codes, PRO upsell walls, third-party ad/VPN/installer promotions in `ActionCenterDownloader.exe`), proprietary encrypted `.dbd` binaries, and unsigned kernel-mode driver installation (`DrvInstall/`).
- **Intentional Clean-Room Improvements**:
  - **All features unlocked & transparent**: Every Care, Custom Clean, Speed Up, Protect, Software Updater, Performance Monitor, and Rescue Center capability works locally with zero upsell nags.
  - **Mandatory Rescue Center Snapshots**: Before any registry fix, system optimization, security reinforcement, or startup change, the app writes a timestamped, human-readable JSON + `.reg` restore snapshot so every system change is 1-click reversible.
  - **Zero External Dependencies**: Runs natively on Windows 10/11 using built-in Python 3.14 stdlib (`ctypes`, `winreg`, `sqlite3`, `http.server`) + Microsoft Edge App Mode (`--app=`) for a hardware-accelerated, frameless dark-teal desktop UI.

---

## 3. Clean-Room Reconstruction Architecture (`ASC_Rebuild/`)

```
ASC_Rebuild/
├── ASC_Rebuild.bat               # One-click portable Windows launcher
├── launch_asc.py                 # Starts authenticated local backend + Edge native desktop window
├── asc_app/
│   ├── __init__.py
│   ├── config_store.py           # Portable JSON config, ignore list, scan history, Rescue Center backups
│   ├── win_native.py             # Direct Win32 ctypes (RAM, CPU, Disk, Net I/O, EmptyWorkingSet, Recycle Bin, .lnk)
│   ├── server.py                 # Threaded localhost REST + SSE streaming API (per-session auth token)
│   ├── engines/
│   │   ├── care_engine.py        # 12-module weighted scan & safe fix orchestrator (AI Mode + Manual Mode)
│   │   ├── custom_clean.py       # Duplicate File Finder (SHA-256), Large File Finder, Junk Breakdown
│   │   ├── speedup_engine.py     # Turbo Boost (Work/Game/Economy), Startup Optimizer, Deep Opt, RAM Clean
│   │   ├── protect_engine.py     # AV/Firewall (SecurityCenter2), Security Reinforce, Browser Privacy, DoD Shredder
│   │   ├── updater_engine.py     # Installed apps registry inventory + winget outdated checker & updater
│   │   └── monitor_engine.py     # Real-time CPU/RAM/Disk/Net/Temp telemetry + Top Processes manager
│   └── web/
│       ├── index.html            # Authentic ASC 20 dark-teal desktop UI (all 6 tabs + Rescue + Settings)
│       ├── styles.css            # Dark & Light skin themes, font sizing, radial gauge, responsive layout
│       └── app.js                # Real-time state machine, SSE progress streaming, interactive tables & charts
└── tests/
    └── test_asc_rebuild.py       # End-to-end automated verification suite (unit + live API + safe-clean + restore)
```

---

## 4. Traceability Matrix (Requirements -> Evidence -> Components -> Tests)

| Req ID | Feature | Evidence | Component | Acceptance Criterion |
| --- | --- | --- | --- | --- |
| **REQ-01** | Care Multi-Module Scan (AI & Manual Mode) | F-01..F-04 | `care_engine.py` | Runs weighted scan across selected modules, streams real progress `0..100%`, supports Stop & Ignore, returns real OS items. |
| **REQ-02** | Safe Fix + Rescue Center Backup/Restore | F-04, F-05 | `care_engine.py`, `config_store.py` | Detects running browsers, backs up registry/settings before modifying, restores cleanly from Rescue Center snapshot. |
| **REQ-03** | Custom Clean (Duplicates, Large Files, Junk) | F-01 (`TFrmClean`) | `custom_clean.py` | Finds exact byte/SHA-256 duplicates and files above threshold in any folder; deletes safely to Recycle Bin. |
| **REQ-04** | Speed Up (Turbo Boost, Startup, Deep Opt, RAM Clean) | F-06, F-07, F-10 | `speedup_engine.py`, `win_native.py` | Releases RAM via `EmptyWorkingSet`, switches power plan, toggles startup items with backup, applies/reverts tweaks. |
| **REQ-05** | Protect (AV/Firewall, Reinforce, Privacy, Shredder) | F-05, F-08, F-09 | `protect_engine.py` | Queries `SecurityCenter2` & Firewall profiles, audits `RemoteRegistry`/`AutoShareWks`/`LimitBlankPasswordUse`/UAC, 3-pass DoD shredder. |
| **REQ-06** | Software Updater | `AppsUpdater.exe` | `updater_engine.py` | Enumerates installed software from Registry + checks outdated packages via `winget` with ignore list. |
| **REQ-07** | Live Performance Monitor | `Monitor.exe` | `monitor_engine.py`, `win_native.py` | Streams real CPU %, RAM %, Disk usage, Network Up/Down KB/s, top processes, and 1-click RAM clean. |
| **REQ-08** | Portable Settings, Skins, Ignore List & Logs | `[ASC_Form_Setting]` | `config_store.py`, `web/` | Persists Dark/Light theme, font scale, retention days, ignore entries, and activity logs across restarts. |
