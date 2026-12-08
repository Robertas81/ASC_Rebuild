using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace ASCStudio
{
    // =========================================================================
    // 1. CARE ENGINE (12 weighted scan modules + safe fix + Rescue backup)
    // =========================================================================
    public class CareModuleDef
    {
        public string Id;
        public string Name;
        public string Group; // "clean" | "optimize" | "security"
        public int Weight;
        public string Hint;
    }

    public class CareIssue
    {
        public string Id;
        public string Module;
        public string Name;
        public string Target;
        public string Detail;
        public string Recommendation;
        public long Bytes;
        public string BytesFmt;
        public bool Selected;
        public bool Fixable;
        public bool Fixed;
        public string Action; // "delete_files" | "recycle_file" | "delete_reg_value" | "set_reg_value" | "clean_ram" | "advisory"
        public List<string> FilePaths = new List<string>();
        public string Hive;
        public string Subkey;
        public string ValueName;
        public RegistryValueKind RegKind;
        public object NewValue;
    }

    public class CareModuleState
    {
        public string Id;
        public string Name;
        public string Group;
        public string Status; // "pending" | "scanning" | "done" | "skipped"
        public int Count;
        public long Bytes;
        public string BytesFmt;
        public List<CareIssue> Items = new List<CareIssue>();
    }

    public class CareFixSummary
    {
        public bool Stopped;
        public int TotalFixed;
        public long BytesFreed;
        public string BytesFreedFmt;
        public long RamFreedBytes;
        public string RamFreedFmt;
        public List<string> Skipped = new List<string>();
        public string RescueSnapshotId;
        public double DurationSec;
        public int HealthScore;
        public string HealthLabel;
    }

    public class CareStateSnapshot
    {
        public string Status; // wsIdle | wsScanning | wsScanFinished | wsFixing | wsFixed
        public string Mode;
        public int Progress;
        public string CurrentModuleName;
        public string CurrentDetail;
        public List<string> RunningBrowsers = new List<string>();
        public double DurationSec;
        public int TotalIssues;
        public int CleanIssues;
        public long CleanBytes;
        public string CleanBytesFmt;
        public int OptimizeIssues;
        public int SecurityIssues;
        public int HealthScore;
        public string HealthLabel;
        public Dictionary<string, CareModuleState> Modules = new Dictionary<string, CareModuleState>();
        public CareFixSummary FixResult;
    }

    public class CareEngine
    {
        public static readonly List<CareModuleDef> AllModules = new List<CareModuleDef>
        {
            new CareModuleDef { Id = "privacy", Name = "Privacy Sweep", Group = "clean", Weight = 10, Hint = "Erase browser cache and activity traces" },
            new CareModuleDef { Id = "junk", Name = "Junk File Clean", Group = "clean", Weight = 20, Hint = "Clean Windows & user temp files, dumps, and caches" },
            new CareModuleDef { Id = "shortcuts", Name = "Shortcut Fix", Group = "clean", Weight = 7, Hint = "Scan and fix broken .lnk shortcuts" },
            new CareModuleDef { Id = "registry", Name = "Registry Clean", Group = "clean", Weight = 15, Hint = "Identify orphaned HKCU MUI Cache and AppCompat entries" },
            new CareModuleDef { Id = "sys_opt", Name = "System Optimization", Group = "optimize", Weight = 8, Hint = "Optimize Windows UI responsiveness and shutdown speed" },
            new CareModuleDef { Id = "internet", Name = "Internet Boost", Group = "optimize", Weight = 7, Hint = "Optimize TCP/IP parameters for faster throughput" },
            new CareModuleDef { Id = "startup", Name = "Startup Optimization", Group = "optimize", Weight = 7, Hint = "Detect non-essential startup entries slowing boot" },
            new CareModuleDef { Id = "disk_health", Name = "Disk Optimization", Group = "optimize", Weight = 6, Hint = "Check local drives for low free space" },
            new CareModuleDef { Id = "antivirus", Name = "Antivirus Protection", Group = "security", Weight = 5, Hint = "Verify antivirus status via WMI SecurityCenter2" },
            new CareModuleDef { Id = "firewall", Name = "Firewall Protection", Group = "security", Weight = 5, Hint = "Verify Windows Firewall profiles" },
            new CareModuleDef { Id = "reinforce", Name = "Security Reinforce", Group = "security", Weight = 5, Hint = "Audit RemoteRegistry, BlankPassword, and UAC" },
            new CareModuleDef { Id = "memory_check", Name = "Memory Check", Group = "security", Weight = 5, Hint = "Inspect physical memory pressure" }
        };

        private static readonly Dictionary<string, CareModuleDef> ModuleMap = AllModules.ToDictionary(m => m.Id, m => m);

        private readonly PortableStore _store;
        private readonly object _lock = new object();
        private int _runId;
        private ManualResetEventSlim _cancel = new ManualResetEventSlim(false);
        private CareStateSnapshot _state;

        public CareEngine(PortableStore store)
        {
            _store = store;
            _state = MakeIdle();
        }

        private CareStateSnapshot MakeIdle()
        {
            return new CareStateSnapshot
            {
                Status = "wsIdle",
                Mode = _store.GetConfig().CareMode,
                Progress = 0,
                CurrentModuleName = "",
                CurrentDetail = "",
                CleanBytesFmt = "0 B",
                HealthScore = 100,
                HealthLabel = "GOOD"
            };
        }

        public CareStateSnapshot GetSnapshot()
        {
            lock (_lock)
            {
                CareStateSnapshot copy = new CareStateSnapshot
                {
                    Status = _state.Status,
                    Mode = _state.Mode,
                    Progress = _state.Progress,
                    CurrentModuleName = _state.CurrentModuleName,
                    CurrentDetail = _state.CurrentDetail,
                    RunningBrowsers = new List<string>(_state.RunningBrowsers),
                    DurationSec = _state.DurationSec,
                    TotalIssues = _state.TotalIssues,
                    CleanIssues = _state.CleanIssues,
                    CleanBytes = _state.CleanBytes,
                    CleanBytesFmt = _state.CleanBytesFmt,
                    OptimizeIssues = _state.OptimizeIssues,
                    SecurityIssues = _state.SecurityIssues,
                    HealthScore = _state.HealthScore,
                    HealthLabel = _state.HealthLabel,
                    FixResult = _state.FixResult
                };
                foreach (KeyValuePair<string, CareModuleState> kv in _state.Modules)
                {
                    copy.Modules[kv.Key] = new CareModuleState
                    {
                        Id = kv.Value.Id,
                        Name = kv.Value.Name,
                        Group = kv.Value.Group,
                        Status = kv.Value.Status,
                        Count = kv.Value.Count,
                        Bytes = kv.Value.Bytes,
                        BytesFmt = kv.Value.BytesFmt,
                        Items = new List<CareIssue>(kv.Value.Items)
                    };
                }
                return copy;
            }
        }

        public void ResetToIdle()
        {
            lock (_lock)
            {
                _cancel.Set();
                _runId++;
                _state = MakeIdle();
            }
        }

        public void Stop()
        {
            lock (_lock)
            {
                _cancel.Set();
                if (_state.Status == "wsScanning") _state.CurrentDetail = "Stopping scan...";
                else if (_state.Status == "wsFixing") _state.CurrentDetail = "Stopping fix...";
            }
        }

        public void IgnoreItem(string module, string target, string label)
        {
            _store.AddIgnore(module, target, label);
            lock (_lock)
            {
                CareModuleState mod;
                if (_state.Modules.TryGetValue(module, out mod))
                {
                    mod.Items.RemoveAll(it => string.Equals(it.Target, target, StringComparison.OrdinalIgnoreCase));
                    mod.Count = mod.Items.Count;
                    mod.Bytes = mod.Items.Sum(x => x.Bytes);
                    mod.BytesFmt = NativeWin32.FormatBytes(mod.Bytes);
                    RecomputeSummaryLocked(false);
                }
            }
        }

        public bool StartScan(string mode, List<string> selectedModules, out string error)
        {
            error = null;
            int runId;
            ManualResetEventSlim cancel;
            List<string> modIds;

            lock (_lock)
            {
                if (_state.Status == "wsScanning" || _state.Status == "wsFixing")
                {
                    error = "An operation is already in progress.";
                    return false;
                }
                AppConfig cfg = _store.GetConfig();
                if (mode == "ai")
                {
                    modIds = AllModules.Select(m => m.Id).ToList();
                }
                else
                {
                    List<string> raw = selectedModules ?? cfg.SelectedModules;
                    modIds = raw.Where(id => ModuleMap.ContainsKey(id)).Distinct().ToList();
                    if (modIds.Count == 0)
                    {
                        error = "Please select at least one module to scan.";
                        return false;
                    }
                }
                cfg.CareMode = mode;
                cfg.SelectedModules = modIds;
                _store.SaveConfig(cfg);

                _runId++;
                runId = _runId;
                cancel = new ManualResetEventSlim(false);
                _cancel = cancel;

                _state = MakeIdle();
                _state.Status = "wsScanning";
                _state.Mode = mode;
                _state.RunningBrowsers = NativeWin32.GetRunningBrowsers();
                foreach (string id in modIds)
                {
                    CareModuleDef def = ModuleMap[id];
                    _state.Modules[id] = new CareModuleState
                    {
                        Id = id, Name = def.Name, Group = def.Group, Status = "pending", Count = 0, Bytes = 0, BytesFmt = "0 B"
                    };
                }
            }

            _store.Log(string.Format("Care Scan started (mode={0}, modules={1})", mode, modIds.Count));
            Thread t = new Thread(() => RunScanWorker(runId, cancel, modIds));
            t.IsBackground = true;
            t.Start();
            return true;
        }

        private void RunScanWorker(int runId, ManualResetEventSlim cancel, List<string> modIds)
        {
            Stopwatch sw = Stopwatch.StartNew();
            int totalWeight = Math.Max(1, modIds.Sum(id => ModuleMap[id].Weight));
            int doneWeight = 0;
            bool stopped = false;

            try
            {
                foreach (string id in modIds)
                {
                    if (cancel.IsSet) { stopped = true; break; }
                    CareModuleDef def = ModuleMap[id];
                    lock (_lock)
                    {
                        if (_runId != runId) return;
                        _state.CurrentModuleName = def.Name;
                        _state.CurrentDetail = "Scanning " + def.Name + "...";
                        _state.Modules[id].Status = "scanning";
                    }

                    List<CareIssue> items = new List<CareIssue>();
                    try { items = ScanModule(id); }
                    catch (Exception ex) { _store.Log("Scan error in " + id + ": " + ex.Message); }

                    if (cancel.IsSet) { stopped = true; break; }

                    List<CareIssue> filtered = items.Where(it => !_store.IsIgnored(id, it.Target)).ToList();
                    long bytes = filtered.Sum(x => x.Bytes);
                    doneWeight += def.Weight;
                    int pct = Math.Min(99, (int)((doneWeight * 100.0) / totalWeight));

                    lock (_lock)
                    {
                        if (_runId != runId) return;
                        CareModuleState ms = _state.Modules[id];
                        ms.Status = "done";
                        ms.Items = filtered;
                        ms.Count = filtered.Count;
                        ms.Bytes = bytes;
                        ms.BytesFmt = NativeWin32.FormatBytes(bytes);
                        _state.Progress = pct;
                        RecomputeSummaryLocked(false);
                    }
                }
            }
            catch (Exception ex)
            {
                _store.Log("Care Scan fatal error: " + ex.Message);
            }
            finally
            {
                sw.Stop();
                double secs = Math.Round(sw.Elapsed.TotalSeconds, 2);
                int finalScore = 100;
                int totalIssues = 0;
                string bytesFmt = "0 B";
                bool active = false;

                lock (_lock)
                {
                    if (_runId == runId)
                    {
                        active = true;
                        foreach (CareModuleState ms in _state.Modules.Values)
                        {
                            if (ms.Status == "scanning") ms.Status = "skipped";
                        }
                        _state.Progress = stopped ? _state.Progress : 100;
                        _state.Status = "wsScanFinished";
                        _state.DurationSec = secs;
                        _state.CurrentModuleName = "";
                        _state.CurrentDetail = stopped ? "Scan stopped by user" : "Scan complete";
                        RecomputeSummaryLocked(false);
                        finalScore = _state.HealthScore;
                        totalIssues = _state.TotalIssues;
                        bytesFmt = _state.CleanBytesFmt;
                    }
                }

                if (active)
                {
                    AppConfig cfg = _store.GetConfig();
                    cfg.LastScanAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    cfg.LastHealthScore = finalScore;
                    _store.SaveConfig(cfg);
                    _store.Log(string.Format("Care Scan finished in {0}s: {1} items, {2}, health={3}", secs, totalIssues, bytesFmt, finalScore));
                }
            }
        }

        private void RecomputeSummaryLocked(bool excludeFixed)
        {
            int clean = 0, opt = 0, sec = 0;
            long cleanBytes = 0;
            foreach (CareModuleState ms in _state.Modules.Values)
            {
                List<CareIssue> active = excludeFixed ? ms.Items.Where(x => !x.Fixed).ToList() : ms.Items;
                if (ms.Group == "clean")
                {
                    clean += active.Count;
                    cleanBytes += active.Sum(x => x.Bytes);
                }
                else if (ms.Group == "optimize") opt += active.Count;
                else sec += active.Count;
            }
            int penalty = Math.Min(35, clean / 15 + (cleanBytes > 200L * 1024 * 1024 ? 10 : cleanBytes > 20L * 1024 * 1024 ? 4 : 0));
            penalty += Math.Min(25, opt * 4);
            penalty += Math.Min(40, sec * 12);
            int score = Math.Max(15, 100 - penalty);
            string label = score >= 80 ? "GOOD" : (score >= 55 ? "FAIR" : "AT RISK");

            _state.TotalIssues = clean + opt + sec;
            _state.CleanIssues = clean;
            _state.CleanBytes = cleanBytes;
            _state.CleanBytesFmt = NativeWin32.FormatBytes(cleanBytes);
            _state.OptimizeIssues = opt;
            _state.SecurityIssues = sec;
            _state.HealthScore = score;
            _state.HealthLabel = label;
        }

        private static string EnvDir(string name, string fallback = "")
        {
            string raw = (Environment.GetEnvironmentVariable(name) ?? fallback).Trim();
            if (string.IsNullOrEmpty(raw)) return null;
            return Directory.Exists(raw) ? raw : null;
        }

        private static List<string> EnumerateFilesBounded(string root, int keepDays, int maxFiles, out long totalBytes)
        {
            List<string> paths = new List<string>();
            totalBytes = 0;
            if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) return paths;
            DateTime cutoff = DateTime.Now.AddDays(-keepDays);
            Stack<string> stack = new Stack<string>();
            stack.Push(root);

            while (stack.Count > 0 && paths.Count < maxFiles)
            {
                string dir = stack.Pop();
                try
                {
                    foreach (string f in Directory.GetFiles(dir))
                    {
                        if (paths.Count >= maxFiles) break;
                        try
                        {
                            FileAttributes fa = File.GetAttributes(f);
                            if ((fa & FileAttributes.ReparsePoint) != 0) continue;
                            FileInfo fi = new FileInfo(f);
                            if (keepDays > 0 && fi.LastWriteTime > cutoff) continue;
                            paths.Add(f);
                            totalBytes += fi.Length;
                        }
                        catch { }
                    }
                    foreach (string sub in Directory.GetDirectories(dir))
                    {
                        try
                        {
                            if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) == 0) stack.Push(sub);
                        }
                        catch { }
                    }
                }
                catch { }
            }
            return paths;
        }

        private List<CareIssue> ScanModule(string id)
        {
            if (id == "junk") return ScanJunk();
            if (id == "privacy") return ScanPrivacy();
            if (id == "shortcuts") return ScanShortcuts();
            if (id == "registry") return ScanRegistry();
            if (id == "sys_opt") return ScanSystemOpt();
            if (id == "internet") return ScanInternetBoost();
            if (id == "startup") return ScanStartup();
            if (id == "disk_health") return ScanDiskHealth();
            if (id == "antivirus") return ScanAntivirus();
            if (id == "firewall") return ScanFirewall();
            if (id == "reinforce") return ScanReinforce();
            if (id == "memory_check") return ScanMemory();
            return new List<CareIssue>();
        }

        private List<CareIssue> ScanJunk()
        {
            int keepDays = _store.GetConfig().TempKeepDays;
            string local = EnvDir("LOCALAPPDATA");
            string temp = EnvDir("TEMP");
            string win = EnvDir("WINDIR", @"C:\Windows");

            List<Tuple<string, string, int>> locs = new List<Tuple<string, string, int>>();
            if (temp != null) locs.Add(Tuple.Create("User Temporary Files", temp, keepDays));
            if (win != null) locs.Add(Tuple.Create("Windows Temporary Files", Path.Combine(win, "Temp"), keepDays));
            if (local != null)
            {
                locs.Add(Tuple.Create("Crash Dumps", Path.Combine(local, "CrashDumps"), keepDays));
                locs.Add(Tuple.Create("Windows Error Reporting", Path.Combine(local, @"Microsoft\Windows\WER"), 0));
                locs.Add(Tuple.Create("Thumbnail & Icon Cache", Path.Combine(local, @"Microsoft\Windows\Explorer"), 0));
                locs.Add(Tuple.Create("DirectX Shader Cache", Path.Combine(local, "D3DSCache"), 0));
            }

            List<CareIssue> list = new List<CareIssue>();
            foreach (Tuple<string, string, int> loc in locs)
            {
                long sz;
                List<string> files = EnumerateFilesBounded(loc.Item2, loc.Item3, 250, out sz);
                if (files.Count == 0 || sz <= 0) continue;
                list.Add(new CareIssue
                {
                    Id = "junk_" + Guid.NewGuid().ToString("N").Substring(0, 8),
                    Module = "junk",
                    Name = string.Format("{0} ({1} files)", loc.Item1, files.Count),
                    Target = loc.Item2,
                    Detail = string.Format("{0} in {1}", NativeWin32.FormatBytes(sz), loc.Item2),
                    Recommendation = "Clean temporary files",
                    Bytes = sz,
                    BytesFmt = NativeWin32.FormatBytes(sz),
                    FilePaths = files,
                    Selected = true,
                    Fixable = true,
                    Action = "delete_files"
                });
            }
            return list;
        }

        private List<CareIssue> ScanPrivacy()
        {
            string local = EnvDir("LOCALAPPDATA");
            string roaming = EnvDir("APPDATA");
            List<Tuple<string, string>> locs = new List<Tuple<string, string>>();
            if (local != null)
            {
                locs.Add(Tuple.Create("Microsoft Edge Cache", Path.Combine(local, @"Microsoft\Edge\User Data\Default\Cache\Cache_Data")));
                locs.Add(Tuple.Create("Microsoft Edge Code Cache", Path.Combine(local, @"Microsoft\Edge\User Data\Default\Code Cache")));
                locs.Add(Tuple.Create("Google Chrome Cache", Path.Combine(local, @"Google\Chrome\User Data\Default\Cache\Cache_Data")));
                locs.Add(Tuple.Create("Google Chrome Code Cache", Path.Combine(local, @"Google\Chrome\User Data\Default\Code Cache")));
                locs.Add(Tuple.Create("Brave Browser Cache", Path.Combine(local, @"BraveSoftware\Brave-Browser\User Data\Default\Cache\Cache_Data")));
                string ffRoot = Path.Combine(local, @"Mozilla\Firefox\Profiles");
                if (Directory.Exists(ffRoot))
                {
                    foreach (string prof in Directory.GetDirectories(ffRoot))
                    {
                        string c2 = Path.Combine(prof, @"cache2\entries");
                        if (Directory.Exists(c2)) locs.Add(Tuple.Create("Firefox Cache (" + Path.GetFileName(prof) + ")", c2));
                    }
                }
            }
            if (roaming != null)
            {
                locs.Add(Tuple.Create("Windows Recent Items", Path.Combine(roaming, @"Microsoft\Windows\Recent")));
            }

            List<CareIssue> list = new List<CareIssue>();
            foreach (Tuple<string, string> loc in locs)
            {
                long sz;
                List<string> files = EnumerateFilesBounded(loc.Item2, 0, 250, out sz);
                if (files.Count == 0) continue;
                list.Add(new CareIssue
                {
                    Id = "priv_" + Guid.NewGuid().ToString("N").Substring(0, 8),
                    Module = "privacy",
                    Name = string.Format("{0} ({1} traces)", loc.Item1, files.Count),
                    Target = loc.Item2,
                    Detail = string.Format("{0} in {1}", NativeWin32.FormatBytes(sz), loc.Item2),
                    Recommendation = "Sweep browser cache & activity traces",
                    Bytes = sz,
                    BytesFmt = NativeWin32.FormatBytes(sz),
                    FilePaths = files,
                    Selected = true,
                    Fixable = true,
                    Action = "delete_files"
                });
            }
            return list;
        }

        private List<CareIssue> ScanShortcuts()
        {
            List<CareIssue> list = new List<CareIssue>();
            string user = EnvDir("USERPROFILE");
            string appdata = EnvDir("APPDATA");
            List<string> roots = new List<string>();
            if (user != null) roots.Add(Path.Combine(user, "Desktop"));
            if (appdata != null) roots.Add(Path.Combine(appdata, @"Microsoft\Windows\Start Menu\Programs"));

            int checkedCount = 0;
            foreach (string r in roots)
            {
                if (!Directory.Exists(r)) continue;
                try
                {
                    foreach (string lnk in Directory.GetFiles(r, "*.lnk", SearchOption.AllDirectories))
                    {
                        if (++checkedCount > 150) break;
                        string tgt = NativeWin32.ResolveShortcutTarget(lnk);
                        if (!string.IsNullOrEmpty(tgt) && tgt.Length > 3 && tgt[1] == ':' && tgt[2] == '\\' && !File.Exists(tgt) && !Directory.Exists(tgt))
                        {
                            long sz = new FileInfo(lnk).Length;
                            list.Add(new CareIssue
                            {
                                Id = "lnk_" + Guid.NewGuid().ToString("N").Substring(0, 8),
                                Module = "shortcuts",
                                Name = Path.GetFileName(lnk),
                                Target = lnk,
                                Detail = "Missing target: " + tgt,
                                Recommendation = "Move broken shortcut to Recycle Bin",
                                Bytes = sz,
                                BytesFmt = NativeWin32.FormatBytes(sz),
                                Selected = true,
                                Fixable = true,
                                Action = "recycle_file"
                            });
                        }
                    }
                }
                catch { }
            }
            return list;
        }

        private List<CareIssue> ScanRegistry()
        {
            List<CareIssue> list = new List<CareIssue>();
            string muiKey = @"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(muiKey, false))
                {
                    if (k != null)
                    {
                        foreach (string name in k.GetValueNames())
                        {
                            if (list.Count >= 40) break;
                            string exe = name.Split(new[] { ".FriendlyAppName", ".ApplicationCompany" }, StringSplitOptions.None)[0];
                            if (exe.Length > 3 && exe[1] == ':' && exe[2] == '\\' && !File.Exists(exe))
                            {
                                list.Add(new CareIssue
                                {
                                    Id = "reg_" + Guid.NewGuid().ToString("N").Substring(0, 8),
                                    Module = "registry",
                                    Name = "MUI Cache: " + Path.GetFileName(exe),
                                    Target = @"HKCU\" + muiKey + "\\" + name,
                                    Detail = "Orphaned entry for missing file: " + exe,
                                    Recommendation = "Remove obsolete MUI Cache entry (backed up in Rescue Center)",
                                    Bytes = 0, BytesFmt = "—", Selected = true, Fixable = true,
                                    Action = "delete_reg_value", Hive = "HKCU", Subkey = muiKey, ValueName = name
                                });
                            }
                        }
                    }
                }
            }
            catch { }

            string compatKey = @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store";
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(compatKey, false))
                {
                    if (k != null)
                    {
                        foreach (string name in k.GetValueNames())
                        {
                            if (list.Count >= 60) break;
                            if (name.Length > 3 && name[1] == ':' && name[2] == '\\' && !File.Exists(name))
                            {
                                list.Add(new CareIssue
                                {
                                    Id = "reg_" + Guid.NewGuid().ToString("N").Substring(0, 8),
                                    Module = "registry",
                                    Name = "AppCompat Store: " + Path.GetFileName(name),
                                    Target = @"HKCU\" + compatKey + "\\" + name,
                                    Detail = "Missing application: " + name,
                                    Recommendation = "Clean orphaned AppCompat entry (REG_BINARY backed up)",
                                    Bytes = 0, BytesFmt = "—", Selected = true, Fixable = true,
                                    Action = "delete_reg_value", Hive = "HKCU", Subkey = compatKey, ValueName = name
                                });
                            }
                        }
                    }
                }
            }
            catch { }
            return list;
        }

        private static object ReadReg(string hive, string subkey, string name, out bool exists)
        {
            exists = false;
            RegistryKey root = hive == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
            try
            {
                using (RegistryKey k = root.OpenSubKey(subkey, false))
                {
                    if (k == null) return null;
                    object v = k.GetValue(name);
                    if (v != null) { exists = true; return v; }
                }
            }
            catch { }
            return null;
        }

        private List<CareIssue> ScanSystemOpt()
        {
            List<CareIssue> list = new List<CareIssue>();
            Action<string, string, string, string, RegistryValueKind, object, Func<bool, object, bool>> add =
                (id, title, subkey, valName, kind, rec, pred) =>
                {
                    bool ex;
                    object cur = ReadReg("HKCU", subkey, valName, out ex);
                    if (pred(ex, cur))
                    {
                        list.Add(new CareIssue
                        {
                            Id = id, Module = "sys_opt", Name = title,
                            Target = @"HKCU\" + subkey + "\\" + valName,
                            Detail = string.Format("Current: {0} -> Recommended: {1}", ex ? cur.ToString() : "Default", rec),
                            Recommendation = "Set to " + rec,
                            Bytes = 0, BytesFmt = "—", Selected = true, Fixable = true,
                            Action = "set_reg_value", Hive = "HKCU", Subkey = subkey, ValueName = valName,
                            RegKind = kind, NewValue = rec
                        });
                    }
                };

            int tmp;
            add("opt_menu", "Speed up menu display (MenuShowDelay)", @"Control Panel\Desktop", "MenuShowDelay", RegistryValueKind.String, "100",
                (ex, v) => !ex || (int.TryParse(v.ToString(), out tmp) && tmp > 150));
            add("opt_hung", "End hung apps faster (HungAppTimeout)", @"Control Panel\Desktop", "HungAppTimeout", RegistryValueKind.String, "2000",
                (ex, v) => !ex || (int.TryParse(v.ToString(), out tmp) && tmp > 3000));
            add("opt_kill", "Accelerate shutdown (WaitToKillAppTimeout)", @"Control Panel\Desktop", "WaitToKillAppTimeout", RegistryValueKind.String, "3000",
                (ex, v) => !ex || (int.TryParse(v.ToString(), out tmp) && tmp > 5000));
            add("opt_hover", "Faster taskbar thumbnail preview (ExtendedUIHoverTime)", @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ExtendedUIHoverTime", RegistryValueKind.DWord, 150,
                (ex, v) => !ex || (v is int && (int)v > 250));
            return list;
        }

        private List<CareIssue> ScanInternetBoost()
        {
            List<CareIssue> list = new List<CareIssue>();
            string tcp = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
            bool ex;
            object cur = ReadReg("HKLM", tcp, "TcpTimedWaitDelay", out ex);
            if (!ex || (cur is int && (int)cur > 60))
            {
                list.Add(new CareIssue
                {
                    Id = "net_tcp_wait", Module = "internet", Name = "Optimize TCPTimedWaitDelay",
                    Target = @"HKLM\" + tcp + "\\TcpTimedWaitDelay",
                    Detail = string.Format("Current: {0} -> Recommended: 30 (Admin required)", ex ? cur.ToString() : "Default"),
                    Recommendation = "Set TcpTimedWaitDelay = 30",
                    Bytes = 0, BytesFmt = "—", Selected = true, Fixable = true,
                    Action = "set_reg_value", Hive = "HKLM", Subkey = tcp, ValueName = "TcpTimedWaitDelay",
                    RegKind = RegistryValueKind.DWord, NewValue = 30
                });
            }
            cur = ReadReg("HKLM", tcp, "MaxUserPort", out ex);
            if (!ex || (cur is int && (int)cur < 32768))
            {
                list.Add(new CareIssue
                {
                    Id = "net_max_port", Module = "internet", Name = "Expand ephemeral TCP port pool (MaxUserPort)",
                    Target = @"HKLM\" + tcp + "\\MaxUserPort",
                    Detail = string.Format("Current: {0} -> Recommended: 65534 (Admin required)", ex ? cur.ToString() : "Default"),
                    Recommendation = "Set MaxUserPort = 65534",
                    Bytes = 0, BytesFmt = "—", Selected = true, Fixable = true,
                    Action = "set_reg_value", Hive = "HKLM", Subkey = tcp, ValueName = "MaxUserPort",
                    RegKind = RegistryValueKind.DWord, NewValue = 65534
                });
            }
            return list;
        }

        private List<CareIssue> ScanStartup()
        {
            List<CareIssue> list = new List<CareIssue>();
            string runKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
            HashSet<string> safe = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "SecurityHealth", "OneDrive", "WindowsDefender", "ASC_Studio" };
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(runKey, false))
                {
                    if (k != null)
                    {
                        foreach (string name in k.GetValueNames())
                        {
                            if (safe.Contains(name)) continue;
                            object v = k.GetValue(name);
                            list.Add(new CareIssue
                            {
                                Id = "st_" + Guid.NewGuid().ToString("N").Substring(0, 8),
                                Module = "startup",
                                Name = "Startup item: " + name,
                                Target = @"HKCU\" + runKey + "\\" + name,
                                Detail = v != null ? v.ToString() : "",
                                Recommendation = "Review or disable in Speed Up -> Startup Optimizer",
                                Bytes = 0, BytesFmt = "—", Selected = false, Fixable = false, Action = "advisory"
                            });
                        }
                    }
                }
            }
            catch { }
            return list;
        }

        private List<CareIssue> ScanDiskHealth()
        {
            List<CareIssue> list = new List<CareIssue>();
            foreach (DriveEntry d in NativeWin32.GetLogicalDrives())
            {
                if (d.UsedPct >= 85.0)
                {
                    list.Add(new CareIssue
                    {
                        Id = "disk_" + d.Drive[0], Module = "disk_health",
                        Name = string.Format("Low free space on Local Disk ({0})", d.Drive),
                        Target = d.Root,
                        Detail = string.Format("{0}% used ({1} free of {2})", d.UsedPct, d.FreeFmt, d.TotalFmt),
                        Recommendation = "Use Custom Clean -> Large File Finder to free space",
                        Bytes = 0, BytesFmt = "—", Selected = false, Fixable = false, Action = "advisory"
                    });
                }
            }
            return list;
        }

        private List<CareIssue> ScanAntivirus()
        {
            ProtectEngine p = new ProtectEngine(_store);
            List<AvProductInfo> avs = p.QueryAntivirusWmi();
            if (avs.Count == 0 || !avs.Any(a => a.Enabled))
            {
                return new List<CareIssue>
                {
                    new CareIssue
                    {
                        Id = "av_warn", Module = "antivirus",
                        Name = avs.Count == 0 ? "Antivirus status could not be verified" : "Antivirus real-time protection is OFF",
                        Target = @"root\SecurityCenter2\AntiVirusProduct",
                        Detail = avs.Count == 0 ? "No active antivirus registered in SecurityCenter2" : string.Join(", ", avs.Select(a => a.Name)),
                        Recommendation = "Enable real-time protection in Windows Security",
                        Bytes = 0, BytesFmt = "—", Selected = false, Fixable = false, Action = "advisory"
                    }
                };
            }
            return new List<CareIssue>();
        }

        private List<CareIssue> ScanFirewall()
        {
            ProtectEngine p = new ProtectEngine(_store);
            List<FirewallProfileInfo> profs = p.QueryFirewallProfiles();
            List<CareIssue> list = new List<CareIssue>();
            foreach (FirewallProfileInfo f in profs)
            {
                if (!f.Enabled)
                {
                    list.Add(new CareIssue
                    {
                        Id = "fw_" + f.Profile.ToLowerInvariant(), Module = "firewall",
                        Name = string.Format("Windows Firewall ({0}) is OFF", f.Profile),
                        Target = @"Firewall\" + f.Profile,
                        Detail = "Profile is currently disabled",
                        Recommendation = "Turn on Windows Defender Firewall",
                        Bytes = 0, BytesFmt = "—", Selected = false, Fixable = false, Action = "advisory"
                    });
                }
            }
            return list;
        }

        private List<CareIssue> ScanReinforce()
        {
            ProtectEngine p = new ProtectEngine(_store);
            List<CareIssue> list = new List<CareIssue>();
            foreach (ReinforceRuleState r in p.AuditReinforce())
            {
                if (!r.Protected)
                {
                    list.Add(new CareIssue
                    {
                        Id = r.Id, Module = "reinforce", Name = r.Name,
                        Target = r.Target,
                        Detail = string.Format("Current: {0} -> Recommended: {1}", r.Current, r.Recommended),
                        Recommendation = r.Desc,
                        Bytes = 0, BytesFmt = "—",
                        Selected = r.Id != "sec_uac", Fixable = r.Id != "sec_uac",
                        Action = r.Id != "sec_uac" ? "set_reg_value" : "advisory",
                        Hive = r.Hive, Subkey = r.Subkey, ValueName = r.ValueName,
                        RegKind = RegistryValueKind.DWord, NewValue = r.RecommendedInt
                    });
                }
            }
            return list;
        }

        private List<CareIssue> ScanMemory()
        {
            MemoryInfo mem = NativeWin32.GetMemoryStatus();
            if (mem.LoadPct >= 60)
            {
                return new List<CareIssue>
                {
                    new CareIssue
                    {
                        Id = "mem_pressure", Module = "memory_check",
                        Name = string.Format("High Physical Memory Usage ({0}%)", mem.LoadPct),
                        Target = "Windows Working Sets",
                        Detail = string.Format("{0} used of {1} ({2} free)", mem.UsedFmt, mem.TotalFmt, mem.AvailFmt),
                        Recommendation = "Trim process working sets (EmptyWorkingSet) to free RAM",
                        Bytes = 0, BytesFmt = "—", Selected = true, Fixable = true, Action = "clean_ram"
                    }
                };
            }
            return new List<CareIssue>();
        }

        public bool StartFix(HashSet<string> selectedIds, out string error)
        {
            error = null;
            int runId;
            ManualResetEventSlim cancel;
            List<CareIssue> toFix = new List<CareIssue>();

            lock (_lock)
            {
                if (_state.Status != "wsScanFinished")
                {
                    error = "Run a Care scan before fixing.";
                    return false;
                }
                foreach (CareModuleState ms in _state.Modules.Values)
                {
                    foreach (CareIssue it in ms.Items)
                    {
                        if (!it.Fixable) continue;
                        if (_store.IsIgnored(it.Module, it.Target)) continue;
                        if (selectedIds != null)
                        {
                            if (selectedIds.Contains(it.Id)) toFix.Add(it);
                        }
                        else if (it.Selected)
                        {
                            toFix.Add(it);
                        }
                    }
                }
                _runId++;
                runId = _runId;
                cancel = new ManualResetEventSlim(false);
                _cancel = cancel;
                _state.Status = "wsFixing";
                _state.Progress = 0;
                _state.CurrentDetail = "Preparing Rescue Center backup...";
                _state.FixResult = null;
            }

            Thread t = new Thread(() => RunFixWorker(runId, cancel, toFix));
            t.IsBackground = true;
            t.Start();
            return true;
        }

        private void RunFixWorker(int runId, ManualResetEventSlim cancel, List<CareIssue> toFix)
        {
            Stopwatch sw = Stopwatch.StartNew();
            bool useDoD = _store.GetConfig().SecureDeleteDoD;
            List<RescueAction> backups = new List<RescueAction>();
            HashSet<string> fixedIds = new HashSet<string>();
            List<string> skipped = new List<string>();
            int totalFixed = 0;
            long bytesFreed = 0;
            long ramFreed = 0;
            bool stopped = false;
            int denom = Math.Max(1, toFix.Count);

            try
            {
                for (int i = 0; i < toFix.Count; i++)
                {
                    if (cancel.IsSet) { stopped = true; break; }
                    CareIssue it = toFix[i];
                    lock (_lock)
                    {
                        if (_runId != runId) return;
                        _state.CurrentDetail = "Fixing: " + it.Name;
                        _state.Progress = (int)((i * 100.0) / denom);
                    }

                    try
                    {
                        if (it.Action == "delete_files")
                        {
                            int delHere = 0;
                            long freedHere = 0;
                            foreach (string fp in it.FilePaths)
                            {
                                if (cancel.IsSet) { stopped = true; break; }
                                if (!File.Exists(fp)) continue;
                                try
                                {
                                    long sz = new FileInfo(fp).Length;
                                    if (useDoD)
                                    {
                                        long sh; string err;
                                        if (NativeWin32.SecureShredDoD(fp, true, out sh, out err)) { delHere++; freedHere += sz; }
                                    }
                                    else
                                    {
                                        File.Delete(fp);
                                        delHere++;
                                        freedHere += sz;
                                    }
                                }
                                catch { }
                            }
                            if (delHere > 0) { totalFixed += delHere; bytesFreed += freedHere; fixedIds.Add(it.Id); }
                            else if (!stopped) skipped.Add(it.Name + " (files in use)");
                        }
                        else if (it.Action == "recycle_file")
                        {
                            if (NativeWin32.SendToRecycleBin(it.Target, true))
                            {
                                totalFixed++; bytesFreed += it.Bytes; fixedIds.Add(it.Id);
                            }
                            else skipped.Add(it.Name + " (could not recycle)");
                        }
                        else if (it.Action == "delete_reg_value")
                        {
                            RescueAction cap = PortableStore.CaptureRegistryAction(it.Name, it.Hive, it.Subkey, it.ValueName, RegistryValueKind.String);
                            if (cap.Existed)
                            {
                                RegistryKey root = it.Hive == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
                                using (RegistryKey k = root.OpenSubKey(it.Subkey, true))
                                {
                                    if (k == null) throw new UnauthorizedAccessException("Cannot open registry key.");
                                    k.DeleteValue(it.ValueName, false);
                                }
                                backups.Add(cap);
                                totalFixed++; fixedIds.Add(it.Id);
                            }
                        }
                        else if (it.Action == "set_reg_value")
                        {
                            RescueAction cap = PortableStore.CaptureRegistryAction(it.Name, it.Hive, it.Subkey, it.ValueName, it.RegKind);
                            RegistryKey root = it.Hive == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
                            using (RegistryKey k = root.CreateSubKey(it.Subkey))
                            {
                                if (k == null) throw new UnauthorizedAccessException("Cannot open registry key.");
                                k.SetValue(it.ValueName, it.NewValue, it.RegKind);
                            }
                            backups.Add(cap);
                            totalFixed++; fixedIds.Add(it.Id);
                        }
                        else if (it.Action == "clean_ram")
                        {
                            RamCleanResult ram = NativeWin32.CleanRamWorkingSets();
                            ramFreed += ram.ReleasedBytes;
                            totalFixed++; fixedIds.Add(it.Id);
                        }
                    }
                    catch (UnauthorizedAccessException)
                    {
                        skipped.Add(it.Name + " (Administrator privileges required)");
                    }
                    catch (Exception ex)
                    {
                        skipped.Add(it.Name + " (" + ex.Message + ")");
                    }
                }
            }
            catch (Exception ex)
            {
                skipped.Add("Unexpected error: " + ex.Message);
            }
            finally
            {
                sw.Stop();
                string snapId = null;
                if (backups.Count > 0)
                {
                    try
                    {
                        RescueSnapshot snap = _store.CreateRescueSnapshot(
                            string.Format("Care Fix ({0} registry/system settings)", backups.Count),
                            "Care Fix",
                            backups);
                        snapId = snap.Id;
                    }
                    catch (Exception ex) { skipped.Add("Rescue backup error: " + ex.Message); }
                }

                double secs = Math.Round(sw.Elapsed.TotalSeconds, 2);
                int postScore = 100;
                bool active = false;

                lock (_lock)
                {
                    if (_runId == runId)
                    {
                        active = true;
                        foreach (CareModuleState ms in _state.Modules.Values)
                        {
                            foreach (CareIssue orig in ms.Items)
                            {
                                if (fixedIds.Contains(orig.Id)) orig.Fixed = true;
                            }
                        }
                        RecomputeSummaryLocked(true);
                        postScore = _state.HealthScore;
                        _state.FixResult = new CareFixSummary
                        {
                            Stopped = stopped,
                            TotalFixed = totalFixed,
                            BytesFreed = bytesFreed,
                            BytesFreedFmt = NativeWin32.FormatBytes(bytesFreed),
                            RamFreedBytes = ramFreed,
                            RamFreedFmt = NativeWin32.FormatBytes(ramFreed),
                            Skipped = skipped,
                            RescueSnapshotId = snapId,
                            DurationSec = secs,
                            HealthScore = _state.HealthScore,
                            HealthLabel = _state.HealthLabel
                        };
                        _state.Progress = 100;
                        _state.Status = "wsFixed";
                        _state.CurrentDetail = stopped ? "Fix stopped by user" : "Fix completed!";
                    }
                }

                if (active)
                {
                    AppConfig cfg = _store.GetConfig();
                    cfg.LastFixAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    cfg.LastHealthScore = postScore;
                    _store.SaveConfig(cfg);
                    _store.Log(string.Format("Care Fix complete in {0}s: fixed={1}, freed={2}, rescue={3}", secs, totalFixed, NativeWin32.FormatBytes(bytesFreed), snapId ?? "none"));
                }
            }
        }
    }

    // =========================================================================
    // 2. CUSTOM CLEAN ENGINE (SHA-256 Duplicate Finder & Large File Finder)
    // =========================================================================
    public class LargeFileItem
    {
        public string Name;
        public string Path;
        public long Size;
        public string SizeFmt;
    }

    public class LargeFileScanResult
    {
        public bool Ok;
        public string Error;
        public int ScannedFiles;
        public bool Capped;
        public long TotalBytes;
        public string TotalFmt;
        public List<LargeFileItem> Items = new List<LargeFileItem>();
    }

    public class DuplicateGroup
    {
        public string Sha256Short;
        public long Size;
        public string SizeFmt;
        public long WastedBytes;
        public string WastedFmt;
        public List<string> Files = new List<string>();
    }

    public class DuplicateScanResult
    {
        public bool Ok;
        public string Error;
        public int ScannedFiles;
        public bool Capped;
        public long WastedBytes;
        public string WastedFmt;
        public List<DuplicateGroup> Groups = new List<DuplicateGroup>();
    }

    public class CustomCleanEngine
    {
        private static readonly HashSet<string> SkipDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "windows", "$recycle.bin", "system volume information",
            "program files", "program files (x86)", "programdata", "appdata", ".git", "node_modules"
        };

        private readonly PortableStore _store;
        public CustomCleanEngine(PortableStore store) { _store = store; }

        private static string HashFile(string path, int maxBytes)
        {
            try
            {
                using (SHA256 sha = SHA256.Create())
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    if (maxBytes <= 0)
                    {
                        byte[] h = sha.ComputeHash(fs);
                        return BitConverter.ToString(h).Replace("-", "").ToLowerInvariant();
                    }
                    byte[] buf = new byte[Math.Min(maxBytes, 16384)];
                    int read = fs.Read(buf, 0, buf.Length);
                    byte[] h2 = sha.ComputeHash(buf, 0, read);
                    return BitConverter.ToString(h2).Replace("-", "").ToLowerInvariant();
                }
            }
            catch { return null; }
        }

        private static void WalkFiles(string root, int maxScan, Action<string, long> visitor, out int scanned, out bool capped)
        {
            scanned = 0;
            capped = false;
            Stack<string> stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                try
                {
                    foreach (string f in Directory.GetFiles(dir))
                    {
                        if (++scanned > maxScan) { capped = true; return; }
                        try
                        {
                            if ((File.GetAttributes(f) & FileAttributes.ReparsePoint) != 0) continue;
                            FileInfo fi = new FileInfo(f);
                            visitor(f, fi.Length);
                        }
                        catch { }
                    }
                    foreach (string sub in Directory.GetDirectories(dir))
                    {
                        string dname = Path.GetFileName(sub);
                        if (SkipDirs.Contains(dname)) continue;
                        try
                        {
                            if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) == 0) stack.Push(sub);
                        }
                        catch { }
                    }
                }
                catch { }
            }
        }

        public LargeFileScanResult ScanLargeFiles(string root, double minSizeMb)
        {
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root.Trim()))
                return new LargeFileScanResult { Ok = false, Error = "Folder not found: " + root };

            long minBytes = (long)(Math.Max(1.0, minSizeMb) * 1024 * 1024);
            List<LargeFileItem> items = new List<LargeFileItem>();
            int scanned; bool capped;
            WalkFiles(root.Trim(), 25000, (fp, sz) =>
            {
                if (sz >= minBytes)
                {
                    items.Add(new LargeFileItem
                    {
                        Name = Path.GetFileName(fp), Path = fp, Size = sz, SizeFmt = NativeWin32.FormatBytes(sz)
                    });
                }
            }, out scanned, out capped);

            items = items.OrderByDescending(x => x.Size).Take(150).ToList();
            long total = items.Sum(x => x.Size);
            _store.Log(string.Format("Custom Clean Large Files ({0}): {1} files ({2})", root, items.Count, NativeWin32.FormatBytes(total)));
            return new LargeFileScanResult
            {
                Ok = true, ScannedFiles = Math.Min(scanned, 25000), Capped = capped,
                TotalBytes = total, TotalFmt = NativeWin32.FormatBytes(total), Items = items
            };
        }

        public DuplicateScanResult ScanDuplicates(string root, int minSizeKb)
        {
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root.Trim()))
                return new DuplicateScanResult { Ok = false, Error = "Folder not found: " + root };

            long minBytes = Math.Max(1, minSizeKb) * 1024L;
            Dictionary<long, List<string>> bySize = new Dictionary<long, List<string>>();
            int scanned; bool capped;
            WalkFiles(root.Trim(), 20000, (fp, sz) =>
            {
                if (sz < minBytes) return;
                List<string> bucket;
                if (!bySize.TryGetValue(sz, out bucket)) { bucket = new List<string>(); bySize[sz] = bucket; }
                bucket.Add(fp);
            }, out scanned, out capped);

            Dictionary<string, List<string>> byPartial = new Dictionary<string, List<string>>();
            foreach (KeyValuePair<long, List<string>> kv in bySize)
            {
                if (kv.Value.Count < 2) continue;
                foreach (string fp in kv.Value)
                {
                    string ph = HashFile(fp, 16384);
                    if (ph == null) continue;
                    string key = kv.Key + ":" + ph;
                    List<string> b;
                    if (!byPartial.TryGetValue(key, out b)) { b = new List<string>(); byPartial[key] = b; }
                    b.Add(fp);
                }
            }

            Dictionary<string, DuplicateGroup> byFull = new Dictionary<string, DuplicateGroup>();
            foreach (KeyValuePair<string, List<string>> kv in byPartial)
            {
                if (kv.Value.Count < 2) continue;
                foreach (string fp in kv.Value)
                {
                    string fh = HashFile(fp, 0);
                    if (fh == null) continue;
                    DuplicateGroup g;
                    if (!byFull.TryGetValue(fh, out g))
                    {
                        long sz = new FileInfo(fp).Length;
                        g = new DuplicateGroup { Sha256Short = fh.Substring(0, 16), Size = sz, SizeFmt = NativeWin32.FormatBytes(sz) };
                        byFull[fh] = g;
                    }
                    g.Files.Add(fp);
                }
            }

            List<DuplicateGroup> groups = new List<DuplicateGroup>();
            foreach (DuplicateGroup g in byFull.Values)
            {
                if (g.Files.Count < 2) continue;
                g.Files.Sort(StringComparer.OrdinalIgnoreCase);
                g.WastedBytes = g.Size * (g.Files.Count - 1);
                g.WastedFmt = NativeWin32.FormatBytes(g.WastedBytes);
                groups.Add(g);
            }
            groups = groups.OrderByDescending(x => x.WastedBytes).Take(100).ToList();
            long wasted = groups.Sum(x => x.WastedBytes);
            _store.Log(string.Format("Custom Clean Duplicates ({0}): {1} groups ({2})", root, groups.Count, NativeWin32.FormatBytes(wasted)));
            return new DuplicateScanResult
            {
                Ok = true, ScannedFiles = Math.Min(scanned, 20000), Capped = capped,
                WastedBytes = wasted, WastedFmt = NativeWin32.FormatBytes(wasted), Groups = groups
            };
        }

        public int DeleteFilesSafe(List<string> paths, out long freedBytes, out List<string> failed)
        {
            int deleted = 0;
            freedBytes = 0;
            failed = new List<string>();
            foreach (string p in paths)
            {
                string reason;
                if (NativeWin32.IsProtectedSystemPath(p, false, out reason)) { failed.Add(p + " (" + reason + ")"); continue; }
                if (!File.Exists(p)) { failed.Add(p + " (not found)"); continue; }
                long sz = new FileInfo(p).Length;
                if (NativeWin32.SendToRecycleBin(p, false)) { deleted++; freedBytes += sz; }
                else failed.Add(p);
            }
            _store.Log(string.Format("Custom Clean recycled {0} files ({1}), failed={2}", deleted, NativeWin32.FormatBytes(freedBytes), failed.Count));
            return deleted;
        }
    }

    // =========================================================================
    // 3. SPEED UP ENGINE (Turbo Boost, Startup Run/Run32, Deep Optimization)
    // =========================================================================
    public class StartupItemInfo
    {
        public string Name;
        public string Command;
        public string Location;
        public string Hive;
        public string Subkey;
        public bool Enabled;
        public string Impact;
    }

    public class DeepTweakInfo
    {
        public string Id;
        public string Group;
        public string Name;
        public string Hive;
        public string Subkey;
        public string ValueName;
        public RegistryValueKind RegKind;
        public object RecommendedObj;
        public string Current;
        public string Recommended;
        public bool IsOptimized;
        public bool RequiresAdmin;
    }

    public class SpeedUpEngine
    {
        private static readonly Dictionary<string, string> PowerSchemes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "work", "381b4222-f694-41f0-9685-ff5bb260df2e" },
            { "game", "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" },
            { "economy", "a1841308-3541-4fab-bc81-f71556f20b4a" }
        };

        private static readonly string[] HighImpactHints = { "steam", "epicgames", "discord", "spotify", "teams", "skype", "slack", "onedrive", "dropbox", "adobe", "docker", "zoom" };
        private static readonly string[] EssentialHints = { "securityhealth", "windowsdefender", "realtek", "igfx", "nvbackend", "amd", "synaptics", "audio" };

        private readonly PortableStore _store;
        private readonly object _lock = new object();

        public SpeedUpEngine(PortableStore store) { _store = store; }

        public string ToggleTurboBoost(bool enable, string mode, out bool nowActive)
        {
            if (!PowerSchemes.ContainsKey(mode ?? "")) mode = "work";
            lock (_lock)
            {
                AppConfig cfg = _store.GetConfig();
                string curGuid;
                List<PowerPlanEntry> plans = NativeWin32.GetPowerPlans(out curGuid);

                if (enable)
                {
                    string prevGuid = !string.IsNullOrEmpty(cfg.LastPowerGuid) ? cfg.LastPowerGuid : curGuid;
                    string targetGuid = PowerSchemes[mode];
                    PowerPlanEntry match = plans.FirstOrDefault(p => string.Equals(p.Guid, targetGuid, StringComparison.OrdinalIgnoreCase));
                    bool switched = match != null && NativeWin32.SetPowerPlan(targetGuid);
                    RamCleanResult ram = NativeWin32.CleanRamWorkingSets();

                    if (switched && !string.IsNullOrEmpty(curGuid))
                    {
                        _store.CreateRescueSnapshot(
                            "Turbo Boost (" + mode + " mode)", "Turbo Boost",
                            new List<RescueAction> { new RescueAction { Kind = "power_plan", Label = "Restore previous Power Plan", OldGuid = curGuid } });
                    }
                    cfg.TurboActive = true;
                    cfg.TurboMode = mode;
                    cfg.LastPowerGuid = prevGuid;
                    _store.SaveConfig(cfg);
                    nowActive = true;
                    string note = switched ? "Switched to " + match.Name : "Current power plan retained";
                    _store.Log(string.Format("Turbo Boost ON ({0}): released {1}, {2}", mode, ram.ReleasedFmt, note));
                    return string.Format("RAM released: {0} • {1}", ram.ReleasedFmt, note);
                }
                else
                {
                    bool restored = !string.IsNullOrEmpty(cfg.LastPowerGuid) && NativeWin32.SetPowerPlan(cfg.LastPowerGuid);
                    cfg.TurboActive = false;
                    cfg.LastPowerGuid = null;
                    _store.SaveConfig(cfg);
                    nowActive = false;
                    _store.Log("Turbo Boost OFF (power plan restored=" + restored + ")");
                    return restored ? "Turbo Boost OFF • Previous power plan restored" : "Turbo Boost OFF";
                }
            }
        }

        private static Dictionary<string, bool> ReadStartupApproved(RegistryKey root, string subkey)
        {
            Dictionary<string, bool> map = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using (RegistryKey k = root.OpenSubKey(subkey, false))
                {
                    if (k == null) return map;
                    foreach (string name in k.GetValueNames())
                    {
                        byte[] b = k.GetValue(name) as byte[];
                        if (b != null && b.Length >= 1) map[name] = (b[0] % 2 == 0);
                    }
                }
            }
            catch { }
            return map;
        }

        public List<StartupItemInfo> ListStartupItems()
        {
            List<StartupItemInfo> items = new List<StartupItemInfo>();
            Dictionary<string, bool> cuApp = ReadStartupApproved(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run");
            Dictionary<string, bool> lmApp = ReadStartupApproved(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run");
            Dictionary<string, bool> lmApp32 = ReadStartupApproved(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32");

            Tuple<string, RegistryKey, string, Dictionary<string, bool>>[] sources =
            {
                Tuple.Create("HKCU", Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run", cuApp),
                Tuple.Create("HKLM", Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", lmApp),
                Tuple.Create("HKLM", Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", lmApp32)
            };

            foreach (Tuple<string, RegistryKey, string, Dictionary<string, bool>> src in sources)
            {
                try
                {
                    using (RegistryKey k = src.Item2.OpenSubKey(src.Item3, false))
                    {
                        if (k == null) continue;
                        foreach (string name in k.GetValueNames())
                        {
                            string cmd = (k.GetValue(name) ?? "").ToString();
                            string low = (name + " " + cmd).ToLowerInvariant();
                            string impact = EssentialHints.Any(h => low.Contains(h)) ? "Low"
                                : HighImpactHints.Any(h => low.Contains(h)) ? "High" : "Medium";
                            bool en;
                            bool enabled = src.Item4.TryGetValue(name, out en) ? en : true;
                            items.Add(new StartupItemInfo
                            {
                                Name = name, Command = cmd, Location = src.Item1 + "\\" + src.Item3,
                                Hive = src.Item1, Subkey = src.Item3, Enabled = enabled, Impact = impact
                            });
                        }
                    }
                }
                catch { }
            }
            return items;
        }

        public bool SetStartupEnabled(StartupItemInfo item, bool enable, out string error)
        {
            error = null;
            if (item == null || string.IsNullOrWhiteSpace(item.Name)) { error = "Invalid startup item."; return false; }
            bool isWow = (item.Subkey ?? "").ToLowerInvariant().Contains("wow6432node");
            string appKey = item.Hive == "HKCU"
                ? @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
                : (isWow ? @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"
                         : @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run");
            RegistryKey root = item.Hive == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
            RescueAction cap = PortableStore.CaptureRegistryAction("StartupApproved: " + item.Name, item.Hive, appKey, item.Name, RegistryValueKind.Binary);

            byte[] bytes = new byte[12];
            bytes[0] = (byte)(enable ? 0x02 : 0x03);
            try
            {
                using (RegistryKey k = root.CreateSubKey(appKey))
                {
                    if (k == null) throw new UnauthorizedAccessException("Cannot open StartupApproved key.");
                    k.SetValue(item.Name, bytes, RegistryValueKind.Binary);
                }
                _store.CreateRescueSnapshot(
                    string.Format("Startup {0}: {1}", enable ? "Enabled" : "Disabled", item.Name),
                    "Startup Optimizer",
                    new List<RescueAction> { cap });
                _store.Log(string.Format("Startup '{0}' ({1}) -> {2}", item.Name, item.Hive, enable ? "Enabled" : "Disabled"));
                return true;
            }
            catch (UnauthorizedAccessException)
            {
                error = "Administrator privileges required to modify HKLM startup items.";
                return false;
            }
            catch (Exception ex) { error = ex.Message; return false; }
        }

        public List<DeepTweakInfo> ListDeepOptimizations()
        {
            List<DeepTweakInfo> list = new List<DeepTweakInfo>
            {
                MakeTweak("deep_menu", "System Speedup", "Speed up menu display (MenuShowDelay)", "HKCU", @"Control Panel\Desktop", "MenuShowDelay", RegistryValueKind.String, "100", false),
                MakeTweak("deep_hung", "System Speedup", "End hung apps faster (HungAppTimeout)", "HKCU", @"Control Panel\Desktop", "HungAppTimeout", RegistryValueKind.String, "2000", false),
                MakeTweak("deep_kill", "System Speedup", "Accelerate shutdown (WaitToKillAppTimeout)", "HKCU", @"Control Panel\Desktop", "WaitToKillAppTimeout", RegistryValueKind.String, "3000", false),
                MakeTweak("deep_hover", "System Speedup", "Accelerate taskbar thumbnail previews", "HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ExtendedUIHoverTime", RegistryValueKind.DWord, 150, false),
                MakeTweak("deep_tcp_wait", "Network Speedup", "Reduce TCP TIME_WAIT delay (TcpTimedWaitDelay)", "HKLM", @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "TcpTimedWaitDelay", RegistryValueKind.DWord, 30, true),
                MakeTweak("deep_tcp_ports", "Network Speedup", "Expand ephemeral TCP port pool (MaxUserPort)", "HKLM", @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "MaxUserPort", RegistryValueKind.DWord, 65534, true),
                MakeTweak("deep_ntfs", "Hard Disk Speedup", "Disable legacy 8.3 NTFS short names", "HKLM", @"SYSTEM\CurrentControlSet\Control\FileSystem", "NtfsDisable8dot3NameCreation", RegistryValueKind.DWord, 1, true)
            };
            return list;
        }

        private static DeepTweakInfo MakeTweak(string id, string grp, string name, string hive, string sub, string val, RegistryValueKind kind, object rec, bool admin)
        {
            RegistryKey root = hive == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
            string curStr = "Default";
            bool isOpt = false;
            try
            {
                using (RegistryKey k = root.OpenSubKey(sub, false))
                {
                    if (k != null)
                    {
                        object v = k.GetValue(val);
                        if (v != null)
                        {
                            curStr = v.ToString();
                            isOpt = string.Equals(curStr, rec.ToString(), StringComparison.OrdinalIgnoreCase);
                        }
                    }
                }
            }
            catch { }
            return new DeepTweakInfo
            {
                Id = id, Group = grp, Name = name, Hive = hive, Subkey = sub, ValueName = val,
                RegKind = kind, RecommendedObj = rec, Current = curStr, Recommended = rec.ToString(),
                IsOptimized = isOpt, RequiresAdmin = admin
            };
        }

        public int ApplyDeepTweaks(List<DeepTweakInfo> tweaks, out List<string> errors)
        {
            int applied = 0;
            errors = new List<string>();
            List<RescueAction> backups = new List<RescueAction>();
            foreach (DeepTweakInfo t in tweaks)
            {
                try
                {
                    RescueAction cap = PortableStore.CaptureRegistryAction(t.Name, t.Hive, t.Subkey, t.ValueName, t.RegKind);
                    RegistryKey root = t.Hive == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
                    using (RegistryKey k = root.CreateSubKey(t.Subkey))
                    {
                        if (k == null) throw new UnauthorizedAccessException("Cannot open key.");
                        k.SetValue(t.ValueName, t.RecommendedObj, t.RegKind);
                    }
                    backups.Add(cap);
                    applied++;
                }
                catch (UnauthorizedAccessException) { errors.Add(t.Name + " (Admin required)"); }
                catch (Exception ex) { errors.Add(t.Name + " (" + ex.Message + ")"); }
            }
            if (backups.Count > 0)
            {
                _store.CreateRescueSnapshot(string.Format("Deep Optimization ({0} tweaks)", applied), "Deep Optimization", backups);
            }
            return applied;
        }
    }

    // =========================================================================
    // 4. PROTECT ENGINE (WMI SecurityCenter2, Firewall, Reinforce, Privacy)
    // =========================================================================
    public class AvProductInfo
    {
        public string Name;
        public bool Enabled;
        public bool UpToDate;
    }

    public class FirewallProfileInfo
    {
        public string Profile;
        public bool Enabled;
    }

    public class ReinforceRuleState
    {
        public string Id;
        public string Name;
        public string Desc;
        public string Hive;
        public string Subkey;
        public string ValueName;
        public string Target;
        public string Current;
        public string Recommended;
        public int RecommendedInt;
        public bool Protected;
    }

    public class BrowserPrivacyInfo
    {
        public string Name;
        public bool Running;
        public int TraceCount;
        public long CacheBytes;
        public string CacheFmt;
        public List<string> CachePaths = new List<string>();
    }

    public class ProtectStatus
    {
        public bool AntivirusOk;
        public List<AvProductInfo> AntivirusProducts = new List<AvProductInfo>();
        public bool FirewallOk;
        public List<FirewallProfileInfo> FirewallProfiles = new List<FirewallProfileInfo>();
        public List<ReinforceRuleState> ReinforceRules = new List<ReinforceRuleState>();
        public List<BrowserPrivacyInfo> Browsers = new List<BrowserPrivacyInfo>();
    }

    public class ProtectEngine
    {
        private readonly PortableStore _store;
        public ProtectEngine(PortableStore store) { _store = store; }

        public List<AvProductInfo> QueryAntivirusWmi()
        {
            List<AvProductInfo> list = new List<AvProductInfo>();
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(@"root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct"))
                {
                    foreach (ManagementObject obj in s.Get())
                    {
                        string name = (obj["displayName"] ?? "Unknown AV").ToString();
                        int st = Convert.ToInt32(obj["productState"] ?? 0);
                        bool enabled = ((st >> 12) & 0xF) == 1;
                        bool updated = ((st >> 4) & 0xF) == 0;
                        list.Add(new AvProductInfo { Name = name, Enabled = enabled, UpToDate = updated });
                    }
                }
            }
            catch { }
            return list;
        }

        public List<FirewallProfileInfo> QueryFirewallProfiles()
        {
            List<FirewallProfileInfo> list = new List<FirewallProfileInfo>();
            Tuple<string, string>[] keys =
            {
                Tuple.Create("Domain", @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile"),
                Tuple.Create("Private", @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile"),
                Tuple.Create("Public", @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile")
            };
            foreach (Tuple<string, string> k in keys)
            {
                bool en = false;
                try
                {
                    using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(k.Item2, false))
                    {
                        if (rk != null)
                        {
                            object v = rk.GetValue("EnableFirewall");
                            en = v != null && Convert.ToInt32(v) == 1;
                        }
                    }
                }
                catch { }
                list.Add(new FirewallProfileInfo { Profile = k.Item1, Enabled = en });
            }
            return list;
        }

        public List<ReinforceRuleState> AuditReinforce()
        {
            return new List<ReinforceRuleState>
            {
                CheckRule("sec_remotereg", "Disable Windows Remote Registry Service", "Prevents remote registry modification.", "HKLM", @"SYSTEM\CurrentControlSet\Services\RemoteRegistry", "Start", 4),
                CheckRule("sec_blankpwd", "Restrict Blank-Password Network Logons", "Blocks remote logins using empty passwords.", "HKLM", @"SYSTEM\CurrentControlSet\Control\Lsa", "LimitBlankPasswordUse", 1),
                CheckRule("sec_autoshare", "Disable Hidden Admin Disk Shares", "Disables default C$/ADMIN$ shares (AutoShareWks=0).", "HKLM", @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "AutoShareWks", 0),
                CheckRule("sec_uac", "User Account Control (UAC) Enabled", "Keeps privilege escalation prompts active.", "HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", 1),
                CheckRule("sec_autoplay", "Disable AutoPlay for Removable Drives", "Prevents auto-execution from USB drives.", "HKCU", @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun", 255)
            };
        }

        private static ReinforceRuleState CheckRule(string id, string name, string desc, string hive, string sub, string val, int rec)
        {
            RegistryKey root = hive == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
            string cur = "Not Set";
            bool ok = false;
            try
            {
                using (RegistryKey k = root.OpenSubKey(sub, false))
                {
                    if (k != null)
                    {
                        object v = k.GetValue(val);
                        if (v != null) { cur = v.ToString(); ok = Convert.ToInt32(v) == rec; }
                    }
                }
            }
            catch { }
            return new ReinforceRuleState
            {
                Id = id, Name = name, Desc = desc, Hive = hive, Subkey = sub, ValueName = val,
                Target = hive + "\\" + sub + "\\" + val, Current = cur, Recommended = rec.ToString(),
                RecommendedInt = rec, Protected = ok
            };
        }

        public int ApplyReinforce(List<ReinforceRuleState> rules, out List<string> errors)
        {
            int applied = 0;
            errors = new List<string>();
            List<RescueAction> backups = new List<RescueAction>();
            foreach (ReinforceRuleState r in rules)
            {
                try
                {
                    RescueAction cap = PortableStore.CaptureRegistryAction(r.Name, r.Hive, r.Subkey, r.ValueName, RegistryValueKind.DWord);
                    RegistryKey root = r.Hive == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
                    using (RegistryKey k = root.CreateSubKey(r.Subkey))
                    {
                        if (k == null) throw new UnauthorizedAccessException("Cannot open key.");
                        k.SetValue(r.ValueName, r.RecommendedInt, RegistryValueKind.DWord);
                    }
                    backups.Add(cap);
                    applied++;
                }
                catch (UnauthorizedAccessException) { errors.Add(r.Name + " (Admin required)"); }
                catch (Exception ex) { errors.Add(r.Name + " (" + ex.Message + ")"); }
            }
            if (backups.Count > 0)
            {
                _store.CreateRescueSnapshot(string.Format("Security Reinforce ({0} policies)", applied), "Security Reinforce", backups);
            }
            return applied;
        }

        public List<BrowserPrivacyInfo> InspectBrowsers()
        {
            List<BrowserPrivacyInfo> list = new List<BrowserPrivacyInfo>();
            string local = (Environment.GetEnvironmentVariable("LOCALAPPDATA") ?? "").Trim();
            if (string.IsNullOrEmpty(local) || !Directory.Exists(local)) return list;

            HashSet<string> running = new HashSet<string>(NativeWin32.GetRunningBrowsers(), StringComparer.OrdinalIgnoreCase);
            List<Tuple<string, List<string>>> cands = new List<Tuple<string, List<string>>>
            {
                Tuple.Create("Microsoft Edge", new List<string> { Path.Combine(local, @"Microsoft\Edge\User Data\Default\Cache\Cache_Data") }),
                Tuple.Create("Google Chrome", new List<string> { Path.Combine(local, @"Google\Chrome\User Data\Default\Cache\Cache_Data") }),
                Tuple.Create("Brave", new List<string> { Path.Combine(local, @"BraveSoftware\Brave-Browser\User Data\Default\Cache\Cache_Data") }),
                Tuple.Create("Opera", new List<string> { Path.Combine(local, @"Opera Software\Opera Stable\Cache") })
            };
            string ff = Path.Combine(local, @"Mozilla\Firefox\Profiles");
            if (Directory.Exists(ff))
            {
                List<string> ffDirs = Directory.GetDirectories(ff).Select(p => Path.Combine(p, @"cache2\entries")).Where(Directory.Exists).ToList();
                if (ffDirs.Count > 0) cands.Add(Tuple.Create("Mozilla Firefox", ffDirs));
            }

            foreach (Tuple<string, List<string>> c in cands)
            {
                List<string> valid = c.Item2.Where(d => Directory.Exists(Path.GetDirectoryName(d) ?? "")).ToList();
                if (valid.Count == 0) continue;
                int cnt = 0; long sz = 0;
                foreach (string d in valid)
                {
                    if (!Directory.Exists(d)) continue;
                    try
                    {
                        foreach (string f in Directory.GetFiles(d, "*", SearchOption.AllDirectories))
                        {
                            cnt++;
                            try { sz += new FileInfo(f).Length; } catch { }
                            if (cnt >= 400) break;
                        }
                    }
                    catch { }
                }
                list.Add(new BrowserPrivacyInfo
                {
                    Name = c.Item1, Running = running.Contains(c.Item1),
                    TraceCount = cnt, CacheBytes = sz, CacheFmt = NativeWin32.FormatBytes(sz),
                    CachePaths = valid
                });
            }
            return list;
        }

        public bool SweepBrowser(BrowserPrivacyInfo info, out int deleted, out long freed, out string error)
        {
            deleted = 0; freed = 0; error = null;
            if (info == null) { error = "Browser not found."; return false; }
            if (NativeWin32.GetRunningBrowsers().Any(b => string.Equals(b, info.Name, StringComparison.OrdinalIgnoreCase)))
            {
                error = info.Name + " is currently running. Close it first to sweep completely.";
                return false;
            }
            foreach (string dir in info.CachePaths)
            {
                if (!Directory.Exists(dir)) continue;
                try
                {
                    foreach (string f in Directory.GetFiles(dir, "*", SearchOption.AllDirectories))
                    {
                        try
                        {
                            if ((File.GetAttributes(f) & FileAttributes.ReparsePoint) != 0) continue;
                            long sz = new FileInfo(f).Length;
                            File.Delete(f);
                            deleted++; freed += sz;
                        }
                        catch { }
                    }
                }
                catch { }
            }
            _store.Log(string.Format("Browser Sweep ({0}): {1} files, {2}", info.Name, deleted, NativeWin32.FormatBytes(freed)));
            return true;
        }

        public ProtectStatus GetStatus()
        {
            List<AvProductInfo> avs = QueryAntivirusWmi();
            List<FirewallProfileInfo> fws = QueryFirewallProfiles();
            return new ProtectStatus
            {
                AntivirusOk = avs.Any(a => a.Enabled),
                AntivirusProducts = avs,
                FirewallOk = fws.Count > 0 && fws.All(f => f.Enabled),
                FirewallProfiles = fws,
                ReinforceRules = AuditReinforce(),
                Browsers = InspectBrowsers()
            };
        }
    }

    // =========================================================================
    // 5. SOFTWARE UPDATER ENGINE (Uninstall Registry + winget)
    // =========================================================================
    public class InstalledAppInfo
    {
        public string Name;
        public string Version;
        public string Publisher;
    }

    public class OutdatedPkgInfo
    {
        public string Name;
        public string Id;
        public string CurrentVersion;
        public string AvailableVersion;
    }

    public class UpdaterEngine
    {
        private static readonly Regex PkgIdRe = new Regex(@"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,127}$", RegexOptions.Compiled);
        private static readonly Regex SepLineRe = new Regex(@"^[\-\u2500]{10,}$", RegexOptions.Compiled);
        private readonly PortableStore _store;

        public UpdaterEngine(PortableStore store) { _store = store; }

        public List<InstalledAppInfo> ListInstalledApps()
        {
            Tuple<RegistryKey, string>[] roots =
            {
                Tuple.Create(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                Tuple.Create(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
                Tuple.Create(Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
            };
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<InstalledAppInfo> list = new List<InstalledAppInfo>();
            foreach (Tuple<RegistryKey, string> r in roots)
            {
                try
                {
                    using (RegistryKey k = r.Item1.OpenSubKey(r.Item2, false))
                    {
                        if (k == null) continue;
                        foreach (string sk in k.GetSubKeyNames())
                        {
                            try
                            {
                                using (RegistryKey app = k.OpenSubKey(sk, false))
                                {
                                    if (app == null) continue;
                                    string name = (app.GetValue("DisplayName") ?? "").ToString().Trim();
                                    if (string.IsNullOrEmpty(name) || !seen.Add(name)) continue;
                                    string ver = (app.GetValue("DisplayVersion") ?? "—").ToString().Trim();
                                    string pub = (app.GetValue("Publisher") ?? "Unknown").ToString().Trim();
                                    list.Add(new InstalledAppInfo { Name = name, Version = string.IsNullOrEmpty(ver) ? "—" : ver, Publisher = string.IsNullOrEmpty(pub) ? "Unknown" : pub });
                                }
                            }
                            catch { }
                        }
                    }
                }
                catch { }
            }
            return list.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList();
        }

        public List<OutdatedPkgInfo> CheckOutdated(out string note)
        {
            note = "";
            List<OutdatedPkgInfo> list = new List<OutdatedPkgInfo>();
            int code;
            string output = NativeWin32.RunCommandOutput("winget.exe", "upgrade --accept-source-agreements --disable-interactivity", 25000, out code);
            if (string.IsNullOrEmpty(output))
            {
                note = "winget returned no output or is not installed.";
                return list;
            }
            List<string> lines = output.Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(l => { string[] parts = l.Split('\r'); return parts[parts.Length - 1].TrimEnd(); })
                .Where(l => !string.IsNullOrWhiteSpace(l))
                .ToList();

            int sepIdx = -1;
            for (int i = 0; i < lines.Count; i++)
            {
                if (SepLineRe.IsMatch(lines[i].Trim())) { sepIdx = i; break; }
            }
            if (sepIdx >= 1)
            {
                string hdr = lines[sepIdx - 1];
                int idCol = hdr.IndexOf("Id", StringComparison.Ordinal);
                int verCol = hdr.IndexOf("Version", StringComparison.Ordinal);
                int availCol = hdr.IndexOf("Available", StringComparison.Ordinal);
                int srcCol = hdr.IndexOf("Source", StringComparison.Ordinal);

                for (int i = sepIdx + 1; i < lines.Count; i++)
                {
                    string ln = lines[i];
                    string low = ln.ToLowerInvariant();
                    if (low.Contains("upgrades available") || low.StartsWith("the following")) break;

                    if (idCol > 0 && verCol > idCol && availCol > verCol && ln.Length > availCol)
                    {
                        string name = ln.Substring(0, idCol).Trim();
                        string id = ln.Substring(idCol, verCol - idCol).Trim();
                        string cur = ln.Substring(verCol, availCol - verCol).Trim();
                        string avail = (srcCol > availCol && ln.Length > srcCol)
                            ? ln.Substring(availCol, srcCol - availCol).Trim()
                            : ln.Substring(availCol).Trim();
                        if (PkgIdRe.IsMatch(id) && !string.IsNullOrEmpty(avail) && !_store.IsIgnored("updater", id))
                        {
                            list.Add(new OutdatedPkgInfo { Name = string.IsNullOrEmpty(name) ? id : name, Id = id, CurrentVersion = cur, AvailableVersion = avail });
                        }
                    }
                    else
                    {
                        string[] cols = Regex.Split(ln.Trim(), @"\s{2,}");
                        if (cols.Length >= 4 && PkgIdRe.IsMatch(cols[1]) && !_store.IsIgnored("updater", cols[1]))
                        {
                            list.Add(new OutdatedPkgInfo { Name = cols[0], Id = cols[1], CurrentVersion = cols[2], AvailableVersion = cols[3] });
                        }
                    }
                }
            }
            _store.Log("Software Updater checked: " + list.Count + " outdated packages");
            return list;
        }

        public bool UpgradePackage(string packageId, out string output)
        {
            output = "";
            if (string.IsNullOrEmpty(packageId) || !PkgIdRe.IsMatch(packageId))
            {
                output = "Invalid package ID format.";
                return false;
            }
            int code;
            output = NativeWin32.RunCommandOutput(
                "winget.exe",
                "upgrade --id " + packageId + " --exact --silent --accept-package-agreements --accept-source-agreements",
                120000,
                out code);
            _store.Log(string.Format("Software Updater upgrade {0}: exit={1}", packageId, code));
            return code == 0;
        }
    }

    // =========================================================================
    // 6. MONITOR ENGINE (Live CPU, RAM, Network, Drives, Thermals, Processes)
    // =========================================================================
    public class MonitorSnapshot
    {
        public double CpuPct;
        public MemoryInfo Memory;
        public long NetDownBps;
        public long NetUpBps;
        public string NetDownFmt;
        public string NetUpFmt;
        public List<DriveEntry> Drives = new List<DriveEntry>();
        public int ProcessCount;
        public List<ProcEntry> TopProcesses = new List<ProcEntry>();
        public string ThermalSummary;
    }

    public class MonitorEngine
    {
        private readonly PortableStore _store;
        private readonly object _lock = new object();
        private readonly object _thermalLock = new object();
        private ulong _prevIdle, _prevKernel, _prevUser;
        private bool _hasPrevNet;
        private ulong _prevRx, _prevTx;
        private Stopwatch _netClock = Stopwatch.StartNew();
        private DateTime _lastThermalCheck = DateTime.MinValue;
        private string _cachedThermal = "N/A";

        public MonitorEngine(PortableStore store)
        {
            _store = store;
            NativeWin32.GetSystemCpuTimes(out _prevIdle, out _prevKernel, out _prevUser);
            _hasPrevNet = NativeWin32.TryGetNetworkOctets(out _prevRx, out _prevTx);
        }

        private string QueryThermalSummary()
        {
            lock (_thermalLock)
            {
                if ((DateTime.UtcNow - _lastThermalCheck).TotalSeconds < 30.0) return _cachedThermal;
                string res = "Healthy";
                try
                {
                    using (ManagementObjectSearcher s = new ManagementObjectSearcher(@"root\wmi", "SELECT CurrentTemperature FROM MSAcpi_ThermalZoneTemperature"))
                    {
                        foreach (ManagementObject obj in s.Get())
                        {
                            double raw = Convert.ToDouble(obj["CurrentTemperature"]);
                            double c = Math.Round((raw / 10.0) - 273.15, 1);
                            res = c + " °C (ACPI)";
                            break;
                        }
                    }
                }
                catch { res = "Sensors require Admin/driver"; }
                _cachedThermal = res;
                _lastThermalCheck = DateTime.UtcNow;
                return _cachedThermal;
            }
        }

        public MonitorSnapshot GetSnapshot(bool includeThermals)
        {
            double cpuPct;
            long downBps = 0, upBps = 0;

            lock (_lock)
            {
                ulong idle, kernel, user;
                NativeWin32.GetSystemCpuTimes(out idle, out kernel, out user);
                ulong dIdle = idle >= _prevIdle ? idle - _prevIdle : 0;
                ulong dTotal = (kernel >= _prevKernel ? kernel - _prevKernel : 0) + (user >= _prevUser ? user - _prevUser : 0);
                _prevIdle = idle; _prevKernel = kernel; _prevUser = user;
                ulong busy = dTotal > dIdle ? dTotal - dIdle : 0;
                cpuPct = dTotal > 0 ? Math.Round(Math.Min(100.0, (busy * 100.0) / dTotal), 1) : 0.0;

                ulong rx, tx;
                if (NativeWin32.TryGetNetworkOctets(out rx, out tx))
                {
                    double dt = Math.Max(0.2, _netClock.Elapsed.TotalSeconds);
                    if (_hasPrevNet)
                    {
                        ulong dRx = rx >= _prevRx ? rx - _prevRx : 0;
                        ulong dTx = tx >= _prevTx ? tx - _prevTx : 0;
                        downBps = (long)Math.Min(10L * 1024 * 1024 * 1024, (long)(dRx / dt));
                        upBps = (long)Math.Min(10L * 1024 * 1024 * 1024, (long)(dTx / dt));
                    }
                    _prevRx = rx; _prevTx = tx; _hasPrevNet = true;
                    _netClock.Restart();
                }
            }

            List<ProcEntry> procs = NativeWin32.ListProcesses();
            procs.Sort((a, b) => b.RamBytes.CompareTo(a.RamBytes));
            string thermal = includeThermals ? QueryThermalSummary() : _cachedThermal;

            return new MonitorSnapshot
            {
                CpuPct = cpuPct,
                Memory = NativeWin32.GetMemoryStatus(),
                NetDownBps = downBps,
                NetUpBps = upBps,
                NetDownFmt = NativeWin32.FormatBytes(downBps) + "/s",
                NetUpFmt = NativeWin32.FormatBytes(upBps) + "/s",
                Drives = NativeWin32.GetLogicalDrives(),
                ProcessCount = procs.Count,
                TopProcesses = procs.Take(25).ToList(),
                ThermalSummary = thermal
            };
        }
    }
}
