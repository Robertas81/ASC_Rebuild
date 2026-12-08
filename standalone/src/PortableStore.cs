using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace ASCStudio
{
    public class AppConfig
    {
        public string Theme = "dark";
        public string CareMode = "ai";
        public int TempKeepDays = 1;
        public bool SecureDeleteDoD = false;
        public bool RunAtStartup = false;
        public bool StartMinimized = true;
        public bool MinimizeToTray = true;
        public string TurboMode = "work";
        public bool TurboActive = false;
        public string LastPowerGuid = null;
        public string LastScanAt = null;
        public string LastFixAt = null;
        public int LastHealthScore = 100;
        public List<string> SelectedModules = new List<string>
        {
            "privacy", "junk", "shortcuts", "registry",
            "sys_opt", "internet", "startup", "disk_health",
            "antivirus", "firewall", "reinforce", "memory_check"
        };
    }

    public class IgnoreEntry
    {
        public string Id;
        public string Module;
        public string Target;
        public string Label;
        public string AddedAt;
    }

    public class RescueAction
    {
        public string Kind;        // "registry_value" | "power_plan"
        public string Label;
        public string Hive;        // "HKCU" | "HKLM"
        public string Subkey;
        public string Name;
        public bool Existed;
        public string ValueKind;   // "String" | "DWord" | "Binary" | "ExpandString" | "MultiString"
        public string OldValueStr;
        public string OldValueB64; // Base64 for Binary
        public string OldGuid;
    }

    public class RescueSnapshot
    {
        public string Id;
        public string Title;
        public string Category;
        public string CreatedAt;
        public string RestoredAt;
        public int ActionCount;
        public List<RescueAction> Actions = new List<RescueAction>();
    }

    public class PortableStore
    {
        private readonly object _lock = new object();
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };

        public readonly string BaseDir;
        public readonly string RescueDir;
        public readonly string LogsDir;
        public readonly string ConfigPath;
        public readonly string IgnorePath;
        public readonly string LogPath;

        private AppConfig _config;
        private List<IgnoreEntry> _ignores;

        public PortableStore(string baseDir = null)
        {
            if (string.IsNullOrEmpty(baseDir))
            {
                string exeDir = AppDomain.CurrentDomain.BaseDirectory;
                baseDir = Path.Combine(exeDir, "ASC_Studio_Data");
            }
            BaseDir = baseDir;
            RescueDir = Path.Combine(BaseDir, "rescue");
            LogsDir = Path.Combine(BaseDir, "logs");
            Directory.CreateDirectory(BaseDir);
            Directory.CreateDirectory(RescueDir);
            Directory.CreateDirectory(LogsDir);

            ConfigPath = Path.Combine(BaseDir, "config.json");
            IgnorePath = Path.Combine(BaseDir, "ignore_list.json");
            LogPath = Path.Combine(LogsDir, "activity.log");

            _config = LoadConfig();
            _ignores = LoadIgnores();
        }

        private AppConfig LoadConfig()
        {
            if (!File.Exists(ConfigPath))
            {
                AppConfig fresh = new AppConfig();
                fresh.RunAtStartup = NativeWin32.IsRunAtStartupEnabled();
                SaveAtomic(ConfigPath, fresh);
                return fresh;
            }
            try
            {
                string text = File.ReadAllText(ConfigPath, Encoding.UTF8);
                AppConfig loaded = _json.Deserialize<AppConfig>(text);
                if (loaded == null) loaded = new AppConfig();
                SanitizeConfig(loaded);
                // Sync actual Windows startup registry state
                loaded.RunAtStartup = NativeWin32.IsRunAtStartupEnabled();
                return loaded;
            }
            catch
            {
                return new AppConfig();
            }
        }

        private static void SanitizeConfig(AppConfig cfg)
        {
            if (cfg.Theme != "dark" && cfg.Theme != "light") cfg.Theme = "dark";
            if (cfg.CareMode != "ai" && cfg.CareMode != "manual") cfg.CareMode = "ai";
            if (cfg.TurboMode != "work" && cfg.TurboMode != "game" && cfg.TurboMode != "economy") cfg.TurboMode = "work";
            if (cfg.TempKeepDays < 0) cfg.TempKeepDays = 0;
            if (cfg.TempKeepDays > 365) cfg.TempKeepDays = 365;
            if (cfg.SelectedModules == null) cfg.SelectedModules = new AppConfig().SelectedModules;
            if (!string.IsNullOrEmpty(cfg.LastPowerGuid) && !NativeWin32.GuidRegex.IsMatch(cfg.LastPowerGuid))
            {
                cfg.LastPowerGuid = null;
            }
        }

        private List<IgnoreEntry> LoadIgnores()
        {
            if (!File.Exists(IgnorePath)) return new List<IgnoreEntry>();
            try
            {
                string text = File.ReadAllText(IgnorePath, Encoding.UTF8);
                List<IgnoreEntry> list = _json.Deserialize<List<IgnoreEntry>>(text);
                return list ?? new List<IgnoreEntry>();
            }
            catch { return new List<IgnoreEntry>(); }
        }

        private void SaveAtomic(string path, object obj)
        {
            string tmp = path + ".tmp";
            File.WriteAllText(tmp, _json.Serialize(obj), Encoding.UTF8);
            if (File.Exists(path)) File.Delete(path);
            File.Move(tmp, path);
        }

        public AppConfig GetConfig()
        {
            lock (_lock)
            {
                string raw = _json.Serialize(_config);
                return _json.Deserialize<AppConfig>(raw);
            }
        }

        public AppConfig SaveConfig(AppConfig updated)
        {
            lock (_lock)
            {
                SanitizeConfig(updated);
                _config = updated;
                SaveAtomic(ConfigPath, _config);
                return GetConfig();
            }
        }

        public AppConfig ResetConfig()
        {
            lock (_lock)
            {
                bool startup = NativeWin32.IsRunAtStartupEnabled();
                _config = new AppConfig { RunAtStartup = startup };
                SaveAtomic(ConfigPath, _config);
                Log("Settings reset to recommended defaults.");
                return GetConfig();
            }
        }

        // --- Ignore List ---
        public List<IgnoreEntry> GetIgnores()
        {
            lock (_lock)
            {
                return _ignores.Select(i => new IgnoreEntry
                {
                    Id = i.Id, Module = i.Module, Target = i.Target, Label = i.Label, AddedAt = i.AddedAt
                }).ToList();
            }
        }

        public bool IsIgnored(string module, string target)
        {
            string norm = (target ?? "").Trim().ToLowerInvariant();
            lock (_lock)
            {
                return _ignores.Any(i =>
                    string.Equals(i.Module, module, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals((i.Target ?? "").Trim(), norm, StringComparison.OrdinalIgnoreCase));
            }
        }

        public IgnoreEntry AddIgnore(string module, string target, string label)
        {
            lock (_lock)
            {
                string norm = (target ?? "").Trim();
                IgnoreEntry existing = _ignores.FirstOrDefault(i =>
                    string.Equals(i.Module, module, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals((i.Target ?? "").Trim(), norm, StringComparison.OrdinalIgnoreCase));
                if (existing != null) return existing;

                IgnoreEntry entry = new IgnoreEntry
                {
                    Id = Guid.NewGuid().ToString("N").Substring(0, 10),
                    Module = module,
                    Target = norm,
                    Label = string.IsNullOrEmpty(label) ? norm : label,
                    AddedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
                };
                _ignores.Add(entry);
                SaveAtomic(IgnorePath, _ignores);
                Log(string.Format("Added to Ignore List [{0}]: {1}", module, norm));
                return entry;
            }
        }

        public bool RemoveIgnore(string id)
        {
            lock (_lock)
            {
                int removed = _ignores.RemoveAll(i => i.Id == id);
                if (removed > 0)
                {
                    SaveAtomic(IgnorePath, _ignores);
                    Log("Removed Ignore List entry: " + id);
                    return true;
                }
                return false;
            }
        }

        // --- Logs ---
        public void Log(string msg)
        {
            string line = string.Format("[{0}] {1}{2}", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), msg, Environment.NewLine);
            lock (_lock)
            {
                try { File.AppendAllText(LogPath, line, Encoding.UTF8); } catch { }
            }
        }

        public string GetLogsText(int maxLines = 250)
        {
            lock (_lock)
            {
                if (!File.Exists(LogPath)) return "(No activity logged yet)";
                string[] lines = File.ReadAllLines(LogPath, Encoding.UTF8);
                if (lines.Length <= maxLines) return string.Join(Environment.NewLine, lines);
                return string.Join(Environment.NewLine, lines.Skip(lines.Length - maxLines));
            }
        }

        public void ClearLogs()
        {
            lock (_lock)
            {
                try { File.WriteAllText(LogPath, "", Encoding.UTF8); } catch { }
            }
        }

        // --- Rescue Center (Full REG_SZ, REG_DWORD, and Base64 REG_BINARY Support) ---
        public static RescueAction CaptureRegistryAction(string label, string hive, string subkey, string name, RegistryValueKind fallbackKind)
        {
            RegistryKey root = hive == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
            bool existed = false;
            RegistryValueKind kind = fallbackKind;
            string strVal = null;
            string b64Val = null;
            try
            {
                using (RegistryKey k = root.OpenSubKey(subkey, false))
                {
                    if (k != null)
                    {
                        object v = k.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                        if (v != null)
                        {
                            existed = true;
                            kind = k.GetValueKind(name);
                            if (v is byte[])
                            {
                                b64Val = Convert.ToBase64String((byte[])v);
                            }
                            else if (v is string[])
                            {
                                strVal = string.Join("\n", (string[])v);
                            }
                            else
                            {
                                strVal = v.ToString();
                            }
                        }
                    }
                }
            }
            catch { }

            return new RescueAction
            {
                Kind = "registry_value",
                Label = label,
                Hive = hive,
                Subkey = subkey,
                Name = name,
                Existed = existed,
                ValueKind = kind.ToString(),
                OldValueStr = strVal,
                OldValueB64 = b64Val
            };
        }

        public RescueSnapshot CreateRescueSnapshot(string title, string category, List<RescueAction> actions)
        {
            string snapId = string.Format("rc_{0}_{1}", DateTime.Now.ToString("yyyyMMdd_HHmmss"), Guid.NewGuid().ToString("N").Substring(0, 6));
            RescueSnapshot snap = new RescueSnapshot
            {
                Id = snapId,
                Title = title,
                Category = category,
                CreatedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                RestoredAt = null,
                ActionCount = actions.Count,
                Actions = actions
            };
            lock (_lock)
            {
                SaveAtomic(Path.Combine(RescueDir, snapId + ".json"), snap);
            }
            Log(string.Format("Rescue Center snapshot created: {0} ({1}, {2} items)", snapId, title, actions.Count));
            return snap;
        }

        public List<RescueSnapshot> ListRescueSnapshots()
        {
            List<RescueSnapshot> list = new List<RescueSnapshot>();
            lock (_lock)
            {
                foreach (string file in Directory.GetFiles(RescueDir, "rc_*.json").OrderByDescending(f => f))
                {
                    try
                    {
                        RescueSnapshot s = _json.Deserialize<RescueSnapshot>(File.ReadAllText(file, Encoding.UTF8));
                        if (s != null) list.Add(s);
                    }
                    catch { }
                }
            }
            return list;
        }

        public bool RestoreRescueSnapshot(string snapId, out int restoredCount, out List<string> errors)
        {
            restoredCount = 0;
            errors = new List<string>();
            string safe = new string((snapId ?? "").Where(c => char.IsLetterOrDigit(c) || c == '_' || c == '-').ToArray());
            if (string.IsNullOrEmpty(safe))
            {
                errors.Add("Invalid snapshot ID.");
                return false;
            }

            lock (_lock)
            {
                string path = Path.Combine(RescueDir, safe + ".json");
                if (!File.Exists(path))
                {
                    errors.Add("Snapshot not found.");
                    return false;
                }
                RescueSnapshot snap = _json.Deserialize<RescueSnapshot>(File.ReadAllText(path, Encoding.UTF8));
                if (snap == null || snap.Actions == null) return false;

                for (int i = snap.Actions.Count - 1; i >= 0; i--)
                {
                    RescueAction act = snap.Actions[i];
                    try
                    {
                        if (act.Kind == "registry_value")
                        {
                            RegistryKey root = act.Hive == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
                            using (RegistryKey k = root.CreateSubKey(act.Subkey))
                            {
                                if (k == null) throw new UnauthorizedAccessException("Could not open key.");
                                if (act.Existed)
                                {
                                    RegistryValueKind rk;
                                    if (!Enum.TryParse<RegistryValueKind>(act.ValueKind, out rk)) rk = RegistryValueKind.String;
                                    if (rk == RegistryValueKind.Binary)
                                    {
                                        byte[] bytes = string.IsNullOrEmpty(act.OldValueB64)
                                            ? new byte[0]
                                            : Convert.FromBase64String(act.OldValueB64);
                                        k.SetValue(act.Name, bytes, RegistryValueKind.Binary);
                                    }
                                    else if (rk == RegistryValueKind.DWord)
                                    {
                                        k.SetValue(act.Name, int.Parse(act.OldValueStr ?? "0"), RegistryValueKind.DWord);
                                    }
                                    else if (rk == RegistryValueKind.QWord)
                                    {
                                        k.SetValue(act.Name, long.Parse(act.OldValueStr ?? "0"), RegistryValueKind.QWord);
                                    }
                                    else if (rk == RegistryValueKind.MultiString)
                                    {
                                        k.SetValue(act.Name, (act.OldValueStr ?? "").Split('\n'), RegistryValueKind.MultiString);
                                    }
                                    else
                                    {
                                        k.SetValue(act.Name, act.OldValueStr ?? "", rk);
                                    }
                                }
                                else
                                {
                                    if (k.GetValue(act.Name) != null) k.DeleteValue(act.Name, false);
                                }
                            }
                            restoredCount++;
                        }
                        else if (act.Kind == "power_plan")
                        {
                            if (!NativeWin32.SetPowerPlan(act.OldGuid))
                            {
                                throw new InvalidOperationException("Failed to restore power plan " + act.OldGuid);
                            }
                            restoredCount++;
                        }
                    }
                    catch (Exception ex)
                    {
                        errors.Add((act.Label ?? act.Kind) + ": " + ex.Message);
                    }
                }

                if (restoredCount > 0 || errors.Count == 0)
                {
                    snap.RestoredAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    SaveAtomic(path, snap);
                }
            }
            Log(string.Format("Rescue Center restore {0}: {1} restored, {2} failed", safe, restoredCount, errors.Count));
            return errors.Count == 0;
        }

        public bool DeleteRescueSnapshot(string snapId)
        {
            string safe = new string((snapId ?? "").Where(c => char.IsLetterOrDigit(c) || c == '_' || c == '-').ToArray());
            if (string.IsNullOrEmpty(safe)) return false;
            lock (_lock)
            {
                string path = Path.Combine(RescueDir, safe + ".json");
                if (File.Exists(path))
                {
                    File.Delete(path);
                    Log("Rescue Center snapshot deleted: " + safe);
                    return true;
                }
            }
            return false;
        }
    }
}
