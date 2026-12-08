using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace ASCStudio
{
    public class MemoryInfo
    {
        public int LoadPct;
        public ulong TotalBytes;
        public ulong AvailBytes;
        public ulong UsedBytes;
        public string TotalFmt;
        public string UsedFmt;
        public string AvailFmt;
    }

    public class DriveEntry
    {
        public string Drive;
        public string Root;
        public string DriveType;
        public long TotalBytes;
        public long FreeBytes;
        public long UsedBytes;
        public double UsedPct;
        public string TotalFmt;
        public string FreeFmt;
        public string UsedFmt;
    }

    public class ProcEntry
    {
        public int Pid;
        public string Name;
        public int Threads;
        public long RamBytes;
        public string RamFmt;
    }

    public class RamCleanResult
    {
        public bool Ok;
        public int ProcessesTrimmed;
        public long ReleasedBytes;
        public string ReleasedFmt;
        public int BeforePct;
        public int AfterPct;
    }

    public class PowerPlanEntry
    {
        public string Guid;
        public string Name;
        public bool Active;
    }

    public static class NativeWin32
    {
        public static readonly Regex GuidRegex = new Regex(
            @"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
            RegexOptions.Compiled);

        private const string StartupRunSubkey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string StartupValueName = "ASC_Studio";

        private static readonly HashSet<string> ProtectedProcesses = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "system", "smss", "csrss", "wininit", "services", "lsass", "winlogon", "explorer", "idle"
        };

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
        private struct MEMORYSTATUSEX
        {
            public uint dwLength;
            public uint dwMemoryLoad;
            public ulong ullTotalPhys;
            public ulong ullAvailPhys;
            public ulong ullTotalPageFile;
            public ulong ullAvailPageFile;
            public ulong ullTotalVirtual;
            public ulong ullAvailVirtual;
            public ulong ullAvailExtendedVirtual;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME
        {
            public uint dwLowDateTime;
            public uint dwHighDateTime;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct SHFILEOPSTRUCTW
        {
            public IntPtr hwnd;
            public uint wFunc;
            [MarshalAs(UnmanagedType.LPWStr)]
            public string pFrom;
            [MarshalAs(UnmanagedType.LPWStr)]
            public string pTo;
            public ushort fFlags;
            [MarshalAs(UnmanagedType.Bool)]
            public bool fAnyOperationsAborted;
            public IntPtr hNameMappings;
            [MarshalAs(UnmanagedType.LPWStr)]
            public string lpszProgressTitle;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct MIB_IFROW
        {
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            public string wszName;
            public uint dwIndex;
            public uint dwType;
            public uint dwMtu;
            public uint dwSpeed;
            public uint dwPhysAddrLen;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
            public byte[] bPhysAddr;
            public uint dwAdminStatus;
            public uint dwOperStatus;
            public uint dwLastChange;
            public uint dwInOctets;
            public uint dwInUcastPkts;
            public uint dwInNUcastPkts;
            public uint dwInDiscards;
            public uint dwInErrors;
            public uint dwInUnknownProtos;
            public uint dwOutOctets;
            public uint dwOutUcastPkts;
            public uint dwOutNUcastPkts;
            public uint dwOutDiscards;
            public uint dwOutErrors;
            public uint dwOutQLen;
            public uint dwDescrLen;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 256)]
            public byte[] bDescr;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetSystemTimes(out FILETIME lpIdleTime, out FILETIME lpKernelTime, out FILETIME lpUserTime);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("psapi.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EmptyWorkingSet(IntPtr hProcess);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern int SHFileOperationW(ref SHFILEOPSTRUCTW FileOp);

        [DllImport("iphlpapi.dll")]
        private static extern uint GetIfTable(IntPtr pIfTable, ref uint pdwSize, [MarshalAs(UnmanagedType.Bool)] bool bOrder);

        public static bool IsAdmin()
        {
            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                {
                    WindowsPrincipal principal = new WindowsPrincipal(id);
                    return principal.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch { return false; }
        }

        public static string FormatBytes(double numBytes)
        {
            double val = Math.Max(0.0, numBytes);
            string[] units = { "B", "KB", "MB", "GB", "TB" };
            int idx = 0;
            while (val >= 1024.0 && idx < units.Length - 1)
            {
                val /= 1024.0;
                idx++;
            }
            if (idx == 0) return string.Format("{0:0} B", val);
            return string.Format("{0:0.0} {1}", val, units[idx]);
        }

        // --- Run on Windows Startup (HKCU\...\Run) ---
        public static bool IsRunAtStartupEnabled(string customValueName = null)
        {
            string valName = string.IsNullOrEmpty(customValueName) ? StartupValueName : customValueName;
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(StartupRunSubkey, false))
                {
                    if (key == null) return false;
                    object val = key.GetValue(valName);
                    return val != null && !string.IsNullOrEmpty(val.ToString());
                }
            }
            catch { return false; }
        }

        public static bool SetRunAtStartup(bool enable, bool startMinimized, string exePath = null, string customValueName = null)
        {
            string valName = string.IsNullOrEmpty(customValueName) ? StartupValueName : customValueName;
            string targetExe = string.IsNullOrEmpty(exePath) ? Process.GetCurrentProcess().MainModule.FileName : exePath;
            try
            {
                using (RegistryKey key = Registry.CurrentUser.CreateSubKey(StartupRunSubkey))
                {
                    if (key == null) return false;
                    if (enable)
                    {
                        string cmd = startMinimized
                            ? string.Format("\"{0}\" --minimized", targetExe)
                            : string.Format("\"{0}\"", targetExe);
                        key.SetValue(valName, cmd, RegistryValueKind.String);
                    }
                    else
                    {
                        if (key.GetValue(valName) != null)
                        {
                            key.DeleteValue(valName, false);
                        }
                    }
                    return true;
                }
            }
            catch { return false; }
        }

        public static string GetRunAtStartupCommand(string customValueName = null)
        {
            string valName = string.IsNullOrEmpty(customValueName) ? StartupValueName : customValueName;
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(StartupRunSubkey, false))
                {
                    if (key == null) return "";
                    object v = key.GetValue(valName);
                    return v != null ? v.ToString() : "";
                }
            }
            catch { return ""; }
        }

        // --- Protected System Path Guard ---
        public static bool IsProtectedSystemPath(string path, bool allowWindowsTemp, out string reason)
        {
            reason = "";
            if (string.IsNullOrWhiteSpace(path))
            {
                reason = "Empty file path";
                return true;
            }
            string raw = path.Trim();
            if (raw.StartsWith(@"\\"))
            {
                reason = "UNC and Win32 device paths are not permitted";
                return true;
            }

            try
            {
                if (File.Exists(raw) || Directory.Exists(raw))
                {
                    FileAttributes attrs = File.GetAttributes(raw);
                    if ((attrs & FileAttributes.ReparsePoint) != 0)
                    {
                        reason = "Symlinks and junction/reparse points are not permitted";
                        return true;
                    }
                }
            }
            catch { }

            string full;
            try
            {
                full = Path.GetFullPath(raw).TrimEnd('\\');
            }
            catch
            {
                reason = "Invalid file path";
                return true;
            }

            string root = Path.GetPathRoot(full);
            if (string.IsNullOrEmpty(root) || string.Equals(full + "\\", root, StringComparison.OrdinalIgnoreCase))
            {
                reason = "Drive root paths cannot be modified";
                return true;
            }

            string winDir = (Environment.GetEnvironmentVariable("WINDIR") ?? @"C:\Windows").TrimEnd('\\');
            string winTemp = Path.Combine(winDir, "Temp");
            if (allowWindowsTemp && full.StartsWith(winTemp + "\\", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            string[] envKeys = { "WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData" };
            foreach (string ek in envKeys)
            {
                string val = Environment.GetEnvironmentVariable(ek);
                if (string.IsNullOrWhiteSpace(val)) continue;
                string norm = Path.GetFullPath(val).TrimEnd('\\');
                if (string.Equals(full, norm, StringComparison.OrdinalIgnoreCase) ||
                    full.StartsWith(norm + "\\", StringComparison.OrdinalIgnoreCase))
                {
                    reason = "Refusing to modify files inside protected system directory: " + norm;
                    return true;
                }
            }
            return false;
        }

        // --- Memory, CPU, Drives, Network ---
        public static MemoryInfo GetMemoryStatus()
        {
            MEMORYSTATUSEX ms = new MEMORYSTATUSEX();
            ms.dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX));
            GlobalMemoryStatusEx(ref ms);
            ulong used = ms.ullTotalPhys >= ms.ullAvailPhys ? ms.ullTotalPhys - ms.ullAvailPhys : 0;
            return new MemoryInfo
            {
                LoadPct = (int)ms.dwMemoryLoad,
                TotalBytes = ms.ullTotalPhys,
                AvailBytes = ms.ullAvailPhys,
                UsedBytes = used,
                TotalFmt = FormatBytes(ms.ullTotalPhys),
                UsedFmt = FormatBytes(used),
                AvailFmt = FormatBytes(ms.ullAvailPhys)
            };
        }

        private static ulong FtToUlong(FILETIME ft)
        {
            return ((ulong)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
        }

        public static void GetSystemCpuTimes(out ulong idle, out ulong kernel, out ulong user)
        {
            FILETIME fIdle, fKernel, fUser;
            GetSystemTimes(out fIdle, out fKernel, out fUser);
            idle = FtToUlong(fIdle);
            kernel = FtToUlong(fKernel);
            user = FtToUlong(fUser);
        }

        public static List<DriveEntry> GetLogicalDrives()
        {
            List<DriveEntry> list = new List<DriveEntry>();
            foreach (DriveInfo di in DriveInfo.GetDrives())
            {
                try
                {
                    if (!di.IsReady) continue;
                    if (di.DriveType != DriveType.Fixed && di.DriveType != DriveType.Removable) continue;
                    long total = di.TotalSize;
                    if (total <= 0) continue;
                    long free = di.TotalFreeSpace;
                    long used = Math.Max(0, total - free);
                    double pct = Math.Round((used * 100.0) / total, 1);
                    list.Add(new DriveEntry
                    {
                        Drive = di.Name.TrimEnd('\\'),
                        Root = di.Name,
                        DriveType = di.DriveType == DriveType.Fixed ? "Fixed" : "Removable",
                        TotalBytes = total,
                        FreeBytes = free,
                        UsedBytes = used,
                        UsedPct = pct,
                        TotalFmt = FormatBytes(total),
                        FreeFmt = FormatBytes(free),
                        UsedFmt = FormatBytes(used)
                    });
                }
                catch { }
            }
            return list;
        }

        public static bool TryGetNetworkOctets(out ulong rx, out ulong tx)
        {
            rx = 0;
            tx = 0;
            const uint ERROR_INSUFFICIENT_BUFFER = 122;
            uint size = 0;
            GetIfTable(IntPtr.Zero, ref size, false);
            if (size == 0) return false;

            IntPtr buf = IntPtr.Zero;
            try
            {
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
                    buf = Marshal.AllocHGlobal((int)size);
                    uint res = GetIfTable(buf, ref size, false);
                    if (res == 0)
                    {
                        int count = Marshal.ReadInt32(buf);
                        int rowSize = Marshal.SizeOf(typeof(MIB_IFROW));
                        IntPtr ptr = new IntPtr(buf.ToInt64() + 4);
                        for (int i = 0; i < count; i++)
                        {
                            MIB_IFROW row = (MIB_IFROW)Marshal.PtrToStructure(ptr, typeof(MIB_IFROW));
                            ptr = new IntPtr(ptr.ToInt64() + rowSize);
                            // Skip loopback (24), tunnel (131), and non-operational adapters
                            if (row.dwType == 24 || row.dwType == 131 || row.dwOperStatus < 4) continue;
                            rx += row.dwInOctets;
                            tx += row.dwOutOctets;
                        }
                        return true;
                    }
                    if (res != ERROR_INSUFFICIENT_BUFFER || size == 0) return false;
                }
            }
            catch { return false; }
            finally
            {
                if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
            }
            return false;
        }

        public static List<ProcEntry> ListProcesses()
        {
            List<ProcEntry> list = new List<ProcEntry>();
            foreach (Process p in Process.GetProcesses())
            {
                try
                {
                    long ram = 0;
                    int threads = 0;
                    try { ram = p.WorkingSet64; } catch { }
                    try { threads = p.Threads.Count; } catch { }
                    list.Add(new ProcEntry
                    {
                        Pid = p.Id,
                        Name = p.ProcessName + ".exe",
                        Threads = threads,
                        RamBytes = ram,
                        RamFmt = FormatBytes(ram)
                    });
                }
                catch { }
                finally { p.Dispose(); }
            }
            return list;
        }

        public static List<string> GetRunningBrowsers()
        {
            Dictionary<string, string> map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                { "chrome", "Google Chrome" },
                { "msedge", "Microsoft Edge" },
                { "firefox", "Mozilla Firefox" },
                { "opera", "Opera" },
                { "vivaldi", "Vivaldi" },
                { "brave", "Brave" },
                { "waterfox", "Waterfox" },
                { "palemoon", "Pale Moon" }
            };
            HashSet<string> found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Process p in Process.GetProcesses())
            {
                try
                {
                    string display;
                    if (map.TryGetValue(p.ProcessName, out display))
                    {
                        found.Add(display);
                    }
                }
                catch { }
                finally { p.Dispose(); }
            }
            List<string> res = found.ToList();
            res.Sort(StringComparer.OrdinalIgnoreCase);
            return res;
        }

        public static RamCleanResult CleanRamWorkingSets()
        {
            const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
            const uint PROCESS_SET_QUOTA = 0x0100;

            MemoryInfo before = GetMemoryStatus();
            int myPid = Process.GetCurrentProcess().Id;
            int trimmed = 0;

            foreach (Process p in Process.GetProcesses())
            {
                try
                {
                    if (p.Id <= 4 || p.Id == myPid) continue;
                    IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA, false, p.Id);
                    if (h == IntPtr.Zero) continue;
                    try
                    {
                        if (EmptyWorkingSet(h)) trimmed++;
                    }
                    finally { CloseHandle(h); }
                }
                catch { }
                finally { p.Dispose(); }
            }

            System.Threading.Thread.Sleep(150);
            MemoryInfo after = GetMemoryStatus();
            long released = after.AvailBytes > before.AvailBytes ? (long)(after.AvailBytes - before.AvailBytes) : 0;
            return new RamCleanResult
            {
                Ok = true,
                ProcessesTrimmed = trimmed,
                ReleasedBytes = released,
                ReleasedFmt = FormatBytes(released),
                BeforePct = before.LoadPct,
                AfterPct = after.LoadPct
            };
        }

        public static bool TerminateProcessSafe(int pid, out string error)
        {
            error = null;
            if (pid <= 4 || pid == Process.GetCurrentProcess().Id)
            {
                error = "Cannot terminate protected system or self process.";
                return false;
            }
            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    if (ProtectedProcesses.Contains(p.ProcessName))
                    {
                        error = "Refusing to terminate protected Windows process: " + p.ProcessName;
                        return false;
                    }
                    p.Kill();
                    return true;
                }
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        public static bool SendToRecycleBin(string path, bool allowWindowsTemp = false)
        {
            const uint FO_DELETE = 3;
            const ushort FOF_ALLOWUNDO = 0x0040;
            const ushort FOF_NOCONFIRMATION = 0x0010;
            const ushort FOF_SILENT = 0x0004;
            const ushort FOF_NOERRORUI = 0x0400;

            string reason;
            if (IsProtectedSystemPath(path, allowWindowsTemp, out reason)) return false;
            string full = Path.GetFullPath(path);
            if (!File.Exists(full)) return false;

            SHFILEOPSTRUCTW op = new SHFILEOPSTRUCTW();
            op.hwnd = IntPtr.Zero;
            op.wFunc = FO_DELETE;
            op.pFrom = full + "\0\0";
            op.pTo = null;
            op.fFlags = (ushort)(FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI);
            int res = SHFileOperationW(ref op);
            return res == 0 && !op.fAnyOperationsAborted;
        }

        public static bool SecureShredDoD(string path, bool allowWindowsTemp, out long bytesShredded, out string error)
        {
            bytesShredded = 0;
            error = null;
            string reason;
            if (IsProtectedSystemPath(path, allowWindowsTemp, out reason))
            {
                error = reason;
                return false;
            }
            string full = Path.GetFullPath(path);
            if (!File.Exists(full))
            {
                error = "Target is not a regular file.";
                return false;
            }
            try
            {
                FileInfo fi = new FileInfo(full);
                long size = fi.Length;
                byte[] buf = new byte[65536];
                using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
                using (FileStream fs = new FileStream(full, FileMode.Open, FileAccess.Write, FileShare.None))
                {
                    for (int pass = 0; pass < 3; pass++)
                    {
                        fs.Position = 0;
                        long rem = size;
                        while (rem > 0)
                        {
                            int n = (int)Math.Min(buf.Length, rem);
                            if (pass == 0) Array.Clear(buf, 0, n);
                            else if (pass == 1) { for (int i = 0; i < n; i++) buf[i] = 0xFF; }
                            else rng.GetBytes(buf);
                            fs.Write(buf, 0, n);
                            rem -= n;
                        }
                        fs.Flush(true);
                    }
                }
                File.Delete(full);
                bytesShredded = size;
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        public static bool OpenInExplorer(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            try
            {
                string full = Path.GetFullPath(path.Trim());
                if (File.Exists(full))
                {
                    Process.Start("explorer.exe", "/select,\"" + full + "\"");
                    return true;
                }
                if (Directory.Exists(full))
                {
                    Process.Start("explorer.exe", "\"" + full + "\"");
                    return true;
                }
                string parent = Path.GetDirectoryName(full);
                if (!string.IsNullOrEmpty(parent) && Directory.Exists(parent))
                {
                    Process.Start("explorer.exe", "\"" + parent + "\"");
                    return true;
                }
            }
            catch { }
            return false;
        }

        public static string RunCommandOutput(string fileName, string arguments, int timeoutMs, out int exitCode)
        {
            exitCode = -1;
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = fileName,
                    Arguments = arguments,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                    StandardOutputEncoding = Encoding.UTF8,
                    StandardErrorEncoding = Encoding.UTF8
                };
                using (Process p = Process.Start(psi))
                {
                    if (p == null) return "";
                    string stdout = p.StandardOutput.ReadToEnd();
                    string stderr = p.StandardError.ReadToEnd();
                    if (!p.WaitForExit(timeoutMs))
                    {
                        try { p.Kill(); } catch { }
                        return "";
                    }
                    exitCode = p.ExitCode;
                    return !string.IsNullOrEmpty(stdout) ? stdout : stderr;
                }
            }
            catch { return ""; }
        }

        public static List<PowerPlanEntry> GetPowerPlans(out string activeGuid)
        {
            activeGuid = null;
            List<PowerPlanEntry> plans = new List<PowerPlanEntry>();
            int code;
            string output = RunCommandOutput("powercfg.exe", "/list", 8000, out code);
            if (string.IsNullOrEmpty(output)) return plans;

            foreach (string raw in output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                int idx = raw.IndexOf("GUID:", StringComparison.OrdinalIgnoreCase);
                if (idx < 0) continue;
                string rest = raw.Substring(idx + 5).Trim();
                string[] parts = rest.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length == 0) continue;
                string guid = parts[0].Trim();
                int lp = rest.IndexOf('(');
                int rp = rest.LastIndexOf(')');
                string name = (lp >= 0 && rp > lp) ? rest.Substring(lp + 1, rp - lp - 1) : guid;
                bool active = raw.Trim().EndsWith("*");
                if (active) activeGuid = guid;
                plans.Add(new PowerPlanEntry { Guid = guid, Name = name, Active = active });
            }
            return plans;
        }

        public static bool SetPowerPlan(string guid)
        {
            if (string.IsNullOrEmpty(guid) || !GuidRegex.IsMatch(guid)) return false;
            int code;
            RunCommandOutput("powercfg.exe", "/setactive " + guid, 8000, out code);
            return code == 0;
        }

        public static string ResolveShortcutTarget(string lnkPath)
        {
            try
            {
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType == null) return null;
                object shell = Activator.CreateInstance(shellType);
                try
                {
                    object shortcut = shellType.InvokeMember(
                        "CreateShortcut",
                        System.Reflection.BindingFlags.InvokeMethod,
                        null,
                        shell,
                        new object[] { lnkPath });
                    if (shortcut == null) return null;
                    object target = shortcut.GetType().InvokeMember(
                        "TargetPath",
                        System.Reflection.BindingFlags.GetProperty,
                        null,
                        shortcut,
                        null);
                    Marshal.ReleaseComObject(shortcut);
                    return target != null ? target.ToString() : null;
                }
                finally
                {
                    Marshal.ReleaseComObject(shell);
                }
            }
            catch { return null; }
        }
    }
}
