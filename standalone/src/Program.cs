using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace ASCStudio
{
    internal static class Program
    {
        private const string MutexName = "Local\\ASC_Studio_SingleInstance_Mutex";
        private const string RestoreEventName = "Local\\ASC_Studio_RestoreWindow_Event";

        [DllImport("kernel32.dll")]
        private static extern bool AttachConsole(int dwProcessId);

        [STAThread]
        private static int Main(string[] args)
        {
            bool runSelfTest = args.Any(a => string.Equals(a, "--self-test", StringComparison.OrdinalIgnoreCase));
            if (runSelfTest)
            {
                string logPath = null;
                for (int i = 0; i < args.Length - 1; i++)
                {
                    if (string.Equals(args[i], "--self-test-log", StringComparison.OrdinalIgnoreCase))
                    {
                        logPath = args[i + 1];
                        break;
                    }
                }
                return RunSelfTest(logPath);
            }

            bool startMinimizedArg = args.Any(a =>
                string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(a, "/minimized", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(a, "-m", StringComparison.OrdinalIgnoreCase));

            bool createdNew;
            using (Mutex singleInstance = new Mutex(true, MutexName, out createdNew))
            {
                if (!createdNew)
                {
                    // Signal running instance in tray to restore & bring window to front
                    try
                    {
                        using (EventWaitHandle ev = EventWaitHandle.OpenExisting(RestoreEventName))
                        {
                            ev.Set();
                        }
                    }
                    catch { }
                    return 0;
                }

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);

                PortableStore store = new PortableStore();
                bool launchMinimized = startMinimizedArg;

                EventWaitHandle restoreEvent = new EventWaitHandle(false, EventResetMode.AutoReset, RestoreEventName);
                try
                {
                    using (MainForm form = new MainForm(store, launchMinimized, restoreEvent))
                    {
                        Application.Run(form);
                    }
                }
                finally
                {
                    restoreEvent.Close();
                }
            }
            return 0;
        }

        private static int RunSelfTest(string logPath)
        {
            try { AttachConsole(-1); } catch { }
            string tempDir = Path.Combine(Path.GetTempPath(), "asc_studio_selftest_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Directory.CreateDirectory(tempDir);
            List<string> lines = new List<string>();
            List<string> failures = new List<string>();
            Action<string> emit = (line) =>
            {
                lines.Add(line);
                try { Console.WriteLine(line); } catch { }
            };
            Action<bool, string> check = (cond, msg) =>
            {
                emit((cond ? "[PASS] " : "[FAIL] ") + msg);
                if (!cond) failures.Add(msg);
            };

            try
            {
                PortableStore store = new PortableStore(Path.Combine(tempDir, "data"));

                // 1. Multi-drive check
                List<DriveEntry> drives = NativeWin32.GetLogicalDrives();
                check(drives.Count >= 1, "Multi-drive detection found " + drives.Count + " drive(s): " + string.Join(", ", drives.Select(d => d.Drive)));

                // 2. Startup registry toggle (using isolated test value name)
                string testStartupKey = "ASC_Studio_SelfTest_" + Guid.NewGuid().ToString("N").Substring(0, 6);
                try
                {
                    bool setOk = NativeWin32.SetRunAtStartup(true, true, @"C:\Test\ASC_Studio.exe", testStartupKey);
                    string cmd = NativeWin32.GetRunAtStartupCommand(testStartupKey);
                    check(setOk && cmd.Contains("--minimized"), "Run on startup writes --minimized command: " + cmd);
                    bool unsetOk = NativeWin32.SetRunAtStartup(false, true, null, testStartupKey);
                    check(unsetOk && !NativeWin32.IsRunAtStartupEnabled(testStartupKey), "Run on startup cleanly removes registry entry");
                }
                finally
                {
                    NativeWin32.SetRunAtStartup(false, true, null, testStartupKey);
                }

                // 3. Rescue Center REG_SZ + REG_BINARY round-trip
                string testSubkey = @"Software\ASC_Studio_SelfTest_Reg";
                byte[] origBin = new byte[] { 0x02, 0x00, 0xAB, 0xFF, 0x10, 0x42 };
                try
                {
                    using (RegistryKey k = Registry.CurrentUser.CreateSubKey(testSubkey))
                    {
                        k.SetValue("S", "orig_str", RegistryValueKind.String);
                        k.SetValue("B", origBin, RegistryValueKind.Binary);
                    }
                    List<RescueAction> acts = new List<RescueAction>
                    {
                        PortableStore.CaptureRegistryAction("S", "HKCU", testSubkey, "S", RegistryValueKind.String),
                        PortableStore.CaptureRegistryAction("B", "HKCU", testSubkey, "B", RegistryValueKind.Binary)
                    };
                    RescueSnapshot snap = store.CreateRescueSnapshot("SelfTest", "Test", acts);
                    using (RegistryKey k = Registry.CurrentUser.OpenSubKey(testSubkey, true))
                    {
                        k.SetValue("S", "changed", RegistryValueKind.String);
                        k.DeleteValue("B");
                    }
                    int restored;
                    List<string> errs;
                    bool rok = store.RestoreRescueSnapshot(snap.Id, out restored, out errs);
                    using (RegistryKey k = Registry.CurrentUser.OpenSubKey(testSubkey, false))
                    {
                        string gotS = (string)k.GetValue("S");
                        byte[] gotB = (byte[])k.GetValue("B");
                        check(rok && restored == 2 && gotS == "orig_str" && gotB != null && gotB.SequenceEqual(origBin),
                            "Rescue Center restores REG_SZ and Base64 REG_BINARY byte-for-byte");
                    }
                }
                finally
                {
                    try { Registry.CurrentUser.DeleteSubKey(testSubkey, false); } catch { }
                }

                // 4. Protected path & DoD 3-pass shredder
                string reason;
                check(NativeWin32.IsProtectedSystemPath(@"C:\Windows\notepad.exe", true, out reason), "Protected path blocks C:\\Windows\\notepad.exe");
                check(!NativeWin32.IsProtectedSystemPath(Path.Combine(Environment.GetEnvironmentVariable("WINDIR") ?? @"C:\Windows", "Temp", "x.tmp"), true, out reason),
                    "Protected path permits WINDIR\\Temp when allowWindowsTemp=true");

                string shredFile = Path.Combine(tempDir, "secret.txt");
                File.WriteAllText(shredFile, "SECRET_DATA_12345");
                long shredded;
                string shErr;
                bool shOk = NativeWin32.SecureShredDoD(shredFile, false, out shredded, out shErr);
                check(shOk && !File.Exists(shredFile) && shredded > 0, "DoD 5220.22-M 3-pass shredder works on user file");

                // 5. Custom Clean Duplicates & Large Files
                string ccDir = Path.Combine(tempDir, "cc");
                Directory.CreateDirectory(ccDir);
                byte[] dup = new byte[16384];
                for (int i = 0; i < dup.Length; i++) dup[i] = (byte)(i % 251);
                File.WriteAllBytes(Path.Combine(ccDir, "a.bin"), dup);
                File.WriteAllBytes(Path.Combine(ccDir, "b.bin"), dup);
                File.WriteAllBytes(Path.Combine(ccDir, "big.bin"), new byte[1200 * 1024]);

                CustomCleanEngine cc = new CustomCleanEngine(store);
                DuplicateScanResult dupRes = cc.ScanDuplicates(ccDir, 10);
                LargeFileScanResult bigRes = cc.ScanLargeFiles(ccDir, 1.0);
                check(dupRes.Ok && dupRes.Groups.Count == 1 && dupRes.Groups[0].Files.Count == 2, "Custom Clean finds exact SHA-256 duplicates");
                check(bigRes.Ok && bigRes.Items.Count == 1 && bigRes.Items[0].Name == "big.bin", "Custom Clean finds large files");

                // 6. Care 12-module scan + manual empty rejection
                CareEngine care = new CareEngine(store);
                string errMsg;
                check(!care.StartScan("manual", new List<string>(), out errMsg), "Care Manual mode rejects empty selection");
                check(care.StartScan("ai", null, out errMsg), "Care AI 12-module scan starts");
                DateTime deadline = DateTime.UtcNow.AddSeconds(30);
                while (DateTime.UtcNow < deadline && care.GetSnapshot().Status == "wsScanning")
                {
                    Thread.Sleep(150);
                }
                CareStateSnapshot st = care.GetSnapshot();
                check(st.Status == "wsScanFinished" && st.Modules.Count == 12, "Care AI scan finishes all 12 modules (" + st.TotalIssues + " issues, health=" + st.HealthScore + ")");

                // 7. RAM Clean, Protect, Updater, Monitor
                RamCleanResult ram = NativeWin32.CleanRamWorkingSets();
                check(ram.Ok && ram.ProcessesTrimmed > 0, "EmptyWorkingSet RAM clean trimmed " + ram.ProcessesTrimmed + " processes");

                ProtectEngine prot = new ProtectEngine(store);
                ProtectStatus ps = prot.GetStatus();
                check(ps.ReinforceRules.Count >= 5, "Protect audited " + ps.ReinforceRules.Count + " reinforce policies, AV ok=" + ps.AntivirusOk);

                UpdaterEngine upd = new UpdaterEngine(store);
                List<InstalledAppInfo> apps = upd.ListInstalledApps();
                string uErr;
                check(apps.Count > 0 && !upd.UpgradePackage("--all", out uErr), "Updater listed " + apps.Count + " apps and blocked --all flag injection");

                MonitorEngine mon = new MonitorEngine(store);
                MonitorSnapshot ms = mon.GetSnapshot(false);
                check(ms.Memory.TotalBytes > 0 && ms.TopProcesses.Count > 5, "Monitor telemetry OK (RAM " + ms.Memory.LoadPct + "%, " + ms.ProcessCount + " procs)");
            }
            catch (Exception ex)
            {
                failures.Add("Unhandled exception: " + ex);
            }
            finally
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }

            emit(failures.Count == 0 ? "ALL STANDALONE SELF-TESTS PASSED!" : "FAILED: " + failures.Count);
            if (!string.IsNullOrEmpty(logPath))
            {
                try { File.WriteAllLines(logPath, lines.ToArray()); } catch { }
            }
            return failures.Count == 0 ? 0 : 1;
        }
    }
}
