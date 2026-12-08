using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;

namespace ASCStudio
{
    public class MainForm : Form
    {
        private readonly PortableStore _store;
        private readonly CareEngine _care;
        private readonly CustomCleanEngine _customClean;
        private readonly SpeedUpEngine _speedUp;
        private readonly ProtectEngine _protect;
        private readonly UpdaterEngine _updater;
        private readonly MonitorEngine _monitor;
        private readonly EventWaitHandle _restoreEvent;
        private readonly Icon _appIcon;

        private ThemePalette _theme;
        private bool _allowVisible = true;
        private bool _reallyExiting = false;
        private bool _shownTrayBalloon = false;
        private string _activeTab = "care";

        // Shell
        private Panel _sidebar;
        private Panel _topbar;
        private Panel _contentHost;
        private Label _lblPageTitle;
        private Label _lblStatusMeta;
        private Button _btnQuickRam;
        private Button _btnQuickRescue;
        private Label _lblAdminBadge;
        private Dictionary<string, Button> _navBtns = new Dictionary<string, Button>();
        private Dictionary<string, Panel> _tabPanels = new Dictionary<string, Panel>();

        // System Tray
        private NotifyIcon _trayIcon;
        private ToolStripMenuItem _trayStartupItem;
        private System.Windows.Forms.Timer _careTimer;
        private System.Windows.Forms.Timer _monTimer;

        // Care controls
        private Panel _careIdlePanel;
        private Panel _careResultsPanel;
        private Panel _careFixedPanel;
        private RadioButton _rbCareAI;
        private RadioButton _rbCareManual;
        private ScanOrbControl _scanOrb;
        private Button _btnCareStop;
        private Label _lblCareProgress;
        private FlowLayoutPanel _careManualFlow;
        private List<CheckBox> _careModChecks = new List<CheckBox>();
        private Label _lblResHeadline;
        private Label _lblResSub;
        private Label _lblResBrowserWarn;
        private ListBox _lstResCats;
        private ListView _lvResItems;
        private Label _lblFixedTitle;
        private Label _lblFixedSummary;
        private Button _btnFixedRescue;
        private CareStateSnapshot _lastCareSnap;
        private string _selectedCareCat = "all";
        private HashSet<string> _selectedFixIds = new HashSet<string>();
        private bool _fixSelInitialized = false;

        // Custom Clean controls
        private RadioButton _rbCcLarge;
        private RadioButton _rbCcDup;
        private TextBox _txtCcRoot;
        private NumericUpDown _numCcThreshold;
        private Label _lblCcThresh;
        private FlowLayoutPanel _ccQuickFlow;
        private ListView _lvCcResults;
        private Label _lblCcSummary;
        private Button _btnCcScan;
        private Button _btnCcRecycle;

        // Speed Up controls
        private RadioButton _rbTurboWork;
        private RadioButton _rbTurboGame;
        private RadioButton _rbTurboEcon;
        private Button _btnTurboToggle;
        private Label _lblTurboInfo;
        private Label _lblSuRam;
        private ProgressBar _pbSuRam;
        private ListView _lvStartup;
        private ListView _lvDeepOpt;
        private List<StartupItemInfo> _cachedStartup = new List<StartupItemInfo>();
        private List<DeepTweakInfo> _cachedDeep = new List<DeepTweakInfo>();

        // Protect controls
        private Label _lblProtAv;
        private Label _lblProtFw;
        private ListView _lvReinforce;
        private ListView _lvBrowsers;
        private TextBox _txtShredPath;
        private List<ReinforceRuleState> _cachedReinforce = new List<ReinforceRuleState>();
        private List<BrowserPrivacyInfo> _cachedBrowsers = new List<BrowserPrivacyInfo>();

        // Updater controls
        private Button _btnCheckUpd;
        private Label _lblUpdNote;
        private ListView _lvOutdated;
        private TextBox _txtInstFilter;
        private ListView _lvInstalled;
        private List<InstalledAppInfo> _cachedInstalled = new List<InstalledAppInfo>();
        private List<OutdatedPkgInfo> _cachedOutdated = new List<OutdatedPkgInfo>();

        // Monitor & Rescue controls
        private Label _lblMonCpu;
        private SparklineControl _cpuSpark;
        private Label _lblMonRam;
        private ProgressBar _pbMonRam;
        private Label _lblMonNet;
        private Label _lblMonTherm;
        private ListView _lvMonDrives;
        private ListView _lvMonProcs;
        private ListView _lvRescue;
        private bool _monFetching = false;

        // Settings controls
        private CheckBox _chkRunStartup;
        private CheckBox _chkStartMinimized;
        private CheckBox _chkMinimizeToTray;
        private ComboBox _cmbTheme;
        private NumericUpDown _numTempDays;
        private CheckBox _chkDoD;
        private ListView _lvIgnores;
        private TextBox _txtLogs;

        public MainForm(PortableStore store, bool startMinimized, EventWaitHandle restoreEvent)
        {
            _store = store;
            _restoreEvent = restoreEvent;
            _care = new CareEngine(_store);
            _customClean = new CustomCleanEngine(_store);
            _speedUp = new SpeedUpEngine(_store);
            _protect = new ProtectEngine(_store);
            _updater = new UpdaterEngine(_store);
            _monitor = new MonitorEngine(_store);
            _appIcon = IconFactory.CreateShieldIcon();

            AppConfig cfg = _store.GetConfig();
            _theme = cfg.Theme == "light" ? ThemePalette.Light() : ThemePalette.Dark();
            _allowVisible = !startMinimized;

            Text = "Advanced SystemCare Studio (Standalone)";
            Icon = _appIcon;
            Size = new Size(1160, 750);
            MinimumSize = new Size(940, 620);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Segoe UI", 9.5f);

            BuildShell();
            BuildCareTab();
            BuildCustomCleanTab();
            BuildSpeedUpTab();
            BuildProtectTab();
            BuildUpdaterTab();
            BuildMonitorTab();
            BuildSettingsTab();
            BuildTrayIcon();
            ApplyTheme();

            _careTimer = new System.Windows.Forms.Timer { Interval = 350 };
            _careTimer.Tick += OnCareTick;

            _monTimer = new System.Windows.Forms.Timer { Interval = 2000 };
            _monTimer.Tick += (s, e) => RefreshMonitorAsync(false);

            StartRestoreListener();
            SwitchTab("care");

            if (startMinimized)
            {
                WindowState = FormWindowState.Minimized;
                ShowInTaskbar = false;
                _store.Log("Started minimized to Windows system tray.");
            }
        }

        protected override void SetVisibleCore(bool value)
        {
            if (!_allowVisible && value)
            {
                if (!IsHandleCreated) CreateHandle();
                value = false;
            }
            base.SetVisibleCore(value);
        }

        private void StartRestoreListener()
        {
            Thread t = new Thread(() =>
            {
                while (!_reallyExiting)
                {
                    try
                    {
                        if (_restoreEvent.WaitOne(500))
                        {
                            if (!_reallyExiting && IsHandleCreated)
                            {
                                BeginInvoke(new Action(RestoreFromTray));
                            }
                        }
                    }
                    catch { break; }
                }
            });
            t.IsBackground = true;
            t.Start();
        }

        private void RestoreFromTray()
        {
            _allowVisible = true;
            ShowInTaskbar = true;
            if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
            Show();
            Visible = true;
            Activate();
            BringToFront();
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (WindowState == FormWindowState.Minimized && _store.GetConfig().MinimizeToTray)
            {
                Hide();
                ShowInTaskbar = false;
            }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!_reallyExiting && e.CloseReason == CloseReason.UserClosing && _store.GetConfig().MinimizeToTray)
            {
                e.Cancel = true;
                Hide();
                ShowInTaskbar = false;
                if (!_shownTrayBalloon)
                {
                    _shownTrayBalloon = true;
                    _trayIcon.ShowBalloonTip(2500, "Advanced SystemCare Studio", "Still running quietly in the system tray. Right-click the icon to exit.", ToolTipIcon.Info);
                }
                return;
            }
            _reallyExiting = true;
            _careTimer.Stop();
            _monTimer.Stop();
            if (_trayIcon != null) { _trayIcon.Visible = false; _trayIcon.Dispose(); }
            if (_appIcon != null) { _appIcon.Dispose(); }
            base.OnFormClosing(e);
        }

        private void ExitApplication()
        {
            _reallyExiting = true;
            Close();
        }

        // =====================================================================
        // TRAY ICON & SHELL
        // =====================================================================
        private void BuildTrayIcon()
        {
            ContextMenuStrip menu = new ContextMenuStrip();
            ToolStripMenuItem openItem = new ToolStripMenuItem("Open Advanced SystemCare Studio");
            openItem.Font = new Font(openItem.Font, FontStyle.Bold);
            openItem.Click += (s, e) => RestoreFromTray();

            ToolStripMenuItem scanItem = new ToolStripMenuItem("Quick 1-Click Scan");
            scanItem.Click += (s, e) => { RestoreFromTray(); SwitchTab("care"); TriggerCareScan(); };

            ToolStripMenuItem ramItem = new ToolStripMenuItem("Clean RAM Now");
            ramItem.Click += (s, e) => QuickCleanRam(true);

            _trayStartupItem = new ToolStripMenuItem("Run at Windows Startup");
            _trayStartupItem.CheckOnClick = true;
            _trayStartupItem.Checked = NativeWin32.IsRunAtStartupEnabled();
            _trayStartupItem.Click += (s, e) =>
            {
                AppConfig cfg = _store.GetConfig();
                bool ok = NativeWin32.SetRunAtStartup(_trayStartupItem.Checked, cfg.StartMinimized);
                if (ok)
                {
                    cfg.RunAtStartup = _trayStartupItem.Checked;
                    _store.SaveConfig(cfg);
                    if (_chkRunStartup != null) _chkRunStartup.Checked = cfg.RunAtStartup;
                }
            };

            ToolStripMenuItem exitItem = new ToolStripMenuItem("Exit");
            exitItem.Click += (s, e) => ExitApplication();

            menu.Items.Add(openItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(scanItem);
            menu.Items.Add(ramItem);
            menu.Items.Add(_trayStartupItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(exitItem);

            _trayIcon = new NotifyIcon
            {
                Icon = _appIcon,
                Text = "Advanced SystemCare Studio",
                ContextMenuStrip = menu,
                Visible = true
            };
            _trayIcon.DoubleClick += (s, e) => RestoreFromTray();
        }

        private void BuildShell()
        {
            _sidebar = new Panel { Dock = DockStyle.Left, Width = 216, Padding = new Padding(12, 14, 12, 14) };
            Label brand = new Label
            {
                Text = "SystemCare Studio",
                Font = new Font("Segoe UI", 12.5f, FontStyle.Bold),
                AutoSize = false, Height = 26, Dock = DockStyle.Top
            };
            Label sub = new Label
            {
                Text = "Standalone Native v20",
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                AutoSize = false, Height = 24, Dock = DockStyle.Top
            };
            sub.Tag = "accent";

            Panel navHost = new Panel { Dock = DockStyle.Fill, Padding = new Padding(0, 12, 0, 0) };
            Tuple<string, string>[] tabs =
            {
                Tuple.Create("settings", "Settings & Startup"),
                Tuple.Create("monitor", "Monitor & Rescue"),
                Tuple.Create("updater", "Software Updater"),
                Tuple.Create("protect", "Protect"),
                Tuple.Create("speedup", "Speed Up"),
                Tuple.Create("custom-clean", "Custom Clean"),
                Tuple.Create("care", "Care")
            };
            foreach (Tuple<string, string> t in tabs)
            {
                Button b = MakeNavButton(t.Item2, t.Item1);
                b.Dock = DockStyle.Top;
                _navBtns[t.Item1] = b;
                navHost.Controls.Add(b);
            }

            _lblAdminBadge = new Label
            {
                Text = NativeWin32.IsAdmin() ? "Administrator Mode" : "Standard User Mode",
                TextAlign = ContentAlignment.MiddleCenter,
                Dock = DockStyle.Bottom, Height = 28,
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold)
            };

            _sidebar.Controls.Add(navHost);
            _sidebar.Controls.Add(_lblAdminBadge);
            _sidebar.Controls.Add(sub);
            _sidebar.Controls.Add(brand);

            _topbar = new Panel { Dock = DockStyle.Top, Height = 56, Padding = new Padding(18, 10, 18, 10) };
            _lblPageTitle = new Label
            {
                Text = "Care", Font = new Font("Segoe UI", 14f, FontStyle.Bold),
                AutoSize = true, Location = new Point(18, 14)
            };
            _lblStatusMeta = new Label
            {
                Text = "Standalone native Windows engine • Ready",
                AutoSize = true, Location = new Point(220, 20)
            };
            _lblStatusMeta.Tag = "muted";

            _btnQuickRam = MakeButton("Clean RAM", false);
            _btnQuickRam.Width = 104;
            _btnQuickRam.Top = 12;
            _btnQuickRam.Click += (s, e) => QuickCleanRam(false);

            _btnQuickRescue = MakeButton("Rescue Center", false);
            _btnQuickRescue.Width = 116;
            _btnQuickRescue.Top = 12;
            _btnQuickRescue.Click += (s, e) => SwitchTab("monitor");

            _topbar.Controls.Add(_lblPageTitle);
            _topbar.Controls.Add(_lblStatusMeta);
            _topbar.Controls.Add(_btnQuickRam);
            _topbar.Controls.Add(_btnQuickRescue);
            _topbar.Resize += (s, e) =>
            {
                _btnQuickRescue.Left = Math.Max(420, _topbar.ClientSize.Width - _btnQuickRescue.Width - 16);
                _btnQuickRam.Left = _btnQuickRescue.Left - _btnQuickRam.Width - 10;
            };

            _contentHost = new Panel { Dock = DockStyle.Fill, Padding = new Padding(18) };

            Controls.Add(_contentHost);
            Controls.Add(_topbar);
            Controls.Add(_sidebar);
        }

        private Button MakeNavButton(string text, string tabKey)
        {
            Button b = new Button
            {
                Text = "  " + text,
                Height = 42,
                FlatStyle = FlatStyle.Flat,
                TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Segoe UI", 10f, FontStyle.Regular),
                Cursor = Cursors.Hand,
                Margin = new Padding(0, 3, 0, 3)
            };
            b.FlatAppearance.BorderSize = 0;
            b.Click += (s, e) => SwitchTab(tabKey);
            return b;
        }

        private Button MakeButton(string text, bool primary)
        {
            Button b = new Button
            {
                Text = text,
                Height = 32,
                Width = 120,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 9f, FontStyle.Bold),
                Cursor = Cursors.Hand,
                Tag = primary ? "btn-primary" : "btn-ghost"
            };
            b.FlatAppearance.BorderSize = primary ? 0 : 1;
            return b;
        }

        private ListView MakeListView(params Tuple<string, int>[] cols)
        {
            ListView lv = new ListView
            {
                View = View.Details,
                FullRowSelect = true,
                GridLines = false,
                BorderStyle = BorderStyle.FixedSingle,
                HideSelection = false
            };
            foreach (Tuple<string, int> c in cols) lv.Columns.Add(c.Item1, c.Item2);
            return lv;
        }

        private void SwitchTab(string tabId)
        {
            _activeTab = tabId;
            foreach (KeyValuePair<string, Panel> kv in _tabPanels) kv.Value.Visible = (kv.Key == tabId);
            UpdateNavStyles();

            Dictionary<string, string> titles = new Dictionary<string, string>
            {
                { "care", "Care" },
                { "custom-clean", "Custom Clean" },
                { "speedup", "Speed Up" },
                { "protect", "Protect" },
                { "updater", "Software Updater" },
                { "monitor", "Performance Monitor & Rescue Center" },
                { "settings", "Settings, Startup & Logs" }
            };
            _lblPageTitle.Text = titles.ContainsKey(tabId) ? titles[tabId] : tabId;

            if (tabId == "custom-clean") RefreshCustomCleanQuickFolders();
            if (tabId == "speedup") RefreshSpeedUp();
            if (tabId == "protect") RefreshProtect();
            if (tabId == "updater") RefreshInstalledApps();
            if (tabId == "settings") RefreshSettingsView();

            if (tabId == "monitor")
            {
                RefreshRescueList();
                RefreshMonitorAsync(true);
                _monTimer.Start();
            }
            else
            {
                _monTimer.Stop();
            }
        }

        // =====================================================================
        // TAB 1: CARE
        // =====================================================================
        private void BuildCareTab()
        {
            Panel p = new Panel { Dock = DockStyle.Fill, Visible = false };
            _tabPanels["care"] = p;
            _contentHost.Controls.Add(p);

            // Idle / Scanning stage
            _careIdlePanel = new Panel { Dock = DockStyle.Fill };
            Panel modeBar = new Panel { Height = 36, Dock = DockStyle.Top };
            _rbCareAI = new RadioButton { Text = "AI Mode (All 12 Modules)", Checked = true, AutoSize = true, Location = new Point(10, 8) };
            _rbCareManual = new RadioButton { Text = "Manual Mode (Custom Selection)", AutoSize = true, Location = new Point(220, 8) };
            _rbCareAI.CheckedChanged += (s, e) => { _careManualFlow.Visible = _rbCareManual.Checked; };
            modeBar.Controls.Add(_rbCareAI);
            modeBar.Controls.Add(_rbCareManual);

            _scanOrb = new ScanOrbControl { Location = new Point(340, 56) };
            _scanOrb.Anchor = AnchorStyles.Top;
            _scanOrb.Click += (s, e) => TriggerCareScan();

            _lblCareProgress = new Label
            {
                Text = "Click SCAN to analyze privacy, junk files, shortcuts, registry, speed, and security.",
                AutoSize = false, Height = 36, TextAlign = ContentAlignment.MiddleCenter,
                Dock = DockStyle.Top
            };
            _lblCareProgress.Tag = "muted";

            _btnCareStop = MakeButton("Stop", false);
            _btnCareStop.Visible = false;
            _btnCareStop.Location = new Point(380, 266);
            _btnCareStop.Anchor = AnchorStyles.Top;
            _btnCareStop.Click += (s, e) => _care.Stop();

            _careManualFlow = new FlowLayoutPanel
            {
                Dock = DockStyle.Bottom, Height = 165, Visible = false, AutoScroll = true, Padding = new Padding(8)
            };
            _careManualFlow.Tag = "card";
            HashSet<string> saved = new HashSet<string>(_store.GetConfig().SelectedModules);
            foreach (CareModuleDef def in CareEngine.AllModules)
            {
                CheckBox cb = new CheckBox
                {
                    Text = def.Name, Tag = def.Id, Width = 205, Height = 28,
                    Checked = saved.Contains(def.Id)
                };
                _careModChecks.Add(cb);
                _careManualFlow.Controls.Add(cb);
            }

            _careIdlePanel.Controls.Add(_btnCareStop);
            _careIdlePanel.Controls.Add(_scanOrb);
            _careIdlePanel.Controls.Add(_careManualFlow);
            _careIdlePanel.Controls.Add(_lblCareProgress);
            _careIdlePanel.Controls.Add(modeBar);
            _careIdlePanel.Resize += (s, e) =>
            {
                _scanOrb.Left = (_careIdlePanel.ClientSize.Width - _scanOrb.Width) / 2;
                _btnCareStop.Left = (_careIdlePanel.ClientSize.Width - _btnCareStop.Width) / 2;
            };

            // Results stage
            _careResultsPanel = new Panel { Dock = DockStyle.Fill, Visible = false };
            Panel resTop = new Panel { Dock = DockStyle.Top, Height = 74, Padding = new Padding(10) };
            resTop.Tag = "card";
            _lblResHeadline = new Label { Text = "Scan completed", Font = new Font("Segoe UI", 12f, FontStyle.Bold), AutoSize = true, Location = new Point(12, 10) };
            _lblResSub = new Label { Text = "", AutoSize = true, Location = new Point(12, 36) };
            _lblResSub.Tag = "muted";
            Button btnResBack = MakeButton("Back", false);
            btnResBack.Width = 86;
            btnResBack.Top = 20;
            btnResBack.Click += (s, e) => { _care.ResetToIdle(); _fixSelInitialized = false; ShowCareStage("wsIdle"); };

            Button btnResFix = MakeButton("Fix Selected", true);
            btnResFix.Width = 124;
            btnResFix.Top = 20;
            btnResFix.Click += (s, e) => TriggerCareFix();

            resTop.Controls.AddRange(new Control[] { _lblResHeadline, _lblResSub, btnResBack, btnResFix });
            resTop.Resize += (s, e) =>
            {
                btnResFix.Left = Math.Max(360, resTop.ClientSize.Width - btnResFix.Width - 14);
                btnResBack.Left = btnResFix.Left - btnResBack.Width - 10;
            };

            _lblResBrowserWarn = new Label
            {
                Dock = DockStyle.Top, Height = 28, Visible = false, TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(10, 0, 10, 0), ForeColor = _theme.Warn
            };

            Panel resTools = new Panel { Dock = DockStyle.Bottom, Height = 40, Padding = new Padding(0, 6, 0, 0) };
            Button bSelAll = MakeButton("Select All", false); bSelAll.Width = 92; bSelAll.Left = 0;
            Button bDesel = MakeButton("Deselect", false); bDesel.Width = 88; bDesel.Left = 98;
            Button bIgnore = MakeButton("Ignore Selected", false); bIgnore.Width = 122; bIgnore.Left = 192;
            Button bOpen = MakeButton("Open Location", false); bOpen.Width = 114; bOpen.Left = 320;

            bSelAll.Click += (s, e) => { foreach (ListViewItem li in _lvResItems.Items) { CareIssue ci = li.Tag as CareIssue; if (ci != null && ci.Fixable) { li.Checked = true; _selectedFixIds.Add(ci.Id); } } };
            bDesel.Click += (s, e) => { foreach (ListViewItem li in _lvResItems.Items) { CareIssue ci = li.Tag as CareIssue; li.Checked = false; if (ci != null) _selectedFixIds.Remove(ci.Id); } };
            bIgnore.Click += (s, e) =>
            {
                if (_lvResItems.SelectedItems.Count == 0) return;
                CareIssue ci = _lvResItems.SelectedItems[0].Tag as CareIssue;
                if (ci == null) return;
                _selectedFixIds.Remove(ci.Id);
                _care.IgnoreItem(ci.Module, ci.Target, ci.Name);
                RenderCareResults(_care.GetSnapshot());
            };
            bOpen.Click += (s, e) =>
            {
                if (_lvResItems.SelectedItems.Count == 0) return;
                CareIssue ci = _lvResItems.SelectedItems[0].Tag as CareIssue;
                if (ci != null && ci.Target.Contains(":\\") && !ci.Target.StartsWith("HK")) NativeWin32.OpenInExplorer(ci.Target);
            };
            resTools.Controls.AddRange(new Control[] { bSelAll, bDesel, bIgnore, bOpen });

            SplitContainer split = new SplitContainer { Dock = DockStyle.Fill, SplitterDistance = 225, FixedPanel = FixedPanel.Panel1 };
            _lstResCats = new ListBox { Dock = DockStyle.Fill, BorderStyle = BorderStyle.FixedSingle, IntegralHeight = false };
            _lstResCats.SelectedIndexChanged += (s, e) =>
            {
                if (_lstResCats.SelectedIndex < 0 || _lastCareSnap == null) return;
                string txt = _lstResCats.SelectedItem.ToString();
                if (txt.StartsWith("All Categories")) _selectedCareCat = "all";
                else
                {
                    CareModuleState m = _lastCareSnap.Modules.Values.FirstOrDefault(x => txt.StartsWith(x.Name + " ("));
                    if (m != null) _selectedCareCat = m.Id;
                }
                PopulateCareItemsListView(_lastCareSnap);
            };

            _lvResItems = MakeListView(
                Tuple.Create("Item", 260),
                Tuple.Create("Details / Recommendation", 320),
                Tuple.Create("Size", 85));
            _lvResItems.CheckBoxes = true;
            _lvResItems.Dock = DockStyle.Fill;
            _lvResItems.ItemChecked += (s, e) =>
            {
                CareIssue ci = e.Item.Tag as CareIssue;
                if (ci == null) return;
                if (!ci.Fixable && e.Item.Checked) { e.Item.Checked = false; return; }
                if (e.Item.Checked) _selectedFixIds.Add(ci.Id);
                else _selectedFixIds.Remove(ci.Id);
            };

            split.Panel1.Controls.Add(_lstResCats);
            split.Panel2.Controls.Add(_lvResItems);

            _careResultsPanel.Controls.Add(split);
            _careResultsPanel.Controls.Add(resTools);
            _careResultsPanel.Controls.Add(_lblResBrowserWarn);
            _careResultsPanel.Controls.Add(resTop);

            // Fixed Summary stage
            _careFixedPanel = new Panel { Dock = DockStyle.Fill, Visible = false, Padding = new Padding(40) };
            _lblFixedTitle = new Label { Text = "Fix Completed!", Font = new Font("Segoe UI", 18f, FontStyle.Bold), AutoSize = true, Location = new Point(40, 40) };
            _lblFixedTitle.Tag = "accent";
            _lblFixedSummary = new Label { Text = "", AutoSize = false, Size = new Size(760, 140), Location = new Point(40, 92), Font = new Font("Segoe UI", 10.5f) };
            _btnFixedRescue = MakeButton("View Rescue Backup", false);
            _btnFixedRescue.Width = 160;
            _btnFixedRescue.Location = new Point(40, 248);
            _btnFixedRescue.Click += (s, e) => SwitchTab("monitor");

            Button btnFinish = MakeButton("Finish", true);
            btnFinish.Location = new Point(214, 248);
            btnFinish.Click += (s, e) => { _care.ResetToIdle(); _fixSelInitialized = false; ShowCareStage("wsIdle"); };

            _careFixedPanel.Controls.AddRange(new Control[] { _lblFixedTitle, _lblFixedSummary, _btnFixedRescue, btnFinish });

            p.Controls.Add(_careFixedPanel);
            p.Controls.Add(_careResultsPanel);
            p.Controls.Add(_careIdlePanel);
        }

        private void TriggerCareScan()
        {
            CareStateSnapshot cur = _care.GetSnapshot();
            if (cur.Status == "wsScanning" || cur.Status == "wsFixing") return;
            string mode = _rbCareAI.Checked ? "ai" : "manual";
            List<string> mods = _careModChecks.Where(c => c.Checked).Select(c => c.Tag.ToString()).ToList();
            string err;
            _fixSelInitialized = false;
            _selectedFixIds.Clear();
            _selectedCareCat = "all";
            if (!_care.StartScan(mode, mods, out err))
            {
                MessageBox.Show(err, "Care Scan", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            _careTimer.Start();
            OnCareTick(this, EventArgs.Empty);
        }

        private void TriggerCareFix()
        {
            if (_selectedFixIds.Count == 0)
            {
                MessageBox.Show("Please check at least one fixable item.", "Care Fix", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            string err;
            if (!_care.StartFix(new HashSet<string>(_selectedFixIds), out err))
            {
                MessageBox.Show(err, "Care Fix", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            _careTimer.Start();
            OnCareTick(this, EventArgs.Empty);
        }

        private void ShowCareStage(string status)
        {
            _careIdlePanel.Visible = (status == "wsIdle" || status == "wsScanning" || status == "wsFixing");
            _careResultsPanel.Visible = (status == "wsScanFinished");
            _careFixedPanel.Visible = (status == "wsFixed");
            _btnCareStop.Visible = (status == "wsScanning" || status == "wsFixing");
            if (status == "wsIdle")
            {
                _scanOrb.SetState(false, 0, "SCAN", "1-Click PC Care");
                _lblCareProgress.Text = "Click SCAN to analyze privacy, junk files, shortcuts, registry, speed, and security.";
            }
        }

        private void OnCareTick(object sender, EventArgs e)
        {
            CareStateSnapshot st = _care.GetSnapshot();
            ShowCareStage(st.Status);

            if (st.Status == "wsScanning" || st.Status == "wsFixing")
            {
                _scanOrb.SetState(true, st.Progress, st.Progress + "%", st.Status == "wsFixing" ? "Fixing..." : "Scanning...");
                _lblCareProgress.Text = string.Format("{0}  ({1} items • {2})", st.CurrentDetail, st.TotalIssues, st.CleanBytesFmt);
            }
            else if (st.Status == "wsScanFinished")
            {
                _careTimer.Stop();
                RenderCareResults(st);
            }
            else if (st.Status == "wsFixed" && st.FixResult != null)
            {
                _careTimer.Stop();
                CareFixSummary f = st.FixResult;
                _lblFixedTitle.Text = f.Stopped ? "Fix Stopped" : (f.TotalFixed == 0 ? "No Changes Applied" : "Fix Completed!");
                string skipLine = f.Skipped.Count > 0 ? "\r\nSkipped: " + string.Join("; ", f.Skipped.Take(4)) : "";
                _lblFixedSummary.Text = string.Format(
                    "Items Fixed: {0}\r\nDisk Space Freed: {1}\r\nRAM Released: {2}\r\nPC Health Status: {3} ({4}/100)\r\nCompleted in {5}s{6}",
                    f.TotalFixed, f.BytesFreedFmt, f.RamFreedFmt, f.HealthLabel, f.HealthScore, f.DurationSec, skipLine);
                _btnFixedRescue.Visible = !string.IsNullOrEmpty(f.RescueSnapshotId);
                _lblStatusMeta.Text = string.Format("Last fix complete • Health: {0} ({1})", f.HealthLabel, f.HealthScore);
            }
        }

        private void RenderCareResults(CareStateSnapshot st)
        {
            _lastCareSnap = st;
            if (!_fixSelInitialized)
            {
                _selectedFixIds.Clear();
                foreach (CareModuleState m in st.Modules.Values)
                {
                    foreach (CareIssue it in m.Items)
                    {
                        if (it.Selected && it.Fixable) _selectedFixIds.Add(it.Id);
                    }
                }
                _fixSelInitialized = true;
            }

            _lblResHeadline.Text = st.TotalIssues > 0
                ? string.Format("{0} items found • PC Health: {1} ({2}/100)", st.TotalIssues, st.HealthLabel, st.HealthScore)
                : "No problems found — your system is in great shape!";
            _lblResSub.Text = string.Format("Reclaimable: {0} • Optimizations: {1} • Security notices: {2} • Time: {3}s",
                st.CleanBytesFmt, st.OptimizeIssues, st.SecurityIssues, st.DurationSec);

            if (st.RunningBrowsers.Count > 0)
            {
                _lblResBrowserWarn.Visible = true;
                _lblResBrowserWarn.Text = "Note: Running browsers detected (" + string.Join(", ", st.RunningBrowsers) + "). Close them for complete cache cleanup.";
            }
            else _lblResBrowserWarn.Visible = false;

            _lstResCats.Items.Clear();
            _lstResCats.Items.Add(string.Format("All Categories ({0})", st.TotalIssues));
            foreach (CareModuleState m in st.Modules.Values)
            {
                _lstResCats.Items.Add(string.Format("{0} ({1})", m.Name, m.Count));
            }
            _lstResCats.SelectedIndex = 0;
            PopulateCareItemsListView(st);
        }

        private void PopulateCareItemsListView(CareStateSnapshot st)
        {
            _lvResItems.BeginUpdate();
            _lvResItems.Items.Clear();
            foreach (CareModuleState m in st.Modules.Values)
            {
                if (_selectedCareCat != "all" && m.Id != _selectedCareCat) continue;
                foreach (CareIssue it in m.Items)
                {
                    ListViewItem li = new ListViewItem(it.Name);
                    li.SubItems.Add(it.Detail + " | " + it.Recommendation);
                    li.SubItems.Add(it.BytesFmt);
                    li.Tag = it;
                    li.Checked = it.Fixable && _selectedFixIds.Contains(it.Id);
                    _lvResItems.Items.Add(li);
                }
            }
            _lvResItems.EndUpdate();
        }

        // =====================================================================
        // TAB 2: CUSTOM CLEAN
        // =====================================================================
        private void BuildCustomCleanTab()
        {
            Panel p = new Panel { Dock = DockStyle.Fill, Visible = false };
            _tabPanels["custom-clean"] = p;
            _contentHost.Controls.Add(p);

            Panel top = new Panel { Dock = DockStyle.Top, Height = 122, Padding = new Padding(10) };
            top.Tag = "card";
            _rbCcLarge = new RadioButton { Text = "Large File Finder", Checked = true, AutoSize = true, Location = new Point(12, 10) };
            _rbCcDup = new RadioButton { Text = "Duplicate File Finder (SHA-256)", AutoSize = true, Location = new Point(165, 10) };

            _txtCcRoot = new TextBox { Location = new Point(12, 40), Width = 440 };
            Button bBrowse = MakeButton("Browse...", false);
            bBrowse.Width = 84; bBrowse.Height = 26; bBrowse.Location = new Point(458, 38);
            bBrowse.Click += (s, e) =>
            {
                using (FolderBrowserDialog fbd = new FolderBrowserDialog())
                {
                    if (fbd.ShowDialog(this) == DialogResult.OK) _txtCcRoot.Text = fbd.SelectedPath;
                }
            };

            _lblCcThresh = new Label { Text = "Min MB:", AutoSize = true, Location = new Point(554, 43) };
            _numCcThreshold = new NumericUpDown { Minimum = 1, Maximum = 50000, Value = 25, Width = 72, Location = new Point(615, 40) };

            _btnCcScan = MakeButton("Scan Now", true);
            _btnCcScan.Width = 104; _btnCcScan.Height = 28; _btnCcScan.Location = new Point(698, 37);
            _btnCcScan.Click += (s, e) => RunCustomCleanAsync();

            _btnCcRecycle = MakeButton("Recycle Checked", false);
            _btnCcRecycle.Width = 124; _btnCcRecycle.Height = 28; _btnCcRecycle.Location = new Point(808, 37);
            _btnCcRecycle.Click += (s, e) => RecycleCheckedCustomClean();

            _ccQuickFlow = new FlowLayoutPanel { Location = new Point(10, 76), Size = new Size(880, 36), Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top };

            EventHandler modeSwap = (s, e) =>
            {
                _lblCcThresh.Text = _rbCcLarge.Checked ? "Min MB:" : "Min KB:";
                _numCcThreshold.Value = _rbCcLarge.Checked ? 25 : 10;
                _lvCcResults.Items.Clear();
                _lblCcSummary.Text = "Select a folder and click Scan Now.";
            };
            _rbCcLarge.CheckedChanged += modeSwap;

            top.Controls.AddRange(new Control[] { _rbCcLarge, _rbCcDup, _txtCcRoot, bBrowse, _lblCcThresh, _numCcThreshold, _btnCcScan, _btnCcRecycle, _ccQuickFlow });

            _lblCcSummary = new Label { Dock = DockStyle.Top, Height = 28, Text = "Select a folder and click Scan Now.", TextAlign = ContentAlignment.MiddleLeft };
            _lblCcSummary.Tag = "muted";

            _lvCcResults = MakeListView(
                Tuple.Create("File / Group", 260),
                Tuple.Create("Full Path", 440),
                Tuple.Create("Size", 100));
            _lvCcResults.CheckBoxes = true;
            _lvCcResults.Dock = DockStyle.Fill;

            p.Controls.Add(_lvCcResults);
            p.Controls.Add(_lblCcSummary);
            p.Controls.Add(top);
        }

        private void RefreshCustomCleanQuickFolders()
        {
            _ccQuickFlow.Controls.Clear();
            string home = (Environment.GetEnvironmentVariable("USERPROFILE") ?? "").Trim();
            List<Tuple<string, string>> quick = new List<Tuple<string, string>>();
            if (!string.IsNullOrEmpty(home) && Directory.Exists(home))
            {
                foreach (string name in new[] { "Downloads", "Documents", "Desktop", "Pictures", "Videos" })
                {
                    string fp = Path.Combine(home, name);
                    if (Directory.Exists(fp)) quick.Add(Tuple.Create(name, fp));
                }
            }
            foreach (DriveEntry d in NativeWin32.GetLogicalDrives())
            {
                quick.Add(Tuple.Create(d.Drive + " (" + d.FreeFmt + " free)", d.Root));
            }
            foreach (Tuple<string, string> q in quick)
            {
                Button b = MakeButton(q.Item1, false);
                b.Height = 26;
                b.Width = TextRenderer.MeasureText(q.Item1, b.Font).Width + 18;
                string target = q.Item2;
                b.Click += (s, e) => _txtCcRoot.Text = target;
                _ccQuickFlow.Controls.Add(b);
            }
            if (string.IsNullOrWhiteSpace(_txtCcRoot.Text) && quick.Count > 0) _txtCcRoot.Text = quick[0].Item2;
            ApplyThemeToContainer(_ccQuickFlow);
        }

        private void RunCustomCleanAsync()
        {
            string root = _txtCcRoot.Text.Trim();
            bool isLarge = _rbCcLarge.Checked;
            double thresh = (double)_numCcThreshold.Value;
            _btnCcScan.Enabled = false;
            _lblCcSummary.Text = "Scanning " + root + "...";
            _lvCcResults.Items.Clear();

            Thread t = new Thread(() =>
            {
                if (isLarge)
                {
                    LargeFileScanResult res = _customClean.ScanLargeFiles(root, thresh);
                    BeginInvoke(new Action(() =>
                    {
                        _btnCcScan.Enabled = true;
                        if (!res.Ok) { _lblCcSummary.Text = res.Error; return; }
                        _lblCcSummary.Text = string.Format("Found {0} large files ({1}) across {2} scanned files{3}.",
                            res.Items.Count, res.TotalFmt, res.ScannedFiles, res.Capped ? " (cap reached)" : "");
                        _lvCcResults.BeginUpdate();
                        foreach (LargeFileItem it in res.Items)
                        {
                            ListViewItem li = new ListViewItem(it.Name);
                            li.SubItems.Add(it.Path);
                            li.SubItems.Add(it.SizeFmt);
                            li.Tag = it.Path;
                            _lvCcResults.Items.Add(li);
                        }
                        _lvCcResults.EndUpdate();
                    }));
                }
                else
                {
                    DuplicateScanResult res = _customClean.ScanDuplicates(root, (int)thresh);
                    BeginInvoke(new Action(() =>
                    {
                        _btnCcScan.Enabled = true;
                        if (!res.Ok) { _lblCcSummary.Text = res.Error; return; }
                        _lblCcSummary.Text = string.Format("Found {0} duplicate groups ({1} reclaimable) across {2} scanned files.",
                            res.Groups.Count, res.WastedFmt, res.ScannedFiles);
                        _lvCcResults.BeginUpdate();
                        foreach (DuplicateGroup g in res.Groups)
                        {
                            for (int i = 0; i < g.Files.Count; i++)
                            {
                                string fp = g.Files[i];
                                ListViewItem li = new ListViewItem((i == 0 ? "[Keep] " : "[Dup] ") + Path.GetFileName(fp));
                                li.SubItems.Add(fp);
                                li.SubItems.Add(g.SizeFmt);
                                li.Tag = fp;
                                li.Checked = (i > 0);
                                _lvCcResults.Items.Add(li);
                            }
                        }
                        _lvCcResults.EndUpdate();
                    }));
                }
            });
            t.IsBackground = true;
            t.Start();
        }

        private void RecycleCheckedCustomClean()
        {
            List<string> paths = new List<string>();
            foreach (ListViewItem li in _lvCcResults.CheckedItems)
            {
                if (li.Tag is string) paths.Add((string)li.Tag);
            }
            if (paths.Count == 0) { MessageBox.Show("Check at least one file to recycle.", "Custom Clean"); return; }
            if (MessageBox.Show("Move " + paths.Count + " checked file(s) to the Recycle Bin?", "Confirm Recycle", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

            long freed; List<string> failed;
            int del = _customClean.DeleteFilesSafe(paths, out freed, out failed);
            MessageBox.Show(string.Format("Recycled {0} file(s) ({1} freed). Failed: {2}", del, NativeWin32.FormatBytes(freed), failed.Count), "Custom Clean");
            RunCustomCleanAsync();
        }

        // =====================================================================
        // TAB 3: SPEED UP
        // =====================================================================
        private void BuildSpeedUpTab()
        {
            Panel p = new Panel { Dock = DockStyle.Fill, Visible = false };
            _tabPanels["speedup"] = p;
            _contentHost.Controls.Add(p);

            Panel top = new Panel { Dock = DockStyle.Top, Height = 128 };
            Panel turboCard = new Panel { Location = new Point(0, 0), Size = new Size(440, 120), Padding = new Padding(12) };
            turboCard.Tag = "card";
            Label tTitle = new Label { Text = "Turbo Boost", Font = new Font("Segoe UI", 11f, FontStyle.Bold), AutoSize = true, Location = new Point(12, 10) };
            _rbTurboWork = new RadioButton { Text = "Work", Checked = true, AutoSize = true, Location = new Point(12, 38) };
            _rbTurboGame = new RadioButton { Text = "Game", AutoSize = true, Location = new Point(88, 38) };
            _rbTurboEcon = new RadioButton { Text = "Economy", AutoSize = true, Location = new Point(164, 38) };
            _lblTurboInfo = new Label { Text = "Ready to switch power plan & release RAM", AutoSize = false, Size = new Size(280, 34), Location = new Point(12, 72) };
            _lblTurboInfo.Tag = "muted";
            _btnTurboToggle = MakeButton("Turn On", true);
            _btnTurboToggle.Width = 104; _btnTurboToggle.Location = new Point(320, 74);
            _btnTurboToggle.Click += (s, e) =>
            {
                bool enable = !_store.GetConfig().TurboActive;
                string mode = _rbTurboGame.Checked ? "game" : (_rbTurboEcon.Checked ? "economy" : "work");
                bool nowOn;
                string msg = _speedUp.ToggleTurboBoost(enable, mode, out nowOn);
                _lblTurboInfo.Text = msg;
                _btnTurboToggle.Text = nowOn ? "Turn Off" : "Turn On";
                RefreshSpeedUp();
            };
            turboCard.Controls.AddRange(new Control[] { tTitle, _rbTurboWork, _rbTurboGame, _rbTurboEcon, _lblTurboInfo, _btnTurboToggle });

            Panel ramCard = new Panel { Location = new Point(454, 0), Size = new Size(440, 120), Padding = new Padding(12) };
            ramCard.Tag = "card";
            Label rTitle = new Label { Text = "Smart RAM Clean (EmptyWorkingSet)", Font = new Font("Segoe UI", 11f, FontStyle.Bold), AutoSize = true, Location = new Point(12, 10) };
            _lblSuRam = new Label { Text = "Loading memory...", AutoSize = true, Location = new Point(12, 38) };
            _lblSuRam.Tag = "muted";
            _pbSuRam = new ProgressBar { Location = new Point(12, 62), Size = new Size(290, 14) };
            Button bRam = MakeButton("Clean RAM", false);
            bRam.Width = 106; bRam.Location = new Point(316, 72);
            bRam.Click += (s, e) => { QuickCleanRam(false); RefreshSpeedUp(); };
            ramCard.Controls.AddRange(new Control[] { rTitle, _lblSuRam, _pbSuRam, bRam });

            top.Controls.Add(turboCard);
            top.Controls.Add(ramCard);
            top.Resize += (s, e) =>
            {
                int half = Math.Max(320, (top.ClientSize.Width - 14) / 2);
                turboCard.Bounds = new Rectangle(0, 0, half, 120);
                ramCard.Bounds = new Rectangle(half + 14, 0, Math.Max(320, top.ClientSize.Width - half - 14), 120);
                _btnTurboToggle.Left = Math.Max(220, turboCard.ClientSize.Width - _btnTurboToggle.Width - 12);
                bRam.Left = Math.Max(220, ramCard.ClientSize.Width - bRam.Width - 12);
                _pbSuRam.Width = Math.Max(140, bRam.Left - 24);
            };

            TabControl sub = new TabControl { Dock = DockStyle.Fill };
            TabPage tpStart = new TabPage("Startup Optimizer");
            Panel stBar = new Panel { Dock = DockStyle.Top, Height = 38 };
            Button bStToggle = MakeButton("Enable / Disable Selected", true);
            bStToggle.Width = 185; bStToggle.Location = new Point(4, 3);
            bStToggle.Click += (s, e) =>
            {
                if (_lvStartup.SelectedItems.Count == 0) return;
                StartupItemInfo item = _lvStartup.SelectedItems[0].Tag as StartupItemInfo;
                if (item == null) return;
                string err;
                if (!_speedUp.SetStartupEnabled(item, !item.Enabled, out err)) MessageBox.Show(err, "Startup Optimizer", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                else RefreshSpeedUp();
            };
            stBar.Controls.Add(bStToggle);
            _lvStartup = MakeListView(Tuple.Create("Name", 190), Tuple.Create("Command", 340), Tuple.Create("Hive", 70), Tuple.Create("Impact", 80), Tuple.Create("Status", 90));
            _lvStartup.Dock = DockStyle.Fill;
            tpStart.Controls.Add(_lvStartup);
            tpStart.Controls.Add(stBar);

            TabPage tpDeep = new TabPage("Deep Optimization");
            Panel dpBar = new Panel { Dock = DockStyle.Top, Height = 38 };
            Button bDpApply = MakeButton("Optimize All Safe", true);
            bDpApply.Width = 150; bDpApply.Location = new Point(4, 3);
            bDpApply.Click += (s, e) =>
            {
                List<string> errs;
                int applied = _speedUp.ApplyDeepTweaks(_cachedDeep.Where(x => !x.IsOptimized).ToList(), out errs);
                MessageBox.Show(string.Format("Applied {0} optimizations.{1}", applied, errs.Count > 0 ? "\nAdmin required for: " + errs.Count : ""), "Deep Optimization");
                RefreshSpeedUp();
            };
            dpBar.Controls.Add(bDpApply);
            _lvDeepOpt = MakeListView(Tuple.Create("Group", 130), Tuple.Create("Optimization", 320), Tuple.Create("Current", 110), Tuple.Create("Recommended", 110), Tuple.Create("Status", 95));
            _lvDeepOpt.Dock = DockStyle.Fill;
            tpDeep.Controls.Add(_lvDeepOpt);
            tpDeep.Controls.Add(dpBar);

            sub.TabPages.Add(tpStart);
            sub.TabPages.Add(tpDeep);

            p.Controls.Add(sub);
            p.Controls.Add(top);
        }

        private void RefreshSpeedUp()
        {
            AppConfig cfg = _store.GetConfig();
            _btnTurboToggle.Text = cfg.TurboActive ? "Turn Off" : "Turn On";
            MemoryInfo mem = NativeWin32.GetMemoryStatus();
            _lblSuRam.Text = string.Format("{0}% used ({1} / {2} • {3} free)", mem.LoadPct, mem.UsedFmt, mem.TotalFmt, mem.AvailFmt);
            _pbSuRam.Value = Math.Max(0, Math.Min(100, mem.LoadPct));

            _cachedStartup = _speedUp.ListStartupItems();
            _lvStartup.BeginUpdate();
            _lvStartup.Items.Clear();
            foreach (StartupItemInfo s in _cachedStartup)
            {
                ListViewItem li = new ListViewItem(s.Name);
                li.SubItems.Add(s.Command);
                li.SubItems.Add(s.Hive);
                li.SubItems.Add(s.Impact);
                li.SubItems.Add(s.Enabled ? "Enabled" : "Disabled");
                li.Tag = s;
                _lvStartup.Items.Add(li);
            }
            _lvStartup.EndUpdate();

            _cachedDeep = _speedUp.ListDeepOptimizations();
            _lvDeepOpt.BeginUpdate();
            _lvDeepOpt.Items.Clear();
            foreach (DeepTweakInfo d in _cachedDeep)
            {
                ListViewItem li = new ListViewItem(d.Group);
                li.SubItems.Add(d.Name + (d.RequiresAdmin ? " [Admin]" : ""));
                li.SubItems.Add(d.Current);
                li.SubItems.Add(d.Recommended);
                li.SubItems.Add(d.IsOptimized ? "Optimized" : "Pending");
                li.Tag = d;
                _lvDeepOpt.Items.Add(li);
            }
            _lvDeepOpt.EndUpdate();
        }

        // =====================================================================
        // TAB 4: PROTECT
        // =====================================================================
        private void BuildProtectTab()
        {
            Panel p = new Panel { Dock = DockStyle.Fill, Visible = false };
            _tabPanels["protect"] = p;
            _contentHost.Controls.Add(p);

            Panel top = new Panel { Dock = DockStyle.Top, Height = 76, Padding = new Padding(10) };
            top.Tag = "card";
            _lblProtAv = new Label { Text = "Antivirus: Checking...", Font = new Font("Segoe UI", 10f, FontStyle.Bold), AutoSize = true, Location = new Point(12, 12) };
            _lblProtFw = new Label { Text = "Firewall: Checking...", Font = new Font("Segoe UI", 10f, FontStyle.Bold), AutoSize = true, Location = new Point(12, 40) };
            Button bReinAll = MakeButton("Reinforce All", true);
            bReinAll.Top = 20;
            bReinAll.Click += (s, e) =>
            {
                List<string> errs;
                int applied = _protect.ApplyReinforce(_cachedReinforce.Where(r => !r.Protected).ToList(), out errs);
                MessageBox.Show(string.Format("Hardened {0} policies.{1}", applied, errs.Count > 0 ? "\nAdmin required for: " + errs.Count : ""), "Security Reinforce");
                RefreshProtect();
            };
            top.Controls.AddRange(new Control[] { _lblProtAv, _lblProtFw, bReinAll });
            top.Resize += (s, e) =>
            {
                bReinAll.Left = Math.Max(360, top.ClientSize.Width - bReinAll.Width - 14);
            };

            _lvReinforce = MakeListView(Tuple.Create("Security Policy", 300), Tuple.Create("Description", 280), Tuple.Create("Current -> Rec", 120), Tuple.Create("Status", 95));
            _lvReinforce.Dock = DockStyle.Top;
            _lvReinforce.Height = 195;

            Panel bottom = new Panel { Dock = DockStyle.Fill, Padding = new Padding(0, 10, 0, 0) };
            Panel brHead = new Panel { Dock = DockStyle.Top, Height = 34 };
            Label brLbl = new Label { Text = "Browser Privacy & Cache Sweeper", Font = new Font("Segoe UI", 10f, FontStyle.Bold), AutoSize = true, Location = new Point(0, 7) };
            Button bSweep = MakeButton("Sweep Selected Browser", false);
            bSweep.Width = 175; bSweep.Height = 28; bSweep.Location = new Point(260, 2);
            bSweep.Click += (s, e) =>
            {
                if (_lvBrowsers.SelectedItems.Count == 0) return;
                BrowserPrivacyInfo b = _lvBrowsers.SelectedItems[0].Tag as BrowserPrivacyInfo;
                int del; long freed; string err;
                if (!_protect.SweepBrowser(b, out del, out freed, out err)) MessageBox.Show(err, "Browser Privacy", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                else { MessageBox.Show(string.Format("Swept {0} files ({1}) from {2}.", del, NativeWin32.FormatBytes(freed), b.Name), "Browser Privacy"); RefreshProtect(); }
            };
            brHead.Controls.AddRange(new Control[] { brLbl, bSweep });

            _lvBrowsers = MakeListView(Tuple.Create("Browser", 180), Tuple.Create("Status", 110), Tuple.Create("Cached Files", 120), Tuple.Create("Cache Size", 120));
            _lvBrowsers.Dock = DockStyle.Fill;

            Panel shredCard = new Panel { Dock = DockStyle.Bottom, Height = 74, Padding = new Padding(10) };
            shredCard.Tag = "card";
            Label shLbl = new Label { Text = "File Shredder (DoD 5220.22-M 3-Pass Overwrite)", Font = new Font("Segoe UI", 9.5f, FontStyle.Bold), AutoSize = true, Location = new Point(10, 8) };
            _txtShredPath = new TextBox { Location = new Point(10, 34), Width = 470 };
            Button bShBrowse = MakeButton("Browse...", false);
            bShBrowse.Width = 84; bShBrowse.Height = 26; bShBrowse.Location = new Point(486, 32);
            bShBrowse.Click += (s, e) => { using (OpenFileDialog ofd = new OpenFileDialog()) { if (ofd.ShowDialog(this) == DialogResult.OK) _txtShredPath.Text = ofd.FileName; } };
            Button bShGo = MakeButton("Shred File", false);
            bShGo.Width = 104; bShGo.Height = 26; bShGo.Location = new Point(576, 32);
            bShGo.Click += (s, e) =>
            {
                string fp = _txtShredPath.Text.Trim();
                if (string.IsNullOrEmpty(fp)) return;
                if (MessageBox.Show("PERMANENTLY shred \"" + fp + "\" with 3-pass DoD 5220.22-M overwrite?\nThis cannot be undone!", "Confirm File Shred", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
                long shBytes; string err;
                if (!NativeWin32.SecureShredDoD(fp, false, out shBytes, out err)) MessageBox.Show(err, "File Shredder", MessageBoxButtons.OK, MessageBoxIcon.Error);
                else { MessageBox.Show("File permanently shredded (3 passes, " + NativeWin32.FormatBytes(shBytes) + ").", "File Shredder"); _txtShredPath.Text = ""; }
            };
            shredCard.Controls.AddRange(new Control[] { shLbl, _txtShredPath, bShBrowse, bShGo });

            bottom.Controls.Add(_lvBrowsers);
            bottom.Controls.Add(brHead);
            bottom.Controls.Add(shredCard);

            p.Controls.Add(bottom);
            p.Controls.Add(_lvReinforce);
            p.Controls.Add(top);
        }

        private void RefreshProtect()
        {
            ProtectStatus st = _protect.GetStatus();
            _lblProtAv.Text = "Antivirus: " + (st.AntivirusProducts.Count > 0
                ? string.Join(", ", st.AntivirusProducts.Select(a => a.Name + (a.Enabled ? " [ACTIVE]" : " [OFF]")))
                : "Not reported by SecurityCenter2");
            _lblProtFw.Text = "Windows Firewall: " + string.Join("  |  ", st.FirewallProfiles.Select(f => f.Profile + ": " + (f.Enabled ? "ON" : "OFF")));

            _cachedReinforce = st.ReinforceRules;
            _lvReinforce.BeginUpdate();
            _lvReinforce.Items.Clear();
            foreach (ReinforceRuleState r in _cachedReinforce)
            {
                ListViewItem li = new ListViewItem(r.Name);
                li.SubItems.Add(r.Desc);
                li.SubItems.Add(r.Current + " -> " + r.Recommended);
                li.SubItems.Add(r.Protected ? "Hardened" : "Weakness");
                li.Tag = r;
                _lvReinforce.Items.Add(li);
            }
            _lvReinforce.EndUpdate();

            _cachedBrowsers = st.Browsers;
            _lvBrowsers.BeginUpdate();
            _lvBrowsers.Items.Clear();
            foreach (BrowserPrivacyInfo b in _cachedBrowsers)
            {
                ListViewItem li = new ListViewItem(b.Name);
                li.SubItems.Add(b.Running ? "Running" : "Closed");
                li.SubItems.Add(b.TraceCount.ToString());
                li.SubItems.Add(b.CacheFmt);
                li.Tag = b;
                _lvBrowsers.Items.Add(li);
            }
            _lvBrowsers.EndUpdate();
        }

        // =====================================================================
        // TAB 5: SOFTWARE UPDATER
        // =====================================================================
        private void BuildUpdaterTab()
        {
            Panel p = new Panel { Dock = DockStyle.Fill, Visible = false };
            _tabPanels["updater"] = p;
            _contentHost.Controls.Add(p);

            Panel bar = new Panel { Dock = DockStyle.Top, Height = 42 };
            _btnCheckUpd = MakeButton("Check Updates (winget)", true);
            _btnCheckUpd.Width = 175; _btnCheckUpd.Location = new Point(0, 4);
            _btnCheckUpd.Click += (s, e) => CheckOutdatedAsync();

            Button bUpgSel = MakeButton("Update Selected", false);
            bUpgSel.Width = 132; bUpgSel.Location = new Point(182, 4);
            bUpgSel.Click += (s, e) => UpgradeSelectedPackageAsync();

            _lblUpdNote = new Label { Text = "Click Check Updates to scan outdated software via winget.", AutoSize = true, Location = new Point(326, 12) };
            _lblUpdNote.Tag = "muted";
            bar.Controls.AddRange(new Control[] { _btnCheckUpd, bUpgSel, _lblUpdNote });

            _lvOutdated = MakeListView(Tuple.Create("Application", 230), Tuple.Create("Package ID", 220), Tuple.Create("Current", 110), Tuple.Create("Available", 110));
            _lvOutdated.Dock = DockStyle.Top;
            _lvOutdated.Height = 200;

            Panel instBar = new Panel { Dock = DockStyle.Top, Height = 38 };
            Label iLbl = new Label { Text = "Installed Applications:", Font = new Font("Segoe UI", 9.5f, FontStyle.Bold), AutoSize = true, Location = new Point(0, 10) };
            _txtInstFilter = new TextBox { Location = new Point(165, 7), Width = 260 };
            _txtInstFilter.TextChanged += (s, e) => PopulateInstalledApps();
            instBar.Controls.AddRange(new Control[] { iLbl, _txtInstFilter });

            _lvInstalled = MakeListView(Tuple.Create("Application Name", 340), Tuple.Create("Version", 130), Tuple.Create("Publisher", 260));
            _lvInstalled.Dock = DockStyle.Fill;

            p.Controls.Add(_lvInstalled);
            p.Controls.Add(instBar);
            p.Controls.Add(_lvOutdated);
            p.Controls.Add(bar);
        }

        private void RefreshInstalledApps()
        {
            if (_cachedInstalled.Count == 0) _cachedInstalled = _updater.ListInstalledApps();
            PopulateInstalledApps();
        }

        private void PopulateInstalledApps()
        {
            string q = (_txtInstFilter.Text ?? "").Trim().ToLowerInvariant();
            _lvInstalled.BeginUpdate();
            _lvInstalled.Items.Clear();
            foreach (InstalledAppInfo a in _cachedInstalled)
            {
                if (!string.IsNullOrEmpty(q) && !a.Name.ToLowerInvariant().Contains(q) && !a.Publisher.ToLowerInvariant().Contains(q)) continue;
                ListViewItem li = new ListViewItem(a.Name);
                li.SubItems.Add(a.Version);
                li.SubItems.Add(a.Publisher);
                _lvInstalled.Items.Add(li);
                if (_lvInstalled.Items.Count >= 250) break;
            }
            _lvInstalled.EndUpdate();
        }

        private void CheckOutdatedAsync()
        {
            _btnCheckUpd.Enabled = false;
            _lblUpdNote.Text = "Running winget upgrade check...";
            Thread t = new Thread(() =>
            {
                string note;
                List<OutdatedPkgInfo> list = _updater.CheckOutdated(out note);
                BeginInvoke(new Action(() =>
                {
                    _btnCheckUpd.Enabled = true;
                    _cachedOutdated = list;
                    _lblUpdNote.Text = string.IsNullOrEmpty(note) ? ("Found " + list.Count + " outdated package(s).") : note;
                    _lvOutdated.BeginUpdate();
                    _lvOutdated.Items.Clear();
                    foreach (OutdatedPkgInfo u in list)
                    {
                        ListViewItem li = new ListViewItem(u.Name);
                        li.SubItems.Add(u.Id);
                        li.SubItems.Add(u.CurrentVersion);
                        li.SubItems.Add(u.AvailableVersion);
                        li.Tag = u;
                        _lvOutdated.Items.Add(li);
                    }
                    _lvOutdated.EndUpdate();
                }));
            });
            t.IsBackground = true;
            t.Start();
        }

        private void UpgradeSelectedPackageAsync()
        {
            if (_lvOutdated.SelectedItems.Count == 0) return;
            OutdatedPkgInfo u = _lvOutdated.SelectedItems[0].Tag as OutdatedPkgInfo;
            if (u == null) return;
            _lblUpdNote.Text = "Updating " + u.Id + "...";
            Thread t = new Thread(() =>
            {
                string outTxt;
                bool ok = _updater.UpgradePackage(u.Id, out outTxt);
                BeginInvoke(new Action(() =>
                {
                    _lblUpdNote.Text = ok ? ("Updated " + u.Id + " successfully.") : ("Update failed for " + u.Id);
                    MessageBox.Show(ok ? "Updated " + u.Name : ("Update failed:\n" + outTxt), "Software Updater");
                }));
            });
            t.IsBackground = true;
            t.Start();
        }

        // =====================================================================
        // TAB 6: MONITOR & RESCUE CENTER
        // =====================================================================
        private void BuildMonitorTab()
        {
            Panel p = new Panel { Dock = DockStyle.Fill, Visible = false };
            _tabPanels["monitor"] = p;
            _contentHost.Controls.Add(p);

            TabControl tc = new TabControl { Dock = DockStyle.Fill };

            // Live Monitor
            TabPage tpLive = new TabPage("Live Performance Monitor");
            Panel cards = new Panel { Dock = DockStyle.Top, Height = 104 };
            _lblMonCpu = new Label { Text = "CPU: --%", Font = new Font("Segoe UI", 12f, FontStyle.Bold), AutoSize = true, Location = new Point(8, 8) };
            _cpuSpark = new SparklineControl { Location = new Point(8, 38), Size = new Size(210, 52) };
            _lblMonRam = new Label { Text = "RAM: --%", Font = new Font("Segoe UI", 11f, FontStyle.Bold), AutoSize = true, Location = new Point(236, 10) };
            _pbMonRam = new ProgressBar { Location = new Point(236, 40), Size = new Size(210, 18) };
            _lblMonNet = new Label { Text = "Net: 0 B/s ↓  0 B/s ↑", Font = new Font("Segoe UI", 10f, FontStyle.Bold), AutoSize = true, Location = new Point(468, 12) };
            _lblMonTherm = new Label { Text = "Thermals: Checking...", AutoSize = true, Location = new Point(468, 42) };
            _lblMonTherm.Tag = "muted";

            Button bEnd = MakeButton("End Selected Task", false);
            bEnd.Width = 140; bEnd.Location = new Point(468, 66);
            bEnd.Click += (s, e) =>
            {
                if (_lvMonProcs.SelectedItems.Count == 0) return;
                ProcEntry pr = _lvMonProcs.SelectedItems[0].Tag as ProcEntry;
                if (pr == null) return;
                if (MessageBox.Show(string.Format("End process {0} (PID {1})?", pr.Name, pr.Pid), "Confirm End Task", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
                string err;
                if (!NativeWin32.TerminateProcessSafe(pr.Pid, out err)) MessageBox.Show(err, "Performance Monitor", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                else RefreshMonitorAsync(false);
            };
            cards.Controls.AddRange(new Control[] { _lblMonCpu, _cpuSpark, _lblMonRam, _pbMonRam, _lblMonNet, _lblMonTherm, bEnd });

            _lvMonDrives = MakeListView(Tuple.Create("Drive", 90), Tuple.Create("Type", 100), Tuple.Create("Used %", 90), Tuple.Create("Free Space", 120), Tuple.Create("Total", 120));
            _lvMonDrives.Dock = DockStyle.Top;
            _lvMonDrives.Height = 110;

            _lvMonProcs = MakeListView(Tuple.Create("Process", 250), Tuple.Create("PID", 90), Tuple.Create("Threads", 90), Tuple.Create("Working Set RAM", 130));
            _lvMonProcs.Dock = DockStyle.Fill;

            tpLive.Controls.Add(_lvMonProcs);
            tpLive.Controls.Add(_lvMonDrives);
            tpLive.Controls.Add(cards);

            // Rescue Center
            TabPage tpRescue = new TabPage("Rescue Center (Backups & Restore)");
            Panel rcBar = new Panel { Dock = DockStyle.Top, Height = 40 };
            Button bRestore = MakeButton("Restore Selected Snapshot", true);
            bRestore.Width = 195; bRestore.Location = new Point(4, 4);
            bRestore.Click += (s, e) =>
            {
                if (_lvRescue.SelectedItems.Count == 0) return;
                string id = _lvRescue.SelectedItems[0].Tag as string;
                int cnt; List<string> errs;
                bool ok = _store.RestoreRescueSnapshot(id, out cnt, out errs);
                MessageBox.Show(ok ? ("Restored " + cnt + " item(s) cleanly.") : ("Restored " + cnt + ", failed: " + string.Join("\n", errs)), "Rescue Center");
                RefreshRescueList();
            };
            Button bDelSnap = MakeButton("Delete Snapshot", false);
            bDelSnap.Width = 132; bDelSnap.Location = new Point(206, 4);
            bDelSnap.Click += (s, e) =>
            {
                if (_lvRescue.SelectedItems.Count == 0) return;
                _store.DeleteRescueSnapshot(_lvRescue.SelectedItems[0].Tag as string);
                RefreshRescueList();
            };
            rcBar.Controls.AddRange(new Control[] { bRestore, bDelSnap });

            _lvRescue = MakeListView(Tuple.Create("Snapshot", 270), Tuple.Create("Category", 140), Tuple.Create("Created", 150), Tuple.Create("Items", 70), Tuple.Create("Status", 100));
            _lvRescue.Dock = DockStyle.Fill;

            tpRescue.Controls.Add(_lvRescue);
            tpRescue.Controls.Add(rcBar);

            tc.TabPages.Add(tpLive);
            tc.TabPages.Add(tpRescue);
            p.Controls.Add(tc);
        }

        private void RefreshMonitorAsync(bool includeThermals)
        {
            if (_monFetching) return;
            _monFetching = true;
            Thread t = new Thread(() =>
            {
                try
                {
                    MonitorSnapshot snap = _monitor.GetSnapshot(includeThermals);
                    if (IsHandleCreated && !_reallyExiting)
                    {
                        BeginInvoke(new Action(() =>
                        {
                            _lblMonCpu.Text = "CPU: " + snap.CpuPct + "%";
                            _cpuSpark.PushValue(snap.CpuPct);
                            _lblMonRam.Text = string.Format("RAM: {0}% ({1} / {2})", snap.Memory.LoadPct, snap.Memory.UsedFmt, snap.Memory.TotalFmt);
                            _pbMonRam.Value = Math.Max(0, Math.Min(100, snap.Memory.LoadPct));
                            _lblMonNet.Text = string.Format("Net: {0} ↓   {1} ↑", snap.NetDownFmt, snap.NetUpFmt);
                            _lblMonTherm.Text = "Thermals: " + snap.ThermalSummary + "  •  " + snap.ProcessCount + " procs";

                            _lvMonDrives.BeginUpdate();
                            _lvMonDrives.Items.Clear();
                            foreach (DriveEntry d in snap.Drives)
                            {
                                ListViewItem li = new ListViewItem(d.Drive);
                                li.SubItems.Add(d.DriveType);
                                li.SubItems.Add(d.UsedPct + "%");
                                li.SubItems.Add(d.FreeFmt);
                                li.SubItems.Add(d.TotalFmt);
                                _lvMonDrives.Items.Add(li);
                            }
                            _lvMonDrives.EndUpdate();

                            _lvMonProcs.BeginUpdate();
                            _lvMonProcs.Items.Clear();
                            foreach (ProcEntry pr in snap.TopProcesses)
                            {
                                ListViewItem li = new ListViewItem(pr.Name);
                                li.SubItems.Add(pr.Pid.ToString());
                                li.SubItems.Add(pr.Threads.ToString());
                                li.SubItems.Add(pr.RamFmt);
                                li.Tag = pr;
                                _lvMonProcs.Items.Add(li);
                            }
                            _lvMonProcs.EndUpdate();
                        }));
                    }
                }
                catch { }
                finally { _monFetching = false; }
            });
            t.IsBackground = true;
            t.Start();
        }

        private void RefreshRescueList()
        {
            List<RescueSnapshot> snaps = _store.ListRescueSnapshots();
            _btnQuickRescue.Text = "Rescue (" + snaps.Count + ")";
            _lvRescue.BeginUpdate();
            _lvRescue.Items.Clear();
            foreach (RescueSnapshot s in snaps)
            {
                ListViewItem li = new ListViewItem(s.Title);
                li.SubItems.Add(s.Category);
                li.SubItems.Add(s.CreatedAt);
                li.SubItems.Add(s.ActionCount.ToString());
                li.SubItems.Add(string.IsNullOrEmpty(s.RestoredAt) ? "Ready" : "Restored");
                li.Tag = s.Id;
                _lvRescue.Items.Add(li);
            }
            _lvRescue.EndUpdate();
        }

        // =====================================================================
        // TAB 7: SETTINGS, RUN ON STARTUP, MINIMIZED & LOGS
        // =====================================================================
        private void BuildSettingsTab()
        {
            Panel p = new Panel { Dock = DockStyle.Fill, Visible = false };
            _tabPanels["settings"] = p;
            _contentHost.Controls.Add(p);

            Panel card = new Panel { Dock = DockStyle.Top, Height = 232, Padding = new Padding(14) };
            card.Tag = "card";

            Label hdr = new Label { Text = "Startup, System Tray & Preferences", Font = new Font("Segoe UI", 11.5f, FontStyle.Bold), AutoSize = true, Location = new Point(14, 10) };

            _chkRunStartup = new CheckBox { Text = "Run automatically at Windows startup (HKCU\\...\\Run)", AutoSize = true, Location = new Point(14, 42) };
            _chkStartMinimized = new CheckBox { Text = "Start minimized to system tray on Windows startup (--minimized)", AutoSize = true, Location = new Point(34, 68) };
            _chkRunStartup.CheckedChanged += (s, e) => { _chkStartMinimized.Enabled = _chkRunStartup.Checked; };
            _chkMinimizeToTray = new CheckBox { Text = "Minimize to system tray when window is closed", AutoSize = true, Location = new Point(14, 96) };

            Label lTheme = new Label { Text = "Theme:", AutoSize = true, Location = new Point(14, 130) };
            _cmbTheme = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Location = new Point(80, 126), Width = 120 };
            _cmbTheme.Items.AddRange(new object[] { "dark", "light" });

            Label lDays = new Label { Text = "Keep Temp Files (days):", AutoSize = true, Location = new Point(225, 130) };
            _numTempDays = new NumericUpDown { Minimum = 0, Maximum = 365, Value = 1, Width = 64, Location = new Point(378, 127) };

            _chkDoD = new CheckBox { Text = "Use DoD 5220.22-M 3-pass secure deletion when cleaning", AutoSize = true, Location = new Point(14, 160) };

            Button bSave = MakeButton("Save & Apply Settings", true);
            bSave.Width = 172; bSave.Location = new Point(14, 190);
            bSave.Click += (s, e) => SaveSettingsFromUI();

            Button bReset = MakeButton("Recommended Defaults", false);
            bReset.Width = 165; bReset.Location = new Point(196, 190);
            bReset.Click += (s, e) =>
            {
                AppConfig def = _store.ResetConfig();
                NativeWin32.SetRunAtStartup(def.RunAtStartup, def.StartMinimized);
                _theme = def.Theme == "light" ? ThemePalette.Light() : ThemePalette.Dark();
                RefreshSettingsView();
                ApplyTheme();
            };

            card.Controls.AddRange(new Control[] { hdr, _chkRunStartup, _chkStartMinimized, _chkMinimizeToTray, lTheme, _cmbTheme, lDays, _numTempDays, _chkDoD, bSave, bReset });

            TabControl tc = new TabControl { Dock = DockStyle.Fill };
            TabPage tpIgn = new TabPage("Ignore List");
            Panel iBar = new Panel { Dock = DockStyle.Top, Height = 36 };
            Button bRmIgn = MakeButton("Remove Selected", false);
            bRmIgn.Width = 135; bRmIgn.Location = new Point(4, 2);
            bRmIgn.Click += (s, e) =>
            {
                if (_lvIgnores.SelectedItems.Count == 0) return;
                _store.RemoveIgnore(_lvIgnores.SelectedItems[0].Tag as string);
                RefreshSettingsView();
            };
            iBar.Controls.Add(bRmIgn);
            _lvIgnores = MakeListView(Tuple.Create("Module", 120), Tuple.Create("Target", 420), Tuple.Create("Added", 150));
            _lvIgnores.Dock = DockStyle.Fill;
            tpIgn.Controls.Add(_lvIgnores);
            tpIgn.Controls.Add(iBar);

            TabPage tpLogs = new TabPage("Activity Logs");
            Panel lBar = new Panel { Dock = DockStyle.Top, Height = 36 };
            Button bClrLog = MakeButton("Clear Logs", false);
            bClrLog.Width = 100; bClrLog.Location = new Point(4, 2);
            bClrLog.Click += (s, e) => { _store.ClearLogs(); _txtLogs.Text = "(No activity logged yet)"; };
            lBar.Controls.Add(bClrLog);
            _txtLogs = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, Dock = DockStyle.Fill, Font = new Font("Consolas", 9f) };
            tpLogs.Controls.Add(_txtLogs);
            tpLogs.Controls.Add(lBar);

            tc.TabPages.Add(tpIgn);
            tc.TabPages.Add(tpLogs);

            p.Controls.Add(tc);
            p.Controls.Add(card);
        }

        private void RefreshSettingsView()
        {
            AppConfig cfg = _store.GetConfig();
            _chkRunStartup.Checked = NativeWin32.IsRunAtStartupEnabled();
            _chkStartMinimized.Checked = cfg.StartMinimized;
            _chkStartMinimized.Enabled = _chkRunStartup.Checked;
            _chkMinimizeToTray.Checked = cfg.MinimizeToTray;
            _cmbTheme.SelectedItem = cfg.Theme;
            _numTempDays.Value = Math.Max(0, Math.Min(365, cfg.TempKeepDays));
            _chkDoD.Checked = cfg.SecureDeleteDoD;
            if (_trayStartupItem != null) _trayStartupItem.Checked = _chkRunStartup.Checked;

            _lvIgnores.BeginUpdate();
            _lvIgnores.Items.Clear();
            foreach (IgnoreEntry ig in _store.GetIgnores())
            {
                ListViewItem li = new ListViewItem(ig.Module);
                li.SubItems.Add(ig.Target);
                li.SubItems.Add(ig.AddedAt);
                li.Tag = ig.Id;
                _lvIgnores.Items.Add(li);
            }
            _lvIgnores.EndUpdate();

            _txtLogs.Text = _store.GetLogsText(250);
        }

        private void SaveSettingsFromUI()
        {
            AppConfig cfg = _store.GetConfig();
            cfg.RunAtStartup = _chkRunStartup.Checked;
            cfg.StartMinimized = _chkStartMinimized.Checked;
            cfg.MinimizeToTray = _chkMinimizeToTray.Checked;
            cfg.Theme = (_cmbTheme.SelectedItem ?? "dark").ToString();
            cfg.TempKeepDays = (int)_numTempDays.Value;
            cfg.SecureDeleteDoD = _chkDoD.Checked;

            bool regOk = NativeWin32.SetRunAtStartup(cfg.RunAtStartup, cfg.StartMinimized);
            _store.SaveConfig(cfg);
            if (_trayStartupItem != null) _trayStartupItem.Checked = cfg.RunAtStartup;

            _theme = cfg.Theme == "light" ? ThemePalette.Light() : ThemePalette.Dark();
            ApplyTheme();

            string msg = regOk
                ? "Settings saved." + (cfg.RunAtStartup ? (cfg.StartMinimized ? "\nEnabled Run at Windows Startup (Minimized to Tray)." : "\nEnabled Run at Windows Startup.") : "")
                : "Settings saved, but could not update Windows Startup registry key.";
            MessageBox.Show(msg, "Settings", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private void QuickCleanRam(bool fromTray)
        {
            RamCleanResult res = NativeWin32.CleanRamWorkingSets();
            _store.Log(string.Format("RAM Clean: trimmed {0} processes, released {1}", res.ProcessesTrimmed, res.ReleasedFmt));
            string text = string.Format("Released {0} RAM ({1} processes trimmed, {2}% -> {3}%).",
                res.ReleasedFmt, res.ProcessesTrimmed, res.BeforePct, res.AfterPct);
            if (fromTray) _trayIcon.ShowBalloonTip(2500, "RAM Cleaned", text, ToolTipIcon.Info);
            else MessageBox.Show(text, "Smart RAM Clean", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        // =====================================================================
        // THEME APPLICATION
        // =====================================================================
        private void UpdateNavStyles()
        {
            foreach (KeyValuePair<string, Button> kv in _navBtns)
            {
                bool act = kv.Key == _activeTab;
                kv.Value.Font = new Font("Segoe UI", 10f, act ? FontStyle.Bold : FontStyle.Regular);
                kv.Value.ForeColor = act ? _theme.Accent : _theme.Muted;
                kv.Value.BackColor = act ? _theme.BgCard : _theme.BgElev;
            }
        }

        private void ApplyTheme()
        {
            BackColor = _theme.Bg;
            ForeColor = _theme.Text;
            _sidebar.BackColor = _theme.BgElev;
            _topbar.BackColor = _theme.BgElev;
            _contentHost.BackColor = _theme.Bg;
            bool isDark = _theme.Bg.R < 100;
            _lblAdminBadge.BackColor = NativeWin32.IsAdmin()
                ? (isDark ? Color.FromArgb(24, 62, 52) : Color.FromArgb(220, 245, 236))
                : (isDark ? Color.FromArgb(22, 42, 68) : Color.FromArgb(222, 236, 250));
            _lblAdminBadge.ForeColor = NativeWin32.IsAdmin() ? _theme.Good : _theme.Accent2;
            _scanOrb.SetTheme(_theme);
            _cpuSpark.SetTheme(_theme);

            ApplyThemeToContainer(this);
            UpdateNavStyles();
        }

        private void ApplyThemeToContainer(Control root)
        {
            foreach (Control c in root.Controls)
            {
                string tag = c.Tag as string;
                if (c is Panel && c != _sidebar && c != _topbar)
                {
                    c.BackColor = tag == "card" ? _theme.BgCard : _theme.Bg;
                    c.ForeColor = _theme.Text;
                }
                else if (c is TabPage)
                {
                    c.BackColor = _theme.Bg;
                    c.ForeColor = _theme.Text;
                }
                else if (c is Label)
                {
                    if (tag == "accent") c.ForeColor = _theme.Accent;
                    else if (tag == "muted") c.ForeColor = _theme.Muted;
                    else if (c != _lblAdminBadge && c != _lblResBrowserWarn) c.ForeColor = _theme.Text;
                }
                else if (c is Button && !_navBtns.Values.Contains((Button)c))
                {
                    Button b = (Button)c;
                    if (tag == "btn-primary")
                    {
                        b.BackColor = _theme.Accent;
                        b.ForeColor = Color.FromArgb(6, 18, 28);
                    }
                    else
                    {
                        b.BackColor = _theme.BgCard;
                        b.ForeColor = _theme.Text;
                        b.FlatAppearance.BorderColor = _theme.Border;
                    }
                }
                else if (c is TextBox || c is NumericUpDown || c is ComboBox || c is ListBox)
                {
                    c.BackColor = _theme.BgCard;
                    c.ForeColor = _theme.Text;
                }
                else if (c is ListView)
                {
                    c.BackColor = _theme.BgCard;
                    c.ForeColor = _theme.Text;
                }
                else if (c is CheckBox || c is RadioButton)
                {
                    c.ForeColor = _theme.Text;
                }

                if (c.HasChildren) ApplyThemeToContainer(c);
            }
        }
    }
}
