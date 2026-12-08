/* Advanced SystemCare Studio — Frontend Controller */

const urlParams = new URLSearchParams(window.location.search);
const AUTH_TOKEN = urlParams.get("token") || "";
// Immediately scrub session token from browser address bar & history
if (urlParams.has("token") && window.history && window.history.replaceState) {
  window.history.replaceState(null, "", window.location.pathname || "/");
}

const state = {
  tab: "care",
  monSubTab: "live",
  config: {},
  careModules: [],
  careState: null,
  selectedCategory: "all",
  selectedFixIds: new Set(),
  fixSelectionInitialized: false,
  carePollTimer: null,
  carePollInFlight: false,
  ccMode: "large",
  ccSelectedPaths: new Set(),
  turboMode: "work",
  installedApps: [],
  monPollTimer: null,
  monPollInFlight: false,
  cpuHistory: [],
};

// --- API Helper ---
async function api(path, method = "GET", body = null) {
  const opts = {
    method,
    headers: { "X-ASC-Token": AUTH_TOKEN },
  };
  if (body !== null) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const resp = await fetch(path, opts);
  const text = await resp.text();
  let data = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch (_) {
      data = { error: text.slice(0, 200) };
    }
  }
  if (!resp.ok) {
    throw new Error(data.error || `HTTP ${resp.status}`);
  }
  return data;
}

function toast(msg, isError = false) {
  const c = document.getElementById("toastContainer");
  const el = document.createElement("div");
  el.className = "toast" + (isError ? " error" : "");
  el.textContent = msg;
  c.appendChild(el);
  setTimeout(() => el.remove(), 3800);
}

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

async function runWithButton(btn, busyText, fn) {
  if (!btn) return fn();
  const prevText = btn.textContent;
  btn.disabled = true;
  if (busyText) btn.textContent = busyText;
  try {
    return await fn();
  } catch (err) {
    toast(err.message || "Operation failed", true);
  } finally {
    btn.disabled = false;
    btn.textContent = prevText;
  }
}

// --- Bootstrap ---
async function init() {
  try {
    const boot = await api("/api/bootstrap");
    state.config = boot.config;
    state.careModules = boot.care_modules;
    state.careState = boot.care_state;
    state.turboMode = boot.config.turbo_mode || "work";

    applyThemeAndFont();

    const adminBadge = document.getElementById("adminBadge");
    if (boot.is_admin) {
      adminBadge.textContent = "Administrator";
      adminBadge.classList.add("admin");
    } else {
      adminBadge.textContent = "Standard User";
    }
    document.getElementById("rescueCountBadge").textContent = String(boot.rescue_count || 0);
    if (boot.config.last_scan_at) {
      document.getElementById("lastScanMeta").textContent = `Last scan: ${boot.config.last_scan_at}`;
    }

    renderCareModulesChecklist();
    setCareMode(boot.config.care_mode || "ai");
    renderCareState(boot.care_state);
    bindEvents();

    // Resume polling if page was reloaded mid-scan or mid-fix
    if (boot.care_state && (boot.care_state.status === "wsScanning" || boot.care_state.status === "wsFixing")) {
      startCarePolling();
    }
  } catch (err) {
    toast("Failed to connect to local ASC backend: " + err.message, true);
  }
}

function applyThemeAndFont() {
  document.documentElement.setAttribute("data-theme", state.config.theme || "dark");
  document.documentElement.setAttribute("data-font", state.config.font_size || "normal");
}

// --- Navigation ---
const TAB_TITLES = {
  care: "Care",
  "custom-clean": "Custom Clean",
  speedup: "Speed Up",
  protect: "Protect",
  updater: "Software Updater",
  monitor: "Performance Monitor & Rescue Center",
};

function switchTab(tabId, monSubTabOverride = null) {
  state.tab = tabId;
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabId));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tabId}`));
  document.getElementById("pageTitle").textContent = TAB_TITLES[tabId] || tabId;

  if (tabId === "custom-clean") loadCustomCleanDrives();
  if (tabId === "speedup") loadSpeedUp();
  if (tabId === "protect") loadProtect();
  if (tabId === "updater") loadInstalledApps();
  if (tabId === "monitor") {
    setMonitorSubTab(monSubTabOverride || state.monSubTab || "live");
  } else {
    stopMonitorPolling();
  }
}

function setMonitorSubTab(subTab) {
  state.monSubTab = subTab;
  document.querySelectorAll("[data-mon-tab]").forEach((x) => x.classList.toggle("active", x.dataset.monTab === subTab));
  document.getElementById("mon-live-panel").classList.toggle("hidden", subTab !== "live");
  document.getElementById("mon-rescue-panel").classList.toggle("hidden", subTab !== "rescue");
  if (subTab === "live") {
    startMonitorPolling();
  } else {
    stopMonitorPolling();
    loadRescueList();
  }
}

// --- TAB 1: CARE ---
function renderCareModulesChecklist() {
  const grid = document.getElementById("careModuleGrid");
  const sel = new Set(state.config.selected_modules || state.careModules.map((m) => m.id));
  grid.innerHTML = state.careModules
    .map(
      (m) => `
      <label class="mod-tile" title="${esc(m.hint)}">
        <input type="checkbox" class="care-mod-chk" value="${esc(m.id)}" ${sel.has(m.id) ? "checked" : ""}/>
        <span>${esc(m.name)}</span>
      </label>`
    )
    .join("");
  updateSelectedModuleCount();
}

function updateSelectedModuleCount() {
  const chks = [...document.querySelectorAll(".care-mod-chk")];
  const count = chks.filter((c) => c.checked).length;
  document.getElementById("selectedModuleCount").textContent = `${count} of ${chks.length} selected`;
  document.getElementById("chkSelectAllModules").checked = count === chks.length;
}

function setCareMode(mode) {
  state.config.care_mode = mode;
  document.getElementById("btnModeAI").classList.toggle("active", mode === "ai");
  document.getElementById("btnModeManual").classList.toggle("active", mode === "manual");
  document.getElementById("manualModulesBox").classList.toggle("hidden", mode !== "manual");
  document.getElementById("careModeDesc").textContent =
    mode === "ai"
      ? "AI Mode automatically scans privacy traces, junk files, broken shortcuts, registry, optimizations, and system security in one click."
      : "Manual Mode lets you choose exactly which scan modules to run across Clean, Optimize, and Security categories.";
}

async function startCareScan() {
  const mode = state.config.care_mode || "ai";
  const selected = [...document.querySelectorAll(".care-mod-chk:checked")].map((c) => c.value);
  try {
    state.selectedFixIds.clear();
    state.fixSelectionInitialized = false;
    state.selectedCategory = "all";
    const res = await api("/api/care/scan", "POST", { mode, selected_modules: selected });
    if (!res.ok) {
      toast(res.error || "Unable to start scan", true);
      return;
    }
    renderCareState(res.state);
    startCarePolling();
  } catch (err) {
    toast(err.message, true);
  }
}

function stopCarePolling() {
  if (state.carePollTimer) {
    clearTimeout(state.carePollTimer);
    state.carePollTimer = null;
  }
}

function startCarePolling() {
  stopCarePolling();
  const poll = async () => {
    if (state.carePollInFlight) return;
    state.carePollInFlight = true;
    try {
      const st = await api("/api/care/state");
      renderCareState(st);
      if (st.status === "wsScanning" || st.status === "wsFixing") {
        state.carePollTimer = setTimeout(poll, 450);
      } else {
        stopCarePolling();
        if (st.status === "wsFixed") refreshRescueBadge();
      }
    } catch (_) {
      state.carePollTimer = setTimeout(poll, 1000);
    } finally {
      state.carePollInFlight = false;
    }
  };
  state.carePollTimer = setTimeout(poll, 350);
}

function renderCareState(st) {
  if (!st) return;
  state.careState = st;
  const idleV = document.getElementById("care-idle-view");
  const progV = document.getElementById("care-progress-view");
  const resV = document.getElementById("care-results-view");
  const fixV = document.getElementById("care-fixed-view");

  idleV.classList.toggle("hidden", st.status !== "wsIdle");
  progV.classList.toggle("hidden", st.status !== "wsScanning" && st.status !== "wsFixing");
  resV.classList.toggle("hidden", st.status !== "wsScanFinished");
  fixV.classList.toggle("hidden", st.status !== "wsFixed");

  if (st.status === "wsScanning" || st.status === "wsFixing") {
    const pct = Math.max(0, Math.min(100, st.progress || 0));
    const circ = 427.26;
    document.getElementById("careGaugeArc").style.strokeDashoffset = String(circ - (circ * pct) / 100);
    document.getElementById("careProgressPct").textContent = `${pct}%`;
    document.getElementById("careProgressState").textContent = st.status === "wsFixing" ? "Fixing..." : "Scanning...";
    document.getElementById("careActiveModule").textContent =
      st.current_module_name || (st.status === "wsFixing" ? "Applying fixes..." : "Scanning...");
    document.getElementById("careActiveDetail").textContent = st.current_detail || "";
    document.getElementById("liveIssues").textContent = String(st.summary.total_issues);
    document.getElementById("liveBytes").textContent = st.summary.clean_bytes_fmt;

    const strip = document.getElementById("careModuleStrip");
    strip.innerHTML = Object.values(st.modules)
      .map(
        (m) => `
        <div class="mod-status-pill ${esc(m.status)}">
          <span>${esc(m.name)}</span>
          <strong>${m.status === "done" ? m.count : m.status === "scanning" ? "..." : "—"}</strong>
        </div>`
      )
      .join("");
  } else if (st.status === "wsScanFinished") {
    if (!state.fixSelectionInitialized) {
      state.selectedFixIds.clear();
      Object.values(st.modules).forEach((m) =>
        m.items.forEach((it) => {
          if (it.selected && it.fixable) state.selectedFixIds.add(it.id);
        })
      );
      state.fixSelectionInitialized = true;
    }

    const badge = document.getElementById("resHealthBadge");
    badge.textContent = `${st.summary.health_label} (${st.summary.health_score})`;
    badge.className = "health-pill " + (st.summary.health_score >= 80 ? "" : st.summary.health_score >= 55 ? "fair" : "risk");

    document.getElementById("resHeadline").textContent =
      st.summary.total_issues > 0
        ? `${st.summary.total_issues} items found across your PC`
        : "No problems found — your system is in great shape!";
    document.getElementById("resSubline").textContent =
      `Reclaimable space: ${st.summary.clean_bytes_fmt} • Optimization items: ${st.summary.optimize_issues} • Security notices: ${st.summary.security_issues} • Completed in ${st.duration_sec}s`;

    const brAlert = document.getElementById("browserRunningAlert");
    if (st.running_browsers && st.running_browsers.length > 0) {
      brAlert.classList.remove("hidden");
      brAlert.textContent = `Note: Running browsers detected (${st.running_browsers.join(", ")}). Close them for complete cache/privacy cleanup.`;
    } else {
      brAlert.classList.add("hidden");
    }

    renderResultsCategories(st);
    renderResultsTable(st);
  } else if (st.status === "wsFixed" && st.fix_result) {
    const f = st.fix_result;
    const titleEl = fixV.querySelector("h2");
    if (titleEl) {
      titleEl.textContent = f.stopped
        ? "Fix Stopped"
        : f.total_fixed === 0
        ? "No Changes Applied"
        : "Fix Completed!";
    }
    document.getElementById("fixedSummaryText").textContent =
      `Finished in ${f.duration_sec}s. Current PC health status: ${f.health_label} (${f.health_score}/100).`;
    document.getElementById("fixedMetricsGrid").innerHTML = `
      <div class="fixed-metric"><strong>${f.total_fixed}</strong><span class="muted small">Items Fixed</span></div>
      <div class="fixed-metric"><strong>${esc(f.bytes_freed_fmt)}</strong><span class="muted small">Disk Space Freed</span></div>
      <div class="fixed-metric"><strong>${esc(f.ram_freed_fmt)}</strong><span class="muted small">RAM Released</span></div>
    `;
    const sk = document.getElementById("fixedSkippedBox");
    if (f.skipped && f.skipped.length > 0) {
      sk.classList.remove("hidden");
      sk.textContent = `Skipped (${f.skipped.length}): ` + f.skipped.slice(0, 4).join(" | ");
    } else {
      sk.classList.add("hidden");
    }
    document.getElementById("btnFixedRescue").classList.toggle("hidden", !f.rescue_snapshot_id);
    document.getElementById("lastScanMeta").textContent = `Last fix: just now (Health: ${f.health_score})`;
  }
}

function renderResultsCategories(st) {
  const list = document.getElementById("resCategoryList");
  const allCount = st.summary.total_issues;
  let html = `<button class="cat-btn ${state.selectedCategory === "all" ? "active" : ""}" data-cat="all">
    <span>All Categories</span><span class="badge">${allCount}</span></button>`;
  Object.values(st.modules).forEach((m) => {
    html += `<button class="cat-btn ${state.selectedCategory === m.id ? "active" : ""}" data-cat="${esc(m.id)}">
      <span>${esc(m.name)}</span><span class="badge">${m.count}</span></button>`;
  });
  list.innerHTML = html;
  list.querySelectorAll(".cat-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.selectedCategory = btn.dataset.cat;
      renderResultsCategories(state.careState);
      renderResultsTable(state.careState);
    });
  });
}

function getVisibleCareItems(st) {
  const out = [];
  Object.values(st.modules).forEach((m) => {
    if (state.selectedCategory === "all" || state.selectedCategory === m.id) {
      m.items.forEach((it) => out.push(it));
    }
  });
  return out;
}

function renderResultsTable(st) {
  const items = getVisibleCareItems(st);
  const titleEl = document.getElementById("detailCatTitle");
  titleEl.textContent =
    state.selectedCategory === "all"
      ? `All Items (${items.length})`
      : `${st.modules[state.selectedCategory]?.name || state.selectedCategory} (${items.length})`;

  const tbody = document.getElementById("resItemsBody");
  if (items.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">No issues in this category.</td></tr>`;
    return;
  }

  tbody.innerHTML = items
    .map((it) => {
      const checked = state.selectedFixIds.has(it.id);
      const canOpen = it.target && it.target.includes(":\\") && !it.target.startsWith("HK");
      return `<tr>
        <td><input type="checkbox" class="item-fix-chk" data-id="${esc(it.id)}" ${checked ? "checked" : ""} ${it.fixable ? "" : "disabled"}/></td>
        <td><strong>${esc(it.name)}</strong><div class="muted small">${esc(it.target)}</div></td>
        <td>${esc(it.detail)}<div class="muted small">${esc(it.recommendation)}</div></td>
        <td>${esc(it.bytes_fmt || "—")}</td>
        <td>
          <button class="btn-ghost btn-xs btn-ignore-item" data-id="${esc(it.id)}" data-mod="${esc(it.module)}" data-target="${esc(it.target)}" data-name="${esc(it.name)}">Ignore</button>
          ${canOpen ? `<button class="btn-ghost btn-xs btn-open-loc" data-path="${esc(it.target)}">Open</button>` : ""}
        </td>
      </tr>`;
    })
    .join("");

  tbody.querySelectorAll(".item-fix-chk").forEach((chk) => {
    chk.addEventListener("change", () => {
      if (chk.checked) state.selectedFixIds.add(chk.dataset.id);
      else state.selectedFixIds.delete(chk.dataset.id);
    });
  });
  tbody.querySelectorAll(".btn-ignore-item").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await api("/api/ignore/add", "POST", {
          module: btn.dataset.mod,
          target: btn.dataset.target,
          label: btn.dataset.name,
        });
        state.selectedFixIds.delete(btn.dataset.id);
        // Fetch authoritative updated Care state from backend (with recomputed counts/summary)
        const updated = await api("/api/care/state");
        renderCareState(updated);
        toast(`Added to Ignore List: ${btn.dataset.name}`);
      } catch (err) {
        toast(err.message, true);
      }
    });
  });
  tbody.querySelectorAll(".btn-open-loc").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await api("/api/open-location", "POST", { path: btn.dataset.path });
      } catch (err) {
        toast(err.message, true);
      }
    });
  });
}

// --- TAB 2: CUSTOM CLEAN ---
async function loadCustomCleanDrives() {
  try {
    const data = await api("/api/custom-clean/drives");
    const pills = document.getElementById("ccQuickFolders");
    const all = [
      ...(data.quick_folders || []).map((f) => ({ label: f.name, path: f.path })),
      ...(data.drives || []).map((d) => ({ label: `${d.drive} (${d.free_fmt} free)`, path: d.root })),
    ];
    pills.innerHTML = all
      .map((x) => `<button class="chip-btn cc-quick-btn" data-path="${esc(x.path)}">${esc(x.label)}</button>`)
      .join("");
    const input = document.getElementById("ccRootPath");
    if (!input.value && all.length > 0) input.value = all[0].path;
    pills.querySelectorAll(".cc-quick-btn").forEach((b) => {
      b.addEventListener("click", () => {
        input.value = b.dataset.path;
      });
    });
  } catch (err) {
    toast(err.message, true);
  }
}

function resetCustomCleanResults() {
  state.ccSelectedPaths.clear();
  document.getElementById("btnDeleteSelectedCC").classList.add("hidden");
  document.getElementById("ccResultTitle").textContent = "Select a folder and click Scan Now";
  document.getElementById("ccResultSummary").textContent = "";
  document.getElementById("ccResultsContainer").innerHTML =
    `<div class="empty-state">Choose Downloads, Documents, Desktop, or any drive above and click Scan Now.</div>`;
}

async function runCustomCleanScan() {
  const root = document.getElementById("ccRootPath").value.trim();
  if (!root) {
    toast("Please choose a target folder or drive.", true);
    return;
  }
  const scanBtn = document.getElementById("btnRunCustomClean");
  const container = document.getElementById("ccResultsContainer");
  container.innerHTML = `<div class="empty-state">Scanning ${esc(root)}...</div>`;
  state.ccSelectedPaths.clear();
  document.getElementById("btnDeleteSelectedCC").classList.add("hidden");

  await runWithButton(scanBtn, "Scanning...", async () => {
    if (state.ccMode === "large") {
      const minMb = Number(document.getElementById("ccMinMb").value || 25);
      const res = await api("/api/custom-clean/large", "POST", { root, min_size_mb: minMb });
      if (!res.ok) throw new Error(res.error);
      document.getElementById("ccResultTitle").textContent = `Large Files (${res.count})`;
      document.getElementById("ccResultSummary").textContent =
        `Total: ${res.total_fmt} across ${res.scanned_files} files scanned${res.capped ? " (scan cap reached)" : ""}`;
      if (res.items.length === 0) {
        container.innerHTML = `<div class="empty-state">No files found >= ${minMb} MB in ${esc(root)}.</div>`;
        return;
      }
      container.innerHTML = `<table class="data-table">
        <thead><tr><th style="width:32px"></th><th>File</th><th>Path</th><th style="width:100px">Size</th><th style="width:80px">Open</th></tr></thead>
        <tbody>${res.items
          .map(
            (f) => `<tr>
            <td><input type="checkbox" class="cc-del-chk" data-path="${esc(f.path)}"/></td>
            <td><strong>${esc(f.name)}</strong></td>
            <td class="muted small">${esc(f.path)}</td>
            <td><strong>${esc(f.size_fmt)}</strong></td>
            <td><button class="btn-ghost btn-xs cc-open-btn" data-path="${esc(f.path)}">Open</button></td>
          </tr>`
          )
          .join("")}</tbody></table>`;
    } else {
      const minKb = Number(document.getElementById("ccMinKb").value || 10);
      const res = await api("/api/custom-clean/duplicates", "POST", { root, min_size_kb: minKb });
      if (!res.ok) throw new Error(res.error);
      document.getElementById("ccResultTitle").textContent = `Duplicate Groups (${res.group_count})`;
      document.getElementById("ccResultSummary").textContent =
        `Reclaimable: ${res.wasted_fmt} (${res.scanned_files} files scanned${res.capped ? ", scan cap reached" : ""})`;
      if (res.groups.length === 0) {
        container.innerHTML = `<div class="empty-state">No exact duplicate files found in ${esc(root)}.</div>`;
        return;
      }
      container.innerHTML = res.groups
        .map(
          (g) => `<div class="dup-group">
          <div class="dup-group-head">
            <strong>SHA-256: ${esc(g.sha256)}… (${g.files.length} copies)</strong>
            <span class="badge">${esc(g.size_fmt)} each • Reclaim ${esc(g.wasted_fmt)}</span>
          </div>
          ${g.files
            .map((f) => {
              const preSel = !f.recommended_keep;
              if (preSel) state.ccSelectedPaths.add(f.path);
              return `<div class="dup-file-row">
                <input type="checkbox" class="cc-del-chk" data-path="${esc(f.path)}" ${preSel ? "checked" : ""}/>
                <span>${esc(f.path)}</span>
                ${f.recommended_keep ? `<span class="status-chip good">Keep Original</span>` : `<span class="status-chip warn">Duplicate</span>`}
              </div>`;
            })
            .join("")}
        </div>`
        )
        .join("");
    }

    container.querySelectorAll(".cc-del-chk").forEach((c) => {
      c.addEventListener("change", () => {
        if (c.checked) state.ccSelectedPaths.add(c.dataset.path);
        else state.ccSelectedPaths.delete(c.dataset.path);
        document.getElementById("btnDeleteSelectedCC").classList.toggle("hidden", state.ccSelectedPaths.size === 0);
      });
    });
    container.querySelectorAll(".cc-open-btn").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          await api("/api/open-location", "POST", { path: b.dataset.path });
        } catch (err) {
          toast(err.message, true);
        }
      });
    });
    document.getElementById("btnDeleteSelectedCC").classList.toggle("hidden", state.ccSelectedPaths.size === 0);
  });
}

// --- TAB 3: SPEED UP ---
async function loadSpeedUp() {
  try {
    const [ov, startup, deep] = await Promise.all([
      api("/api/speedup/overview"),
      api("/api/speedup/startup"),
      api("/api/speedup/deep"),
    ]);

    state.turboMode = ov.turbo_mode || "work";
    const chip = document.getElementById("turboStatusChip");
    chip.textContent = ov.turbo_active ? `ON (${state.turboMode.toUpperCase()})` : "OFF";
    chip.className = "status-chip " + (ov.turbo_active ? "on" : "");
    document.getElementById("btnToggleTurbo").textContent = ov.turbo_active ? "Turn Off" : "Turn On";
    document.querySelectorAll("[data-tmode]").forEach((b) => b.classList.toggle("active", b.dataset.tmode === state.turboMode));
    if (ov.last_boost_stats && ov.last_boost_stats.ram_released_fmt) {
      document.getElementById("turboStatsText").textContent =
        `RAM released: ${ov.last_boost_stats.ram_released_fmt} • ${ov.last_boost_stats.plan_note}`;
    }

    document.getElementById("suRamPct").textContent = `${ov.memory.load_pct}%`;
    document.getElementById("suRamBar").style.width = `${ov.memory.load_pct}%`;
    document.getElementById("suRamDetail").textContent = `${ov.memory.used_fmt} / ${ov.memory.total_fmt} used (${ov.memory.avail_fmt} free)`;

    const stBody = document.getElementById("startupTableBody");
    stBody.innerHTML = startup.items.length
      ? startup.items
          .map(
            (s) => `<tr>
            <td><strong>${esc(s.name)}</strong><div class="muted small">${esc(s.location)}</div></td>
            <td class="muted small">${esc(s.command)}</td>
            <td><span class="status-chip ${s.impact === "High" ? "bad" : s.impact === "Low" ? "good" : "warn"}">${esc(s.impact)}</span></td>
            <td><span class="status-chip ${s.enabled ? "on" : ""}">${s.enabled ? "Enabled" : "Disabled"}</span></td>
            <td>${
              s.hive !== "FOLDER"
                ? `<button class="btn-ghost btn-xs btn-toggle-startup" data-hive="${esc(s.hive)}" data-subkey="${esc(s.subkey)}" data-name="${esc(s.name)}" data-next="${s.enabled ? "0" : "1"}">${s.enabled ? "Disable" : "Enable"}</button>`
                : `<span class="muted small">Folder</span>`
            }</td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="5" class="empty-cell">No startup items detected.</td></tr>`;

    stBody.querySelectorAll(".btn-toggle-startup").forEach((b) => {
      b.addEventListener("click", () =>
        runWithButton(b, "...", async () => {
          const res = await api("/api/speedup/startup/toggle", "POST", {
            hive: b.dataset.hive,
            subkey: b.dataset.subkey,
            name: b.dataset.name,
            enabled: b.dataset.next === "1",
          });
          if (!res.ok) toast(res.error, true);
          else {
            toast(`${b.dataset.name} ${b.dataset.next === "1" ? "enabled" : "disabled"} (Rescue backup saved)`);
            refreshRescueBadge();
            await loadSpeedUp();
          }
        })
      );
    });

    const dpBody = document.getElementById("deepOptTableBody");
    dpBody.innerHTML = deep.items
      .map(
        (t) => `<tr>
        <td>${esc(t.group)}</td>
        <td><strong>${esc(t.name)}</strong>${t.requires_admin ? ' <span class="badge">Admin</span>' : ""}</td>
        <td>${esc(t.current)}</td>
        <td>${esc(t.recommended)}</td>
        <td>${
          t.is_optimized
            ? `<span class="status-chip good">Optimized</span>`
            : `<button class="btn-secondary btn-xs btn-apply-deep" data-id="${esc(t.id)}">Optimize</button>`
        }</td>
      </tr>`
      )
      .join("");

    dpBody.querySelectorAll(".btn-apply-deep").forEach((b) => {
      b.addEventListener("click", () =>
        runWithButton(b, "...", async () => {
          const res = await api("/api/speedup/deep/apply", "POST", { tweak_ids: [b.dataset.id] });
          if (res.failed && res.failed.length) toast(res.failed[0], true);
          else toast("Optimization applied (Rescue backup created)");
          refreshRescueBadge();
          await loadSpeedUp();
        })
      );
    });
  } catch (err) {
    toast(err.message, true);
  }
}

// --- TAB 4: PROTECT ---
async function loadProtect() {
  try {
    const data = await api("/api/protect/status");
    const avChip = document.getElementById("protAvChip");
    avChip.textContent = data.antivirus.ok ? "PROTECTED" : "CHECK";
    avChip.className = "status-chip " + (data.antivirus.ok ? "good" : "warn");
    document.getElementById("protAvBody").innerHTML = data.antivirus.products.length
      ? data.antivirus.products
          .map((p) => `<div><strong>${esc(p.name)}</strong> — ${p.enabled ? "Active" : "Inactive"} (${p.up_to_date ? "Up to date" : "Out of date"})</div>`)
          .join("")
      : "No antivirus reported by root\\SecurityCenter2.";

    const fwChip = document.getElementById("protFwChip");
    fwChip.textContent = data.firewall.ok ? "ALL ON" : "CHECK";
    fwChip.className = "status-chip " + (data.firewall.ok ? "good" : "warn");
    document.getElementById("protFwBody").innerHTML = data.firewall.profiles.length
      ? data.firewall.profiles
          .map((f) => `<span class="status-chip ${f.enabled ? "good" : "bad"}" style="margin-right:6px">${esc(f.profile)}: ${f.enabled ? "ON" : "OFF"}</span>`)
          .join("")
      : "Unable to query Firewall profiles.";

    const rBody = document.getElementById("reinforceTableBody");
    rBody.innerHTML = data.reinforce
      .map(
        (r) => `<tr>
        <td><strong>${esc(r.name)}</strong><div class="muted small">${esc(r.desc)}</div></td>
        <td>${esc(r.current)} → ${esc(r.recommended)}</td>
        <td><span class="status-chip ${r.protected ? "good" : "warn"}">${r.protected ? "Hardened" : "Weakness"}</span></td>
        <td>${
          r.protected
            ? "—"
            : `<button class="btn-secondary btn-xs btn-apply-reinf" data-id="${esc(r.id)}">Fix</button>`
        }</td>
      </tr>`
      )
      .join("");
    rBody.querySelectorAll(".btn-apply-reinf").forEach((b) => {
      b.addEventListener("click", () =>
        runWithButton(b, "...", async () => {
          const res = await api("/api/protect/reinforce/apply", "POST", { rule_ids: [b.dataset.id] });
          if (res.failed && res.failed.length) toast(res.failed[0], true);
          else toast("Security policy hardened (Rescue backup created)");
          refreshRescueBadge();
          await loadProtect();
        })
      );
    });

    const bList = document.getElementById("browserPrivacyList");
    bList.innerHTML = data.browsers.length
      ? data.browsers
          .map(
            (b) => `<div class="browser-row">
            <div>
              <strong>${esc(b.name)}</strong>
              <div class="muted small">${b.trace_count} cached files (${esc(b.cache_fmt)}) ${b.running ? "• Running" : ""}</div>
            </div>
            <button class="btn-ghost btn-xs btn-sweep-browser" data-name="${esc(b.name)}">Sweep</button>
          </div>`
          )
          .join("")
      : `<div class="empty-state">No supported browser profiles found.</div>`;

    bList.querySelectorAll(".btn-sweep-browser").forEach((b) => {
      b.addEventListener("click", () =>
        runWithButton(b, "...", async () => {
          const res = await api("/api/protect/browser/clean", "POST", { browser: b.dataset.name });
          if (!res.ok) toast(res.error, true);
          else {
            toast(`Swept ${res.deleted} files (${res.freed_fmt}) from ${res.browser}`);
            await loadProtect();
          }
        })
      );
    });
  } catch (err) {
    toast(err.message, true);
  }
}

// --- TAB 5: SOFTWARE UPDATER ---
async function loadInstalledApps() {
  if (state.installedApps.length > 0) return;
  try {
    const data = await api("/api/updater/installed");
    state.installedApps = data.installed || [];
    document.getElementById("installedAppsTitle").textContent = `Installed Applications (${data.count})`;
    renderInstalledApps("");
  } catch (err) {
    toast(err.message, true);
  }
}

function renderInstalledApps(filter) {
  const q = filter.trim().toLowerCase();
  const rows = state.installedApps.filter(
    (a) => !q || a.name.toLowerCase().includes(q) || a.publisher.toLowerCase().includes(q)
  );
  const tbody = document.getElementById("installedTableBody");
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="3" class="empty-cell">No matching installed applications.</td></tr>`;
    return;
  }
  tbody.innerHTML = rows
    .slice(0, 200)
    .map((a) => `<tr><td><strong>${esc(a.name)}</strong></td><td>${esc(a.version)}</td><td class="muted">${esc(a.publisher)}</td></tr>`)
    .join("");
}

async function checkSoftwareUpdates() {
  const btn = document.getElementById("btnCheckUpdates");
  document.getElementById("updaterNote").textContent = "Running winget upgrade check...";
  await runWithButton(btn, "Checking...", async () => {
    const res = await api("/api/updater/check");
    if (Array.isArray(res.installed) && res.installed.length > 0) {
      state.installedApps = res.installed;
      document.getElementById("installedAppsTitle").textContent = `Installed Applications (${res.installed_count})`;
      renderInstalledApps(document.getElementById("installedFilter").value || "");
    }
    document.getElementById("updaterOutdatedTitle").textContent = `Outdated Software (${res.outdated.length})`;
    document.getElementById("updaterNote").textContent = res.note || `Checked ${res.installed_count} installed apps`;

    const body = document.getElementById("outdatedTableBody");
    if (!res.outdated.length) {
      body.innerHTML = `<tr><td colspan="5" class="empty-cell">All tracked applications are up-to-date!</td></tr>`;
    } else {
      body.innerHTML = res.outdated
        .map(
          (u) => `<tr>
          <td><strong>${esc(u.name)}</strong></td>
          <td class="muted small">${esc(u.id)}</td>
          <td>${esc(u.current_version)}</td>
          <td><span class="status-chip good">${esc(u.available_version)}</span></td>
          <td>
            <button class="btn-primary btn-xs btn-upg-pkg" data-id="${esc(u.id)}">Update</button>
            <button class="btn-ghost btn-xs btn-ign-pkg" data-id="${esc(u.id)}" data-name="${esc(u.name)}">Ignore</button>
          </td>
        </tr>`
        )
        .join("");

      body.querySelectorAll(".btn-upg-pkg").forEach((b) => {
        b.addEventListener("click", async () => {
          b.disabled = true;
          b.textContent = "Updating...";
          try {
            const r = await api("/api/updater/upgrade", "POST", { package_id: b.dataset.id });
            if (r.ok) {
              toast(`Updated ${b.dataset.id}`);
              b.textContent = "Updated";
            } else {
              toast(`Update failed: ${r.error || r.output}`, true);
              b.disabled = false;
              b.textContent = "Retry";
            }
          } catch (err) {
            toast(`Update error: ${err.message}`, true);
            b.disabled = false;
            b.textContent = "Retry";
          }
        });
      });
      body.querySelectorAll(".btn-ign-pkg").forEach((b) => {
        b.addEventListener("click", async () => {
          try {
            await api("/api/ignore/add", "POST", { module: "updater", target: b.dataset.id, label: b.dataset.name });
            toast(`Ignored ${b.dataset.name}`);
            b.closest("tr").remove();
          } catch (err) {
            toast(err.message, true);
          }
        });
      });
    }
  });
}

// --- TAB 6: MONITOR & RESCUE ---
function stopMonitorPolling() {
  if (state.monPollTimer) {
    clearTimeout(state.monPollTimer);
    state.monPollTimer = null;
  }
}

function startMonitorPolling() {
  stopMonitorPolling();
  let first = true;
  const tick = async () => {
    if (state.tab !== "monitor" || state.monSubTab !== "live") return;
    if (state.monPollInFlight) return;
    state.monPollInFlight = true;
    try {
      await fetchMonitorSnapshot(first);
      first = false;
    } finally {
      state.monPollInFlight = false;
      if (state.tab === "monitor" && state.monSubTab === "live") {
        state.monPollTimer = setTimeout(tick, 2000);
      }
    }
  };
  tick();
}

async function fetchMonitorSnapshot(includeThermals) {
  try {
    const snap = await api(`/api/monitor/snapshot?thermals=${includeThermals ? 1 : 0}`);
    document.getElementById("monCpuVal").textContent = `${snap.cpu_pct}%`;
    document.getElementById("monCpuBar").style.width = `${snap.cpu_pct}%`;
    state.cpuHistory.push(snap.cpu_pct);
    if (state.cpuHistory.length > 30) state.cpuHistory.shift();
    drawSparkline("cpuSpark", state.cpuHistory);

    document.getElementById("monRamVal").textContent = `${snap.memory.load_pct}%`;
    document.getElementById("monRamBar").style.width = `${snap.memory.load_pct}%`;
    document.getElementById("monRamSub").textContent = `${snap.memory.used_fmt} / ${snap.memory.total_fmt}`;

    document.getElementById("monNetDown").textContent = snap.network.down_fmt;
    document.getElementById("monNetUp").textContent = snap.network.up_fmt;
    document.getElementById("monProcCount").textContent = `${snap.process_count} running processes`;

    const diskTemps = (snap.physical_disks || []).filter((d) => d.temp_c !== null && d.temp_c !== undefined);
    if (diskTemps.length > 0) {
      document.getElementById("monTempVal").textContent = `${diskTemps[0].temp_c}°C`;
      document.getElementById("monDiskHealthSub").textContent = diskTemps
        .map((d) => `${d.name}: ${d.temp_c}°C (${d.health})`)
        .join(" • ");
    } else if (snap.thermal_c !== null && snap.thermal_c !== undefined) {
      document.getElementById("monTempVal").textContent = `${snap.thermal_c}°C`;
      document.getElementById("monDiskHealthSub").textContent = "ACPI Thermal Zone";
    } else if (snap.physical_disks && snap.physical_disks.length > 0) {
      document.getElementById("monTempVal").textContent = snap.physical_disks[0].health || "Healthy";
      document.getElementById("monDiskHealthSub").textContent = snap.physical_disks.map((d) => `${d.name} (${d.media})`).join(" • ");
    }

    document.getElementById("monDrivesGrid").innerHTML = snap.drives
      .map(
        (d) => `<div class="drive-box">
        <div style="display:flex;justify-content:space-between"><strong>Local Disk (${esc(d.drive)})</strong><span>${d.used_pct}%</span></div>
        <div class="bar-track"><div class="bar-fill" style="width:${d.used_pct}%"></div></div>
        <div class="muted small">${esc(d.free_fmt)} free of ${esc(d.total_fmt)}</div>
      </div>`
      )
      .join("");

    const pBody = document.getElementById("monProcBody");
    pBody.innerHTML = snap.top_processes
      .map(
        (p) => `<tr>
        <td><strong>${esc(p.name)}</strong></td>
        <td>${p.pid}</td>
        <td>${p.threads}</td>
        <td>${esc(p.ram_fmt)}</td>
        <td><button class="btn-danger btn-xs btn-end-task" data-pid="${p.pid}" data-name="${esc(p.name)}">End Task</button></td>
      </tr>`
      )
      .join("");
    pBody.querySelectorAll(".btn-end-task").forEach((b) => {
      b.addEventListener("click", async () => {
        if (!confirm(`End process ${b.dataset.name} (PID ${b.dataset.pid})?`)) return;
        try {
          const r = await api("/api/monitor/end-task", "POST", { pid: Number(b.dataset.pid) });
          if (!r.ok) toast(r.error, true);
          else {
            toast(`Terminated ${b.dataset.name}`);
            fetchMonitorSnapshot(false);
          }
        } catch (err) {
          toast(err.message, true);
        }
      });
    });
  } catch (_) {}
}

function drawSparkline(canvasId, points) {
  const c = document.getElementById(canvasId);
  if (!c) return;
  const ctx = c.getContext("2d");
  ctx.clearRect(0, 0, c.width, c.height);
  if (points.length < 2) return;
  ctx.strokeStyle = "#00d9be";
  ctx.lineWidth = 2;
  ctx.beginPath();
  points.forEach((v, i) => {
    const x = (i / (points.length - 1)) * c.width;
    const y = c.height - (Math.min(100, Math.max(0, v)) / 100) * (c.height - 4) - 2;
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.stroke();
}

async function refreshRescueBadge() {
  try {
    const r = await api("/api/rescue/list");
    document.getElementById("rescueCountBadge").textContent = String((r.snapshots || []).length);
  } catch (_) {}
}

async function loadRescueList() {
  try {
    const data = await api("/api/rescue/list");
    const snaps = data.snapshots || [];
    document.getElementById("rescueCountBadge").textContent = String(snaps.length);
    const body = document.getElementById("rescueTableBody");
    if (!snaps.length) {
      body.innerHTML = `<tr><td colspan="6" class="empty-cell">No Rescue Center snapshots yet. Backups are created automatically whenever registry or system optimizations are applied.</td></tr>`;
      return;
    }
    body.innerHTML = snaps
      .map(
        (s) => `<tr>
        <td><strong>${esc(s.title)}</strong><div class="muted small">${esc(s.id)}</div></td>
        <td>${esc(s.category)}</td>
        <td>${esc(s.created_at)}</td>
        <td>${s.action_count}</td>
        <td>${s.restored_at ? `<span class="status-chip good">Restored</span>` : `<span class="status-chip">Ready</span>`}</td>
        <td>
          <button class="btn-secondary btn-xs btn-restore-snap" data-id="${esc(s.id)}">Restore</button>
          <button class="btn-ghost btn-xs btn-del-snap" data-id="${esc(s.id)}">Delete</button>
        </td>
      </tr>`
      )
      .join("");
    body.querySelectorAll(".btn-restore-snap").forEach((b) => {
      b.addEventListener("click", () =>
        runWithButton(b, "...", async () => {
          const res = await api("/api/rescue/restore", "POST", { id: b.dataset.id });
          if (res.ok) toast(`Restored ${res.restored} settings from ${b.dataset.id}`);
          else toast(`Partial restore (${res.restored} ok, ${res.failed?.length || 0} failed)`, true);
          await loadRescueList();
        })
      );
    });
    body.querySelectorAll(".btn-del-snap").forEach((b) => {
      b.addEventListener("click", () =>
        runWithButton(b, "...", async () => {
          await api("/api/rescue/delete", "POST", { id: b.dataset.id });
          await loadRescueList();
        })
      );
    });
  } catch (err) {
    toast(err.message, true);
  }
}

// --- SETTINGS MODAL ---
async function openSettingsModal() {
  document.getElementById("settingsModal").classList.remove("hidden");
  try {
    const data = await api("/api/settings");
    state.config = data.config;
    document.getElementById("setTheme").value = data.config.theme || "dark";
    document.getElementById("setFontSize").value = data.config.font_size || "normal";
    document.getElementById("setTempDays").value = String(data.config.temp_keep_days ?? 1);
    document.getElementById("setDodDelete").checked = Boolean(data.config.secure_delete_dod);

    const ignBody = document.getElementById("ignoreTableBody");
    ignBody.innerHTML = data.ignores.length
      ? data.ignores
          .map(
            (i) => `<tr>
            <td>${esc(i.module)}</td>
            <td><strong>${esc(i.label)}</strong><div class="muted small">${esc(i.target)}</div></td>
            <td>${esc(i.added_at)}</td>
            <td><button class="btn-ghost btn-xs btn-rm-ign" data-id="${esc(i.id)}">Remove</button></td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="4" class="empty-cell">Ignore List is empty.</td></tr>`;
    ignBody.querySelectorAll(".btn-rm-ign").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          await api("/api/ignore/remove", "POST", { id: b.dataset.id });
          openSettingsModal();
        } catch (err) {
          toast(err.message, true);
        }
      });
    });

    document.getElementById("activityLogBox").textContent = (data.logs || []).join("\n") || "(No activity logged yet)";
  } catch (err) {
    toast(err.message, true);
  }
}

function closeSettingsModal() {
  document.getElementById("settingsModal").classList.add("hidden");
}

// --- Event Wiring ---
function bindEvents() {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  // Topbar quick actions
  const btnQuickRam = document.getElementById("btnQuickRam");
  btnQuickRam.addEventListener("click", () =>
    runWithButton(btnQuickRam, "Cleaning...", async () => {
      const r = await api("/api/speedup/ram-clean", "POST");
      toast(`RAM Cleaned: released ${r.released_fmt} (${r.processes_trimmed} processes trimmed)`);
      if (state.tab === "speedup") loadSpeedUp();
    })
  );
  document.getElementById("btnQuickRescue").addEventListener("click", () => switchTab("monitor", "rescue"));
  document.getElementById("btnThemeToggle").addEventListener("click", async () => {
    try {
      const next = state.config.theme === "dark" ? "light" : "dark";
      const r = await api("/api/settings/update", "POST", { theme: next });
      state.config = r.config;
      applyThemeAndFont();
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Care controls
  document.getElementById("btnModeAI").addEventListener("click", () => setCareMode("ai"));
  document.getElementById("btnModeManual").addEventListener("click", () => setCareMode("manual"));
  document.getElementById("chkSelectAllModules").addEventListener("change", (e) => {
    document.querySelectorAll(".care-mod-chk").forEach((c) => (c.checked = e.target.checked));
    updateSelectedModuleCount();
  });
  document.getElementById("careModuleGrid").addEventListener("change", updateSelectedModuleCount);
  document.getElementById("btnStartScan").addEventListener("click", startCareScan);
  document.getElementById("btnStopCare").addEventListener("click", async () => {
    try {
      const r = await api("/api/care/stop", "POST");
      renderCareState(r.state);
      // Keep polling until worker finishes cooperative stop and writes final state
      startCarePolling();
    } catch (err) {
      toast(err.message, true);
    }
  });
  const resetCare = async () => {
    try {
      stopCarePolling();
      state.selectedFixIds.clear();
      state.fixSelectionInitialized = false;
      const r = await api("/api/care/reset", "POST");
      renderCareState(r.state);
    } catch (err) {
      toast(err.message, true);
    }
  };
  document.getElementById("btnCareBack").addEventListener("click", resetCare);
  document.getElementById("btnFixedFinish").addEventListener("click", resetCare);
  document.getElementById("btnFixedRescue").addEventListener("click", () => switchTab("monitor", "rescue"));

  const btnCareFixNow = document.getElementById("btnCareFixNow");
  btnCareFixNow.addEventListener("click", () =>
    runWithButton(btnCareFixNow, "Starting...", async () => {
      if (state.selectedFixIds.size === 0) {
        toast("Please select at least one fixable item.", true);
        return;
      }
      const r = await api("/api/care/fix", "POST", { item_ids: [...state.selectedFixIds] });
      if (!r.ok) {
        toast(r.error, true);
        return;
      }
      renderCareState(r.state);
      startCarePolling();
    })
  );
  document.getElementById("btnSelAllItems").addEventListener("click", () => {
    getVisibleCareItems(state.careState).forEach((it) => {
      if (it.fixable) state.selectedFixIds.add(it.id);
    });
    renderResultsTable(state.careState);
  });
  document.getElementById("btnDeselAllItems").addEventListener("click", () => {
    getVisibleCareItems(state.careState).forEach((it) => state.selectedFixIds.delete(it.id));
    renderResultsTable(state.careState);
  });
  document.getElementById("btnInvertItems").addEventListener("click", () => {
    getVisibleCareItems(state.careState).forEach((it) => {
      if (!it.fixable) return;
      if (state.selectedFixIds.has(it.id)) state.selectedFixIds.delete(it.id);
      else state.selectedFixIds.add(it.id);
    });
    renderResultsTable(state.careState);
  });

  // Custom Clean controls
  document.querySelectorAll("[data-cc-mode]").forEach((b) => {
    b.addEventListener("click", () => {
      state.ccMode = b.dataset.ccMode;
      document.querySelectorAll("[data-cc-mode]").forEach((x) => x.classList.toggle("active", x === b));
      document.getElementById("ccLargeOpts").classList.toggle("hidden", state.ccMode !== "large");
      document.getElementById("ccDupOpts").classList.toggle("hidden", state.ccMode !== "duplicates");
      resetCustomCleanResults();
    });
  });
  document.getElementById("btnRunCustomClean").addEventListener("click", runCustomCleanScan);
  const btnDeleteCC = document.getElementById("btnDeleteSelectedCC");
  btnDeleteCC.addEventListener("click", () =>
    runWithButton(btnDeleteCC, "Recycling...", async () => {
      const paths = [...state.ccSelectedPaths];
      if (!paths.length) return;
      if (!confirm(`Move ${paths.length} selected file(s) to the Recycle Bin?`)) return;
      const r = await api("/api/custom-clean/delete", "POST", { paths });
      toast(`Recycled ${r.deleted} file(s), freed ${r.freed_fmt}` + (r.failed?.length ? ` (${r.failed.length} failed)` : ""));
      await runCustomCleanScan();
    })
  );

  // Speed Up controls
  document.querySelectorAll("[data-tmode]").forEach((b) => {
    b.addEventListener("click", () => {
      state.turboMode = b.dataset.tmode;
      document.querySelectorAll("[data-tmode]").forEach((x) => x.classList.toggle("active", x === b));
    });
  });
  const btnToggleTurbo = document.getElementById("btnToggleTurbo");
  btnToggleTurbo.addEventListener("click", () =>
    runWithButton(btnToggleTurbo, "Switching...", async () => {
      const isOn = document.getElementById("turboStatusChip").classList.contains("on");
      const r = await api("/api/speedup/turbo", "POST", { enable: !isOn, mode: state.turboMode });
      if (r.turbo_active) toast(`Turbo Boost (${r.mode}) ON — released ${r.stats.ram_released_fmt}`);
      else toast("Turbo Boost turned OFF");
      refreshRescueBadge();
      await loadSpeedUp();
    })
  );
  const btnSpeedCleanRam = document.getElementById("btnSpeedCleanRam");
  btnSpeedCleanRam.addEventListener("click", () =>
    runWithButton(btnSpeedCleanRam, "Cleaning...", async () => {
      const r = await api("/api/speedup/ram-clean", "POST");
      toast(`RAM Cleaned: released ${r.released_fmt}`);
      await loadSpeedUp();
    })
  );
  document.querySelectorAll("[data-su-tab]").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll("[data-su-tab]").forEach((x) => x.classList.toggle("active", x === b));
      document.getElementById("su-startup-panel").classList.toggle("hidden", b.dataset.suTab !== "startup");
      document.getElementById("su-deep-panel").classList.toggle("hidden", b.dataset.suTab !== "deep");
    });
  });
  document.getElementById("btnRefreshStartup").addEventListener("click", loadSpeedUp);
  const btnApplyAllDeep = document.getElementById("btnApplyAllDeep");
  btnApplyAllDeep.addEventListener("click", () =>
    runWithButton(btnApplyAllDeep, "Optimizing...", async () => {
      const r = await api("/api/speedup/deep/apply", "POST", {});
      toast(`Applied ${r.applied} optimizations` + (r.failed?.length ? ` (${r.failed.length} require Admin)` : ""));
      refreshRescueBadge();
      await loadSpeedUp();
    })
  );

  // Protect controls
  document.getElementById("btnRefreshProtect").addEventListener("click", loadProtect);
  const btnApplyReinforceAll = document.getElementById("btnApplyReinforceAll");
  btnApplyReinforceAll.addEventListener("click", () =>
    runWithButton(btnApplyReinforceAll, "Hardening...", async () => {
      const r = await api("/api/protect/reinforce/apply", "POST", {});
      toast(`Hardened ${r.applied} policies` + (r.failed?.length ? ` (${r.failed.length} require Admin)` : ""));
      refreshRescueBadge();
      await loadProtect();
    })
  );
  const btnShredFile = document.getElementById("btnShredFile");
  btnShredFile.addEventListener("click", () =>
    runWithButton(btnShredFile, "Shredding...", async () => {
      const path = document.getElementById("shredFilePath").value.trim();
      if (!path) return toast("Enter a file path to shred.", true);
      if (!confirm(`PERMANENTLY shred "${path}" with 3-pass DoD 5220.22-M overwrite?\nThis cannot be undone!`)) return;
      const r = await api("/api/protect/shred", "POST", { path });
      if (!r.ok) toast(r.error, true);
      else {
        toast("File permanently shredded (3 passes)");
        document.getElementById("shredFilePath").value = "";
      }
    })
  );

  // Updater controls
  document.getElementById("btnCheckUpdates").addEventListener("click", checkSoftwareUpdates);
  document.getElementById("installedFilter").addEventListener("input", (e) => renderInstalledApps(e.target.value));

  // Monitor & Rescue subtabs
  document.querySelectorAll("[data-mon-tab]").forEach((b) => {
    b.addEventListener("click", () => setMonitorSubTab(b.dataset.monTab));
  });
  const btnMonCleanRam = document.getElementById("btnMonCleanRam");
  btnMonCleanRam.addEventListener("click", () =>
    runWithButton(btnMonCleanRam, "Cleaning...", async () => {
      const r = await api("/api/speedup/ram-clean", "POST");
      toast(`RAM Cleaned: released ${r.released_fmt}`);
      await fetchMonitorSnapshot(false);
    })
  );
  document.getElementById("btnRefreshRescue").addEventListener("click", loadRescueList);

  // Settings Modal
  document.getElementById("btnOpenSettings").addEventListener("click", openSettingsModal);
  document.getElementById("btnCloseSettings").addEventListener("click", closeSettingsModal);
  document.getElementById("settingsModal").addEventListener("click", (e) => {
    if (e.target.id === "settingsModal") closeSettingsModal();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !document.getElementById("settingsModal").classList.contains("hidden")) {
      closeSettingsModal();
    }
  });
  document.querySelectorAll("[data-set-tab]").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll("[data-set-tab]").forEach((x) => x.classList.toggle("active", x === b));
      ["general", "ignore", "logs"].forEach((k) => {
        document.getElementById(`set-${k}`).classList.toggle("hidden", b.dataset.setTab !== k);
      });
    });
  });
  const btnSaveSettings = document.getElementById("btnSaveSettings");
  btnSaveSettings.addEventListener("click", () =>
    runWithButton(btnSaveSettings, "Saving...", async () => {
      const r = await api("/api/settings/update", "POST", {
        theme: document.getElementById("setTheme").value,
        font_size: document.getElementById("setFontSize").value,
        temp_keep_days: Number(document.getElementById("setTempDays").value || 1),
        secure_delete_dod: document.getElementById("setDodDelete").checked,
      });
      state.config = r.config;
      applyThemeAndFont();
      toast("Settings saved");
      closeSettingsModal();
    })
  );
  document.getElementById("btnResetSettings").addEventListener("click", async () => {
    try {
      const r = await api("/api/settings/reset", "POST");
      state.config = r.config;
      applyThemeAndFont();
      openSettingsModal();
      toast("Settings reset to recommended defaults");
    } catch (err) {
      toast(err.message, true);
    }
  });
  document.getElementById("btnClearLogs").addEventListener("click", async () => {
    try {
      await api("/api/logs/clear", "POST");
      document.getElementById("activityLogBox").textContent = "(No activity logged yet)";
      toast("Activity logs cleared");
    } catch (err) {
      toast(err.message, true);
    }
  });
}

window.addEventListener("DOMContentLoaded", init);
