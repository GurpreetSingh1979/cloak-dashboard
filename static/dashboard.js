const state = {
  token: localStorage.getItem("cloak_dash_token") || "",
  user: JSON.parse(localStorage.getItem("cloak_dash_user") || "null"),
  adminBackup: null,
  activeCampaign: localStorage.getItem("cloak_active_campaign") || "default",
  whitelistIps: [],
  rotationStatus: null,
  jitterStatus: null,
  countdownTimer: null,
  charts: {},
  timer: null,
};

const el = {
  landingView: document.getElementById("landingView"),
  adminView: document.getElementById("adminView"),
  dashboardView: document.getElementById("dashboardView"),
  adminBadge: document.getElementById("adminBadge"),
  btnAdminLeads: document.getElementById("btnAdminLeads"),
  leadFinderModal: document.getElementById("leadFinderModal"),
  btnCloseLeadFinder: document.getElementById("btnCloseLeadFinder"),
  leadFinderForm: document.getElementById("leadFinderForm"),
  leadNiche: document.getElementById("leadNiche"),
  leadCountry: document.getElementById("leadCountry"),
  leadCustomQuery: document.getElementById("leadCustomQuery"),
  btnRunLeadAgent: document.getElementById("btnRunLeadAgent"),
  btnExportLeadsCsv: document.getElementById("btnExportLeadsCsv"),
  leadAgentStatus: document.getElementById("leadAgentStatus"),
  leadsTableBody: document.getElementById("leadsTableBody"),
  btnAdminMarketing: document.getElementById("btnAdminMarketing"),
  adStudioModal: document.getElementById("adStudioModal"),
  btnCloseAdStudio: document.getElementById("btnCloseAdStudio"),
  adStudioForm: document.getElementById("adStudioForm"),
  adPlatform: document.getElementById("adPlatform"),
  adTone: document.getElementById("adTone"),
  adBrandUrl: document.getElementById("adBrandUrl"),
  adCustomNote: document.getElementById("adCustomNote"),
  adOutputBox: document.getElementById("adOutputBox"),
  adOutHeadline: document.getElementById("adOutHeadline"),
  adOutCopy: document.getElementById("adOutCopy"),
  adOutDm: document.getElementById("adOutDm"),
  adOutTips: document.getElementById("adOutTips"),
  btnCopyAdPost: document.getElementById("btnCopyAdPost"),
  btnCopyAdDm: document.getElementById("btnCopyAdDm"),
  btnAdminTestEmail: document.getElementById("btnAdminTestEmail"),
  btnAdminChangePass: document.getElementById("btnAdminChangePass"),
  adminPassModal: document.getElementById("adminPassModal"),
  btnCloseAdminPass: document.getElementById("btnCloseAdminPass"),
  adminPassForm: document.getElementById("adminPassForm"),
  admCurrPass: document.getElementById("admCurrPass"),
  admNewPass: document.getElementById("admNewPass"),
  admPassMsg: document.getElementById("admPassMsg"),
  btnAdminRefresh: document.getElementById("btnAdminRefresh"),
  btnAdminLogout: document.getElementById("btnAdminLogout"),
  admTotalClients: document.getElementById("admTotalClients"),
  admPendingClients: document.getElementById("admPendingClients"),
  admActiveClients: document.getElementById("admActiveClients"),
  admRejectedClients: document.getElementById("admRejectedClients"),
  admTableStatus: document.getElementById("admTableStatus"),
  admSearch: document.getElementById("admSearch"),
  admStatusFilter: document.getElementById("admStatusFilter"),
  admClientsBody: document.getElementById("admClientsBody"),
  btnNavSignIn: document.getElementById("btnNavSignIn"),
  btnNavSignUp: document.getElementById("btnNavSignUp"),
  btnHeroSignIn: document.getElementById("btnHeroSignIn"),
  btnHeroSignUp: document.getElementById("btnHeroSignUp"),
  btnCloseAuth: document.getElementById("btnCloseAuth"),
  pubActiveUsers: document.getElementById("pubActiveUsers"),
  pubSubnets: document.getElementById("pubSubnets"),
  pubIsps: document.getElementById("pubIsps"),
  btnBackToAdmin: document.getElementById("btnBackToAdmin"),
  userBadge: document.getElementById("userBadge"),
  chkAutoRefresh: document.getElementById("chkAutoRefresh"),
  btnModeNormal: document.getElementById("btnModeNormal"),
  btnModeShield: document.getElementById("btnModeShield"),
  selCampaign: document.getElementById("selCampaign"),
  btnNewCampaign: document.getElementById("btnNewCampaign"),
  btnDeleteCampaign: document.getElementById("btnDeleteCampaign"),
  selDeviceFilter: document.getElementById("selDeviceFilter"),
  btnDownloadConnector: document.getElementById("btnDownloadConnector"),
  btnDownloadLogsCsv: document.getElementById("btnDownloadLogsCsv"),
  btnDeleteLogs: document.getElementById("btnDeleteLogs"),
  btnAdminUsers: document.getElementById("btnAdminUsers"),
  badgePendingUsers: document.getElementById("badgePendingUsers"),
  adminUsersModal: document.getElementById("adminUsersModal"),
  btnCloseAdminUsers: document.getElementById("btnCloseAdminUsers"),
  adminUsersBody: document.getElementById("adminUsersBody"),
  btnLogout: document.getElementById("btnLogout"),
  statusPill: document.getElementById("statusPill"),
  inpCountries: document.getElementById("inpCountries"),
  btnSaveCountries: document.getElementById("btnSaveCountries"),
  btnToggleJitter: document.getElementById("btnToggleJitter"),
  jitterCountdownBadge: document.getElementById("jitterCountdownBadge"),
  inpJitterMin: document.getElementById("inpJitterMin"),
  inpJitterMax: document.getElementById("inpJitterMax"),
  inpJitterRatio: document.getElementById("inpJitterRatio"),
  inpJitterAutoStart: document.getElementById("inpJitterAutoStart"),
  inpJitterRepeat: document.getElementById("inpJitterRepeat"),
  btnSaveJitter: document.getElementById("btnSaveJitter"),
  livePagesStrip: document.getElementById("livePagesStrip"),
  liveStripCount: document.getElementById("liveStripCount"),
  liveStripItems: document.getElementById("liveStripItems"),
  rulesSummaryText: document.getElementById("rulesSummaryText"),
  btnToggleJsGate: document.getElementById("btnToggleJsGate"),
  btnToggleMacros: document.getElementById("btnToggleMacros"),
  btnOpenRotatorModal: document.getElementById("btnOpenRotatorModal"),
  kpiTotal: document.getElementById("kpiTotal"),
  kpiUniqueIps: document.getElementById("kpiUniqueIps"),
  kpiHumans: document.getElementById("kpiHumans"),
  kpiBots: document.getElementById("kpiBots"),
  kpiPassRate: document.getElementById("kpiPassRate"),
  searchStream: document.getElementById("searchStream"),
  filterDecision: document.getElementById("filterDecision"),
  filterCountry: document.getElementById("filterCountry"),
  streamCount: document.getElementById("streamCount"),
  streamBody: document.getElementById("streamBody"),
  authModal: document.getElementById("authModal"),
  authTitle: document.getElementById("authTitle"),
  authSub: document.getElementById("authSub"),
  linkToSignUp: document.getElementById("linkToSignUp"),
  linkToSignIn: document.getElementById("linkToSignIn"),
  loginForm: document.getElementById("loginForm"),
  loginEmail: document.getElementById("loginEmail"),
  loginPassword: document.getElementById("loginPassword"),
  loginError: document.getElementById("loginError"),
  signupForm: document.getElementById("signupForm"),
  signupName: document.getElementById("signupName"),
  signupCompany: document.getElementById("signupCompany"),
  signupEmail: document.getElementById("signupEmail"),
  signupPlan: document.getElementById("signupPlan"),
  signupPassword: document.getElementById("signupPassword"),
  signupError: document.getElementById("signupError"),
  signupSuccess: document.getElementById("signupSuccess"),
  remoteModal: document.getElementById("remoteModal"),
  btnCloseRemote: document.getElementById("btnCloseRemote"),
  remoteForm: document.getElementById("remoteForm"),
  remoteUrlInput: document.getElementById("remoteUrlInput"),
  remoteStatus: document.getElementById("remoteStatus"),
  rotatorModal: document.getElementById("rotatorModal"),
  btnCloseRotator: document.getElementById("btnCloseRotator"),
  rotatorForm: document.getElementById("rotatorForm"),
  safePageInput: document.getElementById("safePageInput"),
  inpBatchSize: document.getElementById("inpBatchSize"),
  moneyPagesList: document.getElementById("moneyPagesList"),
  btnAddMoneyPage: document.getElementById("btnAddMoneyPage"),
  whitelistIpsInput: document.getElementById("whitelistIpsInput"),
};

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function apiFetch(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
  const res = await fetch(path, { ...options, headers });
  if (res.status === 401) {
    logout();
    throw new Error("Session locked");
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: "Request failed" }));
    throw new Error(err.detail || "Request failed");
  }
  return res;
}

function logout() {
  if (state.token && !state.adminBackup) {
    fetch("/api/logout", {
      method: "POST",
      headers: { Authorization: `Bearer ${state.token}` },
    }).catch(() => {});
  }
  state.token = "";
  state.user = null;
  state.adminBackup = null;
  localStorage.removeItem("cloak_dash_token");
  localStorage.removeItem("cloak_dash_user");
  if (state.timer) clearInterval(state.timer);
  el.btnBackToAdmin.hidden = true;
  el.userBadge.hidden = true;
  el.btnLogout.hidden = true;
  el.adminView.hidden = true;
  el.dashboardView.hidden = true;
  el.landingView.hidden = false;
  el.authModal.hidden = true;
  loadPublicStats();
}

async function loadPublicStats() {
  try {
    const res = await fetch("/api/public/stats");
    if (!res.ok) return;
    const s = await res.json();
    const totalTeams = 500 + (s.active_users || 0);
    el.pubActiveUsers.textContent = `${totalTeams.toLocaleString()}+`;
    if (s.blocked_subnets) el.pubSubnets.textContent = s.blocked_subnets.toLocaleString() + "+";
    if (s.blocked_isps) el.pubIsps.textContent = s.blocked_isps.toLocaleString() + "+";
  } catch {}
}

function openAuthModal(mode) {
  setAuthTab(mode);
  el.authModal.hidden = false;
}

function upsertChart(id, type, labels, datasets, horizontal = false) {
  if (state.charts[id]) {
    state.charts[id].data.labels = labels;
    state.charts[id].data.datasets = datasets;
    state.charts[id].update("none");
    return;
  }
  const ctx = document.getElementById(id).getContext("2d");
  state.charts[id] = new Chart(ctx, {
    type,
    data: { labels, datasets },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      indexAxis: horizontal ? "y" : "x",
      plugins: { legend: { labels: { color: "#cbd5e1", font: { size: 11 } } } },
      scales: {
        x: { ticks: { color: "#94a3b8", font: { size: 10 } }, grid: { color: "#1e293b" } },
        y: { ticks: { color: "#94a3b8", font: { size: 10 } }, grid: { color: "#1e293b" } },
      },
    },
  });
}

function syncCountryChips() {
  const active = new Set(
    (el.inpCountries.value || "")
      .split(",")
      .map((s) => s.trim().toUpperCase())
      .filter(Boolean)
  );
  document.querySelectorAll(".country-chip").forEach((chip) => {
    chip.classList.toggle("active", active.has(chip.dataset.cc));
  });
}

async function loadCampaignsUI() {
  if (!el.selCampaign) return;
  const res = await apiFetch("/api/campaigns");
  const camps = await res.json();
  el.selCampaign.innerHTML = camps.map((c) => `<option value="${esc(c.id)}">${esc(c.name)}</option>`).join("");
  if (!camps.some((c) => c.id === state.activeCampaign)) {
    state.activeCampaign = camps[0]?.id || "default";
  }
  el.selCampaign.value = state.activeCampaign;
  if (el.btnDeleteCampaign) el.btnDeleteCampaign.disabled = camps.length <= 1;
}

function formatCountdown(sec) {
  const s = Math.max(0, Math.floor(sec));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (h > 0) return `${h}h ${String(m).padStart(2, "0")}m ${String(rem).padStart(2, "0")}s`;
  return `${String(m).padStart(2, "0")}m ${String(rem).padStart(2, "0")}s`;
}

function updateCountdownBadges() {
  if (!el.moneyPagesList) return;
  const rs = state.rotationStatus;
  el.moneyPagesList.querySelectorAll(".mp-row").forEach((row) => {
    const cd = row.querySelector(".mp-countdown");
    if (!cd) return;
    const url = row.querySelector(".mp-url")?.value.trim() || "";
    const enabled = row.querySelector(".mp-toggle")?.dataset.enabled !== "false";
    const dur = parseInt(row.querySelector(".mp-dur")?.value || "0", 10) || 0;
    if (!enabled) {
      cd.textContent = "Paused";
      cd.className = "mp-countdown badge badge-bot";
    } else if (!rs || !rs.has_timers || dur === 0) {
      cd.textContent = "No Timer";
      cd.className = "mp-countdown muted-text";
    } else if (rs.active_urls && rs.active_urls.includes(url)) {
      const js = state.jitterStatus;
      if (js && js.enabled && js.safe) {
        cd.textContent = "PAUSED (JITTER)";
        cd.className = "mp-countdown badge badge-shield";
      } else {
        const perSec = rs.per_url_remaining && rs.per_url_remaining[url] !== undefined
          ? rs.per_url_remaining[url]
          : rs.remaining_seconds;
        cd.textContent = dur > 0 ? `LIVE ${formatCountdown(perSec)}` : "LIVE (Always)";
        cd.className = "mp-countdown badge badge-human mono";
      }
    } else {
      cd.innerHTML = `Queued <button type="button" class="btn btn-primary btn-sm mp-go-live" style="padding:2px 6px;font-size:0.68rem;margin-left:4px;">Go Live</button>`;
      cd.className = "mp-countdown";
    }
  });
}

function renderLiveStrip() {
  if (!el.livePagesStrip) return;
  const rs = state.rotationStatus;
  const js = state.jitterStatus;
  const urls = rs?.active_urls || [];
  if (rs?.exhausted) {
    el.livePagesStrip.hidden = false;
    el.liveStripCount.innerHTML = `<span class="badge badge-bot">EXHAUSTED</span>`;
    el.liveStripItems.innerHTML = `
      <div class="live-chip" style="border-color:rgba(239,68,68,0.5);width:100%;justify-content:space-between;">
        <span class="text-bot"><strong>All Money Pages are exhausted</strong> (time cycle completed). Provide new Money Pages to continue.</span>
        <button type="button" id="btnAddNewMpFromStrip" class="btn btn-primary btn-sm">+ Add New Money Pages</button>
      </div>`;
    const addBtn = document.getElementById("btnAddNewMpFromStrip");
    if (addBtn) {
      addBtn.addEventListener("click", async () => {
        await loadRulesUI();
        el.rotatorModal.hidden = false;
      });
    }
    return;
  }
  if (!urls.length) {
    el.livePagesStrip.hidden = true;
    el.liveStripItems.innerHTML = "";
    return;
  }
  el.livePagesStrip.hidden = false;
  const jitterPaused = Boolean(js && js.enabled && js.safe);
  if (jitterPaused) {
    el.liveStripCount.innerHTML = `<span class="badge badge-shield">PAUSED BY JITTER (SAFE CYCLE ${formatCountdown(js.remaining_seconds || 0)})</span>`;
  } else if (js && js.enabled) {
    el.liveStripCount.innerHTML = `<span class="badge badge-human">JITTER ACTIVE: MONEY CYCLE (${formatCountdown(js.remaining_seconds || 0)})</span> &bull; ${urls.length} live`;
  } else {
    el.liveStripCount.textContent = `${urls.length} live`;
  }
  el.liveStripItems.innerHTML = urls.map((u) => {
    const sec = rs.per_url_remaining && rs.per_url_remaining[u] !== undefined
      ? rs.per_url_remaining[u]
      : null;
    let badge;
    if (jitterPaused) {
      badge = `<span class="badge badge-shield">PAUSED (JITTER)</span>`;
    } else {
      badge = rs.has_timers && sec !== null
        ? (sec > 0 ? `<span class="badge badge-human mono">${formatCountdown(sec)}</span>` : `<span class="badge badge-shield">ROTATING...</span>`)
        : `<span class="badge badge-human">LIVE</span>`;
    }
    return `<div class="live-chip" style="${jitterPaused ? "opacity:0.65;border-color:rgba(245,158,11,0.45);" : ""}">${badge}<span class="mono">${esc(u)}</span></div>`;
  }).join("");
}

function renderJitterBadge() {
  if (!el.jitterCountdownBadge) return;
  const js = state.jitterStatus;
  if (js && !js.enabled && js.scheduled) {
    el.jitterCountdownBadge.hidden = false;
    const sec = Math.max(0, js.auto_start_remaining || 0);
    const cycleSuffix = js.repeat_count > 0 && js.cycles_done > 0 ? ` (${js.cycles_done}/${js.repeat_count})` : "";
    el.jitterCountdownBadge.textContent = `AUTO-START IN ${formatCountdown(sec)}${cycleSuffix}`;
    el.jitterCountdownBadge.className = "badge badge-shield mono";
    return;
  }
  if (!js || !js.enabled) {
    el.jitterCountdownBadge.hidden = true;
    return;
  }
  el.jitterCountdownBadge.hidden = false;
  const sec = Math.max(0, js.remaining_seconds || 0);
  const cycleSuffix = js.repeat_count > 0 ? ` (${js.cycles_done || 1}/${js.repeat_count})` : "";
  if (js.safe) {
    el.jitterCountdownBadge.textContent = `SAFE CYCLE ${formatCountdown(sec)}${cycleSuffix}`;
    el.jitterCountdownBadge.className = "badge badge-shield mono";
  } else {
    el.jitterCountdownBadge.textContent = `MONEY CYCLE ${formatCountdown(sec)}${cycleSuffix}`;
    el.jitterCountdownBadge.className = "badge badge-human mono";
  }
}

function startCountdownTick() {
  if (state.countdownTimer) clearInterval(state.countdownTimer);
  state.countdownTimer = setInterval(() => {
    let needReload = false;
    const js = state.jitterStatus;
    const jitterPaused = Boolean(js && js.enabled && js.safe);
    const rs = state.rotationStatus;
    if (!jitterPaused && rs && rs.has_timers && rs.per_url_remaining) {
      for (const u of Object.keys(rs.per_url_remaining)) {
        if (rs.per_url_remaining[u] > 0) {
          rs.per_url_remaining[u] -= 1;
          if (rs.per_url_remaining[u] <= 0) needReload = true;
        } else {
          needReload = true;
        }
      }
      if (el.rotatorModal && !el.rotatorModal.hidden) updateCountdownBadges();
    }
    if (js && js.enabled) {
      if (js.remaining_seconds > 0) {
        js.remaining_seconds -= 1;
        if (js.remaining_seconds === 0) needReload = true;
      } else {
        needReload = true;
      }
      renderJitterBadge();
    } else if (js && js.scheduled) {
      if (js.auto_start_remaining > 0) {
        js.auto_start_remaining -= 1;
        if (js.auto_start_remaining === 0) needReload = true;
      } else {
        needReload = true;
      }
      renderJitterBadge();
    }
    renderLiveStrip();
    if (needReload) loadRulesUI().catch(() => {});
  }, 1000);
}

function renderMoneyPageRows(rulesList) {
  if (!el.moneyPagesList) return;
  const items = rulesList && rulesList.length ? rulesList : [{ url: "", enabled: true, duration_minutes: 0 }];
  el.moneyPagesList.innerHTML = items.map((item) => `
    <div class="inline-input mp-row" style="align-items:center;gap:6px;">
      <input type="url" class="mp-url" placeholder="https://your-worker.workers.dev/offer" value="${esc(item.url || "")}" style="flex:1;min-width:180px;" />
      <div class="mp-dur-wrap" title="Timer in minutes (0 = no timer)">
        <input type="text" inputmode="numeric" pattern="[0-9]*" class="mp-dur" value="${Number(item.duration_minutes || 0)}" placeholder="0" />
        <span class="mp-dur-unit">min</span>
      </div>
      <span class="mp-countdown muted-text" style="width:104px;text-align:center;">—</span>
      <button type="button" class="btn btn-sm mp-toggle ${item.enabled !== false ? "btn-success" : "btn-danger"}" data-enabled="${item.enabled !== false}">${item.enabled !== false ? "Active" : "Paused"}</button>
      <button type="button" class="btn btn-secondary btn-sm mp-del" title="Remove">&times;</button>
    </div>
  `).join("");
  updateCountdownBadges();
}

async function loadRulesUI() {
  const res = await apiFetch(`/api/rules?camp_id=${encodeURIComponent(state.activeCampaign)}`);
  const r = await res.json();
  el.inpCountries.value = r.target_country || "";
  if (el.selDeviceFilter) el.selDeviceFilter.value = r.device_filter || "ALL";
  if (el.btnToggleJsGate) {
    const on = Boolean(r.js_gate_enabled);
    el.btnToggleJsGate.textContent = on ? "JS Motion Gate: ON" : "JS Motion Gate: OFF";
    el.btnToggleJsGate.className = on ? "btn btn-success btn-sm" : "btn btn-secondary btn-sm";
    el.btnToggleJsGate.dataset.enabled = String(on);
  }
  if (el.btnToggleMacros) {
    const on = Boolean(r.require_site_macros);
    el.btnToggleMacros.textContent = on ? "Require Site/Spot: ON" : "Require Site/Spot: OFF";
    el.btnToggleMacros.className = on ? "btn btn-success btn-sm" : "btn btn-secondary btn-sm";
    el.btnToggleMacros.dataset.enabled = String(on);
  }
  const isNone = (r.allowed_countries || "").toUpperCase() === "NONE";
  const allowedSet = isNone
    ? new Set()
    : r.allowed_countries
      ? new Set(r.allowed_countries.split(",").map((s) => s.trim().toUpperCase()).filter(Boolean))
      : null;
  document.querySelectorAll(".country-chip").forEach((chip) => {
    const blocked = isNone || (allowedSet && !allowedSet.has(chip.dataset.cc));
    chip.disabled = Boolean(blocked);
    chip.style.opacity = blocked ? "0.35" : "1";
    chip.title = isNone
      ? "Country access disabled by Admin"
      : blocked ? `Rejected by Admin (Allowed: ${r.allowed_countries})` : "";
  });
  syncCountryChips();
  if (r.master_mode === "shield") {
    el.statusPill.textContent = "SHIELD MODE (PLAY SAFE)";
    el.statusPill.className = "badge badge-shield";
  } else {
    el.statusPill.textContent = "MONEY PLAY ACTIVE";
    el.statusPill.className = "badge badge-human";
  }
  el.btnToggleJitter.textContent = r.jitter_enabled ? "ON (Stealth)" : "OFF";
  el.btnToggleJitter.className = r.jitter_enabled ? "btn btn-success btn-sm" : "btn btn-secondary btn-sm";
  el.btnToggleJitter.dataset.enabled = String(r.jitter_enabled);
  if (el.inpJitterMin) el.inpJitterMin.value = r.jitter_min_seconds ?? 72;
  if (el.inpJitterMax) el.inpJitterMax.value = r.jitter_max_seconds ?? 132;
  if (el.inpJitterRatio) el.inpJitterRatio.value = r.jitter_safe_ratio_pct ?? 30;
  if (el.inpJitterAutoStart) el.inpJitterAutoStart.value = r.jitter_auto_start_minutes ?? 0;
  if (el.inpJitterRepeat) el.inpJitterRepeat.value = r.jitter_repeat_count ?? 0;
  el.rulesSummaryText.textContent = `${r.counts.subnets} subnets • ${r.counts.isps} ISPs • ${r.counts.referrers} refs`;
  state.rotationStatus = r.rotation_status || null;
  state.jitterStatus = r.jitter_status || null;
  if (el.safePageInput) el.safePageInput.value = r.safe_page || "index.html";
  if (el.inpBatchSize) el.inpBatchSize.value = r.live_batch_size ?? 1;
  renderMoneyPageRows(r.money_page_rules || []);
  renderLiveStrip();
  renderJitterBadge();
  startCountdownTick();
  state.whitelistIps = (r.whitelist_ips || []).map((x) => String(x).trim()).filter(Boolean);
  el.whitelistIpsInput.value = state.whitelistIps.join("\n");
}

async function refreshSummary() {
  if (!state.token) return;
  const params = new URLSearchParams({
    camp_id: state.activeCampaign || "default",
    decision: el.filterDecision.value,
    country: el.filterCountry.value,
    search: el.searchStream.value,
    limit: "100",
  });
  const res = await apiFetch(`/api/summary?${params.toString()}`);
  const d = await res.json();

  el.kpiTotal.textContent = d.kpis.total.toLocaleString();
  el.kpiUniqueIps.textContent = `${d.kpis.unique_ips.toLocaleString()} unique IPs`;
  el.kpiHumans.textContent = d.kpis.humans.toLocaleString();
  el.kpiBots.textContent = d.kpis.bots.toLocaleString();
  el.kpiPassRate.textContent = `${d.kpis.pass_rate}%`;

  // Populate country filter
  const curCountry = el.filterCountry.value;
  el.filterCountry.innerHTML = `<option value="ALL">All Countries</option>` +
    d.countries_list.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("");
  el.filterCountry.value = d.countries_list.includes(curCountry) ? curCountry : "ALL";

  // Charts
  upsertChart("chartTimeline", "bar", d.timeline.map((t) => t.hour), [
    { label: "Human", data: d.timeline.map((t) => t.human), backgroundColor: "#10b981" },
    { label: "Bot / Blocked", data: d.timeline.map((t) => t.bot), backgroundColor: "#ef4444" },
  ]);
  upsertChart("chartCountries", "bar", d.top_countries.map((c) => c.country), [
    { label: "Total", data: d.top_countries.map((c) => c.total), backgroundColor: "#3b82f6" },
    { label: "Human", data: d.top_countries.map((c) => c.human), backgroundColor: "#10b981" },
  ]);
  upsertChart("chartReasons", "bar", d.top_reasons.map((r) => r.reason), [
    { label: "Blocked Hits", data: d.top_reasons.map((r) => r.count), backgroundColor: "#f59e0b" },
  ], true);
  upsertChart("chartSites", "bar", d.top_sites.map((s) => s.site), [
    { label: "Human", data: d.top_sites.map((s) => s.human), backgroundColor: "#10b981" },
    { label: "Bot", data: d.top_sites.map((s) => s.bot), backgroundColor: "#ef4444" },
  ]);

  // Table
  const wlSet = new Set(state.whitelistIps || []);
  el.streamCount.textContent = `Showing latest ${d.rows.length} of ${d.kpis.total.toLocaleString()} hits`;
  el.streamBody.innerHTML = d.rows.map((r) => {
    const badge = r.decision === "HUMAN"
      ? `<span class="badge badge-human">HUMAN</span>`
      : `<span class="badge badge-bot">BOT</span>`;
    const isAllowed = wlSet.has(r.ip);
    const allowBtn = isAllowed
      ? `<button class="btn btn-success btn-sm" type="button" disabled title="IP is already in Whitelisted IPs">Allowed &#10003;</button>`
      : `<button class="btn btn-secondary btn-sm" data-quick="whitelist" data-val="${esc(r.ip)}">Allow IP</button>`;
    return `
      <tr>
        <td class="mono">${esc(r.timestamp)}</td>
        <td>${badge}</td>
        <td><span class="mono">${esc(r.ip)}</span><br/><span class="muted-text">${esc(r.country)} • ${esc(r.device_os)}</span></td>
        <td>${esc(r.isp)}</td>
        <td><strong>${esc(r.site)}</strong><br/><span class="muted-text">Spot: ${esc(r.spot_id)}</span></td>
        <td>${esc(r.reason)}</td>
        <td>
          <div class="inline-input">
            <button class="btn btn-secondary btn-sm" data-quick="subnet" data-val="${esc(r.ip)}">Block /24</button>
            ${allowBtn}
          </div>
        </td>
      </tr>`;
  }).join("");
}

async function loadAdminUsers() {
  if (!state.user || state.user.role !== "admin") return;
  try {
    const res = await apiFetch("/api/admin/users");
    const users = await res.json();
    const pendingCount = users.filter((u) => u.status === "pending").length;
    const activeCount = users.filter((u) => u.status === "active").length;
    const rejectedCount = users.filter((u) => u.status === "rejected").length;

    el.admTotalClients.textContent = String(users.length);
    el.admPendingClients.textContent = String(pendingCount);
    el.admActiveClients.textContent = String(activeCount);
    el.admRejectedClients.textContent = String(rejectedCount);

    const q = (el.admSearch?.value || "").trim().toLowerCase();
    const st = el.admStatusFilter?.value || "ALL";
    const filtered = users.filter((u) => {
      if (st !== "ALL" && u.status !== st) return false;
      if (q) {
        const hay = `${u.name} ${u.email} ${u.company || ""} ${u.plan || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!filtered.length) {
      el.admClientsBody.innerHTML = `<tr><td colspan="6" class="muted-text" style="text-align:center;padding:24px;">No matching client accounts.</td></tr>`;
      return;
    }

    el.admClientsBody.innerHTML = filtered.map((u) => {
      const badge = u.status === "active"
        ? `<span class="badge badge-human">ACTIVE</span>`
        : u.status === "rejected"
          ? `<span class="badge badge-bot">REJECTED</span>`
          : `<span class="badge badge-shield">PENDING</span>`;
      const modeBadge = u.master_mode === "shield"
        ? `<span class="badge badge-shield">SHIELD</span>`
        : `<span class="badge badge-human">MONEY</span>`;
      const expText = u.expires_at ? `Exp: ${esc(u.expires_at)}` : "No expiry";
      const lastLogin = u.last_login_at ? esc(u.last_login_at) : "Never";
      const lastLogout = u.last_logout_at ? esc(u.last_logout_at) : "—";
      const sessionBadge = u.is_online
        ? `<span class="badge badge-human" style="margin-top:4px;">Login</span>`
        : `<span class="badge badge-bot" style="margin-top:4px;">Logout</span>`;
      const CORE_COUNTRIES = ["DE", "AT", "CH", "US", "AU"];
      const rawAllowed = (u.allowed_countries || "").trim().toUpperCase();
      const allowedList = rawAllowed === "NONE"
        ? []
        : rawAllowed
          ? rawAllowed.split(",").map((s) => s.trim()).filter(Boolean)
          : [...CORE_COUNTRIES];

      const countryPillsHtml = CORE_COUNTRIES.map((cc) => {
        const isAllowed = allowedList.includes(cc);
        return `<button type="button" class="country-chip ${isAllowed ? "active" : ""}" data-adm-cc="${cc}" data-uid="${u.id}" data-curr="${esc(allowedList.join(","))}" title="${isAllowed ? "Allowed (click to Reject)" : "Rejected (click to Allow)"}">${cc}</button>`;
      }).join("");

      return `
        <tr>
          <td>
            <strong>${esc(u.name)}</strong> (${esc(u.company || "No Company")})<br/>
            <span class="muted-text">${esc(u.email)}</span><br/>
            <span class="mono muted-text">In: ${lastLogin} &bull; Out: ${lastLogout}</span><br/>
            ${sessionBadge}
          </td>
          <td>
            <strong>${esc(u.plan || "1 Month ($49)")}</strong><br/>
            <span class="mono muted-text">${expText}</span>
          </td>
          <td>
            <strong>${u.total_hits.toLocaleString()}</strong> hits (${u.pass_rate}% human)<br/>
            ${modeBadge} <span class="muted-text">${esc(u.target_country || "None")}</span>
          </td>
          <td>
            <div class="country-chips" style="margin-bottom:4px;">${countryPillsHtml}</div>
            <div class="inline-input">
              <button type="button" class="btn btn-secondary btn-sm" data-adm-cc-all="${u.id}">Allow All</button>
              <button type="button" class="btn btn-secondary btn-sm" data-adm-cc-none="${u.id}">Reject All</button>
            </div>
          </td>
          <td>${badge}</td>
          <td>
            <div class="inline-input" style="flex-wrap:wrap;">
              ${u.status !== "active" ? `<button class="btn btn-success btn-sm" data-user-act="active" data-uid="${u.id}">Activate</button>` : ""}
              ${u.status !== "rejected" ? `<button class="btn btn-secondary btn-sm" data-user-act="rejected" data-uid="${u.id}">Reject</button>` : ""}
              <button class="btn btn-outline btn-sm" data-user-renew="${u.id}">+30d</button>
              <button class="btn btn-primary btn-sm" data-user-inspect="${u.id}">Inspect</button>
              <button class="btn btn-danger btn-sm" data-user-del="${u.id}">Del</button>
            </div>
          </td>
        </tr>`;
    }).join("");
  } catch (err) {
    el.admTableStatus.textContent = err.message;
  }
}

async function bootDashboard() {
  el.authModal.hidden = true;
  el.landingView.hidden = true;
  if (state.timer) clearInterval(state.timer);

  if (state.user && state.user.role === "admin") {
    el.dashboardView.hidden = true;
    el.adminView.hidden = false;
    el.btnBackToAdmin.hidden = true;
    el.adminBadge.textContent = `Admin (${state.user.email})`;
    await loadAdminUsers();
    return;
  }

  el.adminView.hidden = true;
  el.dashboardView.hidden = false;
  el.btnBackToAdmin.hidden = !state.adminBackup;
  el.btnLogout.hidden = false;
  if (state.user) {
    el.userBadge.textContent = state.adminBackup
      ? `Inspecting: ${state.user.name} (${state.user.email})`
      : `${state.user.name} (${state.user.email})`;
    el.userBadge.hidden = false;
  }
  await loadCampaignsUI();
  await Promise.all([loadRulesUI(), refreshSummary()]);
  state.timer = setInterval(() => {
    if (el.chkAutoRefresh.checked && state.token) refreshSummary().catch(() => {});
  }, 5000);
}

// Landing & Auth Modal Triggers
el.btnNavSignIn.addEventListener("click", () => openAuthModal("login"));
el.btnHeroSignIn.addEventListener("click", () => openAuthModal("login"));
const btnFooterSignIn = document.getElementById("btnFooterSignIn");
if (btnFooterSignIn) {
  btnFooterSignIn.addEventListener("click", (e) => {
    e.preventDefault();
    openAuthModal("login");
  });
}
el.btnNavSignUp.addEventListener("click", () => openAuthModal("signup"));
el.btnHeroSignUp.addEventListener("click", () => openAuthModal("signup"));
el.btnCloseAuth.addEventListener("click", () => { el.authModal.hidden = true; });
el.authModal.addEventListener("click", (e) => {
  if (e.target === el.authModal) el.authModal.hidden = true;
});

// Auth Mode Switcher (separate Sign In vs Sign Up views)
function setAuthTab(mode) {
  const isLogin = mode === "login";
  el.loginForm.hidden = !isLogin;
  el.signupForm.hidden = isLogin;
  el.authTitle.textContent = isLogin ? "Sign In" : "Sign Up";
  if (el.authSub) {
    el.authSub.textContent = isLogin
      ? "Access your isolated CloakPulse workspace"
      : "Choose your plan & submit for fast admin activation";
  }
}
if (el.linkToSignUp) {
  el.linkToSignUp.addEventListener("click", (e) => {
    e.preventDefault();
    setAuthTab("signup");
  });
}
if (el.linkToSignIn) {
  el.linkToSignIn.addEventListener("click", (e) => {
    e.preventDefault();
    setAuthTab("login");
  });
}

el.loginForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  el.loginError.hidden = true;
  try {
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: el.loginEmail.value.trim(),
        password: el.loginPassword.value,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Invalid email or password");
    state.token = data.token;
    state.user = data.user;
    localStorage.setItem("cloak_dash_token", data.token);
    localStorage.setItem("cloak_dash_user", JSON.stringify(data.user));
    el.loginPassword.value = "";
    await bootDashboard();
  } catch (err) {
    el.loginError.textContent = err.message;
    el.loginError.hidden = false;
  }
});

document.querySelectorAll("[data-select-plan]").forEach((btn) => {
  btn.addEventListener("click", () => {
    if (el.signupPlan) el.signupPlan.value = btn.dataset.selectPlan;
    openAuthModal("signup");
  });
});

el.signupForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  el.signupError.hidden = true;
  el.signupSuccess.hidden = true;
  try {
    const res = await fetch("/api/signup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: el.signupName.value.trim(),
        company: el.signupCompany.value.trim(),
        email: el.signupEmail.value.trim(),
        plan: el.signupPlan ? el.signupPlan.value : "1 Month ($49)",
        password: el.signupPassword.value,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Could not create account");
    el.signupForm.reset();
    if (data.pending) {
      el.signupSuccess.textContent = data.message || "Account created! Pending admin activation.";
      el.signupSuccess.hidden = false;
      return;
    }
    state.token = data.token;
    state.user = data.user;
    localStorage.setItem("cloak_dash_token", data.token);
    localStorage.setItem("cloak_dash_user", JSON.stringify(data.user));
    await bootDashboard();
  } catch (err) {
    el.signupError.textContent = err.message;
    el.signupError.hidden = false;
  }
});

el.btnAdminLogout.addEventListener("click", logout);
el.btnAdminRefresh.addEventListener("click", loadAdminUsers);
el.admSearch.addEventListener("input", loadAdminUsers);
el.admStatusFilter.addEventListener("change", loadAdminUsers);

function renderLeadsTable(leads) {
  state.leadsCache = leads || [];
  if (!leads || !leads.length) {
    el.leadsTableBody.innerHTML = `<tr><td colspan="4" class="muted-text" style="text-align:center;padding:20px;">No leads saved yet. Click "Find Leads Now" above.</td></tr>`;
    return;
  }
  el.leadsTableBody.innerHTML = leads.map((l) => {
    const stBadge = l.status === "replied"
      ? `<span class="badge badge-human">REPLIED</span>`
      : l.status === "contacted"
        ? `<span class="badge badge-shield">CONTACTED</span>`
        : `<span class="badge badge-bot">NEW</span>`;
    return `
      <tr>
        <td>
          <strong>${esc(l.name)}</strong><br/>
          <span class="muted-text">${esc(l.snippet || "")}</span>
        </td>
        <td>
          <span class="mono">${esc(l.contact)}</span><br/>
          <a href="${esc(l.source_url)}" target="_blank" rel="noopener" style="color:#60a5fa;font-size:0.76rem;">Open Source</a>
        </td>
        <td>${stBadge}</td>
        <td>
          <div class="inline-input" style="flex-wrap:wrap;">
            <button type="button" class="btn btn-secondary btn-sm" data-lead-dm="${l.id}">Copy DM</button>
            <button type="button" class="btn btn-outline btn-sm" data-lead-st="contacted" data-lid="${l.id}">Contacted</button>
            <button type="button" class="btn btn-success btn-sm" data-lead-st="replied" data-lid="${l.id}">Replied</button>
            <button type="button" class="btn btn-danger btn-sm" data-lead-del="${l.id}">Del</button>
          </div>
        </td>
      </tr>`;
  }).join("");
}

if (el.btnAdminLeads) {
  el.btnAdminLeads.addEventListener("click", async () => {
    el.leadFinderModal.hidden = false;
    el.leadAgentStatus.textContent = "Loading saved leads...";
    try {
      const res = await apiFetch("/api/admin/leads");
      const rows = await res.json();
      el.leadAgentStatus.textContent = `${rows.length} saved lead(s). Click "Find Leads Now" to discover more.`;
      renderLeadsTable(rows);
    } catch (err) {
      el.leadAgentStatus.textContent = err.message;
    }
  });
}
if (el.btnCloseLeadFinder) {
  el.btnCloseLeadFinder.addEventListener("click", () => { el.leadFinderModal.hidden = true; });
}
if (el.leadFinderForm) {
  el.leadFinderForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    el.btnRunLeadAgent.disabled = true;
    el.leadAgentStatus.textContent = "Searching public web for media buyers & agencies...";
    try {
      const res = await apiFetch("/api/admin/find-leads", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          niche: el.leadNiche.value,
          country: el.leadCountry ? el.leadCountry.value : "us",
          custom_query: el.leadCustomQuery.value.trim(),
        }),
      });
      const d = await res.json();
      el.leadAgentStatus.textContent = d.error
        ? `Error: ${d.error}`
        : `Found ${d.found} public results (${d.added} new leads saved).`;
      renderLeadsTable(d.leads);
    } catch (err) {
      el.leadAgentStatus.textContent = err.message;
    } finally {
      el.btnRunLeadAgent.disabled = false;
    }
  });
}
if (el.leadsTableBody) {
  el.leadsTableBody.addEventListener("click", async (e) => {
    const dmBtn = e.target.closest("[data-lead-dm]");
    if (dmBtn) {
      const dm = `Hi! Saw your work with paid traffic campaigns. We built CloakPulse (${window.location.origin}/) to protect campaigns from suspension and block bot/scraper clicks in <1ms — separating real residential humans from ad-network review bots, 2,400+ datacenter subnets, and 130+ VPN/hosting ASNs (supports DE/AT/CH/US/AU, Desktop/Mobile, and 1-click index.php on your own domain). Plans start at $49/mo. Happy to set up a workspace for you to test!`;
      await navigator.clipboard.writeText(dm).catch(() => {});
      dmBtn.textContent = "Copied!";
      setTimeout(() => { dmBtn.textContent = "Copy DM"; }, 1500);
      return;
    }
    const stBtn = e.target.closest("[data-lead-st]");
    if (stBtn) {
      await apiFetch(`/api/admin/leads/${stBtn.dataset.lid}/status`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: stBtn.dataset.leadSt }),
      });
      const res = await apiFetch("/api/admin/leads");
      renderLeadsTable(await res.json());
      return;
    }
    const delBtn = e.target.closest("[data-lead-del]");
    if (delBtn) {
      await apiFetch(`/api/admin/leads/${delBtn.dataset.leadDel}`, { method: "DELETE" });
      const res = await apiFetch("/api/admin/leads");
      renderLeadsTable(await res.json());
    }
  });
}
if (el.btnExportLeadsCsv) {
  el.btnExportLeadsCsv.addEventListener("click", () => {
    const rows = state.leadsCache || [];
    if (!rows.length) return;
    const lines = ["Name,Channel,Contact,Source_URL,Status,Created_At"];
    for (const r of rows) {
      lines.push([r.name, r.channel, r.contact, r.source_url, r.status, r.created_at].map((v) => `"${String(v ?? "").replace(/"/g, '""')}"`).join(","));
    }
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cloakpulse_leads_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  });
}

if (el.btnAdminMarketing) {
  el.btnAdminMarketing.addEventListener("click", () => {
    if (el.adBrandUrl && !el.adBrandUrl.value) el.adBrandUrl.value = window.location.origin + "/";
    el.adStudioModal.hidden = false;
  });
}
if (el.btnCloseAdStudio) {
  el.btnCloseAdStudio.addEventListener("click", () => { el.adStudioModal.hidden = true; });
}
if (el.adStudioForm) {
  el.adStudioForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await apiFetch("/api/admin/generate-ad", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        platform: el.adPlatform.value,
        tone: el.adTone.value,
        brand_url: el.adBrandUrl.value.trim(),
        custom_note: el.adCustomNote.value.trim(),
      }),
    });
    const d = await res.json();
    el.adOutHeadline.value = d.headline || "";
    el.adOutCopy.value = d.post_copy || "";
    el.adOutDm.value = d.dm_script || "";
    el.adOutTips.textContent = d.targeting_tips ? `Targeting Tip: ${d.targeting_tips}` : "";
    el.adOutputBox.hidden = false;
  });
}
if (el.btnCopyAdPost) {
  el.btnCopyAdPost.addEventListener("click", async () => {
    await navigator.clipboard.writeText(el.adOutCopy.value).catch(() => {});
    el.btnCopyAdPost.textContent = "Copied!";
    setTimeout(() => { el.btnCopyAdPost.textContent = "Copy"; }, 1500);
  });
}
if (el.btnCopyAdDm) {
  el.btnCopyAdDm.addEventListener("click", async () => {
    await navigator.clipboard.writeText(el.adOutDm.value).catch(() => {});
    el.btnCopyAdDm.textContent = "Copied!";
    setTimeout(() => { el.btnCopyAdDm.textContent = "Copy"; }, 1500);
  });
}

if (el.btnAdminChangePass) {
  el.btnAdminChangePass.addEventListener("click", () => {
    el.admPassMsg.textContent = "";
    el.adminPassForm.reset();
    el.adminPassModal.hidden = false;
  });
}
if (el.btnCloseAdminPass) {
  el.btnCloseAdminPass.addEventListener("click", () => { el.adminPassModal.hidden = true; });
}
if (el.adminPassForm) {
  el.adminPassForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    el.admPassMsg.textContent = "Updating...";
    try {
      const res = await apiFetch("/api/admin/change-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          current_password: el.admCurrPass.value,
          new_password: el.admNewPass.value,
        }),
      });
      const d = await res.json();
      el.admPassMsg.textContent = d.message || "Password updated!";
      el.adminPassForm.reset();
    } catch (err) {
      el.admPassMsg.textContent = err.message;
    }
  });
}

el.btnAdminTestEmail.addEventListener("click", async () => {
  el.admTableStatus.textContent = "Sending test email...";
  try {
    const res = await apiFetch("/api/admin/test-email", { method: "POST" });
    const d = await res.json();
    el.admTableStatus.textContent = d.ok ? `Success: ${d.detail}` : `Failed: ${d.detail}`;
  } catch (err) {
    el.admTableStatus.textContent = err.message;
  }
});

el.admClientsBody.addEventListener("click", async (e) => {
  const actBtn = e.target.closest("[data-user-act]");
  if (actBtn) {
    await apiFetch(`/api/admin/users/${actBtn.dataset.uid}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: actBtn.dataset.userAct }),
    });
    await loadAdminUsers();
    return;
  }
  const renewBtn = e.target.closest("[data-user-renew]");
  if (renewBtn) {
    await apiFetch(`/api/admin/users/${renewBtn.dataset.userRenew}/renew`, { method: "POST" });
    await loadAdminUsers();
    return;
  }
  const ccBtn = e.target.closest("[data-adm-cc]");
  if (ccBtn) {
    const cc = ccBtn.dataset.admCc;
    const list = (ccBtn.dataset.curr || "").split(",").map((s) => s.trim()).filter(Boolean);
    const idx = list.indexOf(cc);
    if (idx >= 0) list.splice(idx, 1);
    else list.push(cc);
    const nextVal = list.length ? list.join(",") : "NONE";
    await apiFetch(`/api/admin/users/${ccBtn.dataset.uid}/countries`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ allowed_countries: nextVal }),
    });
    await loadAdminUsers();
    return;
  }
  const ccAllBtn = e.target.closest("[data-adm-cc-all]");
  if (ccAllBtn) {
    await apiFetch(`/api/admin/users/${ccAllBtn.dataset.admCcAll}/countries`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ allowed_countries: "DE,AT,CH,US,AU" }),
    });
    await loadAdminUsers();
    return;
  }
  const ccNoneBtn = e.target.closest("[data-adm-cc-none]");
  if (ccNoneBtn) {
    await apiFetch(`/api/admin/users/${ccNoneBtn.dataset.admCcNone}/countries`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ allowed_countries: "NONE" }),
    });
    await loadAdminUsers();
    return;
  }
  const inspBtn = e.target.closest("[data-user-inspect]");
  if (inspBtn) {
    const res = await apiFetch(`/api/admin/users/${inspBtn.dataset.userInspect}/impersonate`, { method: "POST" });
    const data = await res.json();
    state.adminBackup = { token: state.token, user: state.user };
    state.token = data.token;
    state.user = data.user;
    await bootDashboard();
    return;
  }
  const delBtn = e.target.closest("[data-user-del]");
  if (delBtn && window.confirm("Delete this client account?")) {
    await apiFetch(`/api/admin/users/${delBtn.dataset.userDel}`, { method: "DELETE" });
    await loadAdminUsers();
  }
});

el.btnBackToAdmin.addEventListener("click", async () => {
  if (!state.adminBackup) return;
  state.token = state.adminBackup.token;
  state.user = state.adminBackup.user;
  state.adminBackup = null;
  await bootDashboard();
});

el.btnLogout.addEventListener("click", logout);

el.btnModeNormal.addEventListener("click", async () => {
  await apiFetch("/api/rules", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ camp_id: state.activeCampaign, master_mode: "normal" }) });
  await loadRulesUI();
});

el.btnModeShield.addEventListener("click", async () => {
  await apiFetch("/api/rules", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ camp_id: state.activeCampaign, master_mode: "shield" }) });
  await loadRulesUI();
});

if (el.selCampaign) {
  el.selCampaign.addEventListener("change", async () => {
    state.activeCampaign = el.selCampaign.value;
    localStorage.setItem("cloak_active_campaign", state.activeCampaign);
    await Promise.all([loadRulesUI(), refreshSummary()]);
  });
}

if (el.btnNewCampaign) {
  el.btnNewCampaign.addEventListener("click", async () => {
    const name = window.prompt("New campaign name (e.g. Germany Desktop):", "");
    if (!name || !name.trim()) return;
    const res = await apiFetch("/api/campaigns", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: name.trim() }),
    });
    const created = await res.json();
    state.activeCampaign = created.id;
    localStorage.setItem("cloak_active_campaign", state.activeCampaign);
    await loadCampaignsUI();
    await Promise.all([loadRulesUI(), refreshSummary()]);
  });
}

if (el.btnDeleteCampaign) {
  el.btnDeleteCampaign.addEventListener("click", async () => {
    const campId = state.activeCampaign;
    const campName = el.selCampaign?.selectedOptions?.[0]?.textContent || campId;
    const ok = window.confirm(
      `WARNING: Delete campaign "${campName}"?\n\nThis will permanently remove its Safe Page, Money Pages, Jitter rules, and Campaign Link. This cannot be undone.`
    );
    if (!ok) return;
    try {
      const res = await apiFetch(`/api/campaigns/${encodeURIComponent(campId)}`, { method: "DELETE" });
      const data = await res.json();
      state.activeCampaign = data.next_id || "default";
      localStorage.setItem("cloak_active_campaign", state.activeCampaign);
      await loadCampaignsUI();
      await Promise.all([loadRulesUI(), refreshSummary()]);
    } catch (err) {
      alert(err.message || "Could not delete campaign");
    }
  });
}

if (el.selDeviceFilter) {
  el.selDeviceFilter.addEventListener("change", async () => {
    await apiFetch("/api/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ camp_id: state.activeCampaign, device_filter: el.selDeviceFilter.value }),
    });
    await loadRulesUI();
  });
}

if (el.btnToggleJsGate) {
  el.btnToggleJsGate.addEventListener("click", async () => {
    const nextVal = el.btnToggleJsGate.dataset.enabled !== "true";
    await apiFetch("/api/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ camp_id: state.activeCampaign, js_gate_enabled: nextVal }),
    });
    await loadRulesUI();
  });
}

if (el.btnToggleMacros) {
  el.btnToggleMacros.addEventListener("click", async () => {
    const nextVal = el.btnToggleMacros.dataset.enabled !== "true";
    await apiFetch("/api/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ camp_id: state.activeCampaign, require_site_macros: nextVal }),
    });
    await loadRulesUI();
  });
}

if (el.btnDownloadConnector) {
  el.btnDownloadConnector.addEventListener("click", async () => {
    const res = await apiFetch(`/api/connector-php?camp_id=${encodeURIComponent(state.activeCampaign)}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "index.php";
    a.click();
    URL.revokeObjectURL(url);
  });
}

if (el.btnDownloadLogsCsv) {
  el.btnDownloadLogsCsv.addEventListener("click", async () => {
    const res = await apiFetch(`/api/logs/download?camp_id=${encodeURIComponent(state.activeCampaign || "default")}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `traffic_log_${state.activeCampaign || "default"}_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  });
}

if (el.btnDeleteLogs) {
  el.btnDeleteLogs.addEventListener("click", async () => {
    const campName = el.selCampaign?.selectedOptions?.[0]?.textContent || state.activeCampaign || "default";
    const ok = window.confirm(`Delete all traffic logs for "${campName}"?\n\nThis will clear KPIs, charts, and Live Traffic Stream for this campaign.`);
    if (!ok) return;
    await apiFetch(`/api/logs?camp_id=${encodeURIComponent(state.activeCampaign || "default")}`, { method: "DELETE" });
    await refreshSummary();
  });
}

document.querySelectorAll(".country-chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    const code = chip.dataset.cc;
    const list = (el.inpCountries.value || "")
      .split(",")
      .map((s) => s.trim().toUpperCase())
      .filter(Boolean);
    const idx = list.indexOf(code);
    if (idx >= 0) list.splice(idx, 1);
    else list.push(code);
    el.inpCountries.value = list.join(",");
    syncCountryChips();
  });
});

el.inpCountries.addEventListener("input", syncCountryChips);

el.btnSaveCountries.addEventListener("click", async () => {
  await apiFetch("/api/rules", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ camp_id: state.activeCampaign, target_country: el.inpCountries.value }) });
  await loadRulesUI();
});

el.btnToggleJitter.addEventListener("click", async () => {
  const nextVal = el.btnToggleJitter.dataset.enabled !== "true";
  await apiFetch("/api/rules", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ camp_id: state.activeCampaign, jitter_enabled: nextVal }) });
  await loadRulesUI();
});

if (el.btnSaveJitter) {
  el.btnSaveJitter.addEventListener("click", async () => {
    await apiFetch("/api/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        camp_id: state.activeCampaign,
        jitter_min_seconds: parseInt(el.inpJitterMin.value, 10) || 72,
        jitter_max_seconds: parseInt(el.inpJitterMax.value, 10) || 132,
        jitter_safe_ratio_pct: parseInt(el.inpJitterRatio.value, 10) || 30,
        jitter_auto_start_minutes: Math.max(0, parseInt(el.inpJitterAutoStart?.value, 10) || 0),
        jitter_repeat_count: Math.max(0, parseInt(el.inpJitterRepeat?.value, 10) || 0),
      }),
    });
    await loadRulesUI();
  });
}

el.streamBody.addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-quick]");
  if (!btn) return;
  const orig = btn.textContent;
  await apiFetch("/api/rules/quick-action", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      camp_id: state.activeCampaign || "default",
      kind: btn.dataset.quick,
      value: btn.dataset.val,
    }),
  });
  await loadRulesUI();
  if (btn.dataset.quick === "whitelist") {
    await refreshSummary();
  } else {
    btn.textContent = "Blocked ✓";
    setTimeout(() => { btn.textContent = orig; }, 1500);
  }
});

el.searchStream.addEventListener("input", refreshSummary);
el.filterDecision.addEventListener("change", refreshSummary);
el.filterCountry.addEventListener("change", refreshSummary);

if (el.btnOpenRemoteModal) {
  el.btnOpenRemoteModal.addEventListener("click", async () => {
    el.remoteModal.hidden = false;
    const cfg = await (await apiFetch("/api/remote/config")).json();
    el.remoteUrlInput.value = cfg.log_url || "";
    el.remoteStatus.textContent = cfg.last_sync ? `Last sync: ${cfg.last_sync}` : "";
  });
}
el.btnCloseRemote.addEventListener("click", () => { el.remoteModal.hidden = true; });
el.remoteForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  el.remoteStatus.textContent = "Syncing...";
  try {
    const res = await apiFetch("/api/remote/sync", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ log_url: el.remoteUrlInput.value }),
    });
    const d = await res.json();
    el.remoteStatus.textContent = `Synced ${d.rows} rows at ${d.last_sync}`;
    await refreshSummary();
  } catch (err) {
    el.remoteStatus.textContent = err.message;
  }
});

el.btnOpenRotatorModal.addEventListener("click", () => { el.rotatorModal.hidden = false; });
el.btnCloseRotator.addEventListener("click", () => { el.rotatorModal.hidden = true; });
if (el.btnAddMoneyPage) {
  el.btnAddMoneyPage.addEventListener("click", () => {
    const row = document.createElement("div");
    row.className = "inline-input mp-row";
    row.style.cssText = "align-items:center;gap:6px;";
    row.innerHTML = `
      <input type="url" class="mp-url" placeholder="https://your-worker.workers.dev/offer" style="flex:1;min-width:180px;" />
      <div class="mp-dur-wrap" title="Timer in minutes (0 = no timer)">
        <input type="text" inputmode="numeric" pattern="[0-9]*" class="mp-dur" value="0" placeholder="0" />
        <span class="mp-dur-unit">min</span>
      </div>
      <span class="mp-countdown muted-text" style="width:104px;text-align:center;">No Timer</span>
      <button type="button" class="btn btn-sm mp-toggle btn-success" data-enabled="true">Active</button>
      <button type="button" class="btn btn-secondary btn-sm mp-del" title="Remove">&times;</button>
    `;
    el.moneyPagesList.appendChild(row);
  });
}

async function saveRotatorRules(closeModal = false) {
  const mpRules = [];
  if (el.moneyPagesList) {
    el.moneyPagesList.querySelectorAll(".mp-row").forEach((row) => {
      const url = row.querySelector(".mp-url")?.value.trim();
      if (!url) return;
      const enabled = row.querySelector(".mp-toggle")?.dataset.enabled !== "false";
      const dur = parseInt(row.querySelector(".mp-dur")?.value || "0", 10) || 0;
      mpRules.push({ url, enabled, duration_minutes: Math.max(0, dur) });
    });
  }
  await apiFetch("/api/rules", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      camp_id: state.activeCampaign,
      safe_page: el.safePageInput ? el.safePageInput.value.trim() : "index.html",
      live_batch_size: el.inpBatchSize ? (parseInt(el.inpBatchSize.value, 10) || 1) : 1,
      money_page_rules: mpRules,
      whitelist_ips: el.whitelistIpsInput.value.split("\n"),
    }),
  });
  if (closeModal) el.rotatorModal.hidden = true;
  await loadRulesUI();
}

if (el.moneyPagesList) {
  el.moneyPagesList.addEventListener("click", async (e) => {
    const goBtn = e.target.closest(".mp-go-live");
    if (goBtn) {
      const url = goBtn.closest(".mp-row")?.querySelector(".mp-url")?.value.trim();
      if (!url) return;
      try {
        await apiFetch("/api/rules/activate-money-page", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ camp_id: state.activeCampaign, url }),
        });
        await loadRulesUI();
      } catch (err) {
        alert(err.message || "Click Save Rules first to activate this URL.");
      }
      return;
    }
    const tog = e.target.closest(".mp-toggle");
    if (tog) {
      const next = tog.dataset.enabled !== "true";
      tog.dataset.enabled = String(next);
      tog.textContent = next ? "Active" : "Paused";
      tog.className = `btn btn-sm mp-toggle ${next ? "btn-success" : "btn-danger"}`;
      await saveRotatorRules(false);
      return;
    }
    const del = e.target.closest(".mp-del");
    if (del) {
      const row = del.closest(".mp-row");
      const rows = el.moneyPagesList.querySelectorAll(".mp-row");
      if (rows.length > 1) {
        row.remove();
      } else {
        row.querySelector(".mp-url").value = "";
        row.querySelector(".mp-dur").value = "0";
      }
      await saveRotatorRules(false);
    }
  });
}

el.rotatorForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  await saveRotatorRules(true);
});

el.btnOpenRotatorModal.addEventListener("click", async () => {
  await loadRulesUI();
  el.rotatorModal.hidden = false;
});

if (state.token) {
  bootDashboard().catch(logout);
} else {
  el.dashboardView.hidden = true;
  el.landingView.hidden = false;
  el.authModal.hidden = true;
  loadPublicStats();
}
