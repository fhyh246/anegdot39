const state = {
  token: localStorage.getItem("bbs_token") || "",
  user: null,
  tab: "dash",
  mode: "basic",
  currentScan: null,
  liveScanId: Number(localStorage.getItem("bbs_live_scan") || 0) || null,
  es: null,
  logTool: "all",
  logBuckets: {},
};

const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];

const MODE_RU = { basic: "Базовый", advanced: "Расширенный", deep: "Глубокий" };
const STATUS_RU = {
  queued: "В очереди", running: "Идёт", done: "Готово",
  error: "Ошибка", canceled: "Отменено", pending: "Ждёт",
  skipped: "Пропуск", disabled: "Пропущено: выключено в настройках",
};
const SEV_RU = {
  Critical: "Критический", High: "Высокий", Medium: "Средний",
  Low: "Низкий", Informational: "Инфо",
};

async function api(path, opts = {}) {
  const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  const res = await fetch(path, { ...opts, headers });
  if (res.status === 401) {
    logout(false);
    throw new Error("Требуется вход");
  }
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!res.ok) throw new Error((data && data.detail) || res.statusText || "Ошибка");
  return data;
}

function showLogin() {
  $("#view-login").classList.add("active");
  $("#topbar").hidden = true;
  $("#main").hidden = true;
  $("#tabbar").hidden = true;
}

function openReportLink() {
  const match = /^#report=([0-9]+)$/.exec(window.location.hash);
  if (!match || !state.user) return false;
  history.replaceState(null, "", window.location.pathname + window.location.search);
  openScan(Number(match[1]));
  return true;
}
window.addEventListener("hashchange", openReportLink);

function showApp() {
  $("#view-login").classList.remove("active");
  $("#topbar").hidden = false;
  $("#main").hidden = false;
  $("#tabbar").hidden = false;
  setTab(state.tab);
  openReportLink();
  if (window.BlackboxMonitor) window.BlackboxMonitor.openFromLocation();
  if (window.BlackboxFix) window.BlackboxFix.openFromLocation();
}

function logout(callApi = true) {
  if (window.BlackboxAI) window.BlackboxAI.reset();
  if (callApi && state.token) api("/api/logout", { method: "POST" }).catch(() => {});
  state.token = "";
  localStorage.removeItem("bbs_token");
  if (state.es) { state.es.close(); state.es = null; }
  showLogin();
}

$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("#login-error");
  err.hidden = true;
  try {
    const data = await api("/api/login", {
      method: "POST",
      body: JSON.stringify({
        username: $("#login-user").value.trim(),
        password: $("#login-pass").value,
      }),
    });
    state.token = data.token;
    localStorage.setItem("bbs_token", data.token);
    state.user = data.username;
    showApp();
  } catch (ex) {
    err.textContent = ex.message;
    err.hidden = false;
  }
});

$("#btn-logout").addEventListener("click", () => logout(true));

$$("#tabbar .tab").forEach((btn) => {
  btn.addEventListener("click", () => setTab(btn.dataset.tab));
});

function setTab(tab, skipAiLoad = false) {
  if (window.BlackboxMonitor && tab !== "monitor") window.BlackboxMonitor.leave();
  state.tab = tab;
  $$("#tabbar .tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  $$("#main .view").forEach((v) => v.classList.remove("active"));
  const map = {
    dash: "view-dash",
    new: "view-new",
    history: "view-history",
    report: "view-report",
    server: "view-server",
    settings: "view-settings",
    power: "view-power",
    site: "view-site",
    monitor: "view-monitor",
    ai: "view-ai",
  };
  const id = map[tab] || "view-dash";
  $(`#${id}`).classList.add("active");
  if (tab === "site") {
    $$("#tabbar .tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === "dash"));
  }
  // subpages (power) keep "Ещё" highlighted
  if (tab === "power") {
    $$("#tabbar .tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === "settings"));
  }
  if (tab === "dash") renderDash();
  if (tab === "new") renderNew(false);
  if (tab === "history") renderHistory();
  if (tab === "server") renderServer();
  if (tab === "settings") renderSettings();
  if (tab === "power") renderPower();
  if (tab !== "ai" && window.BlackboxAI) window.BlackboxAI.leave();
  if (tab === "ai" && window.BlackboxAI && !skipAiLoad) window.BlackboxAI.open();
  if (tab === "monitor") {
    $$("#tabbar .tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === "settings"));
    if (window.BlackboxMonitor) window.BlackboxMonitor.render();
  }
}

async function renderDash() {
  const el = $("#view-dash");
  if (!el.dataset.ready) el.innerHTML = "<h2>Дашборд</h2><div class='skeleton'></div><div class='skeleton'></div><div class='skeleton'></div>";
  try {
    const d = await api("/api/dashboard");
    el.innerHTML = `
      <h2>Дашборд</h2>
      <button type="button" class="ai-dash" data-ai-action="open"><span class="ai-dash-icon">✦</span><span><b>ИИ-помощник</b><small>Спросить о ваших сайтах и отчётах</small></span><span class="ai-dash-arrow">›</span></button>
      <div class="cards dash-cards">
        <div class="card rise" style="--i:0"><div class="num">${d.sites_scanned}</div><div class="lbl">Сканов всего</div></div>
        <div class="card rise" style="--i:1"><div class="num">${d.findings_total}</div><div class="lbl">Находок всего</div></div>
        <div class="card rise" style="--i:2"><div class="num">${d.critical_high}</div><div class="lbl">Critical / High</div></div>
        <div class="card rise" style="--i:3"><div class="num">${d.sites_unique ?? d.server.active_scans}</div><div class="lbl">Сайтов</div></div>
      </div>
      <p class="muted dash-note">Статистика за всё время — удаление из истории её не сбрасывает.</p>
      <div id="dash-resume"></div>
      <h3 style="margin-top:18px">Сейчас</h3>
      <div class="list" id="dash-active"></div>
      <h3 style="margin-top:18px">Сайты</h3>
      <div class="list" id="dash-sites"></div>
      <h3 style="margin-top:18px">Последние в истории</h3>
      <div class="list" id="dash-recent"></div>
    `;
    const act = $("#dash-active");
    const live = (d.active || []).filter((x) => ["queued", "running"].includes(x.status));
    const resume = $("#dash-resume");
    if (live.length) {
      const a = live[0];
      state.currentScan = a;
      state.liveScanId = a.id;
      localStorage.setItem("bbs_live_scan", String(a.id));
      resume.innerHTML = `<button class="btn primary" id="btn-resume-scan">▶ Вернуться к скану #${a.id} (${a.progress || 0}%)</button>
        <p class="muted">${escapeHtml(a.target_url)} · ${MODE_RU[a.mode] || a.mode}</p>`;
      $("#btn-resume-scan").addEventListener("click", () => { setTab("new"); });
    } else {
      resume.innerHTML = "";
    }
    if (!d.active.length) act.innerHTML = "<p class='muted'>Нет активных сканов</p>";
    else act.innerHTML = d.active.map((s) => scanItem(s, { delete: false })).join("");
    const sitesEl = $("#dash-sites");
    const sites = d.sites || [];
    sitesEl.innerHTML = sites.map(siteCard).join("") || "<p class='muted'>Пока нет сканов</p>";
    $$("#dash-sites .site-card").forEach(bindSiteCard);
    $("#dash-recent").innerHTML = d.recent.map((s) => scanItem(s, { delete: false })).join("") || "<p class='muted'>Пока пусто</p>";
    $$("#dash-active .item, #dash-recent .item").forEach(bindScanOpen);
    if (window.BlackboxMonitor) window.BlackboxMonitor.addDashboardLink(el);
    el.dataset.ready = "1";
  } catch (ex) {
    el.innerHTML = `<h2>Дашборд</h2><p class="error">${ex.message}</p>`;
  }
}

function scanItem(s, opts) {
  const withDel = !!(opts && opts.delete);
  return `<div class="item card-soft" data-id="${s.id}">
    <div class="item-main">
      <div class="title">${escapeHtml(s.target_url)}</div>
      <div class="sub">${MODE_RU[s.mode] || s.mode} · ${fmtDate(s.started_at)} · #${s.id}</div>
    </div>
    <div class="item-actions">
      ${gradeBadge(s)}
      <span class="badge ${s.status}">${STATUS_RU[s.status] || s.status}</span>
      ${withDel ? `<button type="button" class="icon-btn danger btn-del-scan" title="Удалить" aria-label="Удалить"><span aria-hidden="true">×</span></button>` : `<span class="chev" aria-hidden="true">›</span>`}
    </div>
  </div>`;
}

function bindScanOpen(node) {
  node.querySelector(".item-main")?.addEventListener("click", () => openScan(Number(node.dataset.id)));
  node.querySelector(".btn-del-scan")?.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    const id = Number(node.dataset.id);
    if (!confirm(`Удалить скан #${id} из истории?`)) return;
    try {
      await api(`/api/scans/${id}`, { method: "DELETE" });
      if (state.liveScanId === id) {
        localStorage.removeItem("bbs_live_scan");
        state.liveScanId = null;
        state.currentScan = null;
      }
      node.classList.add("leaving");
      setTimeout(() => {
        node.remove();
        toast(`Скан #${id} удалён`);
        if (state.tab === "dash") renderDash();
      }, 280);
    } catch (ex) {
      toast(ex.message);
    }
  });
}

async function renderNew(force) {
  const el = $("#view-new");
  if (!force) {
    el.innerHTML = `<h2>Скан</h2><p class="muted">Проверяю активные сканы на сервере…</p>`;
    let liveId = (state.currentScan && ["queued", "running"].includes(state.currentScan.status))
      ? state.currentScan.id
      : state.liveScanId;
    try {
      const d = await api("/api/dashboard");
      const actives = (d.active || []).filter((x) => ["queued", "running"].includes(x.status));
      const a = actives[0];
      if (a) {
        state.currentScan = a;
        state.liveScanId = a.id;
        localStorage.setItem("bbs_live_scan", String(a.id));
        liveId = a.id;
      }
      const avg = d.avg_duration || {};
      state._etaHint = (avg.basic || avg.advanced || avg.deep)
        ? `Оценка: базовый ≈ ${fmtSec(avg.basic || 120)}, расширенный ≈ ${fmtSec(avg.advanced || 400)}, глубокий ≈ ${fmtSec(avg.deep || 1800)}`
        : null;
    } catch (ex) {
      el.innerHTML = `<h2>Скан</h2><p class="error">Не смог проверить активные: ${escapeHtml(ex.message)}</p>
        <button class="btn secondary" id="btn-retry-live">Повторить</button>`;
      $("#btn-retry-live")?.addEventListener("click", () => renderNew(false));
      return;
    }
    if (liveId) {
      renderLive(el, liveId);
      return;
    }
  }
  el.innerHTML = `
    <h2>Новое сканирование</h2>
    <label>URL сайта
      <input id="scan-url" placeholder="https://example.com" inputmode="url"/>
    </label>
    <div class="modes">
      ${modeCard("basic", "Базовый", "Быстро: заголовки, порты, чувствительные пути, fingerprint. Обычно несколько минут.")}
      ${modeCard("advanced", "Расширенный", "Базовый + crawl, Nuclei, TLS. Глубже, дольше.")}
      ${modeCard("deep", "Глубокий", "Максимум: Nikto, расширенные шаблоны и порты. Есть лимиты времени и нагрузки.")}
    </div>
    <label class="no-cache-option"><input type="checkbox" id="scan-no-cache"/><span>Без кэша</span></label>
    <p class="muted" id="eta-hint">${state._etaHint || "Оценка времени появится после первых сканов."}</p>
    <button class="btn primary" id="btn-start">Запустить</button>
    <p id="scan-error" class="error" hidden></p>
    <p class="muted" style="margin-top:12px">Сканируются только домены из белого списка (Настройки).</p>
  `;
  $$(".mode").forEach((m) => {
    m.classList.toggle("active", m.dataset.mode === state.mode);
    m.addEventListener("click", () => {
      state.mode = m.dataset.mode;
      $$(".mode").forEach((x) => x.classList.toggle("active", x.dataset.mode === state.mode));
    });
  });
  $("#btn-start").addEventListener("click", startScan);
}

function modeCard(id, title, desc) {
  return `<button type="button" class="mode ${state.mode === id ? "active" : ""}" data-mode="${id}">
    <strong>${title}</strong><span class="muted">${desc}</span></button>`;
}

async function startScan() {
  const err = $("#scan-error");
  err.hidden = true;
  const url = $("#scan-url").value.trim();
  try {
    const data = await api("/api/scans", {
      method: "POST",
      body: JSON.stringify({ url, mode: state.mode, no_cache: !!$("#scan-no-cache")?.checked }),
    });
    state.currentScan = { id: data.id, status: "queued" };
    state.liveScanId = data.id;
    localStorage.setItem("bbs_live_scan", String(data.id));
    renderLive($("#view-new"), data.id);
  } catch (ex) {
    err.textContent = ex.message;
    err.hidden = false;
  }
}

function renderLive(el, scanId) {
  el.innerHTML = `
    <h2>Сканирование #${scanId}</h2>
    <div class="progress-wrap">
      <div style="display:flex;justify-content:space-between;margin-bottom:6px">
        <span id="live-step" class="muted">Подготовка…</span>
        <span id="live-pct">0%</span>
      </div>
      <div class="bar"><i id="live-bar"></i></div>
      <p id="live-eta" class="muted" style="margin-top:8px"></p>
      <p id="live-tool" style="margin-top:6px"></p>
    </div>
    <div class="row">
      <button class="btn secondary" id="btn-cancel">Отменить</button>
      <button class="btn secondary" id="btn-open-report" hidden>Отчёт</button>
    </div>
    <div class="sev-row" id="live-sev">
      ${["Critical","High","Medium","Low","Informational"].map((k) =>
        `<button type="button" class="sev-chip ${k}" data-sev="${k}"><b id="sev-${k}">0</b><span>${SEV_RU[k] || k}</span></button>`).join("")}
    </div>
    <div id="live-important-wrap" hidden>
      <h3 class="imp-title">Важное прямо сейчас</h3>
      <div id="live-important"></div>
    </div>
    <h3>Находки в прямом эфире <span id="live-fc" class="muted"></span></h3>
    <p class="muted" id="live-empty">Пока ничего. Новые находки появятся здесь сразу, как инструмент их поймает, нажми на карточку, чтобы раскрыть детали.</p>
    <div id="live-findings"></div>
    <h3>Этапы</h3>
    <ul class="steps" id="live-steps"></ul>
    <h3>Живые логи</h3>
    <div class="tool-tabs" id="log-tools"></div>
    <div class="log" id="live-log"></div>
  `;
  state.liveScanId = scanId;
  localStorage.setItem("bbs_live_scan", String(scanId));
  state.liveSev = { Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 };
  state.liveFilter = null;
  state.logTool = "all";
  state.logBuckets = { all: [] };
  state.seenLogIds = new Set();
  paintLogTools();
  $$("#live-sev .sev-chip").forEach((b) => b.addEventListener("click", () => {
    state.liveFilter = state.liveFilter === b.dataset.sev ? null : b.dataset.sev;
    $$("#live-sev .sev-chip").forEach((x) => x.classList.toggle("on", x.dataset.sev === state.liveFilter));
    $$("#live-findings .finding").forEach((c) => {
      c.hidden = !!state.liveFilter && c.dataset.sev !== state.liveFilter;
    });
  }));
  $("#btn-cancel").addEventListener("click", async () => {
    const b = $("#btn-cancel");
    b.disabled = true;
    b.textContent = "Останавливаю…";
    try {
      await api(`/api/scans/${scanId}/cancel`, { method: "POST" });
    } catch (ex) {
      b.disabled = false;
      b.textContent = "Отменить";
      toast(ex.message);
    }
  });
  $("#btn-open-report").addEventListener("click", () => openScan(scanId));
  attachSSE(scanId);
}

function attachSSE(scanId) {
  if (state.es) state.es.close();
  const es = new EventSource(`/api/scans/${scanId}/events?token=${encodeURIComponent(state.token)}`);
  state.liveSeeded = false;
  state.es = es;
  const logEl = () => $("#live-log");
  es.addEventListener("update", (ev) => {
    const data = JSON.parse(ev.data);
    const s = data.scan;
    state.currentScan = s;
    if (!$("#live-bar")) return;
    $("#live-bar").style.width = `${s.progress || 0}%`;
    $("#live-pct").textContent = `${s.progress || 0}%`;
    $("#live-step").textContent = s.current_step || STATUS_RU[s.status] || s.status;
    if (s.current_tool_ru) {
      $("#live-tool").textContent = `Сейчас: ${s.current_tool_ru}`;
    }
    if (s.eta_seconds && s.status === "running") {
      const left = Math.max(0, s.eta_seconds - estimateElapsed(s));
      $("#live-eta").textContent = `Оценка остатка ≈ ${fmtSec(left)} (по истории режима)`;
    } else {
      $("#live-eta").textContent = "";
    }
    if (data.steps) {
      $("#live-steps").innerHTML = data.steps.map((st) => `
        <li><span class="dot ${st.status}"></span>
          <div><div>${escapeHtml(st.name)}${st.cached ? ' <span class="cache-label">из кэша</span>' : ""}</div>
          <div class="muted">${STATUS_RU[st.status] || st.status} · ${escapeHtml(st.tool)}</div></div>
        </li>`).join("");
    }
    if (data.logs && data.logs.length) {
      for (const l of data.logs) {
        if (state.seenLogIds.has(l.id)) continue;
        state.seenLogIds.add(l.id);
        const tool = guessLogTool(l.message);
        if (!state.logBuckets[tool]) state.logBuckets[tool] = [];
        const line = `${fmtTime(l.ts)}  ${l.message}`;
        state.logBuckets.all.push(line);
        state.logBuckets[tool].push(line);
      }
      paintLogTools();
      paintLogView();
    }
    if (data.findings && data.findings.length) {
      const box = $("#live-findings");
      const fresh = state.liveSeeded;
      let important = 0;
      for (const f of data.findings) {
        state.liveSev[f.severity] = (state.liveSev[f.severity] || 0) + 1;
        const html = findingCard(f, fresh);
        box.insertAdjacentHTML("afterbegin", html);
        const card = box.firstElementChild;
        if (state.liveFilter && f.severity !== state.liveFilter) card.hidden = true;
        if (f.severity === "Critical" || f.severity === "High") {
          important++;
          $("#live-important").insertAdjacentHTML("afterbegin", findingCard(f, fresh));
          $("#live-important-wrap").hidden = false;
        }
      }
      Object.entries(state.liveSev).forEach(([k, v]) => { const n = $(`#sev-${k}`); if (n) n.textContent = v; });
      $("#live-empty").hidden = true;
      if (fresh && important) {
        toast(`Найдено важное: ${important} (Critical/High)`, true);
        if (navigator.vibrate) navigator.vibrate([120, 60, 120]);
      }
    }
    state.liveSeeded = true;
    if (typeof data.findings_total === "number") {
      $("#live-fc").textContent = `(${data.findings_total})`;
    }
    if (["done", "error", "canceled"].includes(s.status)) {
      $("#btn-cancel").hidden = true;
      $("#btn-open-report").hidden = false;
      localStorage.removeItem("bbs_live_scan");
      if (state.liveScanId === s.id) state.liveScanId = null;
    }
  });
  es.addEventListener("done", () => { es.close(); state.es = null; });
  es.onerror = () => {};
}

const TOOL_META = {
  all: { icon: "📋", name: "Все" },
  headers: { icon: "🛡", name: "headers" },
  httpx: { icon: "🌐", name: "httpx" },
  nmap: { icon: "🔌", name: "nmap" },
  paths: { icon: "📁", name: "paths" },
  cors: { icon: "🔀", name: "cors" },
  whatweb: { icon: "🧬", name: "whatweb" },
  nuclei: { icon: "☢", name: "nuclei" },
  nuclei_basic: { icon: "☢", name: "nuclei" },
  nuclei_deep: { icon: "☢", name: "nuclei" },
  katana: { icon: "🕷", name: "katana" },
  ffuf: { icon: "🔎", name: "ffuf" },
  testssl: { icon: "🔐", name: "testssl" },
  zap: { icon: "⚡", name: "ZAP" },
  nikto: { icon: "🛠", name: "nikto" },
  dalfox: { icon: "💥", name: "dalfox" },
  nmap_deep: { icon: "🔌", name: "nmap" },
  wafw00f: { icon: "🧱", name: "wafw00f" },
  sslyze: { icon: "🔏", name: "sslyze" },
  subfinder: { icon: "🧭", name: "subfinder" },
  gitleaks: { icon: "🔑", name: "gitleaks" },
  sqlmap: { icon: "💉", name: "sqlmap" },
  commix: { icon: "🖥", name: "commix" },
  system: { icon: "⚙", name: "система" },
};

function guessLogTool(msg) {
  const m = String(msg || "");
  const keys = Object.keys(TOOL_META).filter((k) => k !== "all" && k !== "system");
  for (const k of keys) {
    if (m.includes(k) || m.toLowerCase().includes(k.replace("_", " "))) return k.startsWith("nuclei") ? "nuclei" : k;
  }
  if (m.includes("Волна") || m.includes("Параллель") || m.includes("Старт") || m.includes("Готово") || m.includes("отмен")) return "system";
  return "system";
}

function paintLogTools() {
  const box = $("#log-tools");
  if (!box) return;
  const keys = ["all", ...Object.keys(state.logBuckets).filter((k) => k !== "all").sort()];
  box.innerHTML = keys.map((k) => {
    const meta = TOOL_META[k] || { icon: "•", name: k };
    const n = (state.logBuckets[k] || []).length;
    return `<button type="button" class="tool-tab ${state.logTool === k ? "on" : ""}" data-tool="${k}">${meta.icon} ${meta.name}<span class="muted"> ${n}</span></button>`;
  }).join("");
  $$("#log-tools .tool-tab").forEach((b) => b.addEventListener("click", () => {
    state.logTool = b.dataset.tool;
    paintLogTools();
    paintLogView();
  }));
}

function paintLogView() {
  const logEl = $("#live-log");
  if (!logEl) return;
  const lines = state.logBuckets[state.logTool] || state.logBuckets.all || [];
  logEl.textContent = lines.join("\n") + (lines.length ? "\n" : "");
  logEl.scrollTop = logEl.scrollHeight;
}

function estimateElapsed(s) {
  if (!s.started_at) return 0;
  return Math.floor((Date.now() - Date.parse(s.started_at)) / 1000);
}

async function renderHistory() {
  const el = $("#view-history");
  if (!el.dataset.ready) el.innerHTML = "<h2>История</h2><div class='skeleton'></div><div class='skeleton'></div>";
  try {
    const scans = await api("/api/scans");
    el.innerHTML = `<h2>История</h2><div class="list">${scans.map((s) => scanItem(s, { delete: true })).join("") || "<p class='muted'>Пока пусто</p>"}</div>`;
    $$("#view-history .item").forEach(bindScanOpen);
    el.dataset.ready = "1";
  } catch (ex) {
    el.innerHTML = `<h2>История</h2><p class="error">${ex.message}</p>`;
  }
}

async function openScan(id) {
  if (window.BlackboxAI) window.BlackboxAI.leave();
  state.tab = "report";
  $$("#tabbar .tab").forEach((b) => b.classList.remove("active"));
  $$("#main .view").forEach((v) => v.classList.remove("active"));
  $("#view-report").classList.add("active");
  const el = $("#view-report");
  el.innerHTML = "<h2>Отчёт</h2><p class='muted'>Загрузка…</p>";
  try {
    const data = await api(`/api/scans/${id}`);
    const s = data.scan;
    if (["queued", "running"].includes(s.status)) {
      state.currentScan = s;
      setTab("new");
      renderLive($("#view-new"), id);
      return;
    }
    let summary = {};
    try { summary = JSON.parse(s.summary_json || "{}"); } catch {}
    el.innerHTML = `
      <h2>Отчёт #${id}</h2>
      <p class="muted">${escapeHtml(s.target_url)}<br/>
      ${MODE_RU[s.mode] || s.mode} · ${STATUS_RU[s.status] || s.status} · ${summary.duration_seconds || "—"} с</p>
      <div class="row">
        <a class="btn secondary" href="/api/scans/${id}/report.html" target="_blank">HTML</a>
        <a class="btn secondary" href="/api/scans/${id}/report.pdf" target="_blank">PDF</a>
        <button class="btn danger" id="btn-del-report">Удалить</button>
      </div>
      <button type="button" class="btn secondary ai-report-btn" data-ai-action="summary" data-scan="${Number(id)}">✦ Разобрать отчёт с ИИ</button>
      <div id="ai-verdict-box">${verdictBlock(data.ai_verdict)}</div>
      ${scorePanel(data)}
      <div class="cards" style="margin:12px 0">
        <div class="card"><div class="num">${(summary.by_severity||{}).Critical||0}</div><div class="lbl">Critical</div></div>
        <div class="card"><div class="num">${(summary.by_severity||{}).High||0}</div><div class="lbl">High</div></div>
        <div class="card"><div class="num">${(summary.by_severity||{}).Medium||0}</div><div class="lbl">Medium</div></div>
        <div class="card"><div class="num">${data.findings.length}</div><div class="lbl">Всего</div></div>
      </div>
      ${(data.steps || []).length ? '<details class="panel-card" style="margin-bottom:12px"><summary>Этапы сканирования</summary><ul class="steps">' + data.steps.map((st) => '<li><span class="dot ' + escapeHtml(st.status) + '"></span><div><div>' + escapeHtml(st.name) + (st.cached ? ' <span class="cache-label">из кэша</span>' : '') + '</div><div class="muted">' + (STATUS_RU[st.status] || escapeHtml(st.status)) + ' · ' + escapeHtml(st.tool) + '</div></div></li>').join('') + '</ul></details>' : ""}
      <div>${data.findings.map((f) => findingCard(f)).join("") || "<p class='muted'>Находок нет</p>"}</div>
    `;
    bindReportScore(data);
    watchVerdict(id, data.ai_verdict);
    if (window.BlackboxDiff) {
      window.BlackboxDiff.mount($("#view-report > .row"), { host: scoreHost(s.target_url), scanId: id });
    }
    $("#btn-del-report")?.addEventListener("click", async () => {
      if (!confirm(`Удалить скан #${id} из истории?`)) return;
      try {
        await api(`/api/scans/${id}`, { method: "DELETE" });
        toast(`Скан #${id} удалён`);
        setTab("history");
      } catch (ex) { toast(ex.message); }
    });
    // auth headers for report links: open via fetch blob for token
    $$("#view-report a.btn").forEach((a) => {
      a.addEventListener("click", async (ev) => {
        ev.preventDefault();
        const res = await fetch(a.href, { headers: { Authorization: `Bearer ${state.token}` } });
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        window.open(url, "_blank");
      });
    });
  } catch (ex) {
    el.innerHTML = `<h2>Отчёт</h2><p class="error">${ex.message}</p>`;
  }
}

function verdictBlock(v) {
  if (!v) return "";
  if (v.status === "done") {
    const tg = {
      sent: "отправлен в Telegram",
      failed: "в Telegram не отправлен, сохранён здесь",
      off: "отправка в Telegram выключена",
      disabled: "Telegram-уведомления выключены",
      muted: "оповещения Telegram отключены",
    }[v.tg_status] || "";
    const meta = [];
    if (v.model) meta.push(v.model);
    if (v.elapsed) meta.push(Math.round(v.elapsed) + " с");
    if (tg) meta.push(tg);
    return '<section class="panel-card soft ai-verdict"><h3>✦ Вердикт ИИ</h3>'
      + '<p class="ai-verdict-text">' + escapeHtml(v.verdict).replace(/\n/g, "<br/>") + '</p>'
      + '<p class="muted ai-verdict-meta">' + escapeHtml(meta.join(" · ")) + '. Нейросеть может ошибаться — сверяйте с отчётом.</p></section>';
  }
  if (["queued", "waiting", "generating"].includes(v.status)) {
    const t = v.status === "waiting" ? "ждёт окончания другого сканирования" : v.status === "generating" ? "нейросеть пишет вердикт" : "в очереди";
    return '<section class="panel-card soft ai-verdict"><h3>✦ Вердикт ИИ</h3><p class="muted">Готовится: ' + t + '…</p></section>';
  }
  if (v.status === "error") {
    return '<section class="panel-card soft ai-verdict"><h3>✦ Вердикт ИИ</h3><p class="muted">Вердикт не составлен: ' + escapeHtml(v.error || "ошибка") + '</p></section>';
  }
  return "";
}

function watchVerdict(id, v, tries = 0) {
  if (!v || !["queued", "waiting", "generating"].includes(v.status) || tries > 80) return;
  setTimeout(async () => {
    const box = $("#ai-verdict-box");
    if (!box || !box.isConnected || !$("#view-report").classList.contains("active")) return;
    try {
      const data = await api("/api/scans/" + id);
      const nv = data.ai_verdict;
      if (box.isConnected) box.innerHTML = verdictBlock(nv);
      watchVerdict(id, nv, tries + 1);
    } catch (e) { /* отчёт мог быть удалён */ }
  }, 5000);
}

function findingCard(f, fresh) {
  const st = { confirmed: "подтверждено", potential: "потенциально", false_positive: "ложное срабатывание", "false-positive": "ложное срабатывание", "likely false positive": "вероятно ложное срабатывание" }[f.status] || f.status || "";
  return `<details class="finding sev-${f.severity}${fresh ? " fresh" : ""}" data-sev="${f.severity}">
    <summary>
      <span class="badge ${f.severity}">${SEV_RU[f.severity] || f.severity}</span>
      ${st ? `<span class="badge st">${escapeHtml(st)}</span>` : ""}
      <h4>${escapeHtml(f.title)}</h4>
      <small class="muted">${escapeHtml(f.tool || "")} · ${escapeHtml((f.url || "").slice(0, 80))}</small>
    </summary>
    <div class="f-body">
      ${f.description ? `<p>${escapeHtml(f.description)}</p>` : ""}
      <p><small>URL: ${escapeHtml(f.url || "")}</small></p>
      ${f.impact ? `<p><strong>Влияние:</strong> ${escapeHtml(f.impact)}</p>` : ""}
      ${f.evidence ? `<p><strong>Доказательство:</strong></p><pre class="ev">${escapeHtml(f.evidence)}</pre>` : ""}
      <div class="ai-finding-actions">${window.BlackboxFix ? window.BlackboxFix.cardButton(f) : ""}${window.BlackboxAI ? window.BlackboxAI.cardButton(f) : ""}</div>
      ${f.url && /^https?:/.test(f.url) ? `<a class="btn secondary" href="${escapeHtml(f.url)}" target="_blank" rel="noopener noreferrer">Открыть URL</a>` : ""}
    </div>
  </details>`;
}

function toast(msg, important) {
  let t = $("#toast");
  if (!t) {
    t = document.createElement("div");
    t.id = "toast";
    document.body.appendChild(t);
  }
  t.textContent = msg;
  t.className = important ? "show imp" : "show";
  clearTimeout(state.toastT);
  state.toastT = setTimeout(() => { t.className = ""; }, 4000);
}

async function renderServer() {
  const el = $("#view-server");
  el.innerHTML = "<h2>Сервер</h2><p class='muted'>Загрузка…</p>";
  try {
    const d = await api("/api/dashboard");
    const tools = Object.entries(d.tools || {}).map(([k, v]) =>
      `<div class="tool-pill ${v ? "ok" : "bad"}">${k}</div>`).join("");
    el.innerHTML = `
      <h2>Состояние сервера</h2>
      <div class="cards">
        <div class="card"><div class="num">${(d.server.load||[])[0]?.toFixed?.(2) ?? "—"}</div><div class="lbl">Load 1m</div></div>
        <div class="card"><div class="num">${d.server.memory?.available_mb ?? "—"}</div><div class="lbl">RAM своб., МБ</div></div>
        <div class="card"><div class="num">${d.server.active_scans}</div><div class="lbl">Активных сканов</div></div>
        <div class="card"><div class="num">${d.server.queue_size}</div><div class="lbl">В очереди</div></div>
      </div>
      <h3 style="margin-top:16px">Инструменты</h3>
      <div class="tool-grid">${tools}</div>
    `;
  } catch (ex) {
    el.innerHTML = `<h2>Сервер</h2><p class="error">${ex.message}</p>`;
  }
}

async function renderSettings() {
  const el = $("#view-settings");
  el.innerHTML = `
    <h2>Ещё</h2>
    <p class="muted page-sub" style="margin-top:-6px;margin-bottom:14px">Настройки лаборатории</p>
    <div class="menu-list">
      <button type="button" class="menu-card" data-ai-action="open">
        <div class="menu-icon tint-teal">✦</div>
        <div class="menu-text"><div class="title">ИИ-помощник</div>
        <div class="sub">Локальная нейросеть: объяснение отчётов и исправлений</div></div>
        <div class="menu-chev">›</div>
      </button>
      <a class="menu-card" href="/game.html" style="text-decoration:none">
        <div class="menu-icon tint-teal">🎰</div>
        <div class="menu-text"><div class="title">Игра</div>
        <div class="sub">10 игровых автоматов на виртуальные монеты</div></div>
        <div class="menu-chev">›</div>
      </a>
      <button type="button" class="menu-card" id="goto-power">
        <div class="menu-icon tint-teal">⚡</div>
        <div class="menu-text">
          <div class="title">Мощность и инструменты</div>
          <div class="sub">Сила, приложения, обфускация, логи</div>
        </div>
        <div class="menu-chev">›</div>
      </button>
      <button type="button" class="menu-card" id="goto-monitor">
        <div class="menu-icon tint-teal">🔔</div>
        <div class="menu-text"><div class="title">Слежка</div>
        <div class="sub">Автоматические проверки изменений сайтов</div></div>
        <div class="menu-chev">›</div>
      </button>
      <button type="button" class="menu-card" id="goto-allow">
        <div class="menu-icon tint-blue">🛡</div>
        <div class="menu-text">
          <div class="title">Белый список</div>
          <div class="sub">Какие сайты можно сканировать</div>
        </div>
        <div class="menu-chev">›</div>
      </button>
      <button type="button" class="menu-card" id="goto-tg">
        <div class="menu-icon tint-blue">✈️</div>
        <div class="menu-text">
          <div class="title">Telegram-уведомления</div>
          <div class="sub">Находки и итоги сканов в Telegram</div>
        </div>
        <div class="menu-chev">›</div>
      </button>
      <button type="button" class="menu-card" id="goto-pass">
        <div class="menu-icon tint-amber">🔑</div>
        <div class="menu-text">
          <div class="title">Пароль</div>
          <div class="sub">Сменить пароль входа</div>
        </div>
        <div class="menu-chev">›</div>
      </button>
    </div>
    <div class="panel-card pwa-hint" id="pwa-hint">
      <div class="panel-card-h">
        <img src="/assets/icons/icon-180.png" width="40" height="40" alt=""/>
        <div><h3>Как добавить на экран Домой</h3>
        <p class="muted">На iPhone или iPad</p></div>
      </div>
      <ol>
        <li>Откройте эту панель в <b>Safari</b>.</li>
        <li>Нажмите <b>Поделиться</b>.</li>
        <li>Выберите <b>На экран «Домой»</b> и нажмите <b>Добавить</b>.</li>
      </ol>
    </div>
    <div class="panel-card soft" style="margin-top:16px">
      <p class="muted" style="margin:0">Отчёты HTML и PDF — в <b>Истории</b> у каждого скана.</p>
    </div>
  `;
  $("#goto-power").addEventListener("click", () => setTab("power"));
  $("#goto-allow").addEventListener("click", () => renderAllowPage());
  $("#goto-monitor").addEventListener("click", () => setTab("monitor"));
  $("#goto-pass").addEventListener("click", () => renderPassPage());
  $("#goto-tg").addEventListener("click", () => renderTgPage());
}

async function renderTgPage() {
  const el = $("#view-settings");
  let c;
  try { c = await api("/api/telegram"); } catch (ex) { toast(ex.message); return; }
  const sevs = [["Critical", "Только Critical"], ["High", "High и выше"], ["Medium", "Medium и выше"], ["Low", "Low и выше"]];
  el.innerHTML = `
    <div class="page-head"><button type="button" class="btn ghost back-btn" id="back-settings">‹</button><div><h2>Telegram</h2><p class="muted page-sub">Уведомления о находках</p></div></div>
    <div class="panel-card">
      <p id="tg-menu-status" style="margin-top:0"><b>Меню бота: ${c.menu_active ? "активно" : "выключено"}</b></p>
      <ol class="muted tg-steps">
        <li>В Telegram откройте <b>@BotFather</b> → <code>/newbot</code> → скопируйте токен.</li>
        <li>Вставьте токен ниже и сохраните.</li>
        <li>Напишите своему боту <code>/start</code>, затем нажмите «Найти мой чат».</li>
      </ol>
      <label>Токен бота
        <input id="tg-token" autocomplete="off" placeholder="${c.has_token ? "сохранён: " + escapeHtml(c.token_hint) : "123456789:AA…"}"/>
      </label>
      <button class="btn secondary" id="tg-save-token">Сохранить токен</button>
      <label>Chat ID
        <input id="tg-chat" value="${escapeHtml(c.chat_id || "")}" placeholder="появится после «Найти мой чат»"/>
      </label>
      <div class="row2">
        <button class="btn secondary" id="tg-detect">Найти мой чат</button>
        <button class="btn secondary" id="tg-test">Тест</button>
      </div>
    </div>
    <div class="panel-card" style="margin-top:12px">
      <div class="tool-row"><span class="tool-name">Уведомления включены</span>
        <label class="toggle"><input type="checkbox" id="tg-en" ${c.enabled ? "checked" : ""}/><span class="toggle-ui"></span></label></div>
      <div class="tool-row"><span class="tool-name">Отключить оповещения (меню бота работает)</span>
        <label class="toggle"><input type="checkbox" id="tg-muted" ${c.muted ? "checked" : ""}/><span class="toggle-ui"></span></label></div>
      <div class="tool-row"><span class="tool-name">Итог по окончании скана</span>
        <label class="toggle"><input type="checkbox" id="tg-done" ${c.on_done ? "checked" : ""}/><span class="toggle-ui"></span></label></div>
      <label class="field-block">Какие находки слать сразу
        <select id="tg-sev">${sevs.map(([v, l]) => `<option value="${v}" ${c.min_sev === v ? "selected" : ""}>${l}</option>`).join("")}</select>
      </label>
      <p class="muted" style="font-size:.78rem;margin:8px 0 0">Не больше 15 мгновенных сообщений на скан, дальше только итог.</p>
    </div>
    <div class="panel-card" style="margin-top:12px" id="ai-verdict-settings"><p class="muted">Вердикт ИИ: загрузка…</p></div>
    <p id="tg-msg" class="muted save-msg"></p>`;
  const msg = (t) => { $("#tg-msg").textContent = t; };
  const refreshTgStatus = async () => {
    const el = $("#tg-menu-status");
    if (!el) return;
    try {
      const cfg = await api("/api/telegram");
      if (el.isConnected) {
        el.querySelector("b").textContent = "Меню бота: " + (cfg.menu_active ? "активно" : "выключено");
        const muted = $("#tg-muted");
        if (muted) muted.checked = !!cfg.muted;
      }
    } catch (ex) { /* сохраняем последнее состояние */ }
  };
  if (window.__tgStatusTimer) clearTimeout(window.__tgStatusTimer);
  const pollTgStatus = async () => {
    const el = $("#tg-menu-status");
    if (!el || !el.isConnected || !$("#view-settings").classList.contains("active")) return;
    window.__tgStatusTimer = setTimeout(async () => {
      const current = $("#tg-menu-status");
      if (current !== el || !el.isConnected || !$("#view-settings").classList.contains("active")) return;
      await refreshTgStatus();
      pollTgStatus();
    }, 30000);
  };
  pollTgStatus();
  const save = async (patch) => {
    try {
      await api("/api/telegram", { method: "POST", body: JSON.stringify(patch) });
      msg("Сохранено");
      setTimeout(refreshTgStatus, 1200);
    } catch (ex) { msg(ex.message); }
  };
  renderVerdictSettings();
  $("#back-settings").addEventListener("click", () => renderSettings());
  $("#tg-save-token").addEventListener("click", async () => {
    const v = $("#tg-token").value.trim();
    if (!v) return msg("Вставьте токен");
    await save({ token: v });
    renderTgPage();
  });
  $("#tg-chat").addEventListener("change", (e) => save({ chat_id: e.target.value.trim() }));
  $("#tg-detect").addEventListener("click", async () => {
    try {
      const r = await api("/api/telegram/detect", { method: "POST" });
      $("#tg-chat").value = r.chat_id;
      msg(`Найден чат ${r.name ? "«" + r.name + "» " : ""}${r.chat_id}`);
    } catch (ex) { msg(ex.message); }
  });
  $("#tg-test").addEventListener("click", async () => {
    try { await api("/api/telegram/test", { method: "POST" }); msg("Тест отправлен — проверьте Telegram"); } catch (ex) { msg(ex.message); }
  });
  $("#tg-en").addEventListener("change", (e) => save({ enabled: e.target.checked }));
  $("#tg-muted").addEventListener("change", (e) => save({ muted: e.target.checked }));
  $("#tg-done").addEventListener("change", (e) => save({ on_done: e.target.checked }));
  $("#tg-sev").addEventListener("change", (e) => save({ min_sev: e.target.value }));
}

async function renderAllowPage() {
  const el = $("#view-settings");
  el.innerHTML = `<div class="page-head"><button type="button" class="btn ghost back-btn" id="back-settings">‹</button><div><h2>Белый список</h2><p class="muted page-sub">Загрузка…</p></div></div>`;
  $("#back-settings")?.addEventListener("click", () => renderSettings());
  try {
    const list = await api("/api/allowlist");
    el.innerHTML = `
      <div class="page-head"><button type="button" class="btn ghost back-btn" id="back-settings">‹</button><div><h2>Белый список</h2><p class="muted page-sub">Только эти домены и поддомены</p></div></div>
      <div class="panel-card">
      <div class="list" id="allow-list">
        ${list.map((a) => `<div class="item" data-id="${a.id}">
          <div class="item-main"><div class="title">${escapeHtml(a.host)}</div>
          <div class="sub">${escapeHtml(a.note || "")}</div></div>
          <button class="btn danger btn-del">Удалить</button>
        </div>`).join("") || "<p class='muted'>Список пуст</p>"}
      </div>
      <label>Добавить домен
        <input id="allow-host" placeholder="example.com"/>
      </label>
      <label>Заметка
        <input id="allow-note" placeholder="мой прод-сайт"/>
      </label>
      <button class="btn primary" id="btn-allow">Добавить</button>
      <p id="allow-err" class="error" hidden></p>
      </div>
    `;
    $("#back-settings").addEventListener("click", () => renderSettings());
    $("#btn-allow").addEventListener("click", async () => {
      const err = $("#allow-err");
      err.hidden = true;
      try {
        await api("/api/allowlist", {
          method: "POST",
          body: JSON.stringify({
            host: $("#allow-host").value.trim(),
            note: $("#allow-note").value.trim(),
          }),
        });
        renderAllowPage();
      } catch (ex) {
        err.textContent = ex.message;
        err.hidden = false;
      }
    });
    $$("#allow-list .btn-del").forEach((btn) => {
      btn.addEventListener("click", async (ev) => {
        ev.stopPropagation();
        const id = btn.closest(".item").dataset.id;
        await api(`/api/allowlist/${id}`, { method: "DELETE" });
        renderAllowPage();
      });
    });
  } catch (ex) {
    el.innerHTML = `<h2><button type="button" class="btn ghost back-btn" id="back-settings">‹</button> Белый список</h2><p class="error">${ex.message}</p>`;
    $("#back-settings")?.addEventListener("click", () => renderSettings());
  }
}

function renderPassPage() {
  const el = $("#view-settings");
  el.innerHTML = `
    <div class="page-head"><button type="button" class="btn ghost back-btn" id="back-settings">‹</button><div><h2>Пароль</h2><p class="muted page-sub">Вход в панель</p></div></div>
    <div class="panel-card">
      <label>Текущий<input id="pw-cur" type="password"/></label>
      <label>Новый<input id="pw-new" type="password"/></label>
      <button class="btn primary" id="btn-pw">Сохранить пароль</button>
      <p id="pw-msg" class="muted"></p>
    </div>
  `;
  $("#back-settings").addEventListener("click", () => renderSettings());
  $("#btn-pw").addEventListener("click", async () => {
    try {
      await api("/api/password", {
        method: "POST",
        body: JSON.stringify({
          current_password: $("#pw-cur").value,
          new_password: $("#pw-new").value,
        }),
      });
      $("#pw-msg").textContent = "Пароль обновлён";
    } catch (ex) {
      $("#pw-msg").textContent = ex.message;
    }
  });
}

async function renderPower() {
  const el = $("#view-power");
  el.innerHTML = `<div class="page-head"><button type="button" class="btn ghost back-btn" id="back-settings2">‹</button><div><h2>Мощность и инструменты</h2><p class="muted page-sub">Загрузка…</p></div></div>`;
  const powerLabel = (n) => ({1:"мягкая",2:"обычная",3:"жёсткая"}[n] || "обычная");
  const powerHint = (n) => ({
    1: "Меньше запросов, дольше, аккуратнее к сайту.",
    2: "Баланс скорости и аккуратности.",
    3: "Плотнее и быстрее. Не для хрупких сайтов.",
  }[n] || "");
  try {
    const st = await api("/api/settings");
    const pow = Number(st.scan_power || 2);
    el.innerHTML = `
      <div class="page-head">
        <button type="button" class="btn ghost back-btn" id="back-settings2">‹</button>
        <div>
          <h2>Мощность и инструменты</h2>
          <p class="muted page-sub">Общие и по каждому приложению</p>
        </div>
      </div>

      <section class="panel-card">
        <div class="panel-card-h">
          <span class="panel-ico">⚡</span>
          <div>
            <h3>Мощность</h3>
            <p class="muted">Нагрузка на цель. Режим на экране «Скан» выбирает набор шагов.</p>
          </div>
        </div>
        <div class="seg" id="power-seg">
          <button type="button" class="seg-btn ${pow===1?"on":""}" data-p="1">Мягкая</button>
          <button type="button" class="seg-btn ${pow===2?"on":""}" data-p="2">Обычная</button>
          <button type="button" class="seg-btn ${pow===3?"on":""}" data-p="3">Жёсткая</button>
        </div>
        <input type="hidden" id="scan-power" value="${pow}"/>
        <p class="muted" id="power-hint">${powerHint(pow)}</p>
      </section>

      <section class="panel-card">
        <div class="panel-card-h">
          <span class="panel-ico">🧰</span>
          <div>
            <h3>Инструменты</h3>
            <p class="muted">Выключенные не запускаются ни в одном режиме.</p>
          </div>
        </div>
        <div id="tool-toggles" class="tool-toggles">
          ${Object.values(st.tools || {}).map((t) => `
            <label class="tool-row">
              <span class="tool-name">${escapeHtml(t.label)}</span>
              <span class="toggle">
                <input type="checkbox" class="tool-en" data-id="${t.id}" ${t.enabled ? "checked" : ""}/>
                <span class="toggle-ui"></span>
              </span>
            </label>`).join("")}
        </div>
      </section>

      <section class="panel-card">
        <div class="panel-card-h">
          <span class="panel-ico">🕵️</span>
          <div>
            <h3>Обфускация</h3>
            <p class="muted">Мягкая маскировка запросов.</p>
          </div>
        </div>
        <label class="tool-row">
          <span class="tool-name">Включить</span>
          <span class="toggle"><input type="checkbox" id="obf-on" ${st.obfuscation_enabled ? "checked" : ""}/><span class="toggle-ui"></span></span>
        </label>
        <label class="tool-row">
          <span class="tool-name">Случайный User-Agent</span>
          <span class="toggle"><input type="checkbox" id="obf-ua" ${st.obfuscation_ua ? "checked" : ""}/><span class="toggle-ui"></span></span>
        </label>
        <label class="field-block">Пауза между запросами: <b id="obf-delay-val">${st.obfuscation_delay_ms || 0}</b> мс
          <input type="range" id="obf-delay" min="0" max="800" step="50" value="${st.obfuscation_delay_ms || 0}"/>
        </label>
      </section>

      <section class="panel-card">
        <div class="panel-card-h">
          <span class="panel-ico">📜</span>
          <div>
            <h3>Логи</h3>
            <p class="muted">Сколько писать в живой лог.</p>
          </div>
        </div>
        <label class="field-block">Подробность
          <select id="log-verb">
            <option value="quiet" ${st.log_verbosity==="quiet"?"selected":""}>Кратко</option>
            <option value="normal" ${st.log_verbosity!=="quiet"&&st.log_verbosity!=="verbose"?"selected":""}>Обычные</option>
            <option value="verbose" ${st.log_verbosity==="verbose"?"selected":""}>Подробные</option>
          </select>
        </label>
      </section>

      <section class="panel-card">
        <div class="panel-card-h">
          <span class="panel-ico">🧹</span>
          <div>
            <h3>Очистка логов</h3>
            <p class="muted">Автоматически при запуске сервера и каждые 6 часов. Сканы, находки, статистика и отчёты сохраняются.</p>
          </div>
        </div>
        <label class="field-block">Хранить подробные логи, дней
          <input type="number" class="retention-input" id="log-retention" min="1" max="3650" step="1" required value="${Number(st.log_retention_days) || 3}"/>
        </label>
        <div class="row">
          <button type="button" class="btn secondary" id="btn-cleanup-now">Очистить сейчас</button>
        </div>
        <p id="cleanup-msg" class="muted" aria-live="polite"></p>
      </section>

      <button class="btn primary" id="btn-save-settings">Сохранить</button>
      <p id="obf-msg" class="muted save-msg"></p>
    `;
    $("#back-settings2").addEventListener("click", () => setTab("settings"));
    $$("#power-seg .seg-btn").forEach((b) => b.addEventListener("click", () => {
      $$("#power-seg .seg-btn").forEach((x) => x.classList.toggle("on", x === b));
      $("#scan-power").value = b.dataset.p;
      $("#power-hint").textContent = powerHint(Number(b.dataset.p));
    }));
    $("#obf-delay").addEventListener("input", () => {
      $("#obf-delay-val").textContent = $("#obf-delay").value;
    });
    const readRetention = () => {
      const input = $("#log-retention");
      const value = Number(input.value);
      if (!input.value.trim() || !Number.isInteger(value) || value < 1 || value > 3650) {
        throw new Error("Срок хранения должен быть целым числом от 1 до 3650 дней");
      }
      return value;
    };
    $("#btn-cleanup-now").addEventListener("click", async () => {
      const btn = $("#btn-cleanup-now");
      const msg = $("#cleanup-msg");
      btn.disabled = true;
      msg.textContent = "Очищаю…";
      try {
        const days = readRetention();
        await api("/api/settings", { method: "POST", body: JSON.stringify({ log_retention_days: days }) });
        const r = await api("/api/cleanup", { method: "POST" });
        if (!r.deleted_logs && !r.deleted_cache_files) {
          msg.textContent = "Старых логов нет. Освобождено 0 Б.";
        } else {
          let text = "Удалено записей лога: " + r.deleted_logs + ".";
          if (r.deleted_cache_files) text += " Удалено файлов кэша: " + r.deleted_cache_files + ".";
          text += " Освобождено: " + fmtBytes(r.freed_bytes) + ".";
          if (r.vacuum_skipped_busy) text += " Сжатие базы пропущено, пока идёт сканирование.";
          if (r.vacuum_error) text += " Не удалось сжать базу данных. Подробности в журнале сервера.";
          msg.textContent = text;
        }
      } catch (ex) {
        msg.textContent = ex.message;
      } finally {
        btn.disabled = false;
      }
    });
    $("#btn-save-settings").addEventListener("click", async () => {
      try {
        const retention = readRetention();
        const tools = {};
        $$(".tool-en").forEach((el) => { tools[el.dataset.id] = el.checked; });
        await api("/api/settings", {
          method: "POST",
          body: JSON.stringify({
            log_retention_days: retention,
            obfuscation_enabled: $("#obf-on").checked,
            obfuscation_ua: $("#obf-ua").checked,
            obfuscation_delay_ms: Number($("#obf-delay").value),
            log_verbosity: $("#log-verb").value,
            scan_power: Number($("#scan-power").value),
            tools,
          }),
        });
        $("#obf-msg").textContent = "Сохранено";
        toast("Настройки сохранены");
      } catch (ex) {
        $("#obf-msg").textContent = ex.message;
      }
    });
  } catch (ex) {
    el.innerHTML = `<div class="page-head"><button type="button" class="btn ghost back-btn" id="back-settings2">‹</button><div><h2>Мощность и инструменты</h2></div></div><p class="error">${ex.message}</p>`;
    $("#back-settings2")?.addEventListener("click", () => setTab("settings"));
  }
}

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[c]);
}
function fmtDate(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString("ru-RU", { timeZone: "Europe/Kaliningrad" });
  } catch { return iso; }
}
function fmtTime(iso) {
  if (!iso) return "";
  try {
    return new Date(iso).toLocaleTimeString("ru-RU", { timeZone: "Europe/Kaliningrad", hour12: false });
  } catch { return ""; }
}
function fmtBytes(n) {
  n = Math.max(0, Number(n) || 0);
  if (n < 1024) return n + " Б";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " КБ";
  return (n / (1024 * 1024)).toFixed(2) + " МБ";
}
function fmtSec(s) {
  s = Math.max(0, Math.floor(s));
  const m = Math.floor(s / 60);
  const r = s % 60;
  return m ? `${m} мин ${r} с` : `${r} с`;
}

(async function boot() {
  if (!state.token) return showLogin();
  try {
    const me = await api("/api/me");
    state.user = me.username;
    if (state.liveScanId) {
      try {
        const data = await api(`/api/scans/${state.liveScanId}`);
        if (data.scan && ["queued", "running"].includes(data.scan.status)) {
          state.currentScan = data.scan;
          state.tab = "new";
        } else {
          localStorage.removeItem("bbs_live_scan");
          state.liveScanId = null;
        }
      } catch {
        localStorage.removeItem("bbs_live_scan");
        state.liveScanId = null;
      }
    }
    showApp();
  } catch {
    showLogin();
  }
})();


async function renderVerdictSettings() {
  const box = $("#ai-verdict-settings");
  if (!box) return;
  let st, ms;
  try {
    [st, ms] = await Promise.all([api("/api/settings"), api("/api/ai/models")]);
  } catch (ex) { box.innerHTML = '<p class="error">' + escapeHtml(ex.message) + '</p>'; return; }
  if (!box.isConnected) return;
  const models = ms.models || [];
  const opts = models.map((m) => '<option value="' + escapeHtml(m.id) + '"' + (ms.selected === m.id ? ' selected' : '') + '>'
    + escapeHtml(m.title + ' — ' + m.hint + (m.size_gb ? ', ' + m.size_gb + ' ГБ' : '')) + '</option>').join('');
  box.innerHTML = '<div class="tool-row"><span class="tool-name">Вердикт ИИ в Telegram после скана</span>'
    + '<label class="toggle"><input type="checkbox" id="ai-verdict-tg"' + (st.ai_verdict_tg ? ' checked' : '') + '/><span class="toggle-ui"></span></label></div>'
    + '<label class="field-block">Модель нейросети (чат ИИ и вердикты)<select id="ai-model-select">' + opts + '</select></label>'
    + '<p class="muted" style="font-size:.78rem;margin:8px 0 0">После каждого завершённого скана локальная нейросеть составляет короткий вердикт. Он сохраняется в отчёте, даже если отправка в Telegram выключена. Вердикт готовится после скана и ждёт, пока не закончатся другие сканирования. После ответа другой моделью снова загружается qwen2.5:7b для голосового помощника.</p>'
    + '<p id="ai-verdict-msg" class="muted save-msg"></p>';
  const save = async (path, patch) => {
    try {
      await api(path, { method: "POST", body: JSON.stringify(patch) });
      $("#ai-verdict-msg").textContent = "Сохранено";
    } catch (ex) { $("#ai-verdict-msg").textContent = ex.message; }
  };
  $("#ai-verdict-tg").addEventListener("change", (e) => save("/api/settings", { ai_verdict_tg: e.target.checked }));
  $("#ai-model-select").addEventListener("change", (e) => save("/api/ai/models", { model: e.target.value }));
}
