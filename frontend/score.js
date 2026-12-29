const GRADE_COLORS = {
  A: "#2dd4bf", B: "#84cc16", C: "#eab308",
  D: "#f59e0b", E: "#f97316", F: "#ef4444",
};
const GRADE_TEXT = {
  A: "Отличная защита", B: "Хорошая защита", C: "Есть замечания",
  D: "Нужны исправления", E: "Слабая защита", F: "Критический риск",
};

function hasScore(s) {
  return !!s && s.score !== null && s.score !== undefined && !!GRADE_COLORS[s.grade];
}
function scoreHost(url) {
  const u = String(url || "");
  return u.includes("://") ? (u.split("/")[2] || "").toLowerCase() : u.toLowerCase();
}
function gradeBadge(s) {
  if (!hasScore(s)) return "";
  return '<span class="grade-badge" style="--gc:' + GRADE_COLORS[s.grade] + '" title="Оценка безопасности: ' +
    Number(s.score) + '/100" aria-label="Оценка ' + escapeHtml(s.grade) + ', ' + Number(s.score) + ' из 100">' +
    escapeHtml(s.grade) + "</span>";
}
function scoreDelta(delta) {
  if (delta === null || delta === undefined) return '<span class="score-delta muted">Первая оценка</span>';
  const d = Number(delta);
  if (d > 0) return '<span class="score-delta up" title="По сравнению с предыдущим сканом">↑ +' + d + "</span>";
  if (d < 0) return '<span class="score-delta down" title="По сравнению с предыдущим сканом">↓ ' + d + "</span>";
  return '<span class="score-delta muted" title="По сравнению с предыдущим сканом">→ 0</span>';
}

function siteCard(s) {
  const host = s.host || scoreHost(s.target_url);
  return '<div class="item card-soft site-card" data-id="' + Number(s.id) + '" data-host="' + escapeHtml(host) +
    '" role="link" tabindex="0" aria-label="Открыть сайт ' + escapeHtml(host) + '">' +
    '<div class="item-main"><div class="title">' + escapeHtml(host) + '</div>' +
    '<div class="sub">' + escapeHtml(MODE_RU[s.mode] || s.mode) + ' · ' + fmtDate(s.started_at) + ' · #' + Number(s.id) + '</div></div>' +
    '<div class="site-score">' +
    (hasScore(s)
      ? gradeBadge(s) + '<div class="site-score-text"><b>' + Number(s.score) + '<small>/100</small></b>' + scoreDelta(s.score_delta) + '</div>'
      : '<span class="badge ' + escapeHtml(s.status) + '">' + escapeHtml(STATUS_RU[s.status] || s.status) + '</span>') +
    '<span class="chev" aria-hidden="true">›</span></div></div>';
}
function bindSiteCard(node) {
  const open = () => openSite(node.dataset.host);
  node.addEventListener("click", open);
  node.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); }
  });
}

function scorePanel(data) {
  const s = data.scan;
  const host = scoreHost(s.target_url);
  const siteBtn = '<button type="button" class="btn secondary score-site-btn" id="btn-site-score">Динамика оценки сайта →</button>';
  if (!hasScore(s) || !data.score_details) {
    return '<div class="panel-card score-panel-empty"><p class="muted">Оценка безопасности рассчитывается только для завершённых сканов.</p>' + siteBtn + '</div>';
  }
  const d = data.score_details;
  const score = Number(s.score);
  const color = GRADE_COLORS[s.grade];
  const c = 2 * Math.PI * 52;
  const offset = c * (1 - score / 100);
  const penalties = (d.breakdown || []).filter((b) => b.penalty > 0);
  const info = (d.breakdown || []).find((b) => b.severity === "Informational");
  const maxPenalty = Math.max(1, ...penalties.map((b) => b.penalty));
  const rows = penalties.map((b) =>
    '<div class="score-break">' +
      '<div class="score-break-top"><span><i class="score-sev score-sev-' + escapeHtml(b.severity) + '"></i>' +
      escapeHtml(SEV_RU[b.severity] || b.severity) + ' <span class="muted">× ' + Number(b.count) + '</span></span>' +
      '<b>−' + Number(b.penalty).toLocaleString("ru-RU", { maximumFractionDigits: 1 }) + '</b></div>' +
      '<div class="score-break-bar"><i class="score-sev-' + escapeHtml(b.severity) + '" style="width:' +
      (100 * b.penalty / maxPenalty).toFixed(1) + '%"></i></div>' +
      '<div class="score-break-sub">Подтверждено: ' + Number(b.confirmed) +
      (b.potential ? ' · с пониженным весом: ' + Number(b.potential) : '') + '</div>' +
    '</div>'
  ).join("");
  return '<section class="panel-card score-panel" id="score-panel" style="--gc:' + color + '">' +
    '<div class="score-eyebrow">Оценка безопасности</div>' +
    '<div class="score-overview"><div class="score-gauge">' +
      '<svg viewBox="0 0 124 124" role="img" aria-label="Оценка безопасности ' + score + ' из 100, уровень ' + escapeHtml(s.grade) + '">' +
      '<defs><linearGradient id="score-gradient" x1="0" y1="0" x2="1" y2="1">' +
      '<stop offset="0%" stop-color="' + color + '"/><stop offset="100%" stop-color="' + color + '" stop-opacity=".72"/></linearGradient></defs>' +
      '<circle class="score-track" cx="62" cy="62" r="52"/>' +
      '<circle class="score-ring" cx="62" cy="62" r="52" stroke="url(#score-gradient)" stroke-dasharray="' + c.toFixed(2) +
      '" stroke-dashoffset="' + offset.toFixed(2) + '" style="--ring-full:' + c.toFixed(2) + ';--ring-end:' + offset.toFixed(2) +
      '"' + (score === 0 ? ' opacity="0"' : '') + '/></svg>' +
      '<div class="score-center"><strong>' + score + '</strong><span>' + escapeHtml(s.grade) + '</span></div></div>' +
      '<div class="score-summary"><div class="score-verdict">' + GRADE_TEXT[s.grade] + '</div>' +
      '<p class="muted">' + score + ' из 100 баллов</p>' +
      (d.capped ? '<p class="score-cap">Ограничено до ' + Number(d.cap) + ': есть находки уровня «' +
        escapeHtml(SEV_RU[d.cap_reason]) + '». Без ограничения: ' + Number(d.base_score) + '.</p>' : '') +
      '</div></div>' +
    '<div class="score-breakdown"><div class="score-break-title">Что снизило оценку</div>' +
      (rows || '<p class="muted score-none">Ничего: находок, снижающих оценку, нет.</p>') +
      '<p class="score-ignored">' +
      (info ? 'Информационных: ' + Number(info.count) + ' — не влияют на оценку. ' : '') +
      (d.ignored ? 'Не учтено (ложные или исправленные): ' + Number(d.ignored) + '.' : '') +
      '</p></div>' +
    '<details class="score-formula"><summary>Как рассчитывается оценка</summary>' +
      '<p>Расчёт начинается со 100. Первая подтверждённая находка снимает: критическая — 61, высокая — 22, средняя — 8, низкая — 2, информационная — 0 баллов. Потенциальные находки учитываются с весом 50%, вероятные ложные — 25%, ложные и исправленные не учитываются.</p>' +
      '<p>Каждая следующая находка того же уровня снижает оценку слабее. Максимальные штрафы: 90 / 55 / 30 / 10. При критической находке оценка не выше 39 (F), при высокой — не выше 69 (D).</p>' +
      '<p>A: 90–100 · B: 80–89 · C: 70–79 · D: 55–69 · E: 40–54 · F: 0–39</p></details>' +
    siteBtn + '</section>';
}

function bindReportScore(data) {
  const id = data.scan.id;
  $("#btn-site-score")?.addEventListener("click", () => openSite(scoreHost(data.scan.target_url), id));
  if (data.scan.status !== "done") return;
  $$("#view-report details.finding").forEach((card, index) => {
    const f = data.findings[index];
    if (!f) return;
    card.dataset.findingId = String(f.id);
    const current = String(f.status || "potential").replace(/_/g, "-");
    const options = [
      ["confirmed", "Подтверждено"],
      ["potential", "Потенциально"],
      ["false-positive", "Ложное срабатывание"],
    ];
    if (!options.some((o) => o[0] === current)) {
      options.push([current, current === "likely false positive" ? "Вероятно ложное срабатывание" : (current === "fixed" || current === "resolved" ? "Исправлено" : current)]);
    }
    const label = document.createElement("label");
    label.className = "finding-status";
    label.innerHTML = "Статус находки<select>" + options.map(([v, t]) =>
      '<option value="' + escapeHtml(v) + '"' + (v === current ? " selected" : "") + (["confirmed", "potential", "false-positive"].includes(v) ? "" : " disabled") + '>' + escapeHtml(t) + '</option>'
    ).join("") + "</select>";
    card.querySelector(".f-body")?.appendChild(label);
    const select = label.querySelector("select");
    let previous = current;
    select.addEventListener("change", async () => {
      const next = select.value;
      if (next === "likely false positive" || next === "fixed" || next === "resolved") {
        select.value = previous;
        toast("Этот статус нельзя установить вручную");
        return;
      }
      select.disabled = true;
      try {
        await api('/api/findings/' + Number(f.id) + '/status', {
          method: "POST", body: JSON.stringify({ status: next }),
        });
        previous = next;
        f.status = next;
        const badge = card.querySelector("summary .badge.st");
        const names = { confirmed: "подтверждено", potential: "потенциально", "false-positive": "ложное срабатывание" };
        if (badge) badge.textContent = names[next];
        else {
          const b = document.createElement("span");
          b.className = "badge st";
          b.textContent = names[next];
          card.querySelector("summary .badge")?.after(b);
        }
        const updated = await api('/api/scans/' + id);
        const panel = $("#score-panel");
        if (panel && state.tab === "report" && panel.dataset.scan === String(id)) {
          panel.outerHTML = scorePanel(updated);
          $("#score-panel").dataset.scan = String(id);
          $("#btn-site-score")?.addEventListener("click", () => openSite(scoreHost(updated.scan.target_url), id));
        }
        toast("Статус сохранён, оценка пересчитана");
      } catch (ex) {
        select.value = previous;
        toast(ex.message);
      } finally {
        select.disabled = false;
      }
    });
  });
  // Bind the replacement-safe button through the panel.
  const panel = $("#score-panel");
  if (panel) panel.dataset.scan = String(id);
}

function scoreChart(history) {
  if (!history.length) return '<p class="muted">Пока нет завершённых сканов этого сайта.</p>';
  const W = 340, H = 210, left = 32, right = 16, top = 18, bottom = 34;
  const pw = W - left - right, ph = H - top - bottom;
  const x = (i) => history.length === 1 ? left + pw / 2 : left + pw * i / (history.length - 1);
  const y = (v) => top + ph * (1 - Math.max(0, Math.min(100, Number(v))) / 100);
  const pts = history.map((h, i) => ({ x: x(i), y: y(h.score), h }));
  // Monotone cubic interpolation keeps the curve between neighbouring scores.
  const slopes = [];
  for (let i = 0; i < pts.length - 1; i++) {
    slopes.push((pts[i + 1].y - pts[i].y) / (pts[i + 1].x - pts[i].x));
  }
  const tangents = pts.map((p, i) => {
    if (pts.length === 1) return 0;
    if (i === 0) return slopes[0];
    if (i === pts.length - 1) return slopes[i - 1];
    const a = slopes[i - 1], b = slopes[i];
    return a * b <= 0 ? 0 : 2 * a * b / (a + b);
  });
  let path = 'M ' + pts[0].x.toFixed(2) + ' ' + pts[0].y.toFixed(2);
  for (let i = 0; i < pts.length - 1; i++) {
    const a = pts[i], b = pts[i + 1], dx = (b.x - a.x) / 3;
    path += ' C ' + (a.x + dx).toFixed(2) + ' ' + (a.y + tangents[i] * dx).toFixed(2) +
      ', ' + (b.x - dx).toFixed(2) + ' ' + (b.y - tangents[i + 1] * dx).toFixed(2) +
      ', ' + b.x.toFixed(2) + ' ' + b.y.toFixed(2);
  }
  const baseY = top + ph;
  const area = path + ' L ' + pts[pts.length - 1].x.toFixed(2) + ' ' + baseY +
    ' L ' + pts[0].x.toFixed(2) + ' ' + baseY + ' Z';
  const grid = [0, 25, 50, 75, 100].map((v) =>
    '<line x1="' + left + '" x2="' + (W - right) + '" y1="' + y(v) + '" y2="' + y(v) + '" class="chart-grid"/>' +
    '<text x="' + (left - 7) + '" y="' + (y(v) + 3) + '" text-anchor="end" class="chart-label">' + v + '</text>'
  ).join("");
  const shortDate = (h) => {
    const dt = new Date(h.finished_at || h.started_at);
    return dt.toLocaleDateString("ru-RU", { timeZone: "Europe/Kaliningrad", day: "2-digit", month: "2-digit" }) +
      " " + dt.toLocaleTimeString("ru-RU", { timeZone: "Europe/Kaliningrad", hour: "2-digit", minute: "2-digit", hour12: false });
  };
  let dates;
  if (pts.length === 1) {
    dates = '<text x="' + pts[0].x + '" y="' + (H - 9) + '" text-anchor="middle" class="chart-label">' + escapeHtml(shortDate(history[0])) + '</text>';
  } else {
    dates = '<text x="' + left + '" y="' + (H - 9) + '" text-anchor="start" class="chart-label">' + escapeHtml(shortDate(history[0])) + '</text>' +
      '<text x="' + (W - right) + '" y="' + (H - 9) + '" text-anchor="end" class="chart-label">' + escapeHtml(shortDate(history[history.length - 1])) + '</text>';
  }
  const dots = pts.map((p, i) =>
    '<g class="chart-point" data-index="' + i + '" role="button" tabindex="0" aria-label="Скан #' + Number(p.h.id) + ': ' + Number(p.h.score) + ' из 100">' +
    '<title>#' + Number(p.h.id) + ' · ' + escapeHtml(fmtDate(p.h.finished_at || p.h.started_at)) + ' · ' + Number(p.h.score) + '/100 (' + escapeHtml(p.h.grade) + ')</title>' +
    '<circle cx="' + p.x.toFixed(2) + '" cy="' + p.y.toFixed(2) + '" r="11" fill="transparent"/>' +
    '<circle cx="' + p.x.toFixed(2) + '" cy="' + p.y.toFixed(2) + '" r="4" fill="' + (GRADE_COLORS[p.h.grade] || "#2dd4bf") + '" stroke="#12161c" stroke-width="2"/></g>'
  ).join("");
  return '<svg class="score-chart" viewBox="0 0 ' + W + ' ' + H + '" role="group" aria-label="График оценки безопасности">' +
    '<defs><linearGradient id="score-area" x1="0" y1="0" x2="0" y2="1">' +
    '<stop offset="0%" stop-color="#2dd4bf" stop-opacity=".28"/><stop offset="100%" stop-color="#2dd4bf" stop-opacity="0"/></linearGradient></defs>' +
    grid + (pts.length > 1 ? '<path d="' + area + '" fill="url(#score-area)" class="chart-area"/>' +
    '<path d="' + path + '" class="chart-line" pathLength="1"/>' : '') +
    dates + dots + '</svg><div class="chart-detail" id="chart-detail" aria-live="polite"></div>';
}

let siteRenderSeq = 0;
async function openSite(host, backScanId = null) {
  const seq = ++siteRenderSeq;
  setTab("site");
  window.scrollTo(0, 0);
  const el = $("#view-site");
  el.innerHTML = '<div class="page-head"><button type="button" class="btn ghost back-btn" id="site-back" aria-label="Назад">‹</button><div><h2 class="site-title">' +
    escapeHtml(host) + '</h2><p class="muted page-sub">Динамика оценки безопасности</p></div></div><div id="site-content"><div class="skeleton"></div></div>';
  $("#site-back").addEventListener("click", () => {
    if (backScanId) openScan(backScanId);
    else setTab("dash");
  });
  try {
    const data = await api("/api/scores/history?host=" + encodeURIComponent(host));
    if (seq !== siteRenderSeq) return;
    const history = data.history || [];
    const latest = history[history.length - 1];
    const prev = history[history.length - 2];
    $("#site-content").innerHTML =
      '<div class="panel-card">' +
      (latest ? '<div class="site-latest">' + gradeBadge(latest) + '<div><div class="site-latest-num">' + Number(latest.score) +
        '<small> / 100</small></div><div class="muted">Последняя оценка · скан #' + Number(latest.id) + '</div></div>' +
        '<div class="site-latest-delta">' + scoreDelta(prev ? latest.score - prev.score : null) + '</div></div>' : '') +
      scoreChart(history) +
      (history.length === 1 ? '<p class="muted chart-note">Это первый завершённый скан. После следующего здесь появится линия изменений.</p>' : '') +
      '</div><h3>Завершённые сканы</h3><div class="list">' +
      (history.slice().reverse().map((s) => scanItem(s, { delete: false })).join("") || '<p class="muted">Пока нет завершённых сканов.</p>') +
      '</div>';
    $$("#site-content .item").forEach(bindScanOpen);
    if (window.BlackboxDiff) {
      window.BlackboxDiff.mount($("#site-content > .panel-card"), { host });
    }
    const detail = $("#chart-detail");
    const show = (i) => {
      const h = history[i];
      detail.textContent = '#' + h.id + ' · ' + fmtDate(h.finished_at || h.started_at) + ' · ' + h.score + '/100 · ' + h.grade;
    };
    if (history.length) show(history.length - 1);
    $$("#site-content .chart-point").forEach((p) => {
      const i = Number(p.dataset.index);
      p.addEventListener("click", () => show(i));
      p.addEventListener("mouseenter", () => show(i));
      p.addEventListener("focus", () => show(i));
      p.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); show(i); }
      });
    });
  } catch (ex) {
    if (seq === siteRenderSeq) {
      $("#site-content").innerHTML = '<p class="error">' + escapeHtml(ex.message) + '</p>';
    }
  }
}
