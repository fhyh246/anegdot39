(() => {
  let timer = null;
  let serial = 0;
  let filter = "";
  const labels = {
    unknown: "Ещё не проверялся",
    ok: "Доступен",
    down: "Недоступен",
    skipped: "Проверка пропущена",
    error: "Ошибка проверки"
  };
  const notifications = {
    sent: "Отправлено в Telegram",
    pending: "Ожидает уведомления",
    suppressed: "Повторное уведомление отложено или подавлено",
    capped: "Лимит уведомлений: отправится позже",
    disabled: "Уведомления отключены",
    error: "Не удалось отправить уведомление"
  };
  const e = value => escapeHtml(value == null ? "" : String(value));
  const date = value => value ? e(fmtDate(value)) : "—";

  function intervalLabel(n) {
    return n === 1 ? "Каждый час" : "Каждые " + n + (n === 3 || n === 24 ? " часа" : " часов");
  }

  function snapshot(s) {
    if (!s) return "";
    const tls = s.tls;
    const pending = Object.keys(s.port_pending || {});
    const paths = Object.entries(s.paths || {}).map(([p, status]) =>
      e(p) + " — HTTP " + e(status)).join("<br>");
    const files = Object.entries(s.files || {}).map(([p, f]) =>
      e(p) + " — HTTP " + e(f.status) + (f.hash ? " · <code>" + e(f.hash.slice(0, 12)) + "</code>" : "")
    ).join("<br>");
    return '<details class="mon-snapshot"><summary>Последний снимок</summary><dl>' +
      "<dt>HTTP</dt><dd>" + e(s.http ? s.http.status : "Нет ответа") +
      (s.http && s.http.redirects && s.http.redirects.length ?
        "<br>" + s.http.redirects.map(r => e(r.status) + " → " + e(r.location)).join("<br>") : "") + "</dd>" +
      "<dt>Заголовки безопасности</dt><dd>" +
      e((s.security_headers || []).join(", ") || "Нет") + "</dd>" +
      "<dt>Сервер и технологии</dt><dd>" +
      e(Object.values(s.tech || {}).concat(s.whatweb || []).join(", ") || "Не определены") + "</dd>" +
      "<dt>TLS-сертификат</dt><dd>" +
      (tls ? e(tls.issuer) + "<br>Действует до " + date(tls.expires) +
        "<br><code>" + e(tls.fingerprint) + "</code>" : "Не получен") + "</dd>" +
      "<dt>Открытые порты (низкая достоверность из-за возможного прокси)</dt><dd>" +
      (s.ports == null ? "Не проверены" : e(s.ports.join(", ") || "Не обнаружены")) +
      (pending.length ? "<br>Ожидают подтверждения: " + e(pending.join(", ")) : "") + "</dd>" +
      "<dt>Файлы</dt><dd>" + (files || "Не проверены") + "</dd>" +
      "<dt>Чувствительные пути</dt><dd>" + (paths || "Не проверены") + "</dd>" +
      "</dl></details>";
  }

  async function render(background = false) {
    clearTimeout(timer);
    const el = document.getElementById("view-monitor");
    if (!el) return;
    const req = ++serial;
    if (!background) el.innerHTML = '<h2>Слежка</h2><div class="skeleton"></div>';
    try {
      const data = await api("/api/monitor" + (filter ? "?host=" + encodeURIComponent(filter) : ""));
      if (req !== serial || state.tab !== "monitor") return;
      const opened = new Set([...el.querySelectorAll(".mon-host")].filter(x =>
        x.querySelector(".mon-snapshot[open]")).map(x => x.dataset.host));
      el.innerHTML =
        '<button type="button" class="btn ghost mon-back">← Назад</button>' +
        '<div class="mon-head"><div><h2>Слежка</h2><p class="muted">Лёгкие проверки сайтов из белого списка и уведомления об изменениях.</p></div>' +
        '<button type="button" class="btn primary mon-check-all"' +
        (data.hosts.some(h => h.enabled) ? "" : " disabled") + ">Проверить сейчас</button></div>" +
        '<div class="panel-card mon-settings"><label>Интервал проверки<select id="mon-interval">' +
        data.intervals.map(n => '<option value="' + Number(n) + '"' +
          (n === data.interval_hours ? " selected" : "") + ">" + intervalLabel(n) + "</option>").join("") +
        "</select></label></div>" +
        '<div class="list mon-list">' +
        (data.hosts.map(h => {
          const status = !h.enabled ? "disabled" : (labels[h.status] ? h.status : "unknown");
          const label = !h.enabled ? "Отключено" : h.checking ? "Проверяется…" : labels[status];
          return '<article class="panel-card mon-host" data-host="' + e(h.host) + '">' +
            '<div class="mon-host-head"><div class="mon-name"><span class="mon-dot ' + status +
            '" title="' + e(label) + '"></span><h3>' + e(h.host) + "</h3></div>" +
            '<label class="mon-toggle"><input type="checkbox" class="mon-enabled" data-host="' + e(h.host) + '"' +
            (h.enabled ? " checked" : "") + "> Следить</label></div>" +
            '<div class="muted">' + e(label) + " · Последняя проверка: " + date(h.last_check) + "</div>" +
            (h.enabled && h.message ? '<div class="mon-message">' + e(h.message) + "</div>" : "") +
            '<div class="mon-last">' + (h.last_change ?
              "Последнее изменение: <b>" + e(h.last_change.message) + "</b> · " + date(h.last_change.created_at) :
              "Изменений пока нет") + "</div>" +
            '<div class="mon-actions"><button type="button" class="btn secondary mon-check" data-host="' +
            e(h.host) + '"' + (!h.enabled || h.checking ? " disabled" : "") + ">Проверить сейчас</button></div>" +
            snapshot(h.snapshot) + "</article>";
        }).join("") || '<div class="panel-card muted">В белом списке пока нет сайтов.</div>') +
        "</div>" +
        '<section class="panel-card mon-history"><div class="mon-host-head"><h3>История изменений</h3>' +
        '<select id="mon-filter" aria-label="Фильтр по сайту"><option value="">Все сайты</option>' +
        data.hosts.map(h => '<option value="' + e(h.host) + '"' + (h.host === filter ? " selected" : "") +
          ">" + e(h.host) + "</option>").join("") + "</select></div>" +
        (data.changes.length ? '<ol class="mon-timeline">' + data.changes.map(c =>
          '<li><div class="muted">' + date(c.created_at) + " · " + e(c.host) + "</div><b>" +
          e(c.message) + "</b>" + (c.confidence === "low" ? '<span class="mon-low">Низкая достоверность</span>' : "") +
          '<div class="muted mon-notification">' + e(notifications[c.notification] || "") + "</div></li>"
        ).join("") + "</ol>" : '<p class="muted">Изменений пока нет. Первая проверка каждого сайта сохраняет исходное состояние.</p>') +
        "</section>";

      el.querySelectorAll(".mon-host").forEach(card => {
        if (opened.has(card.dataset.host)) {
          const d = card.querySelector(".mon-snapshot");
          if (d) d.open = true;
        }
      });
      const post = (path, body) => api(path, {method: "POST", body: JSON.stringify(body)});
      async function action(fn, button) {
        if (button) button.disabled = true;
        try {
          await fn();
        } catch (ex) {
          toast(ex.message);
        }
        if (state.tab === "monitor") await render(true);
      }
      async function check(host) {
        const result = await post("/api/monitor/check", host ? {host} : {});
        if (result.queued.length) toast("Проверка запущена: " + result.queued.length);
        else if (result.skipped && result.skipped.length)
          toast("Проверка пропущена: выполняется полное сканирование этого сайта");
        else toast("Проверка уже выполняется или проводилась меньше минуты назад");
      }
      el.querySelector(".mon-back").addEventListener("click", () => setTab("settings"));
      el.querySelector(".mon-check-all").addEventListener("click", ev => action(() => check(null), ev.currentTarget));
      el.querySelectorAll(".mon-check").forEach(b =>
        b.addEventListener("click", () => action(() => check(b.dataset.host), b)));
      el.querySelectorAll(".mon-enabled").forEach(input =>
        input.addEventListener("change", () => action(
          () => post("/api/monitor/host", {host: input.dataset.host, enabled: input.checked}), input)));
      el.querySelector("#mon-interval").addEventListener("change", ev => {
        const value = Number(ev.target.value);
        action(async () => {
          await post("/api/monitor/settings", {interval_hours: value});
          toast("Интервал слежки сохранён");
        });
      });
      el.querySelector("#mon-filter").addEventListener("change", ev => {
        filter = ev.target.value;
        render(true);
      });
      timer = setTimeout(() => poll(), data.busy ? 6000 : 30000);
    } catch (ex) {
      if (req === serial && state.tab === "monitor") {
        if (background) {
          timer = setTimeout(poll, 30000);
        } else {
          el.innerHTML = '<h2>Слежка</h2><p class="error">' + e(ex.message) + "</p>";
        }
      }
    }
  }

  function poll() {
    if (state.tab !== "monitor" || !state.user) return;
    const active = document.activeElement;
    if (document.hidden || (active && document.getElementById("view-monitor").contains(active) &&
        ["SELECT", "INPUT"].includes(active.tagName))) {
      timer = setTimeout(poll, 10000);
      return;
    }
    render(true);
  }

  function openFromLocation() {
    if (window.location.hash !== "#monitor" || !state.user) return;
    history.replaceState(null, "", window.location.pathname + window.location.search);
    setTab("monitor");
  }
  window.addEventListener("hashchange", openFromLocation);

  window.BlackboxMonitor = {
    render: () => render(false),
    leave: () => { clearTimeout(timer); serial++; },
    addDashboardLink(el) {
      const note = el.querySelector(".dash-note");
      if (!note || el.querySelector(".mon-dash-link")) return;
      const button = document.createElement("button");
      button.type = "button";
      button.className = "btn secondary mon-dash-link";
      button.textContent = "🔔 Слежка за изменениями";
      button.addEventListener("click", () => setTab("monitor"));
      note.insertAdjacentElement("afterend", button);
    },
    openFromLocation
  };
})();
