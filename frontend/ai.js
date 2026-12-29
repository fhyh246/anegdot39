(() => {
  let turns = [], scans = [], context = {scan_id: null, finding_id: null, label: ""};
  let controller = null, busy = false, initialized = false, epoch = 0;
  let pollTimer = null, pollCount = 0, draft = "", currentStatus = null;
  const view = () => document.querySelector("#view-ai");
  const q = s => view().querySelector(s);

  function inline(text) {
    return escapeHtml(text)
      .replace(/[\u0000]/g, "")
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/`([^`]+)`/g, "<code>$1</code>");
  }

  function markdown(text) {
    return String(text || "").split(/\n/).map(line => {
      if (/^\s*```/.test(line)) return "";
      const heading = /^\s*#{1,6}\s+(.*)$/.exec(line);
      if (heading) return "<div class='ai-heading'>" + inline(heading[1]) + "</div>";
      const bullet = /^\s*[-*]\s+(.*)$/.exec(line);
      if (bullet) return "<div class='ai-bullet'><span>•</span><div>" + inline(bullet[1]) + "</div></div>";
      if (!line.trim()) return "<div class='ai-gap'></div>";
      return "<div>" + inline(line) + "</div>";
    }).join("");
  }

  async function request(path, opts = {}, timeout = 15000) {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), timeout);
    try {
      const headers = {"Content-Type": "application/json"};
      if (state.token) headers.Authorization = "Bearer " + state.token;
      const res = await fetch(path, {...opts, headers, signal: ac.signal});
      if (res.status === 401) {
        logout(false);
        throw new Error("Требуется вход");
      }
      let data = null;
      try { data = await res.json(); } catch {}
      if (!res.ok) throw new Error(detail(data, res));
      return data;
    } catch (ex) {
      if (ex.name === "AbortError") throw new Error("Сервер не ответил вовремя. Попробуйте ещё раз.");
      throw ex;
    } finally {
      clearTimeout(timer);
    }
  }

  function detail(data, res) {
    if (data && typeof data.detail === "string") return data.detail;
    if (res.status === 401) return "Требуется вход";
    return "Ошибка сервера (" + res.status + ")";
  }

  function build() {
    if (q(".ai-layout")) return;
    view().innerHTML =
      "<div class='ai-layout'>" +
      "<div class='ai-top'><div><h2>ИИ-помощник</h2><p class='muted'>Локальная нейросеть · помощь с вашими сайтами</p></div>" +
      "<button type='button' class='btn ghost' id='ai-clear'>Очистить</button></div>" +
      "<label class='ai-model-pick' for='ai-model'>Модель <select id='ai-model' aria-label='Модель нейросети'><option value=''>Загрузка…</option></select></label>" +
      "<div id='ai-status' class='ai-status' role='status'><span id='ai-status-text'>Проверяю нейросеть…</span>" +
      "<div class='ai-status-actions'><button type='button' class='btn secondary' id='ai-start' hidden>Запустить ИИ</button>" +
      "<button type='button' class='btn ghost' id='ai-refresh'>Обновить</button></div></div>" +
      "<div class='ai-context panel-card'><label for='ai-scan'>Данные для ответа</label>" +
      "<select id='ai-scan'><option value=''>Без отчёта — общий вопрос</option></select>" +
      "<div id='ai-finding' class='ai-finding' hidden></div>" +
      "<button type='button' class='btn secondary' id='ai-summary' hidden>Разобрать выбранный отчёт</button></div>" +
      "<div id='ai-messages' class='ai-messages' aria-live='polite'></div>" +
      "<div id='ai-error' class='error ai-error' role='alert' hidden></div>" +
      "<form id='ai-form' class='ai-form'>" +
      "<textarea id='ai-input' rows='2' maxlength='1500' placeholder='Спросите об отчёте или защите сайта…' aria-label='Сообщение ИИ'></textarea>" +
      "<div class='ai-form-actions'><small class='muted'>Переписка хранится до 3 дней. ИИ может ошибаться.</small>" +
      "<button type='button' class='btn danger' id='ai-stop' hidden>Остановить</button>" +
      "<button type='submit' class='btn primary' id='ai-send'>Отправить</button></div></form></div>";

    q("#ai-form").addEventListener("submit", ev => {
      ev.preventDefault();
      const message = q("#ai-input").value.trim();
      if (!message || busy) return;
      send("chat", message);
    });
    q("#ai-input").addEventListener("input", ev => { draft = ev.target.value; });
    q("#ai-input").addEventListener("keydown", ev => {
      if (ev.key === "Enter" && (ev.ctrlKey || ev.metaKey)) {
        ev.preventDefault();
        q("#ai-form").requestSubmit();
      }
    });
    q("#ai-scan").addEventListener("change", ev => {
      context = {scan_id: Number(ev.target.value) || null, finding_id: null, label: ""};
      paintContext();
    });
    q("#ai-summary").addEventListener("click", () => {
      if (context.scan_id) send("summary", "");
    });
    q("#ai-stop").addEventListener("click", () => {
      if (controller) controller.abort("user");
    });
    q("#ai-refresh").addEventListener("click", () => load());
    q("#ai-start").addEventListener("click", startModel);
    q("#ai-clear").addEventListener("click", async () => {
      if (busy || !turns.length) return;
      if (!confirm("Очистить переписку с ИИ?")) return;
      try {
        await request("/api/ai/history", {method: "DELETE"});
        turns = [];
        showError("");
        paint();
      } catch (ex) { showError(ex.message); }
    });
    view().addEventListener("click", ev => {
      const b = ev.target.closest("[data-ai-suggestion]");
      if (b && !busy) {
        const kind = b.dataset.aiSuggestion;
        if (kind === "summary" && context.scan_id) send("summary", "");
        else if (kind === "csp") {
          context = {scan_id: null, finding_id: null, label: ""};
          paintContext();
          send("chat", "Объясни простыми словами, зачем сайту заголовки Content-Security-Policy и HSTS.");
        } else if (kind === "priority") send("chat", "С какого исправления мне начать и почему?");
      }
      if (ev.target.closest("#ai-remove-finding") && !busy) {
        context.finding_id = null;
        context.label = "";
        paintContext();
      }
      const back = ev.target.closest("[data-ai-report]");
      if (back) openScan(Number(back.dataset.aiReport));
    });
  }

  function showError(message) {
    if (!q("#ai-error")) return;
    q("#ai-error").textContent = message;
    q("#ai-error").hidden = !message;
  }

  function setStatus(st) {
    currentStatus = st;
    if (!q("#ai-status")) return;
    q("#ai-status").dataset.state = st.state;
    q("#ai-status-text").textContent = st.message + (st.model && !["down","missing_model"].includes(st.state) ? " · " + st.model : "");
    q("#ai-start").hidden = busy || !["down", "unloaded"].includes(st.state);
    q("#ai-start").textContent = st.state === "down" ? "Запустить ИИ" : "Загрузить модель";
    paintControls();
  }

  function paintControls() {
    if (!q("#ai-form")) return;
    const unavailable = currentStatus && currentStatus.state === "missing_model";
    q("#ai-send").hidden = busy;
    q("#ai-send").disabled = !!unavailable || !initialized;
    q("#ai-stop").hidden = !busy;
    q("#ai-clear").hidden = !turns.length;
    q("#ai-clear").disabled = busy;
    q("#ai-scan").disabled = busy;
    q("#ai-summary").disabled = busy;
    view().querySelectorAll("[data-ai-suggestion], #ai-remove-finding").forEach(b => { b.disabled = busy; });
  }

  function paintContext() {
    const select = q("#ai-scan");
    let html = "<option value=''>Без отчёта — общий вопрос</option>";
    for (const s of scans) {
      html += "<option value='" + Number(s.id) + "'>#" + Number(s.id) + " · " + escapeHtml(s.target_url) + "</option>";
    }
    if (context.scan_id && !scans.some(s => Number(s.id) === Number(context.scan_id))) {
      html += "<option value='" + Number(context.scan_id) + "'>Отчёт #" + Number(context.scan_id) + "</option>";
    }
    select.innerHTML = html;
    select.value = context.scan_id ? String(context.scan_id) : "";
    const f = q("#ai-finding");
    f.hidden = !context.finding_id;
    f.innerHTML = context.finding_id
      ? "<span>" + escapeHtml(context.label || "Выбранная находка") + "</span><button type='button' class='btn ghost' id='ai-remove-finding' aria-label='Убрать находку из контекста'>×</button>"
      : "";
    q("#ai-summary").hidden = !context.scan_id;
    paintControls();
  }

  function turnHtml(t) {
    const pending = t.status === "streaming";
    let answer = t.answer ? markdown(t.answer) : (pending ? "<span class='muted'>" + escapeHtml(t.progress || "Подключаюсь…") + "</span>" : "");
    return "<div class='ai-turn'>" +
      "<div class='ai-msg ai-user'>" + escapeHtml(t.question) + "</div>" +
      "<div class='ai-msg ai-assistant'><div class='ai-author'><b>ИИ</b>" +
      (t.scan_id ? "<button type='button' data-ai-report='" + Number(t.scan_id) + "'>Отчёт #" + Number(t.scan_id) + " ›</button>" : "<span>Общий вопрос</span>") +
      "</div><div class='ai-answer'>" + answer + "</div>" +
      (t.note ? "<div class='ai-note'>" + escapeHtml(t.note) + "</div>" : "") +
      (t.elapsed ? "<div class='ai-time'>" + escapeHtml(String(t.elapsed)) + " с</div>" : "") +
      "</div></div>";
  }

  function paint(scroll = false) {
    const box = q("#ai-messages");
    if (!box) return;
    if (!turns.length) {
      box.innerHTML = "<div class='ai-empty'><h3>Чем помочь?</h3>" +
        "<p class='muted'>Я объясню результаты проверки и подскажу, что исправить в первую очередь. Сканирование я сам не запускаю.</p>" +
        (context.scan_id
          ? "<button type='button' class='btn secondary' data-ai-suggestion='summary'>Разобрать отчёт</button>" +
            "<button type='button' class='btn secondary' data-ai-suggestion='priority'>Что исправить сначала?</button>"
          : "") +
        "<button type='button' class='btn secondary' data-ai-suggestion='csp'>Зачем нужны защитные заголовки?</button></div>";
    } else {
      box.innerHTML = turns.map(turnHtml).join("");
    }
    paintControls();
    if (scroll) revealLast();
  }

  function revealLast() {
    if (state.tab !== "ai") return;
    const last = q("#ai-messages .ai-turn:last-child");
    if (last) last.scrollIntoView({block: "start", behavior: "smooth"});
  }

  async function load() {
    build();
    loadModelPicker();
    if (busy) { paint(); return; }
    const my = ++epoch;
    try {
      const data = await request("/api/ai/state");
      if (my !== epoch || busy) return;
      scans = data.scans || [];
      turns = data.turns || [];
      if (!initialized) {
        const last = turns[turns.length - 1];
        if (last) {
          context = {scan_id: last.scan_id, finding_id: last.finding_id, label: last.context_label};
        } else if (scans.length) {
          context = {scan_id: scans[0].id, finding_id: null, label: ""};
        }
        initialized = true;
      } else if (context.scan_id && !scans.some(s => Number(s.id) === Number(context.scan_id))) {
        // Keep an older report only if the user explicitly opened it.
        if (!context.explicit) context = {scan_id: null, finding_id: null, label: ""};
      }
      setStatus(data.status);
      showError("");
      paintContext();
      paint();
    } catch (ex) {
      if (my !== epoch) return;
      setStatus({state: "down", message: "Не удалось проверить состояние ИИ"});
      showError(ex.message);
    }
  }

  function stopPoll() {
    clearTimeout(pollTimer);
    pollTimer = null;
  }

  async function poll() {
    stopPoll();
    if (busy || state.tab !== "ai" || document.hidden) return;
    try {
      const st = await request("/api/ai/status");
      if (busy) return;
      setStatus(st);
      if (st.state === "loading" && pollCount < 18) {
        pollCount++;
        pollTimer = setTimeout(poll, 5000);
      }
    } catch (ex) {
      setStatus({state: "down", message: ex.message});
    }
  }

  async function startModel() {
    if (busy) return;
    showError("");
    setStatus({state: "loading", message: "Запускаю нейросеть и загружаю модель…", model: ""});
    try {
      await request("/api/ai/start", {method: "POST"}, 40000);
      if (!initialized) await load();
      pollCount = 0;
      pollTimer = setTimeout(poll, 1500);
    } catch (ex) {
      showError(ex.message);
      try { setStatus(await request("/api/ai/status")); } catch {}
    }
  }

  async function send(mode, message) {
    if (busy) return;
    build();
    stopPoll();
    epoch++;
    busy = true;
    showError("");
    const run = {cancelled: false};
    const ac = new AbortController();
    controller = ac;
    let reason = "";
    const sc = scans.find(s => Number(s.id) === Number(context.scan_id));
    const body = {
      mode,
      message,
      scan_id: context.scan_id || null,
      finding_id: mode === "summary" ? null : (context.finding_id || null)
    };
    if (mode === "summary") {
      context.finding_id = null;
      context.label = "";
    }
    const t = {
      question: mode === "summary" ? "Подведи итог отчёта #" + body.scan_id + (sc ? ": " + sc.target_url : "")
        : mode === "explain" ? "Объясни находку: " + (context.title || context.label) : message,
      answer: "", note: "", status: "streaming", scan_id: body.scan_id,
      finding_id: body.finding_id, progress: "Подключаюсь…"
    };
    turns.push(t);
    if (turns.length > 30) turns.shift();
    if (mode === "chat") {
      draft = "";
      q("#ai-input").value = "";
      q("#ai-input").blur();
    }
    setStatus({state: "thinking", message: "Подключаюсь…"});
    paintContext();
    paint(true);

    let idleTimer = null;
    const abort = why => { if (!reason) reason = why; ac.abort(); };
    const resetIdle = () => {
      clearTimeout(idleTimer);
      idleTimer = setTimeout(() => abort("timeout"), 100000);
    };
    resetIdle();
    const totalTimer = setTimeout(() => abort("timeout"), 165000);
    const session = resetCounter;
    let terminal = false;
    let rejected = false;

    const update = () => {
      if (session !== resetCounter) return;
      const nodes = view().querySelectorAll(".ai-turn");
      const node = nodes[nodes.length - 1];
      if (node) node.outerHTML = turnHtml(t);
    };
    let frame = null;
    const schedule = () => {
      if (frame) return;
      frame = setTimeout(() => { frame = null; update(); }, 80);
    };

    try {
      const headers = {"Content-Type": "application/json"};
      if (state.token) headers.Authorization = "Bearer " + state.token;
      const res = await fetch("/api/ai/chat", {
        method: "POST", headers, body: JSON.stringify(body), signal: ac.signal
      });
      if (res.status === 401) {
        logout(false);
        throw new Error("Требуется вход");
      }
      if (!res.ok) {
        rejected = true;
        let data = null;
        try { data = await res.json(); } catch {}
        throw new Error(detail(data, res));
      }
      if (!res.body) throw new Error("Браузер не поддерживает потоковый ответ");
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      const handle = line => {
        if (!line.trim()) return;
        const ev = JSON.parse(line);
        resetIdle();
        if (ev.type === "start") {
          t.id = ev.id;
        } else if (ev.type === "status") {
          t.progress = ev.message;
          setStatus({state: ev.state, message: ev.message});
          schedule();
        } else if (ev.type === "delta") {
          if (!t.answer) setStatus({state: "generating", message: "ИИ отвечает…"});
          t.answer += ev.text;
          schedule();
        } else if (ev.type === "done") {
          terminal = true;
          t.status = "done";
          t.note = ev.note || "";
          t.elapsed = ev.elapsed;
          setStatus({state: "ready", message: "Готов к работе", model: ev.model});
        } else if (ev.type === "error") {
          terminal = true;
          t.status = "error";
          t.note = ev.message;
          setStatus({state: "down", message: "Не удалось завершить ответ"});
        }
      };
      while (!terminal) {
        const {value, done} = await reader.read();
        resetIdle();
        buffer += decoder.decode(value || new Uint8Array(), {stream: !done});
        let idx;
        while ((idx = buffer.indexOf(String.fromCharCode(10))) >= 0) {
          handle(buffer.slice(0, idx));
          buffer = buffer.slice(idx + 1);
        }
        if (done) {
          if (buffer.trim()) handle(buffer);
          break;
        }
      }
      if (!terminal) throw new Error("Соединение прервалось до завершения ответа.");
      reader.cancel().catch(() => {});
    } catch (ex) {
      if (session === resetCounter) {
        if (rejected) {
          turns.splice(turns.indexOf(t), 1);
          if (mode === "chat") {
            draft = message;
            q("#ai-input").value = message;
          }
          showError(ex.message);
        } else {
          t.status = "error";
          t.note = reason === "timeout"
            ? "Время ожидания истекло. Попробуйте ещё раз."
            : ac.signal.aborted
              ? "Ответ остановлен."
              : (ex.message === "Failed to fetch" ? "Нет связи с сервером. Проверьте подключение." : ex.message);
          setStatus({state: "down", message: "Ответ прерван. Нажмите «Обновить», чтобы проверить состояние."});
        }
      }
    } finally {
      clearTimeout(idleTimer);
      clearTimeout(totalTimer);
      if (frame) clearTimeout(frame);
      if (session === resetCounter) {
        if (ac.signal.aborted || (t.status === "error" && !terminal)) {
          await new Promise(r => setTimeout(r, 500));
        }
        if (session === resetCounter) {
          busy = false;
          controller = null;
          paint();
          if (t.status !== "done" || rejected) {
            try {
              const st = await request("/api/ai/status");
              if (session === resetCounter && !busy) setStatus(st);
            } catch {}
          }
        }
      }
    }
  }

  let resetCounter = 0;

  async function open() {
    await load();
  }

  async function analyze(mode, scanId, findingId, title) {
    if (busy) {
      toast("ИИ уже отвечает. Дождитесь ответа или остановите его.");
      setTab("ai");
      return;
    }
    setTab("ai", true);
    window.scrollTo(0, 0);
    await load();
    if (!initialized) return;
    context = {
      scan_id: Number(scanId) || null,
      finding_id: findingId ? Number(findingId) : null,
      label: title || "",
      title: title || "",
      explicit: true
    };
    paintContext();
    send(mode, "");
  }

  document.addEventListener("click", ev => {
    const b = ev.target.closest("[data-ai-action]");
    if (!b) return;
    ev.preventDefault();
    ev.stopPropagation();
    const action = b.dataset.aiAction;
    if (action === "open") {
      setTab("ai");
      window.scrollTo(0, 0);
    } else if (action === "summary") {
      analyze("summary", b.dataset.scan);
    } else if (action === "explain") {
      analyze("explain", b.dataset.scan, b.dataset.finding, b.dataset.title);
    }
  });

  window.BlackboxAI = {
    open,
    leave: stopPoll,
    cardButton(f) {
      if (!f || !f.id || !f.scan_id) return "";
      return "<button type='button' class='btn secondary ai-card-btn' data-ai-action='explain' data-scan='" +
        Number(f.scan_id) + "' data-finding='" + Number(f.id) + "' data-title='" + escapeHtml(f.title) + "'>Объяснить с ИИ</button>";
    },
    reset() {
      resetCounter++;
      epoch++;
      stopPoll();
      if (controller) controller.abort();
      controller = null;
      busy = false;
      turns = []; scans = []; initialized = false; draft = "";
      currentStatus = null;
      context = {scan_id: null, finding_id: null, label: ""};
      view().innerHTML = "";
    }
  };

  async function loadModelPicker() {
    const sel = q("#ai-model");
    if (!sel) return;
    try {
      const ms = await request("/api/ai/models");
      sel.innerHTML = (ms.models || []).map(m =>
        "<option value='" + escapeHtml(m.id) + "'" + (ms.selected === m.id ? " selected" : "") + ">" +
        escapeHtml(m.title + " — " + m.hint) + "</option>").join("");
      sel.dataset.saved = ms.selected;
    } catch (ex) {
      sel.innerHTML = "<option value=''>Список моделей недоступен</option>";
    }
    if (!sel.dataset.bound) {
      sel.dataset.bound = "1";
      sel.addEventListener("change", async () => {
        const want = sel.value;
        if (!want) return;
        sel.disabled = true;
        try {
          const ms = await request("/api/ai/models", {method: "POST", body: JSON.stringify({model: want})});
          sel.dataset.saved = ms.selected;
          load();
        } catch (ex) {
          sel.value = sel.dataset.saved || "";
          const err = q("#ai-error");
          if (err) { err.textContent = ex.message || "Не удалось переключить модель"; err.hidden = false; }
        } finally {
          sel.disabled = false;
        }
      });
    }
  }
})();
