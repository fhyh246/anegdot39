(() => {
  let overlay = null;
  let previousFocus = null;
  let closeTimer = null;

  function removeSheet() {
    clearTimeout(closeTimer);
    if (overlay) overlay.remove();
    overlay = null;
    document.body.classList.remove("fix-sheet-open");
    if (previousFocus && previousFocus.isConnected) previousFocus.focus();
    previousFocus = null;
  }

  function closeSheet() {
    if (!overlay) return;
    const current = overlay;
    current.classList.remove("visible");
    clearTimeout(closeTimer);
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    closeTimer = setTimeout(() => { if (overlay === current) removeSheet(); }, reduced ? 0 : 220);
  }

  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        throw new Error("fallback");
      }
    } catch (ex) {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.className = "fix-copy-buffer";
      (overlay || document.body).appendChild(ta);
      ta.select();
      let ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      ta.remove();
      if (!ok) {
        toast("Не удалось скопировать. Выделите текст вручную.");
        return;
      }
    }
    toast("Скопировано ✓");
  }

  function openFix(f) {
    if (!f) return;
    let g = f.remediation;
    if (!g || typeof g !== "object") {
      g = {
        title: "Как исправить",
        why: f.impact || "",
        steps: g ? [String(g)] : [],
        snippets: [],
        links: [],
        verify: "",
        original: "",
      };
    }
    removeSheet();
    previousFocus = document.activeElement;
    const snippets = Array.isArray(g.snippets) ? g.snippets : [];
    overlay = document.createElement("div");
    overlay.className = "fix-overlay";
    const tabs = snippets.map((s, i) =>
      '<button type="button" role="tab" id="fix-tab-' + i + '" aria-controls="fix-panel-' + i +
      '" aria-selected="' + (i === 0 ? "true" : "false") + '" class="fix-tab' + (i === 0 ? " active" : "") +
      '" data-fix-tab="' + i + '">' + escapeHtml(s.label) + '</button>'
    ).join("");
    const panels = snippets.map((s, i) =>
      '<div class="fix-panel" role="tabpanel" id="fix-panel-' + i + '" aria-labelledby="fix-tab-' + i + '"' +
      (i === 0 ? "" : " hidden") + '><div class="fix-code-head"><span>' + escapeHtml(s.label) +
      '</span><button type="button" class="btn secondary fix-copy" data-fix-copy="' + i +
      '">Копировать</button></div><pre><code>' + escapeHtml(s.code) + '</code></pre></div>'
    ).join("");
    const links = (g.links || []).filter(l => /^https:\/\//.test(l.url || "")).map(l =>
      '<li><a href="' + escapeHtml(l.url) + '" target="_blank" rel="noopener noreferrer">' +
      escapeHtml(l.label) + '</a></li>'
    ).join("");

    overlay.innerHTML =
      '<section class="fix-sheet" role="dialog" aria-modal="true" aria-labelledby="fix-title" tabindex="-1">' +
      '<div class="fix-handle" aria-hidden="true"></div>' +
      '<header class="fix-header"><div><div class="muted fix-kicker">Как исправить</div>' +
      '<h2 id="fix-title">' + escapeHtml(g.title || "Как исправить") + '</h2></div>' +
      '<button type="button" class="fix-close" aria-label="Закрыть">×</button></header>' +
      '<div class="fix-content"><p class="muted fix-finding">' + escapeHtml(f.title || "") + '</p>' +
      '<h3>Почему это важно</h3><p>' + escapeHtml(g.why || "") + '</p>' +
      '<h3>Что сделать</h3><ol class="fix-steps">' +
      (g.steps || []).map(s => '<li>' + escapeHtml(s) + '</li>').join("") + '</ol>' +
      (snippets.length ? '<h3>Примеры настройки</h3><p class="muted fix-note">Замените example.com, адреса и другие примеры на данные своего сайта.</p>' +
        '<div class="fix-tabs" role="tablist" aria-label="Платформа">' + tabs + '</div>' + panels : "") +
      (g.verify ? '<h3>Как проверить</h3><div class="fix-panel"><div class="fix-code-head"><span>Команда проверки</span>' +
        '<button type="button" class="btn secondary fix-copy" data-fix-copy="verify">Копировать</button></div><pre><code>' +
        escapeHtml(g.verify) + '</code></pre></div>' : "") +
      (links ? '<h3>Документация</h3><ul class="fix-links">' + links + '</ul>' : "") +
      '</div></section>';
    document.body.appendChild(overlay);
    document.body.classList.add("fix-sheet-open");

    const sheet = overlay.querySelector(".fix-sheet");
    overlay.addEventListener("click", (e) => { if (e.target === overlay) closeSheet(); });
    overlay.querySelector(".fix-close").addEventListener("click", closeSheet);
    const tabButtons = [...overlay.querySelectorAll("[data-fix-tab]")];
    function selectTab(index) {
      tabButtons.forEach((b, i) => {
        b.classList.toggle("active", i === index);
        b.setAttribute("aria-selected", i === index ? "true" : "false");
        b.tabIndex = i === index ? 0 : -1;
      });
      overlay.querySelectorAll('[role="tabpanel"]').forEach((p, i) => { p.hidden = i !== index; });
    }
    tabButtons.forEach((b, i) => {
      b.tabIndex = i === 0 ? 0 : -1;
      b.addEventListener("click", () => selectTab(i));
      b.addEventListener("keydown", (e) => {
        let next = null;
        if (e.key === "ArrowRight") next = (i + 1) % tabButtons.length;
        if (e.key === "ArrowLeft") next = (i - 1 + tabButtons.length) % tabButtons.length;
        if (next !== null) {
          e.preventDefault();
          selectTab(next);
          tabButtons[next].focus();
        }
      });
    });
    overlay.querySelectorAll("[data-fix-copy]").forEach((b) => {
      b.addEventListener("click", () => {
        const key = b.dataset.fixCopy;
        copyText(key === "verify" ? g.verify : snippets[Number(key)].code);
      });
    });

    // Swipe down on the header to close the mobile sheet.
    let startY = null;
    const header = overlay.querySelector(".fix-header");
    header.addEventListener("touchstart", (e) => { startY = e.touches[0].clientY; }, { passive: true });
    header.addEventListener("touchmove", (e) => {
      if (startY === null) return;
      const dy = Math.max(0, e.touches[0].clientY - startY);
      sheet.style.transform = "translateY(" + dy + "px)";
      sheet.style.transition = "none";
    }, { passive: true });
    header.addEventListener("touchend", (e) => {
      if (startY === null) return;
      const dy = (e.changedTouches[0]?.clientY || startY) - startY;
      startY = null;
      sheet.style.transition = "";
      sheet.style.transform = "";
      if (dy > 100) closeSheet();
    });

    requestAnimationFrame(() => {
      if (overlay) overlay.classList.add("visible");
    });
    sheet.focus({ preventScroll: true });
  }

  document.addEventListener("click", async (e) => {
    const b = e.target.closest("[data-fix-id]");
    if (!b) return;
    e.preventDefault();
    try {
      const f = await api("/api/findings/" + encodeURIComponent(b.dataset.fixId));
      openFix(f);
    } catch (ex) {
      toast(ex.message);
    }
  });

  document.addEventListener("keydown", (e) => {
    if (!overlay) return;
    if (e.key === "Escape") {
      e.preventDefault();
      closeSheet();
    } else if (e.key === "Tab") {
      const items = [...overlay.querySelectorAll('button, a[href], [tabindex="0"]')]
        .filter(el => !el.disabled && el.tabIndex >= 0 && el.offsetParent !== null);
      if (!items.length) return;
      const first = items[0], last = items[items.length - 1];
      if (e.shiftKey && (document.activeElement === first || !overlay.contains(document.activeElement) || document.activeElement.classList.contains("fix-sheet"))) {
        e.preventDefault(); last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault(); first.focus();
      }
    }
  });

  window.BlackboxFix = {
    openFix,
    cardButton(f) {
      if (f.id == null) return "";
      const original = f.remediation && typeof f.remediation === "object"
        ? f.remediation.original : f.remediation;
      return (original ? '<p><strong>Рекомендация:</strong> ' + escapeHtml(original) + '</p>' : "") +
        '<button type="button" class="btn primary fix-open" data-fix-id="' + escapeHtml(f.id) + '">Как исправить</button> ';
    },
    openFromLocation() {
      const m = /^#fix=([0-9]+)$/.exec(window.location.hash);
      if (!m || !state.user) return false;
      history.replaceState(null, "", window.location.pathname + window.location.search);
      api("/api/findings/" + m[1]).then(f => openFix(f)).catch(ex => toast(ex.message));
      return true;
    },
  };
  window.addEventListener("hashchange", () => window.BlackboxFix.openFromLocation());
})();
