(() => {
  let serial = 0;

  function mount(anchor, options) {
    if (!anchor) return;
    const host = options.host;
    const current = options.scanId ? Number(options.scanId) : null;
    const root = document.createElement("section");
    root.className = "diff-section";
    root.innerHTML = '<button type="button" class="btn secondary diff-open">Сравнить с предыдущим</button>' +
      '<div class="panel-card diff-panel" hidden></div>';
    anchor.insertAdjacentElement("afterend", root);
    const open = root.querySelector(".diff-open");
    const panel = root.querySelector(".diff-panel");

    async function load() {
      open.disabled = true;
      try {
        const data = await api("/api/scans/compare/list?host=" + encodeURIComponent(host));
        if (!root.isConnected) return;
        const scans = data.scans || [];
        panel.hidden = false;
        const completed = scans.filter(s => s.status === "done");
        if (scans.length < 2) {
          panel.innerHTML = '<h3>Сравнение сканирований</h3><p class="muted">Для сравнения нужны хотя бы два сканирования этого сайта.</p>';
          return;
        }
        let newer, older;
        if (current) {
          newer = scans.find(s => Number(s.id) === current) || scans[0];
          older = completed.find(s => Number(s.id) < Number(newer.id));
        } else {
          newer = completed[0] || scans[0];
          older = completed.find(s => Number(s.id) < Number(newer.id));
        }
        if (!older) older = scans.find(s => Number(s.id) !== Number(newer.id));

        const option = (s, selected) => '<option value="' + Number(s.id) + '"' +
          (Number(s.id) === Number(selected) ? " selected" : "") + '>#' + Number(s.id) + " · " +
          escapeHtml(fmtDate(s.finished_at || s.started_at)) + " · " +
          escapeHtml(MODE_RU[s.mode] || s.mode) +
          (s.score == null ? "" : " · " + Number(s.score) + "/100") +
          (s.status !== "done" ? " · " + escapeHtml(STATUS_RU[s.status] || s.status) : "") +
          "</option>";

        panel.innerHTML = '<div class="diff-head"><h3>Сравнение сканирований</h3>' +
          '<button type="button" class="btn ghost diff-close">Скрыть</button></div>' +
          '<div class="diff-pickers"><label>Было<select class="diff-before">' +
          scans.map(s => option(s, older.id)).join("") + '</select></label>' +
          '<label>Стало<select class="diff-after">' +
          scans.map(s => option(s, newer.id)).join("") + '</select></label></div>' +
          '<div class="diff-result" aria-live="polite"></div>';
        open.hidden = true;

        const before = panel.querySelector(".diff-before");
        const after = panel.querySelector(".diff-after");
        const result = panel.querySelector(".diff-result");
        panel.querySelector(".diff-close").addEventListener("click", () => {
          panel.hidden = true;
          open.hidden = false;
        });

        async function render() {
          const req = ++serial;
          if (before.value === after.value) {
            result.innerHTML = '<p class="error">Выберите два разных сканирования.</p>';
            return;
          }
          result.innerHTML = '<p class="muted">Сравниваю…</p>';
          try {
            const d = await api("/api/scans/" + encodeURIComponent(before.value) + "/diff/" + encodeURIComponent(after.value));
            if (req !== serial || !root.isConnected) return;
            result.innerHTML = renderDiff(d);
          } catch (ex) {
            if (req === serial) result.innerHTML = '<p class="error">' + escapeHtml(ex.message) + "</p>";
          }
        }
        before.addEventListener("change", render);
        after.addEventListener("change", render);
        await render();
        panel.scrollIntoView({ behavior: "smooth", block: "start" });
      } catch (ex) {
        toast(ex.message);
      } finally {
        open.disabled = false;
      }
    }
    open.addEventListener("click", load);
  }

  function renderDiff(d) {
    const delta = d.score_delta;
    let arrow = "";
    let cls = "same";
    if (delta !== null && delta !== undefined) {
      arrow = delta > 0 ? "↑" + Number(delta) : delta < 0 ? "↓" + Math.abs(Number(delta)) : "0";
      cls = delta > 0 ? "up" : delta < 0 ? "down" : "same";
    }
    const a = d.before.score == null ? "—" : Number(d.before.score);
    const b = d.after.score == null ? "—" : Number(d.after.score);
    const groups = [["new", "Новые"], ["fixed", "Исправлены"], ["unchanged", "Без изменений"]];
    return '<div class="diff-score ' + cls + '"><span>Оценка</span><b>' + a + " → " + b +
      "</b>" + (arrow ? "<span>" + arrow + "</span>" : "") + "</div>" +
      (d.warnings || []).map(w => '<p class="diff-warning">' + escapeHtml(w) + "</p>").join("") +
      '<div class="diff-counts">' + groups.map(([k, label]) =>
        '<div class="diff-count diff-' + k + '"><b>' + Number(d.counts[k]) + "</b><span>" + label + "</span></div>"
      ).join("") + "</div>" +
      groups.map(([k, label]) => {
        const items = d[k] || [];
        return '<details class="diff-group diff-' + k + '"' + (k !== "unchanged" ? " open" : "") + ">" +
          "<summary>" + label + " <span>" + items.length + "</span></summary>" +
          (items.length ? '<ul>' + items.map(f =>
            '<li><div class="diff-finding-head"><span class="badge ' + escapeHtml(f.severity) + '">' +
            escapeHtml(SEV_RU[f.severity] || f.severity) + "</span> <b>" + escapeHtml(f.title) + "</b></div>" +
            '<small class="muted">' + escapeHtml(f.tool || "") + " · " + escapeHtml(f.url || "") + "</small></li>"
          ).join("") + "</ul>" : '<p class="muted diff-empty">Нет находок в этой группе.</p>') +
          "</details>";
      }).join("");
  }

  window.BlackboxDiff = { mount };
})();
