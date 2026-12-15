// fimwatch dashboard: hash router, state polling over SSE, page renderers.
(function () {
  "use strict";

  const C = window.FimCharts;
  const esc = C.esc;
  const $ = (s, root) => (root || document).querySelector(s);
  const KINDS = ["modified", "deleted", "added", "perm"];
  const KIND_LABEL = { modified: "Modified", deleted: "Deleted", added: "Added", perm: "Permissions" };
  const KIND_VAR = { modified: "var(--modified)", deleted: "var(--deleted)", added: "var(--added)", perm: "var(--perm)" };

  // ---------- token ----------
  const params = new URLSearchParams(location.search);
  if (params.get("token")) {
    sessionStorage.setItem("fimwatch-token", params.get("token"));
    params.delete("token");
    const q = params.toString();
    history.replaceState(null, "", location.pathname + (q ? "?" + q : "") + location.hash);
  }
  const token = sessionStorage.getItem("fimwatch-token") || "";

  function api(path, opts) {
    const o = Object.assign({ headers: {} }, opts || {});
    o.headers["X-Fimwatch-Token"] = token;
    return fetch(path, o).then((r) => {
      if (!r.ok) throw new Error(r.status === 401 ? "wrong or missing token" : "HTTP " + r.status);
      return r.json();
    });
  }

  // ---------- helpers ----------
  const num = (n) => Number(n || 0).toLocaleString("en-US");
  function bytes(n) {
    if (n < 1024) return n + " B";
    const u = ["KiB", "MiB", "GiB", "TiB"];
    let i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
    return n.toFixed(1) + " " + u[i];
  }
  function ago(t) {
    if (!t) return "-";
    const ms = typeof t === "number" ? t : Date.parse(t);
    if (!ms || ms < 0) return "-";
    const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
    if (s < 5) return "just now";
    if (s < 60) return s + "s ago";
    if (s < 3600) return Math.floor(s / 60) + "m ago";
    if (s < 86400) return Math.floor(s / 3600) + "h ago";
    return Math.floor(s / 86400) + "d ago";
  }
  const clock = (t) => new Date(t).toLocaleTimeString("en-GB", { hour12: false });
  const dirOf = (p) => { const i = p.lastIndexOf("/"); return i < 0 ? "" : p.slice(0, i + 1); };
  const baseOf = (p) => { const i = p.lastIndexOf("/"); return i < 0 ? p : p.slice(i + 1); };
  const tag = (k) => `<span class="tag k-${esc(k)}">${esc(k)}</span>`;
  const mode = (m) => (m == null ? "-" : (m >>> 0).toString(8).padStart(4, "0").slice(-4));
  function icon(name) {
    const p = {
      eye: '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
      drift: '<path d="M3 17l6-6 4 4 8-8"/><path d="M15 7h6v6"/>',
      bolt: '<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>',
      clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    }[name];
    return `<svg viewBox="0 0 24 24">${p}</svg>`;
  }
  function emptyArt(title, text) {
    return `<div class="empty">
      <svg viewBox="0 0 170 170" aria-hidden="true">
        <circle class="e-ring" cx="85" cy="85" r="78"/><circle class="e-ring" cx="85" cy="85" r="54"/><circle class="e-ring" cx="85" cy="85" r="30"/>
        <path class="e-sweep" d="M85 85 L85 7 A78 78 0 0 1 152.5 46 Z"/>
        <path class="e-check" d="M66 86 l13 13 26-28"/>
      </svg>
      <h3>${esc(title)}</h3><p>${esc(text)}</p></div>`;
  }
  let toastTimer = 0;
  function toast(msg) {
    const t = $("#toast");
    t.textContent = msg;
    t.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove("show"), 2600);
  }

  // ---------- theme ----------
  const media = window.matchMedia("(prefers-color-scheme: light)");
  function applyTheme() {
    const pref = localStorage.getItem("fimwatch-theme") || "dark";
    const t = pref === "system" ? (media.matches ? "light" : "dark") : pref;
    document.documentElement.dataset.theme = t;
    document.querySelectorAll("[data-theme-choice]").forEach((b) => b.classList.toggle("on", b.dataset.themeChoice === pref));
  }
  function setTheme(t) { localStorage.setItem("fimwatch-theme", t); applyTheme(); }
  media.addEventListener("change", applyTheme);
  $("#theme-btn").addEventListener("click", () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"));
  applyTheme();

  // ---------- tooltip ----------
  const tip = $("#tip");
  function showTip(n, ev) {
    if (!n) { tip.classList.remove("show"); return; }
    const status = n.status === "ok" ? "unchanged" : n.status;
    tip.innerHTML = `<b>${esc(n.path)}</b>
      <span>${esc(n.type)} &middot; mode ${esc(n.mode)}${n.type === "file" ? " &middot; " + esc(bytes(n.size)) : ""}</span>
      ${n.hash ? `<span>sha256 ${esc(n.hash)}...</span>` : ""}
      ${n.target ? `<span>-> ${esc(n.target)}</span>` : ""}
      <span>${n.status === "ok" ? "matches baseline" : tag(n.status) + " " + esc(status)}</span>`;
    tip.style.left = Math.min(window.innerWidth - 360, ev.clientX + 14) + "px";
    tip.style.top = ev.clientY + 14 + "px";
    tip.classList.add("show");
  }

  // ---------- state ----------
  let state = null;
  let lastSeq = 0;
  let current = "overview";
  const built = {};

  function load() {
    return api("/api/state").then((s) => {
      state = s;
      renderChrome();
      renderPage(current);
      lastSeq = s.events.length ? s.events[0].seq : lastSeq;
    }).catch((e) => {
      $("#live-label").textContent = e.message;
      $("#live-dot").className = "dot off";
    });
  }

  function connect() {
    const es = new EventSource("/api/events?token=" + encodeURIComponent(token));
    es.addEventListener("hello", () => {
      $("#live-dot").className = "dot on";
      $("#live-label").textContent = "watching";
    });
    es.addEventListener("cycle", (m) => {
      let d = {};
      try { d = JSON.parse(m.data); } catch (e) { /* ignore */ }
      load().then(() => {
        (d.events || []).slice(0, 24).forEach((ev, i) => setTimeout(() => window.FimTree.pulse(ev.path, ev.kind), i * 140));
        // Pop-ups are motion too: with reduced motion the nav badge and feed carry the news.
        if ((d.events || []).length && current !== "tree" && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
          toast(d.events.length + " change" + (d.events.length > 1 ? "s" : "") + " detected: " + d.events[0].path);
        }
      });
    });
    es.onerror = () => {
      $("#live-dot").className = "dot off";
      $("#live-label").textContent = "reconnecting";
    };
  }

  function renderChrome() {
    const s = state;
    const n = s.summary.total;
    const nc = $("#nav-changes");
    nc.textContent = n;
    nc.classList.toggle("zero", n === 0);
    $("#side-cycle").textContent = "cycle " + num(s.scan.cycle);
    $("#demo-pill").hidden = !s.demo;
  }

  // Sidebar: time since the last scan, as a filling bar.
  function tickSide() {
    if (state && state.scan.last) {
      const el = Date.now() - Date.parse(state.scan.last);
      $("#side-ago").textContent = ago(state.scan.last);
      $("#side-progress").style.width = Math.min(100, (el / Math.max(1, state.scan.interval_ms)) * 100) + "%";
    }
    setTimeout(tickSide, 250);
  }

  // ---------- router ----------
  const pages = ["overview", "tree", "changes", "baselines", "settings", "about"];
  function route() {
    const p = (location.hash.replace(/^#\/?/, "") || "overview").split("?")[0];
    current = pages.includes(p) ? p : "overview";
    document.querySelectorAll(".page").forEach((s) => s.classList.toggle("active", s.id === "page-" + current));
    document.querySelectorAll(".nav a").forEach((a) => a.classList.toggle("active", a.dataset.page === current));
    const sec = $("#page-" + current);
    $("#page-title").textContent = sec.dataset.title;
    $("#page-eyebrow").textContent = sec.dataset.eyebrow;
    document.title = sec.dataset.title + " - fimwatch";
    renderPage(current);
  }
  window.addEventListener("hashchange", route);

  function renderPage(p) {
    const sec = $("#page-" + p);
    const r = renderers[p];
    if (!built[p]) { r.build(sec); built[p] = true; }
    if (state || p === "about" || p === "settings") r.update(sec, state);
  }

  // ---------- overview ----------
  function integrity(s) {
    const total = s.baseline.stats.entries || 0;
    const touched = new Set();
    s.changes.forEach((c) => { if (c.kind !== "added") touched.add(c.path); });
    return total ? ((total - touched.size) / total) * 100 : 100;
  }

  const overview = {
    build(sec) {
      sec.innerHTML = `
        <div class="grid g-hero">
          <div class="card gauge-card">
            <div class="gauge">
              <svg viewBox="0 0 240 240" aria-hidden="true">
                <defs>
                  <linearGradient id="gauge-grad" x1="0" y1="0" x2="1" y2="1"><stop offset="0" style="stop-color:var(--ph-2)"/><stop offset="1" style="stop-color:var(--ph)"/></linearGradient>
                  <linearGradient id="gauge-sweep" x1="0" y1="0" x2="1" y2="0"><stop offset="0" style="stop-color:var(--ph);stop-opacity:0"/><stop offset="1" style="stop-color:var(--ph);stop-opacity:.28"/></linearGradient>
                </defs>
                <circle class="g-ring" cx="120" cy="120" r="76"/><circle class="g-ring" cx="120" cy="120" r="50"/>
                <line class="g-ring" x1="120" y1="28" x2="120" y2="212"/><line class="g-ring" x1="28" y1="120" x2="212" y2="120"/>
                <g class="g-sweep"><path d="M120 120 L120 30 A90 90 0 0 1 198 75 Z" fill="url(#gauge-sweep)"/></g>
                <circle class="g-track" cx="120" cy="120" r="102"/>
                <circle class="g-arc" id="g-arc" cx="120" cy="120" r="102" transform="rotate(-90 120 120)" stroke-dasharray="0 999"/>
              </svg>
              <div class="gauge-mid"><b id="g-val">-</b><span>integrity</span></div>
            </div>
            <p class="gauge-legend" id="g-legend"></p>
          </div>
          <div class="grid g-kpi" id="kpis"></div>
        </div>
        <div class="grid g-2 mt">
          <div class="card"><div class="card-h"><h2>Drift by kind</h2><span class="hint">vs baseline</span></div><div id="ov-donut"></div></div>
          <div class="card"><div class="card-h"><h2>Recent events</h2><a class="hint" href="#/changes">all changes</a></div><div id="ov-feed"></div></div>
        </div>
        <div class="card mt"><div class="card-h"><h2>Scan cadence</h2>
          <span class="cad-legend"><span><i style="background:var(--ph)"></i>full rehash</span><span><i style="background:var(--ph-2);opacity:.5"></i>prefiltered</span><span><i style="background:var(--modified);border-radius:50%"></i>events</span></span></div>
          <div id="ov-cad"></div></div>`;
    },
    update(sec, s) {
      const pct = integrity(s);
      const circ = 2 * Math.PI * 102;
      $("#g-arc", sec).setAttribute("stroke-dasharray", ((pct / 100) * circ).toFixed(1) + " " + circ.toFixed(1));
      $("#g-val", sec).textContent = (pct >= 99.95 ? "100" : pct.toFixed(1)) + "%";
      const added = s.summary.added;
      $("#g-legend", sec).innerHTML = `${num(s.baseline.stats.entries - (s.summary.total - added))} of ${num(s.baseline.stats.entries)} baseline entries match their fingerprint` +
        (added ? `; <b style="color:var(--added)">${added}</b> new ${added > 1 ? "entries" : "entry"} not in the baseline` : "") + ".";

      const h = s.history;
      const st = s.baseline.stats;
      const evTotal = h.reduce((a, p) => a + p.events, 0);
      const ms = s.scan.ms;
      $("#kpis", sec).innerHTML = [
        { ico: "eye", t: "Watched entries", v: num(st.entries), sub: `${num(st.files)} files &middot; ${num(st.dirs)} dirs &middot; ${num(st.symlinks)} links`,
          chart: C.barSpark(h.map((p) => p.hashed), { colors: h.map((p) => (p.full ? "var(--ph)" : "var(--ph-2)")) }) },
        { ico: "drift", t: "Drift", v: num(s.summary.total), unit: s.summary.total === 1 ? "change" : "changes", alert: s.summary.total > 0,
          sub: s.summary.total ? KINDS.filter((k) => s.summary[k]).map((k) => `${s.summary[k]} ${k}`).join(" &middot; ") : "every fingerprint matches",
          chart: C.spark(h.map((p) => p.drift), { color: s.summary.total ? "var(--modified)" : "var(--ph)" }) },
        { ico: "bolt", t: "Live events", v: num(evTotal), unit: "seen", sub: `across the last ${h.length} scans`,
          chart: C.barSpark(h.map((p) => p.events), { color: "var(--modified)" }) },
        { ico: "clock", t: "Last scan", v: ms < 0.01 ? "&lt;0.01" : ms < 10 ? ms.toFixed(2) : ms.toFixed(0), unit: "ms",
          sub: s.scan.full ? `full rehash &middot; ${num(s.scan.stats.hashed)} files read` : `${num(s.scan.stats.reused)} reused &middot; ${num(s.scan.stats.hashed)} hashed`,
          chart: C.spark(h.map((p) => p.ms), { color: "var(--ph-2)" }) },
      ].map((k) => `<div class="card kpi${k.alert ? " alert" : ""}">
          <div class="kpi-top"><span>${k.t}</span><span class="kpi-ico">${icon(k.ico)}</span></div>
          <div class="kpi-val">${k.v}${k.unit ? `<small>${k.unit}</small>` : ""}</div>
          <div class="kpi-sub">${k.sub}</div>${k.chart}</div>`).join("");

      const sum = s.summary;
      const legend = KINDS.map((k) => `<div class="legend-row"><i style="background:${KIND_VAR[k]}"></i><span>${KIND_LABEL[k]}</span><b>${sum[k]}</b>
          <div class="legend-bar"><span style="width:${sum.total ? (sum[k] / sum.total) * 100 : 0}%;background:${KIND_VAR[k]}"></span></div></div>`).join("");
      $("#ov-donut", sec).innerHTML = `<div class="donut-wrap">${C.donut(KINDS.map((k) => ({ value: sum[k], color: KIND_VAR[k], label: k })), { center: String(sum.total), sub: "CHANGES" })}<div class="legend">${legend}</div></div>`;

      const feed = s.events.slice(0, 7);
      $("#ov-feed", sec).innerHTML = feed.length ? `<ul class="feed">${feed.map((e) => `<li class="k-${esc(e.kind)}${e.seq > lastSeq ? " fresh" : ""}">
          ${tag(e.kind)}<div class="path">${esc(e.path)}<small>${esc(e.detail)}</small></div><time title="${esc(e.time)}">${clock(e.time)}</time></li>`).join("")}</ul>`
        : emptyArt("All quiet", "No file has changed since the dashboard started. Events appear here the moment a scan sees one.");

      const cad = $("#ov-cad", sec);
      cad.innerHTML = C.cadence(h, { w: Math.max(300, cad.clientWidth || 900), h: 120 });
    },
  };

  // ---------- live tree ----------
  const tree = {
    build(sec) {
      sec.innerHTML = `
        <div class="tree-layout">
          <div class="card radar-card">
            <div class="radar-head">
              <div><h2>Watched trees</h2><span class="hint" id="t-hint"></span></div>
              <div class="chips">${KINDS.map((k) => `<span class="legend-chip k-${k}"><i></i>${KIND_LABEL[k]}</span>`).join("")}</div>
            </div>
            <div id="t-radar"></div>
          </div>
          <div class="side-list">
            <div class="card"><div class="card-h"><h2>Scope</h2><span class="hint" id="t-cycle"></span></div>
              <div class="stat-row" id="t-stats"></div></div>
            <div class="card"><div class="card-h"><h2>Pulses</h2><span class="hint">newest first</span></div><div id="t-pulses"></div></div>
          </div>
        </div>`;
      window.FimTree.mount($("#t-radar", sec), showTip);
    },
    update(sec, s) {
      window.FimTree.update(s);
      const changed = s.tree.filter((n) => n.status !== "ok").length;
      $("#t-hint", sec).textContent = `${num(s.tree.length)} entries${s.tree_truncated ? " (truncated)" : ""} under ${s.baseline.roots.map((r) => r.path).join(", ")}`;
      $("#t-cycle", sec).textContent = "cycle " + num(s.scan.cycle);
      $("#t-stats", sec).innerHTML = `
        <div class="stat"><b>${num(s.tree.length)}</b><span>entries in view</span></div>
        <div class="stat"><b style="color:${changed ? "var(--modified)" : "var(--ph)"}">${num(changed)}</b><span>glowing</span></div>
        <div class="stat"><b>${(s.scan.interval_ms / 1000).toFixed(1)}s</b><span>sweep interval</span></div>
        <div class="stat"><b>${s.events.length ? clock(s.events[0].time) : "-"}</b><span>last pulse</span></div>`;
      const ev = s.events.slice(0, 14);
      $("#t-pulses", sec).innerHTML = ev.length ? `<ul class="pulse-list">${ev.map((e) => `<li class="k-${esc(e.kind)}">
          <span class="path">${esc(e.path)}</span><span class="meta"><span>${tag(e.kind)}</span><span>${ago(e.time)}</span></span></li>`).join("")}</ul>`
        : emptyArt("No pulses yet", "The radar is sweeping. A change makes its file glow and ripple.");
    },
  };

  // ---------- changes ----------
  const ui = { filter: "all", q: "", open: new Set() };
  const changes = {
    build(sec) {
      sec.innerHTML = `
        <div class="toolbar" id="c-chips"></div>
        <div class="card"><div id="c-table"></div></div>`;
      sec.addEventListener("click", (ev) => {
        const chip = ev.target.closest("[data-filter]");
        if (chip) { ui.filter = chip.dataset.filter; changes.update(sec, state); return; }
        const row = ev.target.closest("tr[data-key]");
        if (row) {
          const k = row.dataset.key;
          if (ui.open.has(k)) ui.open.delete(k); else ui.open.add(k);
          changes.update(sec, state);
        }
      });
    },
    update(sec, s) {
      const chips = $("#c-chips", sec);
      if (!$("#c-q", sec)) {
        chips.innerHTML = `<span id="c-chip-set"></span><label class="search"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg><input id="c-q" placeholder="Filter by path or detail" autocomplete="off"></label>`;
        $("#c-q", sec).addEventListener("input", (e) => { ui.q = e.target.value.toLowerCase(); changes.update(sec, state); });
      }
      $("#c-chip-set", sec).innerHTML = [{ k: "all", n: s.summary.total, label: "All" }].concat(KINDS.map((k) => ({ k, n: s.summary[k], label: KIND_LABEL[k] })))
        .map((c) => `<button class="chip ${c.k === "all" ? "" : "k-" + c.k}${ui.filter === c.k ? " on" : ""}" data-filter="${c.k}" type="button">${c.k === "all" ? "" : "<i></i>"}${c.label} <b>${c.n}</b></button> `).join("");
      const seen = {};
      s.tree.forEach((n) => { if (n.changed) seen[n.path] = n.changed; });
      const rows = s.changes.filter((c) => (ui.filter === "all" || c.kind === ui.filter) &&
        (!ui.q || c.path.toLowerCase().includes(ui.q) || c.detail.toLowerCase().includes(ui.q)));
      const box = $("#c-table", sec);
      if (!s.changes.length) {
        box.innerHTML = emptyArt("No drift", "Every watched file matches its signed fingerprint. Run fimwatch check in cron to get the same answer as an exit status.");
        return;
      }
      if (!rows.length) {
        box.innerHTML = emptyArt("Nothing matches", "No change fits this filter.");
        return;
      }
      box.innerHTML = `<table><thead><tr><th>Kind</th><th>Path</th><th>Type</th><th>Detail</th><th>Seen</th></tr></thead><tbody>${rows.map((c) => {
        const key = c.kind + ":" + c.path;
        const open = ui.open.has(key);
        let out = `<tr data-key="${esc(key)}" class="k-${esc(c.kind)}${open ? " open" : ""}"><td>${tag(c.kind)}</td>
          <td class="path"><span style="color:var(--muted)">${esc(dirOf(c.path))}</span>${esc(baseOf(c.path))}</td>
          <td>${esc(c.type)}</td><td class="detail">${esc(c.detail)}</td><td class="mono" style="color:var(--muted)">${seen[c.path] ? ago(seen[c.path]) : "at start"}</td></tr>`;
        if (open) out += `<tr class="detail-row k-${esc(c.kind)}"><td colspan="5">${compare(c)}</td></tr>`;
        return out;
      }).join("")}</tbody></table>`;
    },
  };

  function compare(c) {
    const fields = [
      ["type", (e) => e.type],
      ["size", (e) => (e.type === "file" ? bytes(e.size) + " (" + num(e.size) + " B)" : "-")],
      ["mode", (e) => mode(e.mode)],
      ["mtime", (e) => (e.mtime ? new Date(e.mtime / 1e6).toISOString().replace("T", " ").slice(0, 19) + " UTC" : "-")],
      ["sha256", (e) => e.sha256 || (e.target ? "-> " + e.target : "-")],
    ];
    const side = (title, e, other) => `<div><h4>${title}</h4>${e ? `<dl>${fields.map(([k, f]) => {
      const v = f(e), d = other && f(other) !== v;
      return `<dt>${k}</dt><dd class="${d ? "diff" : ""}">${esc(v)}</dd>`;
    }).join("")}</dl>` : `<p style="color:var(--muted);margin:0">${title === "Baseline" ? "not in the baseline" : "gone from disk"}</p>`}</div>`;
    return `<div class="compare">${side("Baseline", c.old, c.new)}${side("Now", c.new, c.old)}</div>`;
  }

  // ---------- baselines ----------
  const baselines = {
    build(sec) {
      sec.innerHTML = `
        <div class="grid g-2e">
          <div class="card"><div class="card-h"><h2>Signature</h2><span class="hint" id="b-size"></span></div>
            <div class="seal">
              <svg class="seal-badge" viewBox="0 0 150 150" aria-hidden="true">
                <defs><path id="seal-arc" d="M75 75 m-56 0 a56 56 0 1 1 112 0 a56 56 0 1 1 -112 0"/></defs>
                <circle class="sb-ring" cx="75" cy="75" r="70"/>
                <circle class="sb-core" cx="75" cy="75" r="42"/>
                <text class="sb-text"><textPath href="#seal-arc" id="b-seal-text">SIGNED BASELINE</textPath></text>
                <path class="sb-check" d="M59 76 l11 11 22-24"/>
              </svg>
              <dl class="kv" id="b-kv"></dl>
            </div></div>
          <div class="card"><div class="card-h"><h2>How a check trusts this file</h2></div>
            <ol class="steps">
              <li><span><b>Read the envelope</b>format, algorithm, key id, payload and signature.</span></li>
              <li><span><b>Match the key</b>the algorithm and key id must equal the key given to fimwatch.</span></li>
              <li><span><b>Verify the bytes</b>HMAC-SHA256 or Ed25519 over the format, algorithm and exact payload bytes.</span></li>
              <li><span><b>Refuse on mismatch</b>any edit, even to the exclude list, stops check with exit status 4.</span></li>
            </ol></div>
        </div>
        <div class="grid g-3 mt">
          <div class="card"><div class="card-h"><h2>Composition</h2><span class="hint" id="b-total"></span></div><div id="b-comp"></div></div>
          <div class="card"><div class="card-h"><h2>File sizes</h2><span class="hint">regular files</span></div><div id="b-sizes"></div></div>
          <div class="card"><div class="card-h"><h2>Largest files</h2></div><div id="b-largest"></div></div>
        </div>
        <div class="grid g-2e mt">
          <div class="card"><div class="card-h"><h2>Roots</h2></div><div id="b-roots"></div></div>
          <div class="card"><div class="card-h"><h2>Exclude patterns</h2><span class="hint">signed with the baseline</span></div><div id="b-ex"></div></div>
        </div>`;
    },
    update(sec, s) {
      const b = s.baseline;
      $("#b-size", sec).textContent = b.bytes ? bytes(b.bytes) + " envelope" : "";
      $("#b-seal-text", sec).textContent = (b.alg || "signed").toUpperCase() + " · VERIFIED · " + (b.key_id || "").toUpperCase().slice(0, 8);
      $("#b-kv", sec).innerHTML = `
        <dt>status</dt><dd class="ok">${b.verified ? "signature verified" : "unverified"}</dd>
        <dt>algorithm</dt><dd>${esc(b.alg)}</dd>
        <dt>key id</dt><dd>${esc(b.key_id)}</dd>
        <dt>key source</dt><dd>${esc(b.key_source)}</dd>
        <dt>file</dt><dd>${esc(b.path)}</dd>
        <dt>taken</dt><dd>${esc(new Date(b.created).toISOString().replace("T", " ").slice(0, 19))} UTC (${ago(b.created)})</dd>`;
      const st = b.stats;
      $("#b-total", sec).textContent = num(st.entries) + " entries";
      const parts = [["files", st.files, "var(--ph)"], ["dirs", st.dirs, "var(--ph-2)"], ["symlinks", st.symlinks, "var(--added)"], ["other", st.other, "var(--perm)"]];
      $("#b-comp", sec).innerHTML = `<div class="stack">${parts.map(([, n, c]) => `<span style="width:${st.entries ? (n / st.entries) * 100 : 0}%;background:${c}"></span>`).join("")}</div>
        <div class="legend">${parts.map(([l, n, c]) => `<div class="legend-row"><i style="background:${c}"></i><span>${l}</span><b>${num(n)}</b></div>`).join("")}
        <div class="legend-row"><i style="background:transparent"></i><span>total size</span><b>${bytes(st.bytes)}</b></div></div>`;
      const max = Math.max(1, ...b.sizes.map((x) => x.count));
      $("#b-sizes", sec).innerHTML = `<div class="bars">${b.sizes.map((x) => `<div class="bar-row"><span class="lbl">${esc(x.label)}</span><span class="track"><span style="width:${(x.count / max) * 100}%"></span></span><b>${x.count}</b></div>`).join("")}</div>`;
      $("#b-largest", sec).innerHTML = b.largest.length ? `<ul class="list">${b.largest.map((n) => `<li><span>${esc(n.path)}</span><span>${bytes(n.size)}</span></li>`).join("")}</ul>` : emptyArt("No files", "The baseline holds no regular files.");
      $("#b-roots", sec).innerHTML = `<ul class="list">${b.roots.map((r) => `<li><span>${esc(r.label)}/</span><span>${esc(r.path)}</span></li>`).join("")}</ul>`;
      $("#b-ex", sec).innerHTML = b.exclude.length ? `<ul class="list">${b.exclude.map((p) => `<li><span>${esc(p)}</span><span>glob</span></li>`).join("")}</ul>`
        : `<p style="color:var(--muted);margin:0">No exclusions: every entry under the roots is fingerprinted. Add <code>-exclude</code> patterns to <code>fimwatch init</code> to skip caches and logs.</p>`;
    },
  };

  // ---------- settings ----------
  const settings = {
    build(sec) {
      sec.innerHTML = `
        <div class="grid g-2e">
          <div class="card"><div class="card-h"><h2>Scanning</h2><span class="hint">set by flags at start</span></div><div id="s-scan"></div></div>
          <div class="card"><div class="card-h"><h2>Appearance</h2></div>
            <div class="setting"><div><h3>Theme</h3><p>Dark is the radar default; System follows the operating system.</p></div>
              <div class="seg"><button type="button" data-theme-choice="dark">Dark</button><button type="button" data-theme-choice="light">Light</button><button type="button" data-theme-choice="system">System</button></div></div>
            <div class="setting"><div><h3>Motion</h3><p>Sweeps and ripples stop and settle on a still frame when the system asks for reduced motion.</p></div>
              <span class="val" id="s-motion"></span></div>
            <div class="setting"><div><h3>Server</h3><p>The dashboard binds to loopback unless started with <code>-allow-remote</code>.</p></div><span class="val" id="s-addr"></span></div>
          </div>
        </div>
        <div class="card mt"><div class="card-h"><h2>Command line</h2><span class="hint">the same settings, outside the dashboard</span></div><pre class="cli" id="s-cli"></pre></div>`;
      sec.addEventListener("click", (ev) => { const b = ev.target.closest("[data-theme-choice]"); if (b) setTheme(b.dataset.themeChoice); });
    },
    update(sec, s) {
      applyTheme();
      $("#s-motion", sec).textContent = window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "reduced" : "full";
      if (!s) return;
      const rows = [
        ["Scan interval", "Time between scans. Each scan walks the trees and compares cheap metadata first.", (s.scan.interval_ms / 1000).toFixed(1) + " s"],
        ["Full rehash", "Every n-th scan reads every file, catching edits that restore size and mtime.", s.scan.full_every > 0 ? "every " + s.scan.full_every + " scans" : "never"],
        ["Prefilter", s.settings.prefilter, "on"],
        ["Hashing", s.settings.hashing, "sha-256"],
        ["Symlinks", s.settings.symlinks, "no follow"],
        ["Exclusions", "Glob patterns stored inside the signed baseline.", s.baseline.exclude.length + " patterns"],
      ];
      $("#s-scan", sec).innerHTML = rows.map(([h, p, v]) => `<div class="setting"><div><h3>${esc(h)}</h3><p>${esc(p)}</p></div><span class="val">${esc(v)}</span></div>`).join("");
      $("#s-addr", sec).textContent = s.settings.addr + (s.settings.allow_remote ? " (remote)" : "");
      $("#s-cli", sec).innerHTML = `<span class="c"># fingerprint the trees once, on a known-good system</span>
<span class="p">$</span> fimwatch init -alg ed25519 -key /root/fimwatch.key -b /var/lib/fimwatch/baseline -exclude '*.swp' /etc /usr/local/bin

<span class="c"># cron or CI: exit 3 on drift, 4 if the baseline itself was edited</span>
<span class="p">$</span> fimwatch check -b /var/lib/fimwatch/baseline -key /root/fimwatch.key.pub -format markdown

<span class="c"># live: this dashboard, scanning every ${(s.scan.interval_ms / 1000).toFixed(0)}s with a full rehash every ${s.scan.full_every} scans</span>
<span class="p">$</span> fimwatch serve -b /var/lib/fimwatch/baseline -key /root/fimwatch.key.pub -interval ${(s.scan.interval_ms / 1000).toFixed(0)}s -full-every ${s.scan.full_every}`;
    },
  };

  // ---------- about ----------
  const about = {
    build(sec) {
      sec.innerHTML = `
        <div class="card about-hero">
          <div>
            <h2>A motion sensor for important directories</h2>
            <p>When an intruder gets into a system they usually change files that matter, or drop new ones: an extra key in an SSH configuration, a cron job that pulls a script, a library preloaded into every process. fimwatch records a fingerprint of every file in the directories you choose, signs that record, and tells you the moment a file is modified, deleted, added or given new permissions.</p>
            <p>It is one static binary built from the Go standard library. It never follows symbolic links, never opens device files, and only reads files it is asked to watch.</p>
          </div>
          ${emptyArt("Signed. Swept. Watched.", "SHA-256 fingerprints, an HMAC-SHA256 or Ed25519 signature, and a scan loop tuned to read only what changed.")}
        </div>
        <div class="how mt">
          <div class="card"><svg viewBox="0 0 48 48"><path d="M10 8h18l10 10v22H10z"/><path d="M28 8v10h10"/><path d="M17 27h14M17 33h9"/></svg><h3>1. init</h3><p>Walk the roots, hash every file with SHA-256, record size, mode, mtime and link targets.</p></div>
          <div class="card"><svg viewBox="0 0 48 48"><path d="M24 6 10 12v11c0 8.6 6 16 14 18 8-2 14-9.4 14-18V12z"/><path d="m17 24 5 5 9-10"/></svg><h3>2. sign</h3><p>Seal the baseline with HMAC-SHA256 or Ed25519. A key file must be mode 0600.</p></div>
          <div class="card"><svg viewBox="0 0 48 48"><circle cx="24" cy="24" r="17"/><circle cx="24" cy="24" r="9"/><path d="M24 24 36 12"/></svg><h3>3. sweep</h3><p>Rescan on an interval. Unchanged metadata keeps its hash; suspects are reread.</p></div>
          <div class="card"><svg viewBox="0 0 48 48"><path d="M8 34l10-10 7 7 15-15"/><circle cx="40" cy="16" r="3"/></svg><h3>4. report</h3><p>Live events here, or a table, JSON or Markdown report from check with an exit status.</p></div>
        </div>
        <div class="grid g-2e mt">
          <div class="card"><div class="card-h"><h2>Exit status of check</h2></div>
            <table class="codes"><tbody>
              <tr><td>0</td><td>every fingerprint matches the baseline</td></tr>
              <tr><td>1</td><td>error, or some paths could not be read</td></tr>
              <tr><td>2</td><td>usage error</td></tr>
              <tr><td>3</td><td>changes found: modified, deleted, added or permissions</td></tr>
              <tr><td>4</td><td>the baseline failed signature verification and was refused</td></tr>
            </tbody></table></div>
          <div class="card"><div class="card-h"><h2>Build</h2></div><dl class="kv" id="a-kv"></dl></div>
        </div>`;
    },
    update(sec, s) {
      $("#a-kv", sec).innerHTML = `
        <dt>version</dt><dd>${esc((s && s.settings.version) || "dev")}</dd>
        <dt>license</dt><dd>MIT</dd>
        <dt>source</dt><dd>github.com/melisakumral/fimwatch</dd>
        <dt>running since</dt><dd>${s ? ago(s.started) : "-"}</dd>
        <dt>mode</dt><dd>${s && s.demo ? "demo: synthetic tree in a temporary directory" : "live"}</dd>`;
    },
  };

  const renderers = { overview, tree, changes, baselines, settings, about };

  // ---------- actions ----------
  $("#scan-btn").addEventListener("click", () => {
    const b = $("#scan-btn");
    b.classList.add("busy");
    api("/api/scan", { method: "POST" }).then(() => toast("Scan queued")).catch((e) => toast(e.message))
      .finally(() => setTimeout(() => b.classList.remove("busy"), 700));
  });
  window.addEventListener("resize", () => { if (state && current === "overview") renderPage("overview"); });

  route();
  load();
  connect();
  tickSide();
})();
