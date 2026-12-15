// Small SVG chart helpers. Every function returns markup as a string.
(function () {
  "use strict";

  let uid = 0;

  function esc(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  // Line sparkline with a soft area fill. values: numbers, oldest first.
  function spark(values, opts) {
    const o = Object.assign({ w: 240, h: 38, color: "var(--ph)", min: 0 }, opts || {});
    const id = "sp" + uid++;
    const v = values.length ? values : [0];
    const pts = v.length === 1 ? [v[0], v[0]] : v;
    const max = Math.max(o.min + 1e-9, ...pts);
    const step = o.w / (pts.length - 1);
    const y = (n) => o.h - 3 - ((n - o.min) / (max - o.min || 1)) * (o.h - 8);
    let d = "";
    pts.forEach((n, i) => { d += (i ? " L" : "M") + (i * step).toFixed(1) + " " + y(n).toFixed(1); });
    const last = pts[pts.length - 1];
    return `<svg class="spark" viewBox="0 0 ${o.w} ${o.h}" preserveAspectRatio="none" aria-hidden="true">
      <defs><linearGradient id="${id}" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0" style="stop-color:${o.color};stop-opacity:.35"/><stop offset="1" style="stop-color:${o.color};stop-opacity:0"/>
      </linearGradient></defs>
      <path d="${d} L${o.w} ${o.h} L0 ${o.h} Z" fill="url(#${id})"/>
      <path d="${d}" fill="none" style="stroke:${o.color}" stroke-width="1.8" vector-effect="non-scaling-stroke" stroke-linejoin="round"/>
      <circle cx="${o.w}" cy="${y(last).toFixed(1)}" r="2.6" style="fill:${o.color}"/>
    </svg>`;
  }

  // Bar sparkline. values: numbers; colors: optional per-bar colours.
  function barSpark(values, opts) {
    const o = Object.assign({ w: 240, h: 38, color: "var(--ph)", gap: 2, colors: null }, opts || {});
    const v = values.length ? values : [0];
    const max = Math.max(1, ...v);
    const bw = Math.max(1, o.w / v.length - o.gap);
    let out = "";
    v.forEach((n, i) => {
      const h = n > 0 ? Math.max(2, (n / max) * (o.h - 2)) : 1;
      const c = (o.colors && o.colors[i]) || o.color;
      const op = n > 0 ? 0.9 : 0.25;
      out += `<rect x="${(i * (bw + o.gap)).toFixed(1)}" y="${(o.h - h).toFixed(1)}" width="${bw.toFixed(1)}" height="${h.toFixed(1)}" rx="1.5" style="fill:${c}" opacity="${op}"/>`;
    });
    return `<svg class="spark" viewBox="0 0 ${o.w} ${o.h}" preserveAspectRatio="none" aria-hidden="true">${out}</svg>`;
  }

  // Donut: segments [{value, color, label}]; centre text optional.
  function donut(segments, opts) {
    const o = Object.assign({ size: 150, stroke: 18, center: "", sub: "" }, opts || {});
    const r = (o.size - o.stroke) / 2;
    const c = 2 * Math.PI * r;
    const total = segments.reduce((a, s) => a + s.value, 0);
    let off = 0;
    let arcs = "";
    if (total === 0) {
      arcs = `<circle r="${r}" fill="none" style="stroke:var(--panel-hi)" stroke-width="${o.stroke}"/>`;
    } else {
      segments.forEach((s) => {
        if (!s.value) return;
        const len = (s.value / total) * c;
        const gap = segments.filter((x) => x.value).length > 1 ? 3 : 0;
        arcs += `<circle r="${r}" fill="none" style="stroke:${s.color};filter:drop-shadow(0 0 5px ${s.color})" stroke-width="${o.stroke}"
          stroke-dasharray="${Math.max(0, len - gap).toFixed(2)} ${(c - len + gap).toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}"
          transform="rotate(-90)"><title>${esc(s.label)}: ${s.value}</title></circle>`;
        off += len;
      });
    }
    const h = o.size / 2;
    return `<svg class="donut" viewBox="${-h} ${-h} ${o.size} ${o.size}" role="img" aria-label="${esc(o.sub)}">
      <circle r="${r}" fill="none" style="stroke:var(--panel-hi)" stroke-width="${o.stroke}"/>
      ${arcs}
      <text y="4" text-anchor="middle" style="font:700 30px var(--font);fill:var(--text)">${esc(o.center)}</text>
      <text y="24" text-anchor="middle" style="font:10px var(--mono);fill:var(--muted);letter-spacing:.12em">${esc(o.sub)}</text>
    </svg>`;
  }

  // Cadence chart: one bar per scan, height = duration, full scans bright.
  function cadence(points, opts) {
    const o = Object.assign({ w: 900, h: 120 }, opts || {});
    if (!points.length) return `<svg class="cadence" viewBox="0 0 ${o.w} ${o.h}"></svg>`;
    const n = Math.max(points.length, 30);
    const max = Math.max(0.5, ...points.map((p) => p.ms));
    const bw = o.w / n;
    let out = "";
    for (let i = 0; i < 4; i++) {
      const y = 8 + (i * (o.h - 26)) / 3;
      out += `<line x1="0" x2="${o.w}" y1="${y}" y2="${y}" style="stroke:var(--grid)" stroke-width="1"/>`;
    }
    points.forEach((p, i) => {
      const x = (n - points.length + i) * bw;
      const h = Math.max(2, (p.ms / max) * (o.h - 30));
      const col = p.full ? "var(--ph)" : "var(--ph-2)";
      out += `<rect x="${(x + 1.5).toFixed(1)}" y="${(o.h - 18 - h).toFixed(1)}" width="${Math.max(1, bw - 3).toFixed(1)}" height="${h.toFixed(1)}" rx="2" style="fill:${col}" opacity="${p.full ? 0.95 : 0.45}"><title>cycle ${p.cycle}: ${p.ms.toFixed(1)} ms, ${p.hashed} hashed, ${p.reused} reused${p.full ? " (full)" : ""}</title></rect>`;
      if (p.events > 0) {
        out += `<circle cx="${(x + bw / 2).toFixed(1)}" cy="${o.h - 7}" r="${Math.min(5, 2 + p.events)}" style="fill:var(--modified)"><title>${p.events} events</title></circle>`;
      }
    });
    return `<svg class="cadence" viewBox="0 0 ${o.w} ${o.h}" preserveAspectRatio="none" aria-label="scan durations">${out}</svg>`;
  }

  window.FimCharts = { spark, barSpark, donut, cadence, esc };
})();
