// Live tree: a radial dendrogram of the watched trees drawn as a radar
// scope. Changed entries glow in the colour of their change kind, ripple
// rings pulse out from them and the path back to the root lights up.
(function () {
  "use strict";

  const NS = "http://www.w3.org/2000/svg";
  const R = 255;        // radius of the leaf ring
  const VIEW = 440;     // half the viewBox size
  const TAU = Math.PI * 2;

  let svg = null;
  let layers = {};
  let pos = new Map();   // path -> {x, y, a, r, node}
  let parent = new Map(); // path -> parent path
  let lastSig = "";
  let onHover = null;

  function el(tag, attrs, parentEl) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (parentEl) parentEl.appendChild(e);
    return e;
  }

  function polar(a, r) { return { x: Math.cos(a) * r, y: Math.sin(a) * r }; }

  function base(p) { const i = p.lastIndexOf("/"); return i < 0 ? p : p.slice(i + 1); }

  function hierarchy(nodes) {
    const map = new Map();
    nodes.forEach((n) => map.set(n.path, { n, path: n.path, children: [] }));
    const roots = [];
    nodes.forEach((n) => {
      const i = n.path.lastIndexOf("/");
      const p = i > 0 ? map.get(n.path.slice(0, i)) : null;
      if (p) p.children.push(map.get(n.path));
      else roots.push(map.get(n.path));
    });
    // Directories first, then files, each alphabetical: groups siblings.
    const order = (a, b) => (a.n.type === "dir") === (b.n.type === "dir") ? a.path.localeCompare(b.path) : a.n.type === "dir" ? -1 : 1;
    map.forEach((h) => h.children.sort(order));
    if (roots.length === 1) return roots[0];
    return { n: { path: "", type: "dir", status: "ok" }, path: "", children: roots.sort(order), virtual: true };
  }

  function layout(top) {
    let leaves = 0;
    let maxDepth = 0;
    (function count(h, d) {
      h.depth = d;
      if (!h.children.length) { leaves++; return; }
      maxDepth = Math.max(maxDepth, d + 1);
      h.children.forEach((c) => count(c, d + 1));
    })(top, 0);
    // Inner rings are pushed outwards so the crowded first levels get room.
    const ring = (d) => R * Math.pow(d / Math.max(1, maxDepth), 0.62);
    let i = 0;
    (function place(h) {
      if (!h.children.length) {
        h.a = -Math.PI / 2 + ((i + 0.5) / Math.max(1, leaves)) * TAU;
        h.r = h.depth === 0 ? 0 : R;
        i++;
        return;
      }
      h.children.forEach(place);
      h.a = (h.children[0].a + h.children[h.children.length - 1].a) / 2;
      h.r = ring(h.depth);
    })(top);
    return { leaves, maxDepth, ring };
  }

  function link(p, c) {
    const m = (p.r + c.r) / 2;
    const s = polar(p.a, p.r), c1 = polar(p.a, m), c2 = polar(c.a, m), e = polar(c.a, c.r);
    return `M${s.x.toFixed(1)} ${s.y.toFixed(1)} C${c1.x.toFixed(1)} ${c1.y.toFixed(1)} ${c2.x.toFixed(1)} ${c2.y.toFixed(1)} ${e.x.toFixed(1)} ${e.y.toFixed(1)}`;
  }

  function mount(container, hover) {
    onHover = hover;
    container.innerHTML = "";
    svg = el("svg", { class: "radar", viewBox: `${-VIEW} ${-VIEW} ${VIEW * 2} ${VIEW * 2}`, preserveAspectRatio: "xMidYMid meet", role: "img", "aria-label": "Radial tree of watched files" });
    const defs = el("defs", {}, svg);
    const g = el("radialGradient", { id: "scope-glow" }, defs);
    el("stop", { offset: "0", style: "stop-color:var(--ph);stop-opacity:.10" }, g);
    el("stop", { offset: "1", style: "stop-color:var(--ph);stop-opacity:0" }, g);
    layers.glow = el("circle", { r: R + 70, fill: "url(#scope-glow)" }, svg);
    layers.grid = el("g", {}, svg);
    layers.sweep = el("g", { class: "sweep" }, svg);
    // Sweep: stacked slices fading behind a bright leading edge.
    const slices = 14;
    for (let s = 0; s < slices; s++) {
      const a0 = (-(s + 1) * 3.2 * Math.PI) / 180, a1 = (-s * 3.2 * Math.PI) / 180;
      const p0 = polar(a0, R + 46), p1 = polar(a1, R + 46);
      el("path", { d: `M0 0 L${p0.x} ${p0.y} A${R + 46} ${R + 46} 0 0 1 ${p1.x} ${p1.y} Z`, style: "fill:var(--ph)", opacity: (0.2 * (1 - s / slices)).toFixed(3) }, layers.sweep);
    }
    el("line", { x1: 0, y1: 0, x2: R + 46, y2: 0, style: "stroke:var(--ph)", "stroke-width": 1.6, opacity: ".8" }, layers.sweep);
    layers.edges = el("g", {}, svg);
    layers.halos = el("g", {}, svg);
    layers.nodes = el("g", {}, svg);
    layers.bursts = el("g", {}, svg);
    container.appendChild(svg);
    lastSig = "";
  }

  function drawGrid(info) {
    const g = layers.grid;
    g.innerHTML = "";
    for (let d = 1; d <= info.maxDepth; d++) {
      el("circle", { class: "rg dash", r: info.ring(d).toFixed(1) }, g);
    }
    el("circle", { class: "rg", r: R + 46 }, g);
    el("circle", { class: "rg", r: R + 160 }, g);
    for (let k = 0; k < 12; k++) {
      const a = (k / 12) * TAU;
      const p0 = polar(a, 18), p1 = polar(a, R + 160);
      el("line", { class: "rx", x1: p0.x, y1: p0.y, x2: p1.x, y2: p1.y }, g);
    }
    for (let k = 0; k < 4; k++) {
      const p = polar((k / 4) * TAU - Math.PI / 2, R + 172);
      const t = el("text", { class: "rlabel", x: p.x, y: p.y + 3, "text-anchor": "middle" }, g);
      t.textContent = String(k * 90).padStart(3, "0");
    }
  }

  function signature(nodes) {
    let s = "";
    for (const n of nodes) s += n.path + "|" + n.status + ";";
    return s;
  }

  function kindClass(n) { return n.status && n.status !== "ok" ? "k-" + n.status : "k-ok"; }

  function update(state) {
    if (!svg) return;
    const nodes = state.tree || [];
    const sig = signature(nodes);
    if (sig === lastSig) return;
    lastSig = sig;
    pos = new Map();
    parent = new Map();
    if (!nodes.length) {
      ["edges", "halos", "nodes"].forEach((k) => (layers[k].innerHTML = ""));
      return;
    }
    const top = hierarchy(nodes);
    const info = layout(top);
    drawGrid(info);
    const showLeafLabels = info.leaves <= 180;
    const edges = document.createDocumentFragment();
    const halos = document.createDocumentFragment();
    const dots = document.createDocumentFragment();
    const hot = new Map(); // edge child path -> kind class

    (function walk(h) {
      const p = polar(h.a, h.r);
      pos.set(h.path, { x: p.x, y: p.y, a: h.a, r: h.r, node: h.n, leaf: !h.children.length });
      h.children.forEach((c) => { parent.set(c.path, h.path); walk(c); });
    })(top);

    // Light the path from every changed entry back to the root.
    nodes.forEach((n) => {
      if (n.status === "ok") return;
      let p = n.path;
      while (parent.has(p)) { if (!hot.has(p)) hot.set(p, "k-" + n.status); p = parent.get(p); }
    });

    (function walk(h) {
      h.children.forEach((c) => {
        const k = hot.get(c.path);
        el("path", { class: "edge" + (k ? " hot " + k : ""), d: link(h, c) }, edges);
        walk(c);
      });
    })(top);

    pos.forEach((p, path) => {
      if (path === "" && top.virtual) return;
      const n = p.node;
      const k = kindClass(n);
      const changed = n.status !== "ok";
      const isRoot = path === top.path;
      const g = el("g", { class: `node ${n.type} ${k}${changed ? " chg" : ""}${isRoot ? " root" : ""}`, transform: `translate(${p.x.toFixed(1)} ${p.y.toFixed(1)})`, "data-path": path }, dots);
      if (changed) {
        const hg = el("g", { class: k, transform: `translate(${p.x.toFixed(1)} ${p.y.toFixed(1)})` }, halos);
        el("circle", { class: "halo h1", r: 13 }, hg);
        el("circle", { class: "halo h2", r: 21 }, hg);
        el("circle", { class: "halo h3", r: 30 }, hg);
      }
      const rad = isRoot ? 8 : n.type === "dir" ? 5 : changed ? 5 : 3.4;
      el("circle", { class: "core", r: rad }, g);
      const leaf = p.leaf;
      if (isRoot) {
        const t = el("text", { x: 0, y: 26, "text-anchor": "middle" }, g);
        t.textContent = path || "roots";
      } else if (leaf && (showLeafLabels || changed)) {
        let deg = (p.a * 180) / Math.PI;
        const flip = Math.cos(p.a) < 0;
        if (flip) deg += 180;
        const t = el("text", { x: flip ? -10 : 10, y: 4, "text-anchor": flip ? "end" : "start", transform: `rotate(${deg.toFixed(1)})` }, g);
        t.textContent = base(path);
      } else if (!leaf) {
        // Directory labels run along their spoke, just past the node.
        let deg = (p.a * 180) / Math.PI;
        const flip = Math.cos(p.a) < 0;
        if (flip) deg += 180;
        const t = el("text", { x: flip ? -9 : 9, y: -6, "text-anchor": flip ? "end" : "start", transform: `rotate(${deg.toFixed(1)})` }, g);
        t.textContent = base(path) + "/";
      }
    });

    layers.edges.replaceChildren(edges);
    layers.halos.replaceChildren(halos);
    layers.nodes.replaceChildren(dots);
    layers.nodes.querySelectorAll(".node").forEach((g) => {
      g.addEventListener("mouseenter", (ev) => onHover && onHover(pos.get(g.dataset.path).node, ev));
      g.addEventListener("mousemove", (ev) => onHover && onHover(pos.get(g.dataset.path).node, ev));
      g.addEventListener("mouseleave", () => onHover && onHover(null));
    });
  }

  // A one-off burst for a live event: three rings racing outwards.
  function pulse(path, kind) {
    if (!svg) return;
    const p = pos.get(path) || pos.get(parent.get(path) || "");
    if (!p) return;
    const g = el("g", { class: "k-" + kind, transform: `translate(${p.x.toFixed(1)} ${p.y.toFixed(1)})` }, layers.bursts);
    ["", " b2", " b3"].forEach((c) => el("circle", { class: "burst" + c, r: 5 }, g));
    setTimeout(() => g.remove(), 3200);
  }

  window.FimTree = { mount, update, pulse };
})();
