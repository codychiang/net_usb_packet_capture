# `web/js/charts.js`

- SHA-256: `7e106463ab65ff73b2647d984b7357d287e2669401c54cc86da19c6093fc5ddf`
- EOL: `lf`

````javascript
"use strict";
/* Chart primitives: 2px lines, recessive grid, crosshair tooltip, legend for two or more series. */
const SERIES = ["--s1", "--s2", "--s3", "--s4", "--s5", "--s6", "--s7", "--s8"];
function niceMax(v) { if (v <= 0) return 1; const p = 10 ** Math.floor(Math.log10(v)); return [1, 2, 2.5, 5, 10].map(x => x * p).find(x => x >= v); }
const legend = items => h("div", { class: "legend" }, items.map(([c, t]) => h("span", {}, h("i", { class: "key", style: { background: `var(${c})` } }), t)));

/** opts: {series:[{name,color,pts:[[x,y]]}], fmtY, fmtX, height, dots, onpick(x,point)} */
function chart(o) {
  const box = h("div", { class: "chart" }), H = o.height || 240, M = { l: 62, r: 14, t: 10, b: 24 };
  const all = o.series.flatMap(s => s.pts);
  if (!all.length) return h("div", { class: "empty" }, "沒有資料");
  let x0 = Infinity, x1 = -Infinity, ym = 0;
  for (const [x, y] of all) { if (x < x0) x0 = x; if (x > x1) x1 = x; if (y > ym) ym = y; }
  if (x1 === x0) x1 = x0 + 1;
  const y1 = niceMax(ym);
  const draw = () => {
    const W = Math.max(260, box.clientWidth), iw = W - M.l - M.r, ih = H - M.t - M.b;
    const X = x => M.l + (x - x0) / (x1 - x0) * iw, Y = y => M.t + ih - y / y1 * ih;
    const svg = h("svg", { viewBox: `0 0 ${W} ${H}`, height: H, role: "img", "aria-label": o.label || "圖表" });
    for (let i = 0; i <= 4; i++) { const v = y1 * i / 4; svg.append(h("line", { x1: M.l, x2: W - M.r, y1: Y(v), y2: Y(v), stroke: `var(${i ? "--grid" : "--axis"})` }), h("text", { x: M.l - 8, y: Y(v) + 4, "text-anchor": "end" }, o.fmtY(v))); }
    const nt = Math.max(2, Math.min(7, Math.floor(iw / 110)));
    for (let i = 0; i <= nt; i++) { const v = x0 + (x1 - x0) * i / nt; svg.append(h("text", { x: X(v), y: H - 6, "text-anchor": i === 0 ? "start" : i === nt ? "end" : "middle" }, o.fmtX(v))); }
    for (const s of o.series) {
      if (o.dots) { const g = h("g", { fill: `var(${s.color})` }); const st = Math.ceil(s.pts.length / 3000); s.pts.forEach((p, i) => { if (i % st === 0 || p[2]) g.append(h("circle", { cx: X(p[0]).toFixed(1), cy: Y(p[1]).toFixed(1), r: p[2] ? 4.5 : 2.4, fill: p[2] ? "var(--s8)" : null })); }); svg.append(g); }
      else if (s.pts.length === 1) svg.append(h("circle", { cx: X(s.pts[0][0]), cy: Y(s.pts[0][1]), r: 4, fill: `var(${s.color})` }));
      else svg.append(h("polyline", { points: s.pts.map(p => X(p[0]).toFixed(1) + "," + Y(p[1]).toFixed(1)).join(" "), fill: "none", stroke: `var(${s.color})`, "stroke-width": 2, "stroke-linejoin": "round" }));
    }
    const cross = h("line", { y1: M.t, y2: M.t + ih, stroke: "var(--axis)", visibility: "hidden" }), tip = h("div", { class: "tip hide" });
    svg.append(cross);
    const near = (pts, x) => { let a = 0, b = pts.length - 1; while (a < b) { const m = (a + b) >> 1; if (pts[m][0] < x) a = m + 1; else b = m; } return a > 0 && Math.abs(pts[a - 1][0] - x) < Math.abs(pts[a][0] - x) ? pts[a - 1] : pts[a]; };
    let cur = null;
    svg.onpointermove = e => {
      const r = svg.getBoundingClientRect(), x = x0 + ((e.clientX - r.left) * W / r.width - M.l) / iw * (x1 - x0);
      const ps = o.series.map(s => [s, s.pts.length ? near(s.pts, x) : null]).filter(p => p[1]);
      if (!ps.length) return;
      cur = ps[0][1]; const cx = X(cur[0]);
      cross.setAttribute("x1", cx); cross.setAttribute("x2", cx); cross.setAttribute("visibility", "visible");
      fill(tip, h("div", { class: "muted" }, o.fmtX(cur[0])), ps.map(([s, p]) => h("div", {}, h("i", { class: "key", style: { background: `var(${s.color})` } }), s.name + "  ", h("b", {}, o.fmtY(p[1])))));
      tip.classList.remove("hide"); const left = cx * r.width / W; tip.style.left = (left > r.width / 2 ? left - tip.offsetWidth - 12 : left + 12) + "px"; tip.style.top = "8px";
    };
    svg.onpointerleave = () => { cross.setAttribute("visibility", "hidden"); tip.classList.add("hide"); };
    if (o.onpick) { svg.style.cursor = "pointer"; svg.onclick = () => cur && o.onpick(cur[0], cur); }
    fill(box, svg, tip);
  };
  new ResizeObserver(debounce(() => box.isConnected && draw(), 60)).observe(box);
  requestAnimationFrame(draw);
  return h("div", {}, o.series.length > 1 && legend(o.series.map(s => [s.color, s.name])), box);
}

/** Magnitude list: one hue, value labelled in text ink. */
function bars(rows, o) {
  const m = Math.max(1, ...rows.map(r => r.v));
  return h("table", {}, h("tbody", {}, rows.map(r => h("tr", { class: o.click ? "link" : "", onclick: o.click && (() => o.click(r)), title: `${r.t}：${o.fmt(r.v)}` }, h("td", { style: { width: "1%" } }, r.t), h("td", { style: { width: "99%" } }, h("span", { class: "bar", style: { width: r.v / m * 100 + "%" } })), h("td", { class: "num" }, o.fmt(r.v)), r.x !== undefined && h("td", { class: "num muted" }, r.x)))));
}
function spark(vals, w = 120, ht = 26, color = "--s1") {
  const m = Math.max(1, ...vals), n = Math.max(1, vals.length - 1);
  return h("svg", { class: "sp", viewBox: `0 0 ${w} ${ht}`, width: w, height: ht, "aria-hidden": "true" }, h("polyline", { fill: "none", stroke: `var(${color})`, "stroke-width": 1.6, "stroke-linejoin": "round", points: vals.map((v, i) => `${(i / n * w).toFixed(1)},${(ht - 2 - v / m * (ht - 4)).toFixed(1)}`).join(" ") }));
}

````
