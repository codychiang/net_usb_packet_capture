# `web/js/core.js`

- SHA-256: `7294a9a96488ef400eb99a8e11730db82353bf19065da80c2e3ebeea7d8fa2c2`
- EOL: `lf`

````javascript
"use strict";
/* Shared helpers. All packet-derived text reaches the DOM through text nodes only. */
const TOKEN = document.querySelector("meta[name=token]").content;
const $ = (q, el = document) => el.querySelector(q);
const S = { status: {}, boot: null, filter: "", page: "", settings: {}, columns: null, timeFmt: "rel", resolve: false, ref: null };

function h(tag, attrs, ...kids) {
  const svg = ["svg", "path", "g", "line", "rect", "circle", "text", "polyline", "title"].includes(tag);
  const e = svg ? document.createElementNS("http://www.w3.org/2000/svg", tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "style" && typeof v === "object") for (const [a, b] of Object.entries(v)) e.style.setProperty(a, b);
    else if (k === "value" || k === "checked" || k === "disabled" || k === "selected") e[k] = v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  add(e, kids);
  return e;
}
function add(e, kids) { for (const k of kids.flat(Infinity)) if (k !== null && k !== undefined && k !== false) e.append(k.nodeType ? k : String(k)); return e; }
function fill(e, ...kids) { e.replaceChildren(); return add(e, kids); }

const ICONS = {
  play: "M5 3l8 5-8 5z", stop: "M4 4h8v8H4z", restart: "M13 8a5 5 0 1 1-1.5-3.6M13 2v3h-3", save: "M3 3h8l2 2v8H3zM5 3v3h5V3M5 13V9h6v4", open: "M2 12V4h4l1.5 2H14v6z",
  trash: "M3 4h10M6 4V2.5h4V4M4.5 4l.5 9.5h6l.5-9.5", search: "M7 11.5a4.5 4.5 0 1 1 0-9 4.5 4.5 0 0 1 0 9zM10.5 10.5L14 14", filter: "M2 3h12L9.5 8.5V13l-3-1.5v-3z",
  capture: "M8 2v5M8 7a2 2 0 1 0 0 .01M2 8h4M10 8h4M8 9v5", list: "M2 4h12M2 8h12M2 12h12", chart: "M2 14V2M2 14h12M5 11V8M8 11V5M11 11V7", talk: "M2 5h9l-2-2M14 11H5l2 2", app: "M2 3h12v10H2zM2 6h12M4.5 4.5h0",
  shield: "M8 2l5 2v4c0 3-2 5-5 6-3-1-5-3-5-6V4zM8 6v3M8 11v0", usb: "M8 14V3M8 3L6.5 5M8 3l1.5 2M8 11L4.5 9V7M8 9.5L11.5 8V6M8 14v0", file: "M4 2h5l3 3v9H4zM9 2v3h3", chip: "M4 4h8v8H4zM6 2v2M10 2v2M6 12v2M10 12v2M2 6h2M2 10h2M12 6h2M12 10h2",
  gear: "M8 10a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM8 2v2M8 12v2M2 8h2M12 8h2M3.8 3.8l1.4 1.4M10.8 10.8l1.4 1.4M3.8 12.2l1.4-1.4M10.8 5.2l1.4-1.4", sun: "M8 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM8 1v1.5M8 13.5V15M1 8h1.5M13.5 8H15", down: "M8 2v8M5 7l3 3 3-3M3 13h10",
  star: "M8 2l1.8 3.8 4.2.6-3 2.9.7 4.2L8 11.5l-3.7 2 .7-4.2-3-2.9 4.2-.6z", x: "M4 4l8 8M12 4l-8 8", net: "M2 5h12v6H2zM5 11v2M11 11v2M4.5 8h0M7 8h0", loop: "M4 6a4 4 0 0 1 8 0v4a4 4 0 0 1-8 0z", up: "M4 10l4-4 4 4", dn: "M4 6l4 4 4-4", power: "M8 2v6M4.5 4.5a5 5 0 1 0 7 0",
};
const icon = n => h("svg", { class: "i", viewBox: "0 0 16 16", "aria-hidden": "true" }, h("path", { d: ICONS[n] || ICONS.net }));
const btn = (label, onclick, o = {}) => h("button", { class: "btn " + (o.cls || ""), type: "button", onclick, title: o.title, "aria-label": o.title, disabled: o.disabled, "aria-pressed": o.pressed }, o.icon && icon(o.icon), label);

async function api(path, o = {}) {
  const init = { method: o.method || (o.body !== undefined || o.raw ? "POST" : "GET"), headers: { "X-Token": TOKEN }, signal: o.signal };
  if (o.body !== undefined) { init.body = JSON.stringify(o.body); init.headers["Content-Type"] = "application/json"; }
  if (o.raw) init.body = o.raw;
  let r;
  try { r = await fetch("/api/" + path, init); } catch (e) { if (e.name === "AbortError") throw e; throw new Error("無法連線到 Tapline 服務，程式可能已關閉"); }
  const j = await r.json().catch(() => ({ error: "伺服器回應異常 (" + r.status + ")" }));
  if (!r.ok) { const e = new Error(j.error || r.status); e.status = r.status; throw e; }
  return j;
}
/** Run an async UI action and surface any failure. */
async function act(fn) { try { return await fn(); } catch (e) { if (e.name !== "AbortError") toast(e.message, true); } }
const qs = o => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== undefined && v !== null && v !== "")).toString();
function dl(path, params) { const a = h("a", { href: "/api/" + path + "?" + qs({ ...params, token: TOKEN }), download: "" }); document.body.append(a); a.click(); a.remove(); }
function toast(msg, bad) { const t = h("div", { class: "toast" + (bad ? " bad" : "") }, msg); $("#toasts").append(t); setTimeout(() => t.remove(), bad ? 7000 : 3200); }

const fmtN = n => (n ?? 0).toLocaleString("en-US");
function fmtB(n) { if (n < 1024) return Math.round(n) + " B"; const u = ["KB", "MB", "GB", "TB"]; let i = -1; do { n /= 1024; i++; } while (n >= 1024 && i < 3); return n.toFixed(n < 10 ? 2 : 1) + " " + u[i]; }
function fmtBps(n) { if (n < 1000) return Math.round(n) + " bps"; const u = ["Kbps", "Mbps", "Gbps"]; let i = -1; do { n /= 1000; i++; } while (n >= 1000 && i < 2); return n.toFixed(n < 10 ? 2 : 1) + " " + u[i]; }
function fmtDur(s) { if (s < 1) return (s * 1000).toFixed(1) + " ms"; if (s < 60) return s.toFixed(2) + " s"; const m = Math.floor(s / 60); return m < 60 ? `${m} 分 ${Math.floor(s % 60)} 秒` : `${Math.floor(m / 60)} 時 ${m % 60} 分`; }
const pad = (n, k = 2) => String(n).padStart(k, "0");
function fmtTime(rel, delta) {
  if (S.timeFmt === "delta") return delta.toFixed(6);
  if (S.ref !== null && S.timeFmt === "rel") return (rel - S.ref).toFixed(6);
  if (S.timeFmt === "rel") return rel.toFixed(6);
  const us = Math.round(rel * 1e6) + Math.floor((S.status.t0ns || 0) / 1000), ms = S.status.t0 + Math.floor(us / 1000), frac = pad(ms % 1000, 3) + pad(((us % 1000) + 1000) % 1000, 3);
  if (S.timeFmt === "epoch") return Math.floor(ms / 1000) + "." + frac;
  const d = new Date(ms);
  return S.timeFmt === "utc" ? d.toISOString().slice(0, 19).replace("T", " ") + "." + frac : `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${frac}`;
}
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function copy(t) { try { await navigator.clipboard.writeText(t); toast("已複製"); } catch { toast("瀏覽器拒絕存取剪貼簿", true); } }
const debounce = (f, ms) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => f(...a), ms); }; };

/** Quote a value for use on the right-hand side of a display filter. */
function fval(key, v) {
  const t = (S.types[key.toLowerCase()] || "str");
  if (t === "str") return '"' + String(v).replace(/[\\"]/g, "\\$&") + '"';
  if (t === "bytes" && /^[0-9a-f]{2}$/.test(v)) return v;
  return String(v);
}
const saveSettings = debounce(() => act(() => api("settings", { body: { theme: S.settings.theme, columns: S.columns, saved_filters: S.settings.saved_filters, time_format: S.timeFmt, resolve: S.resolve, layout: S.settings.layout, recent: S.settings.recent } })), 400);

/* overlays */
function dialog(title, body, o = {}) {
  const back = document.activeElement;
  const close = () => { d.remove(); document.removeEventListener("keydown", esc, true); back && back.isConnected && back.focus(); o.onclose && o.onclose(); };
  const esc = e => { if (e.key === "Escape" && d === $("#layer").lastElementChild) { e.stopPropagation(); close(); } };
  const d = h("div", { class: "dim", onmousedown: e => e.target === d && close() },
    h("div", { class: "dlg" + (o.big ? " big" : ""), role: "dialog", "aria-modal": "true", "aria-label": title },
      h("header", {}, h("h2", { class: "grow" }, title), o.tools, btn("", close, { icon: "x", cls: "icon sm", title: "關閉" })), h("div", { class: "body" }, body), o.footer && h("footer", {}, o.footer(close))));
  $("#layer").append(d); document.addEventListener("keydown", esc, true);
  (d.querySelector("[autofocus]") || d.querySelector(".body input,.body select,footer .primary") || d.querySelector("button")).focus();
  return close;
}
const confirmDlg = (title, text, yes, danger) => new Promise(r => { let v = false; dialog(title, h("p", { style: { margin: 0 } }, text), { onclose: () => r(v), footer: c => [btn("取消", c), btn(yes, () => { v = true; c(); }, { cls: danger ? "danger" : "primary" })] }); });
function menu(x, y, items) {
  closeMenu();
  const m = h("div", { class: "menu", role: "menu" }, items.filter(Boolean).map(i => i === "-" ? h("hr") : i.title ? h("div", { class: "t" }, i.title) : h("button", { role: "menuitem", disabled: i.off, onclick: () => { closeMenu(); i.do(); } }, i.t, i.k && h("kbd", {}, i.k))));
  document.body.append(m);
  m.style.left = Math.max(4, Math.min(x, innerWidth - m.offsetWidth - 6)) + "px"; m.style.top = Math.max(4, Math.min(y, innerHeight - m.offsetHeight - 6)) + "px";
  m.addEventListener("keydown", e => { const b = [...m.querySelectorAll("button:not(:disabled)")], i = b.indexOf(document.activeElement); if (e.key === "ArrowDown") b[(i + 1) % b.length].focus(); else if (e.key === "ArrowUp") b[(i - 1 + b.length) % b.length].focus(); else if (e.key === "Escape") closeMenu(); else return; e.preventDefault(); e.stopPropagation(); });
  m.querySelector("button:not(:disabled)")?.focus();
}
function closeMenu() { $(".menu")?.remove(); }
addEventListener("mousedown", e => { if (!e.target.closest(".menu")) closeMenu(); }, true);
const below = (e, items) => { const r = e.currentTarget.getBoundingClientRect(); menu(r.left, r.bottom + 4, items); };

/** Sortable, searchable table. cols: {t, v:row=>sortable, r:row=>node|text, num} */
function table(rows, cols, o = {}) {
  let sort = o.sort ?? null, desc = o.desc ?? true, q = "", shown = 300;
  const cell = (c, r) => c.r ? c.r(r) : c.v(r) ?? "";
  const body = h("tbody"), head = h("tr"), count = h("span", { class: "muted" }), more = h("div", { class: "row", style: { padding: "8px" } });
  const draw = () => {
    let L = rows;
    if (q) { const s = q.toLowerCase(); L = L.filter(r => cols.some(c => String(c.v(r) ?? "").toLowerCase().includes(s))); }
    if (sort !== null) { const f = cols[sort].v; L = [...L].sort((a, b) => { const x = f(a) ?? "", y = f(b) ?? ""; return (typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), "zh-Hant", { numeric: true })) * (desc ? -1 : 1); }); }
    fill(head, cols.map((c, i) => h("th", { class: "s" + (c.num ? " num" : ""), onclick: () => { if (sort === i) desc = !desc; else { sort = i; desc = !!c.num; } draw(); }, "aria-sort": sort === i ? (desc ? "descending" : "ascending") : null }, c.t, sort === i ? (desc ? " ↓" : " ↑") : "")));
    fill(body, L.slice(0, shown).map(r => h("tr", { class: o.click ? "link" : "", onclick: o.click && (e => !e.target.closest("button,a") && o.click(r)), oncontextmenu: o.ctx && (e => { e.preventDefault(); menu(e.clientX, e.clientY, o.ctx(r)); }) }, cols.map(c => h("td", { class: c.num ? "num" : "", title: typeof c.v(r) === "string" ? c.v(r) : null }, cell(c, r))))));
    count.textContent = `${fmtN(L.length)} 筆`;
    fill(more, L.length > shown && btn(`再顯示 ${fmtN(Math.min(500, L.length - shown))} 筆`, () => { shown += 500; draw(); }, { cls: "sm" }));
  };
  draw();
  const csv = () => { const e = v => { v = String(v ?? ""); if (/^[=+\-@\t]/.test(v) && isNaN(v)) v = "'" + v; return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; }; const a = h("a", { href: URL.createObjectURL(new Blob(["\ufeff" + [cols.map(c => c.t), ...rows.map(r => cols.map(c => c.v(r)))].map(l => l.map(e).join(",")).join("\r\n")], { type: "text/csv" })), download: (o.name || "table") + ".csv" }); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); };
  return h("div", {}, !o.bare && h("div", { class: "tools" }, h("input", { class: "in sm", placeholder: "搜尋此表", "aria-label": "搜尋此表", oninput: e => { q = e.target.value; draw(); } }), count, h("span", { class: "grow" }), o.tools, btn("CSV", csv, { icon: "down", cls: "sm", title: "匯出 CSV" })),
    rows.length ? h("div", { class: "tbl" }, h("table", {}, h("thead", {}, head), body), more) : h("div", { class: "empty panel" }, o.empty || "沒有符合的資料"));
}

````
