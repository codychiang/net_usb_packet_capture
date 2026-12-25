# `web/js/packets.js`

- SHA-256: `a1cefa8853c80e06372df22e134a6b5b7ab2a94059cd64e08f617c8dbb43a784`
- EOL: `lf`

````javascript
"use strict";
/* Packet list (server-side view, virtual scrolling), detail tree and hex pane. */
const RH = 22, PAGE = 200, MAXH = 8e6;
const BUILTIN = { no: ["No.", 76], time: ["時間", 118], src: ["來源", 170], dst: ["目的", 170], proto: ["協定", 88], len: ["長度", 66], info: ["資訊", 0], delta: ["間隔", 90], proc: ["程序", 120], iface: ["介面", 110] };
const DEFCOLS = ["no", "time", "src", "dst", "proto", "len", "info"].map(k => ({ k }));
const QUICK = [["TCP 異常", "tcp.analysis.retransmission || tcp.analysis.fast_retransmission || tcp.analysis.lost_segment || tcp.analysis.duplicate_ack || tcp.analysis.zero_window"], ["HTTP", "http"], ["TLS 握手", "tls.handshake.type"], ["DNS", "dns"], ["新連線", "tcp.flags.syn == 1 && tcp.flags.ack == 0"], ["ICMP", "icmp || icmpv6"], ["隱藏 ARP/廣播", "!(arp || mdns || ssdp || llmnr || nbns)"], ["USB 列舉", "usb.desc"], ["USB 儲存", "usbms"], ["USB HID", "usbhid"], ["USB 錯誤", "usb && _ws.expert.severity >= 3"], ["有註解/標記", "frame.comment || frame.marked == 1"]];

const P = {
  view: null, count: 0, pages: new Map(), wait: new Set(), gen: 0, sel: null, selPos: -1, row: null, follow: true, sort: null, desc: false, detail: null, open: new Set(["ip", "tcp", "udp", "usb", "http", "dns"]), el: null, epoch: -1,

  build() {
    const layout = S.settings.layout || {};
    this.input = h("input", { class: "in", id: "filter", placeholder: "顯示過濾器，例如 ip.addr == 10.0.0.0/8 && tcp.port in {80, 443}", spellcheck: "false", autocomplete: "off", "aria-label": "顯示過濾器", value: S.filter, oninput: () => { this.check(); this.complete(); }, onkeydown: e => this.fkey(e), onblur: () => setTimeout(() => this.ac.classList.add("hide"), 150), onfocus: () => this.check() });
    this.ac = h("div", { class: "ac hide", role: "listbox" }); this.err = h("div", { class: "ferr hide" });
    this.head = h("div", { class: "phead" });
    this.rows = h("div"); this.spacer = h("div"); this.vp = h("div", { class: "pview" }, this.rows);
    this.scroll = h("div", { class: "pscroll", tabindex: 0, role: "grid", "aria-label": "封包清單", onscroll: () => this.onscroll(), onkeydown: e => this.key(e), onwheel: e => this.wheel(e) }, this.vp, this.spacer);
    this.empty = h("div", { class: "empty hide", style: { position: "absolute", inset: "40px 0 0", "pointer-events": "none" } });
    this.tree = h("div", { class: "tree", "aria-label": "封包詳細資料" }); this.hexp = h("div", { class: "hexp" });
    this.chips = h("div", { class: "chips" }); this.findbar = h("div", { class: "find hide" });
    this.plist = h("div", { class: "plist", style: { "flex-basis": layout.list || "55%" } }, this.head, this.scroll, this.empty);
    this.lower = h("div", { class: "lower" }, this.tree, h("div", { class: "gut v" }), this.hexp);
    if (layout.tree) this.tree.style.flexBasis = layout.tree, this.hexp.style.flexBasis = 100 - parseFloat(layout.tree) + "%";
    this.el = h("div", { class: "page flush" },
      h("div", { class: "fbar" }, h("div", { class: "fwrap" }, h("span", { class: "lead" }, icon("filter")), this.input, btn("清除", () => this.apply(""), { cls: "sm clr" }), this.err, this.ac),
        btn("套用", () => this.apply(this.input.value), { cls: "primary" }), btn("", e => below(e, this.savedMenu()), { icon: "star", cls: "icon", title: "已儲存與最近的過濾器" }), btn("", () => this.showFind(), { icon: "search", cls: "icon", title: "尋找封包 (Ctrl+F)" }), btn("動作", e => below(e, this.actions()), { icon: "dn" })),
      this.chips, this.findbar, h("div", { class: "split" }, this.plist, h("div", { class: "gut h" }), this.lower));
    this.drag(this.el.querySelector(".gut.h"), true, this.plist, this.lower, "list"); this.drag(this.el.querySelector(".gut.v"), false, this.tree, this.hexp, "tree");
    this.rows.addEventListener("mousedown", e => { const r = e.target.closest(".prow"); if (r && r.dataset.no) { this.select(+r.dataset.pos, +r.dataset.no); this.scroll.focus({ preventScroll: true }); /* rows are redrawn on mousedown, so a native dblclick never reaches them */ if (e.button === 0 && e.detail === 2 && this.row?.[14]) { e.preventDefault(); followStream(this.row[14]); } } });
    this.rows.addEventListener("contextmenu", e => { const r = e.target.closest(".prow"); if (r && r.dataset.no) { e.preventDefault(); this.ctx(e, r, e.target.closest(".prow>div")); } });
    new ResizeObserver(() => this.render()).observe(this.scroll);
    this.drawHead(); this.drawChips(); this.hexEmpty();
    return this.el;
  },
  drag(g, vert, a, b, name) {
    g.onpointerdown = e => {
      g.setPointerCapture(e.pointerId); const box = g.parentElement.getBoundingClientRect();
      g.onpointermove = m => { const f = Math.min(88, Math.max(12, vert ? (m.clientY - box.top) / box.height * 100 : (m.clientX - box.left) / box.width * 100)); a.style.flex = `1 1 ${f}%`; b.style.flex = `1 1 ${100 - f}%`; S.settings.layout = { ...S.settings.layout, [name]: f.toFixed(1) + "%" }; };
      g.onpointerup = () => { g.onpointermove = g.onpointerup = null; saveSettings(); };
    };
  },

  /* ---- columns */
  drawHead() {
    const c = S.columns;
    this.el.style.setProperty("--cols", c.map(x => (x.w || BUILTIN[x.k]?.[1] || (x.k === "info" ? 0 : 130)) ? (x.w || BUILTIN[x.k]?.[1] || 130) + "px" : "minmax(160px,1fr)").join(" "));
    fill(this.head, c.map((x, i) => h("div", { title: x.k in BUILTIN ? null : x.k, onclick: e => !e.target.classList.contains("rz") && this.sortBy(x.k), oncontextmenu: e => { e.preventDefault(); this.colMenu(e, i); } }, x.t || BUILTIN[x.k]?.[0] || x.k, this.sort === x.k ? (this.desc ? " ↓" : " ↑") : "",
      h("span", { class: "rz", onpointerdown: e => { e.stopPropagation(); const el = e.target, w0 = el.parentElement.offsetWidth, x0 = e.clientX; el.setPointerCapture(e.pointerId); el.onpointermove = m => { x.w = Math.max(36, Math.round(w0 + m.clientX - x0)); this.el.style.setProperty("--cols", S.columns.map(y => y.w || BUILTIN[y.k]?.[1] ? (y.w || BUILTIN[y.k][1]) + "px" : y.k === "info" ? "minmax(160px,1fr)" : "130px").join(" ")); }; el.onpointerup = () => { el.onpointermove = el.onpointerup = null; saveSettings(); this.drawHead(); }; } }))));
  },
  colsChanged() { this.drawHead(); saveSettings(); this.pages.clear(); this.render(); },
  colMenu(e, i) {
    const c = S.columns, have = new Set(c.map(x => x.k));
    menu(e.clientX, e.clientY, [{ title: "欄位" }, { t: "左移", off: !i, do: () => { [c[i - 1], c[i]] = [c[i], c[i - 1]]; this.colsChanged(); } }, { t: "右移", off: i === c.length - 1, do: () => { [c[i + 1], c[i]] = [c[i], c[i + 1]]; this.colsChanged(); } }, { t: "移除", off: c.length < 2, do: () => { c.splice(i, 1); this.colsChanged(); } }, "-",
      ...Object.keys(BUILTIN).filter(k => !have.has(k)).map(k => ({ t: "加入「" + BUILTIN[k][0] + "」", do: () => { c.splice(i + 1, 0, { k }); this.colsChanged(); } })), { t: "加入自訂欄位…", do: () => this.addField(i) }, "-", { t: "還原預設欄位", do: () => { S.columns = DEFCOLS.map(x => ({ ...x })); this.colsChanged(); } }]);
  },
  addField(i) {
    const inp = h("input", { class: "in mono", style: { width: "100%" }, list: "fields", placeholder: "例如 http.host" });
    dialog("加入自訂欄位", [inp, h("datalist", { id: "fields" }, S.boot.fields.filter(f => f[1] !== "proto").map(f => h("option", { value: f[0] }, f[2])))], { footer: c => [btn("取消", c), btn("加入", () => { const k = S.canon[inp.value.trim().toLowerCase()]; if (!k) return toast("未知欄位", true); S.columns.splice(i + 1, 0, { k }); this.colsChanged(); c(); }, { cls: "primary" })] });
  },
  sortBy(k) { if (this.sort === k) { if (this.desc) { this.sort = null; this.desc = false; } else this.desc = true; } else { this.sort = k; this.desc = false; } this.drawHead(); this.newView(); },

  /* ---- filter */
  drawChips() { fill(this.chips, (S.settings.saved_filters || []).map(f => h("button", { class: "chip", title: f.f, onclick: () => this.apply(f.f) }, "★ " + f.n)), QUICK.map(([n, f]) => h("button", { class: "chip", title: f, onclick: () => this.apply(f) }, n))); },
  savedMenu() {
    const sv = S.settings.saved_filters ||= [], rc = S.settings.recent || [];
    return [{ t: "儲存目前過濾器…", off: !S.filter, do: () => { const i = h("input", { class: "in", style: { width: "100%" }, placeholder: "名稱" }); dialog("儲存過濾器", [i, h("p", { class: "mono muted" }, S.filter)], { footer: c => [btn("取消", c), btn("儲存", () => { sv.push({ n: i.value.trim() || S.filter.slice(0, 24), f: S.filter }); saveSettings(); this.drawChips(); c(); }, { cls: "primary" })] }); } }, "-", ...sv.map((f, i) => ({ t: "★ " + f.n, do: () => this.apply(f.f) })), sv.length && { t: "管理已儲存的過濾器…", do: () => go("settings") }, rc.length && "-", rc.length && { title: "最近使用" }, ...rc.map(f => ({ t: f, do: () => this.apply(f) }))];
  },
  check: debounce(async function () { const q = P.input.value; if (!q.trim()) { P.input.className = "in"; P.err.classList.add("hide"); return; } const r = await api("filter?" + qs({ q })).catch(() => null); if (!r || P.input.value !== q) return; P.input.className = "in " + (r.ok ? "ok" : "err"); P.lastErr = r.msg; if (r.ok) P.err.classList.add("hide"); }, 120),
  complete() {
    const v = this.input.value, at = this.input.selectionStart, m = v.slice(0, at).match(/([A-Za-z_][\w.]*)$/);
    if (!m || m[1].length < 1) return this.ac.classList.add("hide");
    const w = m[1].toLowerCase(), hit = S.boot.fields.filter(f => f[0].toLowerCase().includes(w)).sort((a, b) => (b[0].toLowerCase().startsWith(w) - a[0].toLowerCase().startsWith(w)) || a[0].length - b[0].length).slice(0, 40);
    if (!hit.length || (hit.length === 1 && hit[0][0] === m[1])) return this.ac.classList.add("hide");
    this.acw = m[1]; this.err.classList.add("hide");
    fill(this.ac, hit.map(f => h("div", { role: "option", onmousedown: e => { e.preventDefault(); this.pick(f[0]); } }, f[0], h("span", {}, f[2])))); this.ac.classList.remove("hide"); this.ac.scrollTop = 0;
  },
  pick(k) { const at = this.input.selectionStart, v = this.input.value, a = at - this.acw.length; this.input.value = v.slice(0, a) + k + v.slice(at); this.input.setSelectionRange(a + k.length, a + k.length); this.ac.classList.add("hide"); this.check(); },
  fkey(e) {
    const L = [...this.ac.children], open = !this.ac.classList.contains("hide"), i = L.findIndex(x => x.classList.contains("on"));
    if (open && (e.key === "ArrowDown" || e.key === "ArrowUp")) { e.preventDefault(); L[i]?.classList.remove("on"); const n = L[(i + (e.key === "ArrowDown" ? 1 : -1) + L.length) % L.length]; n.classList.add("on"); n.scrollIntoView({ block: "nearest" }); }
    else if (open && e.key === "Tab") { e.preventDefault(); this.pick(L[Math.max(0, i)].firstChild.data); }
    else if (e.key === "Enter") { if (open && i >= 0) this.pick(L[i].firstChild.data); else this.apply(this.input.value); }
    else if (e.key === "Escape") { this.ac.classList.add("hide"); this.err.classList.add("hide"); }
  },
  async apply(f, stay) {
    f = f.trim();
    const r = await act(() => api("filter?" + qs({ q: f }))); if (!r) return;
    if (!r.ok) { if (this.el) { this.input.className = "in err"; fill(this.err, r.msg); this.err.classList.remove("hide"); } else toast(r.msg, true); return; }
    S.filter = f; if (f) { S.settings.recent = [f, ...(S.settings.recent || []).filter(x => x !== f)].slice(0, 12); saveSettings(); }
    if (S.page !== "packets" && !stay) go("packets");
    if (this.el) { this.input.value = f; this.ac.classList.add("hide"); this.err.classList.add("hide"); this.input.className = f ? "in ok" : "in"; }
    await this.newView();
  },
  combine(op, expr) { const c = S.filter; this.apply(!c || op === "set" ? (op === "not" ? `!(${expr})` : expr) : op === "and" ? `(${c}) && ${expr}` : op === "or" ? `(${c}) || ${expr}` : `(${c}) && !(${expr})`); },

  /* ---- view / virtual list */
  async newView() {
    const g = ++this.gen; if (!this.el) return;
    const r = await act(() => api("view", { body: { filter: S.filter, sort: this.sort, desc: this.desc } }));
    if (!r || g !== this.gen) return;
    this.view = r.id; this.count = r.count; this.pages.clear(); this.wait.clear(); this.epoch = S.status.epoch; this.ms = r.ms;
    this.size(); this.scroll.scrollTop = 0;
    if (this.sel) { const p = await this.locate(this.sel); this.selPos = p.pos; if (p.pos >= 0) this.show(p.pos, true); }
    this.render(); drawFoot();
  },
  locate(no) { return api("locate?" + qs({ view: this.view, no })).catch(() => ({ pos: -1 })); },
  size() { this.total = this.count * RH; this.H = Math.min(this.total, MAXH); this.spacer.style.height = this.H + "px"; const vh = this.scroll.clientHeight; this.k = this.H > vh ? (this.total - vh) / (this.H - vh) : 1; },
  top() { return this.scroll.scrollTop * this.k; },
  onscroll() { this.render(); if (S.status.running) this.follow = this.top() + this.scroll.clientHeight >= this.total - RH * 2; },
  wheel(e) { if (this.k > 1.001 && !e.ctrlKey) { e.preventDefault(); this.scroll.scrollTop += (e.deltaMode ? e.deltaY * RH : e.deltaY) / this.k; this.fine = Math.max(0, Math.min(this.total, this.top())); } },
  show(pos, center) { const vh = this.scroll.clientHeight, y = pos * RH, t = this.top(); if (center ? (y < t || y > t + vh - RH) : false) this.scroll.scrollTop = (y - vh / 2) / this.k; else if (y < t) this.scroll.scrollTop = y / this.k; else if (y + RH > t + vh) this.scroll.scrollTop = Math.ceil((y + RH - vh) / this.k); this.render(); },
  render() {
    if (!this.el || !this.el.isConnected || !this.view) return;
    const vh = this.scroll.clientHeight, t = this.top(), a = Math.max(0, Math.floor(t / RH)), n = Math.min(this.count - a, Math.ceil(vh / RH) + 1), out = [];
    const cus = S.columns.filter(c => !(c.k in BUILTIN)).map(c => c.k), rel = this.detail?.rel;
    for (let i = a; i < a + n; i++) {
      const pg = Math.floor(i / PAGE), r = this.pages.get(pg)?.[i % PAGE];
      if (!r) { this.fetch(pg); out.push(h("div", { class: "prow load" }, h("div", {}, "…"))); continue; }
      const st = r[7] ? { "--rb": r[7][0], "--rf": r[7][1] } : {};
      out.push(h("div", { class: "prow" + (r[0] === this.sel ? " sel" : "") + (r[8] ? " mk" : "") + (r[9] ? " cm" : "") + (rel && rel.has(r[0]) ? " rel" : ""), style: st, "data-no": r[0], "data-pos": i, role: "row", title: r[9] || null }, S.columns.map(c => this.cell(c.k, r, cus))));
    }
    fill(this.rows, out); this.rows.style.transform = `translateY(${this.k > 1.001 ? 0 : a * RH - t}px)`;
    const e = !this.count; this.empty.classList.toggle("hide", !e);
    if (e) fill(this.empty, h("h2", {}, S.status.count ? "沒有符合過濾器的封包" : S.status.running ? "等待封包…" : "尚無封包"), S.status.count ? `共有 ${fmtN(S.status.count)} 個封包，可放寬或清除過濾條件。` : S.status.running ? "介面目前沒有流量。" : "到「擷取」選擇介面，或開啟擷取檔。");
  },
  cell(k, r, cus) {
    const nm = (a, n, p) => (S.resolve && n ? n : a) + (p && (r[4] === "TCP" || r[4] === "UDP") ? "" : "");
    switch (k) {
      case "no": return h("div", { class: "r", "data-f": "frame.number" }, r[0]);
      case "time": return h("div", {}, fmtTime(r[1], r[12]));
      case "src": return h("div", { "data-c": "src" }, nm(r[2], r[15]));
      case "dst": return h("div", { "data-c": "dst" }, nm(r[3], r[16]));
      case "proto": return h("div", { "data-c": "proto" }, r[4]);
      case "len": return h("div", { class: "r", "data-f": "frame.len" }, r[5]);
      case "info": return h("div", {}, r[6]);
      case "delta": return h("div", { class: "r" }, r[12].toFixed(6));
      case "proc": return h("div", { "data-f": "process.name" }, r[11]);
      case "iface": return h("div", { "data-f": "frame.interface_name" }, r[10]);
    }
    return h("div", { "data-f": k }, r[19]?.[cus.indexOf(k)] ?? "");
  },
  async fetch(pg) {
    const g = this.gen; if (this.wait.has(pg)) return; this.wait.add(pg);
    try {
      const r = await api("rows?" + qs({ view: this.view, o: pg * PAGE, n: PAGE, cols: S.columns.filter(c => !(c.k in BUILTIN)).map(c => c.k).join(",") }));
      if (g !== this.gen) return;
      this.pages.set(pg, r.rows); if (this.pages.size > 60) this.pages.delete(this.pages.keys().next().value);
      if (r.count !== this.count) { this.count = r.count; this.size(); }
      requestAnimationFrame(() => this.render());
    } catch (e) { if (e.status === 410 && g === this.gen) this.newView(); } finally { this.wait.delete(pg); }
  },
  /** Called on every status push. */
  async tick() {
    if (!this.el || !this.el.isConnected) return;
    if (this.epoch !== S.status.epoch) { this.sel = null; this.selPos = -1; this.detail = null; S.ref = null; this.follow = true; fill(this.tree); this.hexEmpty(); return this.newView(); }
    if (this.busy || !this.view || this.seen === S.status.count) return;
    this.busy = true; this.seen = S.status.count; const g = this.gen;
    try {
      const last = Math.max(0, Math.floor((this.count - 1) / PAGE)), r = await api("rows?" + qs({ view: this.view, o: last * PAGE, n: PAGE, cols: S.columns.filter(c => !(c.k in BUILTIN)).map(c => c.k).join(",") }));
      if (g !== this.gen) return;
      if (r.count !== this.count) { if (this.sort) this.pages.clear(); else this.pages.set(last, r.rows); this.count = r.count; this.size(); if (this.follow && !this.sort) this.scroll.scrollTop = this.H; this.render(); drawFoot(); }
    } catch (e) { if (e.status === 410) this.newView(); } finally { this.busy = false; }
  },
  key(e) {
    const vis = Math.floor(this.scroll.clientHeight / RH) - 1, m = { ArrowDown: 1, ArrowUp: -1, PageDown: vis, PageUp: -vis, Home: -1e12, End: 1e12 }[e.key];
    if (m === undefined || e.ctrlKey && e.key.startsWith("Arrow")) return; e.preventDefault(); if (this.count) this.goPos(Math.max(0, Math.min(this.count - 1, (this.selPos < 0 ? -1 : this.selPos) + m)));
  },
  async goPos(pos) { this.show(pos); this.selPos = pos; for (let i = 0; i < 60; i++) { const r = this.pages.get(Math.floor(pos / PAGE))?.[pos % PAGE]; if (this.selPos !== pos) return; if (r) return this.select(pos, r[0]); await new Promise(f => setTimeout(f, 30)); } },
  async goNo(no) { if (S.page !== "packets") go("packets"); if (!this.view || this.epoch !== S.status.epoch) await this.newView(); const r = await this.locate(no); if (r.pos < 0) { if (S.filter) { toast(`封包 ${no} 被目前的過濾器隱藏，已清除過濾器`); this.sel = no; await this.apply(""); return this.select(this.selPos, no); } return toast(`找不到封包 ${no}`, true); } this.show(r.pos, true); this.select(r.pos, no); },

  /* ---- selection, tree, hex */
  async select(pos, no) {
    this.sel = no; this.selPos = pos; this.follow = false; this.row = this.pages.get(Math.floor(pos / PAGE))?.[pos % PAGE] || null; this.render();
    const d = await act(() => api("packet/" + no)); if (!d || this.sel !== no) return;
    d.rel = new Set(); const walk = L => { for (const n of L) { if (/request_in|response_to/.test(n.k || "")) d.rel.add(n.v); n.c && walk(n.c); } }; walk(d.tree);
    d.sources = d.sources.map(([n, b]) => [n, b64(b)]); this.detail = d; this.src = 0; this.node = null; this.drawTree(); this.drawHex(); if (d.rel.size) this.render(); drawFoot();
  },
  drawTree() {
    const mk = (n, d, path) => {
      const id = path + "/" + (n.k || n.t.split(/[:,(]/)[0]), kids = n.c?.length, open = this.open.has(id) || (d === 0 && this.open.has(n.k));
      const el = h("div", { class: "tn" + (d ? "" : " top") + (open ? "" : " x"), style: { "--d": d } });
      const tog = () => { const x = el.classList.toggle("x"); if (x) { this.open.delete(id); this.open.delete(n.k); } else { this.open.add(id); if (el.children.length < 2) el.append(sub()); } tw && (tw.textContent = x ? "▶" : "▼"); };
      const sub = () => h("div", { class: "tk" }, n.c.map(c => mk(c, d + 1, id)));
      const tw = kids ? h("button", { class: "tw", "aria-label": "展開或收合", onclick: e => { e.stopPropagation(); tog(); } }, open ? "▼" : "▶") : null;
      const line = h("div", { class: "tl" + (n.sev ? " s" + n.sev : ""), onclick: () => { this.tree.querySelector(".tl.sel")?.classList.remove("sel"); line.classList.add("sel"); this.node = n; if (n.n && n.s < this.detail.sources.length) { this.src = n.s; this.drawHex(true); } drawFoot(); }, ondblclick: () => /request_in|response_to/.test(n.k || "") ? this.goNo(n.v) : kids && tog(), oncontextmenu: e => { e.preventDefault(); line.click(); this.nodeMenu(e, n); } }, tw || h("span", { class: "tw" }), n.t);
      n.el = line; n.open = () => { if (el.classList.contains("x") && kids) tog(); };
      el.append(line); if (kids && open) el.append(sub()); return el;
    };
    fill(this.tree, this.detail.tree.map(n => mk(n, 0, "")));
  },
  nodeMenu(e, n) {
    const has = n.k && n.v !== undefined, ex = has && (n.v === "" ? n.k : `${n.k} == ${fval(n.k, n.v)}`);
    menu(e.clientX, e.clientY, [n.k && { title: ex || n.k }, has && { t: "套用為過濾器", do: () => this.combine("set", ex) }, has && { t: "… 且符合 (AND)", do: () => this.combine("and", ex) }, has && { t: "… 或符合 (OR)", do: () => this.combine("or", ex) }, has && { t: "… 排除 (NOT)", do: () => this.combine("not", ex) }, n.k && S.canon[n.k.toLowerCase()] && { t: "加為欄位", do: () => { S.columns.splice(S.columns.length - 1, 0, { k: n.k }); this.colsChanged(); } }, n.k && "-", has && { t: "複製值", do: () => copy(String(n.v)) }, { t: "複製此行", do: () => copy(n.t) }, n.k && { t: "複製欄位名稱", do: () => copy(n.k) }, n.n > 0 && { t: "複製位元組 (hex)", do: () => copy([...this.detail.sources[n.s][1].slice(n.o, n.o + n.n)].map(x => x.toString(16).padStart(2, "0")).join(" ")) }, "-", { t: "全部展開", do: () => { const w = L => L.forEach(x => { x.open && x.open(); x.c && w(x.c); }); w(this.detail.tree); } }, { t: "全部收合", do: () => { this.open.clear(); this.drawTree(); } }]);
  },
  hexEmpty() { fill(this.hexp, h("div", { class: "empty" }, "選取封包以檢視內容")); },
  drawHex(scroll) {
    const d = this.detail, by = d.sources[this.src][1], n = this.node && this.node.s === this.src ? this.node : null, a = n ? n.o : -1, z = n ? n.o + n.n : -1;
    const hx = x => x.toString(16).padStart(2, "0"), ch = x => x >= 32 && x < 127 ? String.fromCharCode(x) : "·", box = h("div", { class: "hex" }), L = [];
    for (let o = 0; o < by.length; o += 16) {
      const ln = h("div", {}, h("span", { class: "o" }, o.toString(16).padStart(4, "0") + "  ")), e = Math.min(o + 16, by.length), s0 = Math.max(a, o), s1 = Math.min(z, e);
      const seg = (f, i0, i1, mark, end) => { if (i1 <= i0) return; let t = ""; for (let i = i0; i < i1; i++) t += f(by[i], i); if (mark) ln.append(h("mark", {}, t)); else ln.append(t); };
      const H = (x, i) => hx(x) + (i % 16 === 7 ? "  " : " ");
      if (s1 > s0) { seg(H, o, s0); seg(H, s0, s1, 1); seg(H, s1, e); } else seg(H, o, e);
      ln.append(" ".repeat((16 - (e - o)) * 3 + (e - o <= 7 ? 1 : 0) + 1));
      if (s1 > s0) { seg(ch, o, s0); seg(ch, s0, s1, 1); seg(ch, s1, e); } else seg(ch, o, e);
      ln.dataset.o = o; L.push(ln);
    }
    add(box, L);
    box.onclick = e => { const ln = e.target.closest("[data-o]"); if (!ln) return; const cw = this.charw(box), col = Math.floor((e.clientX - ln.getBoundingClientRect().left) / cw) - 6; let i; if (col >= 50) i = col - 50; else { const c = col >= 25 ? col - 1 : col; i = Math.floor(c / 3); } if (i < 0 || i > 15) return; this.pickByte(+ln.dataset.o + i); };
    box.oncontextmenu = e => { e.preventDefault(); const all = [...by]; menu(e.clientX, e.clientY, [{ t: "複製為 hex 字串", do: () => copy(all.map(hx).join("")) }, { t: "複製為 hex dump", do: () => copy(L.map(x => x.textContent).join("\n")) }, { t: "複製為可列印文字", do: () => copy(all.map(x => x === 10 || x >= 32 && x < 127 ? String.fromCharCode(x) : "").join("")) }, { t: "複製為 C 陣列", do: () => copy("unsigned char pkt[] = {\n" + all.map((x, i) => "0x" + hx(x) + (i % 12 === 11 ? ",\n" : ", ")).join("") + "\n};") }, { t: "複製為 Python bytes", do: () => copy(`bytes.fromhex("${all.map(hx).join("")}")`) }, { t: "複製為 Base64", do: () => { let s = ""; for (const x of all) s += String.fromCharCode(x); copy(btoa(s)); } }]); };
    const old = $(".hex", this.hexp)?.scrollTop || 0;
    fill(this.hexp, h("div", { class: "htabs", role: "tablist" }, d.sources.map(([nm, b], i) => h("button", { role: "tab", "aria-selected": String(i === this.src), onclick: () => { this.src = i; this.drawHex(); } }, `${nm === "Frame" ? "原始封包" : nm} · ${b.length} B`))), box);
    box.scrollTop = old; const mk = $("mark", box); if (scroll && mk) mk.scrollIntoView({ block: "nearest" });
  },
  charw(box) { const s = h("span", {}, "0".repeat(100)); box.append(s); const w = s.getBoundingClientRect().width / 100; s.remove(); return w; },
  pickByte(i) {
    let best = null, chain = [];
    const w = (L, c) => { for (const n of L) { if (n.s === this.src && n.n && i >= n.o && i < n.o + n.n && (n.k !== null || n.c || c.length) && !(c.length === 0 && n.t.startsWith("Frame "))) if (!best || n.n <= best.n) { best = n; chain = [...c, n]; } if (n.c) w(n.c, [...c, n]); } };
    w(this.detail.tree, []); if (!best) return; chain.slice(0, -1).forEach(n => n.open()); best.el.click(); best.el.scrollIntoView({ block: "nearest" });
  },

  /* ---- actions */
  ctx(e, r, cell) {
    this.select(+r.dataset.pos, +r.dataset.no); const x = this.pages.get(Math.floor(r.dataset.pos / PAGE))[r.dataset.pos % PAGE], c = cell?.dataset.c, usb = (x[14] || "").startsWith("usb"), v6 = a => a.includes(":") && !/^([0-9a-f]{2}:){5}/.test(a);
    const addrF = (a, d) => usb ? `usb.${d} == "${a}"` : /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(a) ? `eth.${d} == ${a}` : `${v6(a) ? "ipv6" : "ip"}.${d} == ${a}`;
    const ex = c === "src" ? addrF(x[2], "src") : c === "dst" ? addrF(x[3], "dst") : c === "proto" ? `_ws.col.protocol == "${x[4]}"` : cell?.dataset.f && cell.textContent ? `${cell.dataset.f} == ${fval(cell.dataset.f, cell.textContent.split(", ")[0])}` : null;
    const conv = usb ? `usb.addr == "${x[2] === "host" ? x[3] : x[2]}"` : /[.:]/.test(x[2]) && !/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(x[2]) ? `${v6(x[2]) ? "ipv6" : "ip"}.addr == ${x[2]} && ${v6(x[2]) ? "ipv6" : "ip"}.addr == ${x[3]}` : null, [sk, sid] = (x[14] || "/").split("/");
    menu(e.clientX, e.clientY, [ex && { title: ex }, ex && { t: "套用為過濾器", do: () => this.combine("set", ex) }, ex && { t: "… 且符合 (AND)", do: () => this.combine("and", ex) }, ex && { t: "… 排除 (NOT)", do: () => this.combine("not", ex) }, ex && "-",
      { t: "追蹤資料流", off: !x[14], k: "雙擊", do: () => followStream(x[14]) }, sid && !usb && { t: `只看此 ${sk.toUpperCase()} 資料流`, do: () => this.combine("set", `${sk}.stream == ${sid}`) }, conv && { t: usb ? "只看此端點" : "只看這兩台主機", do: () => this.combine("set", conv) }, sk === "tcp" && { t: "TCP 圖表", do: () => go("stats", { tab: "tcp", stream: sid }) }, "-",
      { t: x[8] ? "取消標記" : "標記封包", k: "Ctrl+M", do: () => this.mark(x) }, { t: x[9] ? "編輯註解…" : "加入註解…", do: () => this.comment(x) }, { t: S.ref === x[1] ? "取消時間參考點" : "設為時間參考點", do: () => { S.ref = S.ref === x[1] ? null : x[1]; if (S.ref !== null) S.timeFmt = "rel"; this.render(); } }, "-",
      { t: "複製摘要", do: () => copy([x[0], fmtTime(x[1], x[12]), x[2], x[3], x[4], x[5], x[6]].join("\t")) }, sk !== "usb" && x[17] > 0 && { t: "解碼為…", do: () => decodeAs(sk, x[18], x[17]) }]);
  },
  async mark(x) { x ||= this.row; if (!x) return; await act(() => api(`packet/${x[0]}/meta`, { body: { marked: !x[8] } })); x[8] = x[8] ? 0 : 1; this.render(); },
  comment(x) { const t = h("textarea", { class: "in", rows: 5, style: { width: "100%" }, autofocus: true }, x[9]); dialog(`封包 ${x[0]} 的註解`, t, { footer: c => [h("span", { class: "muted grow" }, "註解會寫入 pcapng 檔"), btn("取消", c), btn("儲存", () => act(async () => { await api(`packet/${x[0]}/meta`, { body: { comment: t.value } }); x[9] = t.value; this.render(); c(); }), { cls: "primary" })] }); },
  actions() {
    const has = S.status.count > 0, ex = (format, t) => ({ t, off: !has, do: () => dl("export", { format, filter: S.filter, cols: S.columns.filter(c => !(c.k in BUILTIN)).map(c => c.k).join(",") }) });
    return [{ t: "前往封包…", k: "Ctrl+G", off: !has, do: () => this.goDlg() }, { t: "尋找…", k: "Ctrl+F", off: !has, do: () => this.showFind() }, { t: "標記所有顯示的封包", off: !has, do: () => act(async () => { const r = await api("mark", { body: { filter: S.filter } }); toast(`已標記 ${fmtN(r.n)} 個封包`); this.pages.clear(); this.render(); }) }, { t: "清除所有標記", off: !has, do: () => act(async () => { await api("mark", { body: { filter: "", on: false } }); this.pages.clear(); this.render(); }) }, "-", { title: S.filter ? "匯出顯示中的封包" : "匯出全部封包" }, { t: "另存為 pcapng / pcap…", off: !has, k: "Ctrl+S", do: () => saveDlg() }, ex("csv", "CSV"), ex("json", "JSON（含所有欄位）"), ex("txt", "純文字（含詳細資料與 hex）"), "-",
      { title: "時間顯示" }, ...[["rel", "相對於第一個封包"], ["delta", "與前一封包間隔"], ["abs", "當地時間"], ["utc", "UTC 日期時間"], ["epoch", "Unix 時間"]].map(([k, t]) => ({ t: (S.timeFmt === k ? "● " : "○ ") + t, do: () => { S.timeFmt = k; saveSettings(); this.render(); } })), "-", { t: (S.resolve ? "☑ " : "☐ ") + "顯示解析後的名稱", do: () => { S.resolve = !S.resolve; saveSettings(); this.render(); } }];
  },
  goDlg() { const i = h("input", { class: "in", type: "number", min: 1, max: S.status.count, style: { width: "100%" }, onkeydown: e => e.key === "Enter" && ok() }); const c = dialog("前往封包", i, { footer: () => [btn("前往", () => ok(), { cls: "primary" })] }); const ok = () => { if (i.value) { c(); this.goNo(+i.value); } }; },
  showFind() {
    if (this.findbar.childElementCount && !this.findbar.classList.contains("hide")) return $("input", this.findbar).focus();
    const q = h("input", { class: "in sm grow", placeholder: "搜尋內容", "aria-label": "搜尋內容", onkeydown: e => { if (e.key === "Enter") run(e.shiftKey); if (e.key === "Escape") hide(); } });
    const m = h("select", { class: "in sm", "aria-label": "搜尋方式" }, [["text", "文字（摘要與內容）"], ["hex", "十六進位"], ["regex", "正規表示式"], ["filter", "顯示過濾器"], ["marked", "標記或註解"]].map(([v, t]) => h("option", { value: v }, t)));
    const hide = () => { this.findbar.classList.add("hide"); this.scroll.focus(); };
    const run = back => act(async () => { if (!q.value && m.value !== "marked") return; const r = await api("locate?" + qs({ view: this.view, q: q.value || "x", mode: m.value, from: this.selPos, dir: back ? "prev" : "next" })); if (r.pos < 0) toast("找不到符合的封包"); else { this.show(r.pos, true); this.select(r.pos, r.no); } });
    fill(this.findbar, icon("search"), m, q, btn("上一個", () => run(true), { cls: "sm" }), btn("下一個", () => run(false), { cls: "sm primary" }), btn("", hide, { icon: "x", cls: "sm icon", title: "關閉搜尋" })); this.findbar.classList.remove("hide"); q.focus();
  },
};

/* ---- follow stream */
async function followStream(key) {
  const i = key.indexOf("/"), kind = key.slice(0, i), id = key.slice(i + 1), d = await act(() => api("follow?" + qs({ kind, id }))); if (!d) return;
  const chunks = d.chunks.map(c => ({ ...c, b: b64(c.b) })); let mode = "utf8", dir = "", q = "";
  const out = h("div", { class: "stream" }), info = h("span", { class: "muted" }), dec = new TextDecoder();
  const txt = b => mode === "utf8" ? dec.decode(b).replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "·") : mode === "ascii" ? Array.from(b, x => x === 10 || x === 13 || x === 9 || x >= 32 && x < 127 ? String.fromCharCode(x) : "·").join("") : Array.from({ length: Math.ceil(b.length / 16) }, (_, k) => { const s = [...b.slice(k * 16, k * 16 + 16)]; return (k * 16).toString(16).padStart(6, "0") + "  " + s.map(x => x.toString(16).padStart(2, "0")).join(" ").padEnd(48) + " " + s.map(x => x >= 32 && x < 127 ? String.fromCharCode(x) : "·").join(""); }).join("\n") + "\n";
  let close;
  const draw = () => {
    let n = 0, left = mode === "hex" ? 3e5 : 2e6; fill(out);
    for (const c of chunks) {
      if (dir !== "" && String(c.d) !== dir) continue; if (left <= 0) { out.append("\n[其餘內容請下載原始資料檢視]"); break; }
      const t = txt(mode === "hex" ? c.b.slice(0, 65536) : c.b); left -= t.length; const el = h("span", { class: "d" + c.d, title: "封包 " + c.no, onclick: () => { close(); P.goNo(c.no); } });
      if (q) { let p = 0, L = t.toLowerCase(), s = q.toLowerCase(), k; while ((k = L.indexOf(s, p)) >= 0 && n < 5000) { el.append(t.slice(p, k), h("mark", {}, t.slice(k, k + s.length))); p = k + s.length; n++; } el.append(t.slice(p)); } else el.append(t);
      out.append(el);
    }
    info.textContent = q ? `${n} 個相符` : d.truncated ? "內容過長，僅顯示前段" : ""; if (q) $("mark", out)?.scrollIntoView({ block: "center" });
  };
  const sel = (o, f) => h("select", { class: "in sm", onchange: e => { f(e.target.value); draw(); } }, o.map(([v, t]) => h("option", { value: v }, t)));
  close = dialog(`追蹤${{ tcp: " TCP ", udp: " UDP ", usb: " USB 端點 " }[kind]}${kind === "usb" ? "" : "資料流 "}${id}`, chunks.length ? out : h("div", { class: "empty" }, "這條資料流沒有承載資料"), {
    big: true, footer: c => [sel([["", `雙向（${fmtB(d.bytes[0] + d.bytes[1])}）`], ["0", `${d.labels[0]} → （${fmtB(d.bytes[0])}）`], ["1", `${d.labels[1]} → （${fmtB(d.bytes[1])}）`]], v => dir = v), sel([["utf8", "UTF-8"], ["ascii", "ASCII"], ["hex", "Hex dump"]], v => mode = v), h("input", { class: "in sm", placeholder: "在資料流中搜尋", oninput: debounce(e => { q = e.target.value; draw(); }, 200) }), info, h("span", { class: "grow" }), btn("只看此資料流", () => { c(); P.apply(kind === "usb" ? `usb.addr == "${id}"` : `${kind}.stream == ${id}`); }), btn("下載原始資料", () => dl("follow", { kind, id, raw: 1, dir }), { icon: "down" })]
  }); draw();
}
function decodeAs(kind, ...ports) {
  const p = h("select", { class: "in" }, ports.filter(x => x > 0).map(x => h("option", { value: x }, `${kind.toUpperCase()} ${x}`))), d = h("select", { class: "in" }, S.boot.decoders[kind].map(x => h("option", {}, x)));
  dialog("解碼為", h("div", { class: "form" }, h("label", { class: "f" }, "連接埠", p), h("label", { class: "f" }, "協定", d)), { footer: c => [btn("取消", c), btn("套用並重新解析", () => act(async () => { const m = { ...(S.settings.decode_as || {}), [`${kind}/${p.value}`]: d.value }; await api("decode_as", { body: { map: m } }); S.settings.decode_as = m; c(); }), { cls: "primary" })] });
}
function saveDlg() {
  const nm = h("input", { class: "in", value: (S.status.name || "capture").replace(/\.(pcapng|pcap|cap|gz)$/i, "").replace(/[<>:"/\\|?*\s]+/g, "_"), autofocus: true }), f = h("select", { class: "in" }, h("option", { value: "pcapng" }, "pcapng（建議，保留註解與多介面）"), h("option", { value: "pcap" }, "pcap（相容性最高）")), only = h("input", { type: "checkbox", checked: !!S.filter });
  dialog("儲存擷取檔", h("div", { class: "form" }, h("label", { class: "f w" }, "檔名", nm), h("label", { class: "f w" }, "格式", f), S.filter && h("label", { class: "c w" }, only, "只儲存符合目前過濾器的封包")), {
    footer: c => [h("span", { class: "muted grow" }, "存放於 captures 資料夾"), btn("取消", c), btn("儲存", () => act(async () => { const body = { name: nm.value, format: f.value, filter: only.checked && S.filter ? S.filter : "" }; let r = await api("files/save", { body }); if (r.exists) { if (!await confirmDlg("覆寫檔案？", `captures 中已有「${r.name}」。`, "覆寫", true)) return; r = await api("files/save", { body: { ...body, overwrite: true } }); } toast(`已儲存 ${r.name}（${fmtB(r.size)}）`); c(); }), { cls: "primary" })]
  });
}

````
