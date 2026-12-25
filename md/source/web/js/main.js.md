# `web/js/main.js`

- SHA-256: `96a46ba3d1dcb39bd5e4698230546aaae75f22104694d77bd22ab5c5460603aa`
- EOL: `lf`

````javascript
"use strict";
const NAV = [["capture", "擷取", "capture", pageCapture], ["packets", "封包", "list", null], ["stats", "統計", "chart", pageStats], ["conv", "對話", "talk", pageConv], ["apps", "應用層", "app", pageApps], ["insight", "洞察", "shield", pageInsight], ["usb", "USB", "usb", pageUsb], ["files", "檔案", "file", pageFiles], null, ["drivers", "驅動", "chip", pageDrivers], ["settings", "設定", "gear", pageSettings]];
function go(id, arg) {
  S.page = id; closeMenu(); document.querySelectorAll("#nav button").forEach(b => b.dataset.id === id ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  const m = $("#main");
  if (id === "packets") { m.replaceChildren(P.el); if (P.epoch !== S.status.epoch || !P.view) P.newView(); else { P.size(); P.render(); P.tick(); } }
  else m.replaceChildren(NAV.find(n => n && n[0] === id)[3](arg));
  if (location.hash.slice(1) !== id) history.replaceState(null, "", "#" + id); drawFoot();
}
function setStatus(st) {
  const was = S.status; S.status = st; drawTop(); drawFoot(); P.tick();
  if (was.running && !st.running && st.message) toast(st.message, !st.message.startsWith("已達"));
  if (was.loading && !st.loading && !st.running) toast(`已載入 ${fmtN(st.count)} 個封包`);
}
function drawTop() {
  const s = S.status, tb = (t, ic, f, o = {}) => h("button", { class: "tb " + (o.c || ""), onclick: f, disabled: o.off, title: o.title || t }, icon(ic), h("span", {}, t)), key = [s.running, s.count > 0, s.loading].join();
  if (S.topKey !== key) { S.topKey = key; fill($("#transport"), s.running ? tb("停止", "stop", stopCapture, { c: "stop", title: "停止 (Ctrl+E)" }) : tb("開始", "play", startCapture, { c: "go", title: "開始 (Ctrl+E)" }), tb("重新開始", "restart", () => act(async () => { if (s.running) await stopCapture(); await startCapture(); }), { off: s.loading }), tb("開啟", "open", pickFile, { off: s.running, title: "開啟檔案 (Ctrl+O)" }), tb("儲存", "save", saveDlg, { off: !s.count, title: "儲存 (Ctrl+S)" }), tb("清空", "trash", () => act(async () => { if (await okToDiscard()) setStatus(await api("capture/clear", { body: {} })); }), { off: s.running || !s.count })); }
  $("#capname").textContent = s.count || s.running ? s.name + (s.saved || !s.count ? "" : " ●") : ""; $("#capname").title = s.saved ? "" : "尚未儲存";
  const sp = s.spark || [], last = sp.length > 1 ? sp[sp.length - 2] : [0, 0, 0, 0, 0], stat = (k, v, c = "") => h("span", { class: "stat " + c }, h("i", {}, k), v);
  fill($("#live"), s.running && h("span", { class: "row", style: { "flex-wrap": "nowrap", gap: "6px" } }, h("i", { class: "dot" }), s.loading ? "載入中" : "擷取中"), s.running && !s.loading && [stat("封包/秒", fmtN(last[1])), stat("流量", fmtBps(last[2] * 8)), h("span", { class: "stat opt" }, spark(sp.map(x => x[1]), 110, 24, "--s2"))], stat("封包", fmtN(s.count)), stat("大小", fmtB(s.bytes || 0), "opt"), s.dropped > 0 && stat("遺失", fmtN(s.dropped)));
}
function drawFoot() {
  const s = S.status, f = [];
  if (S.page === "packets") { f.push(S.filter ? `顯示 ${fmtN(P.count)} / ${fmtN(s.count)}（${s.count ? (P.count / s.count * 100).toFixed(1) : 0}%）` : `${fmtN(s.count)} 個封包`); if (P.sel) f.push(`已選取 #${P.sel}`); const n = P.node; if (n) f.push(n.k ? `${n.k}${n.n ? `，位移 ${n.o}，${n.n} bytes` : ""}` : n.n ? `位移 ${n.o}，${n.n} bytes` : ""); if (S.ref !== null) f.push("已設定時間參考點"); }
  fill($("#foot"), f.filter(Boolean).map(t => h("span", {}, t)), h("span", { class: "grow" }), s.message && h("span", { title: s.message, style: { overflow: "hidden", "text-overflow": "ellipsis" } }, s.message), h("span", {}, S.boot?.admin ? "系統管理員" : "一般權限"), h("span", { id: "conn" }, S.online === false ? "連線中斷" : "已連線"));
}
function theme(t) { S.settings.theme = t; document.documentElement.dataset.theme = t; }
function connect() {
  const w = new WebSocket(`ws://${location.host}/ws?token=${encodeURIComponent(TOKEN)}`);
  w.onopen = () => { S.online = true; drawFoot(); }; w.onmessage = e => setStatus(JSON.parse(e.data)); w.onclose = () => { S.online = false; drawFoot(); setTimeout(connect, 1500); };
}
addEventListener("keydown", e => {
  if ($("#layer").childElementCount) return; const c = e.ctrlKey || e.metaKey, k = e.key.toLowerCase(), typing = /INPUT|TEXTAREA|SELECT/.test(e.target.tagName);
  const m = c && !e.shiftKey && !e.altKey && { e: () => S.status.running ? stopCapture() : startCapture(), o: pickFile, s: () => S.status.count && saveDlg(), f: () => { go("packets"); P.showFind(); }, g: () => { go("packets"); P.goDlg(); }, m: () => P.mark() }[k];
  if (m) { e.preventDefault(); m(); } else if (k === "/" && !typing) { e.preventDefault(); if (S.page !== "packets") go("packets"); P.input.focus(); P.input.select(); }
});
addEventListener("dragover", e => { if ([...e.dataTransfer.types].includes("Files")) { e.preventDefault(); $("#main").classList.add("drop"); } });
addEventListener("dragleave", e => { if (!e.relatedTarget) $("#main").classList.remove("drop"); });
addEventListener("drop", e => { e.preventDefault(); $("#main").classList.remove("drop"); const f = e.dataTransfer.files[0]; f && uploadFile(f); });
addEventListener("hashchange", () => { const p = location.hash.slice(1); if (p !== S.page && NAV.some(n => n && n[0] === p)) go(p); });

act(async () => {
  const b = S.boot = await api("bootstrap"); S.settings = b.settings; S.status = b.status; S.timeFmt = S.settings.time_format || "rel"; S.resolve = !!S.settings.resolve;
  S.types = Object.fromEntries(b.fields.map(f => [f[0].toLowerCase(), f[1]])); S.canon = Object.fromEntries(b.fields.filter(f => f[1] !== "proto").map(f => [f[0].toLowerCase(), f[0]]));
  S.columns = (S.settings.columns || DEFCOLS).map(x => ({ ...x })); theme(S.settings.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  fill($("#nav"), NAV.map(n => n ? h("button", { "data-id": n[0], onclick: () => go(n[0]) }, icon(n[2]), n[1]) : h("span", { class: "sp" })));
  fill($("#topright"), h("button", { class: "tb", title: "切換深淺色主題", "aria-label": "切換深淺色主題", onclick: () => { theme(S.settings.theme === "dark" ? "light" : "dark"); saveSettings(); } }, icon("sun")), h("button", { class: "tb", title: "結束程式", "aria-label": "結束程式", onclick: () => act(async () => { if (!await okToDiscard()) return; if (await confirmDlg("結束 Tapline？", "背景服務將會關閉。", "結束", true)) { await api("quit", { body: {} }); document.body.replaceChildren(h("div", { class: "empty", style: { "grid-area": "main" } }, h("h2", {}, "Tapline 已結束"), "可以關閉此分頁。")); } }) }, icon("power")));
  P.build(); drawTop(); const p = location.hash.slice(1); go(NAV.some(n => n && n[0] === p) ? p : S.status.count ? "packets" : "capture"); connect();
});

````
