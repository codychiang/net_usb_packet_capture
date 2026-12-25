# `app/server.py`

- SHA-256: `7d83d2c836bad61b7f216fd62c8e891291c2eba7cb451760d27210fc4cfb68a4`
- EOL: `lf`

````python
"""HTTP/WebSocket front end. Binds to loopback only.

The process may run elevated, so every API call needs a per-run token (embedded in the served page) and a loopback
Host header; that blocks cross-site requests and DNS rebinding from web pages the user happens to visit.
"""
import argparse
import asyncio
import base64
import contextlib
import csv
import functools
import gc
import io
import json
import os
import re
import secrets
import socket
import sys
import time
import webbrowser

from aiohttp import WSMsgType, web

from . import APP_NAME, __version__, analysis, capture, drivers
from .dissect.apps import TCP_APPS, UDP_APPS
from .fields import ALIASES, FIELDS, PROTOCOLS
from .filter import FilterError, compile_filter
from .pcapio import FormatError
from .session import DEFAULT_COLORS, FileSource, Recorder, Session

BUNDLE = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HOME = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else BUNDLE
WEB, CAPS, DATA = os.path.join(BUNDLE, "web"), os.path.join(HOME, "captures"), os.path.join(HOME, "data")
SETTINGS = os.path.join(DATA, "settings.json")
EXTS = (".pcap", ".pcapng", ".cap", ".gz")
TOKEN = secrets.token_urlsafe(24)
r = web.RouteTableDef()


class App:
    def __init__(self):
        self.settings = {}
        with contextlib.suppress(OSError, ValueError):
            with open(SETTINGS, encoding="utf-8") as f:
                self.settings = json.load(f)
        self.s = Session(self.settings.get("colors"))
        self.s.decode_as = self.settings.get("decode_as", {})
        self.s.state.decode_as = self.s.decode_as
        self.clients = set()
        self.objects = (None, [])
        self.stop = None

    def save_settings(self):
        os.makedirs(DATA, exist_ok=True)
        with open(SETTINGS + ".tmp", "w", encoding="utf-8") as f:
            json.dump(self.settings, f, ensure_ascii=False, indent=1)
        os.replace(SETTINGS + ".tmp", SETTINGS)


A: App = None


class Bad(Exception):
    pass


def js(x, status=200):
    return web.json_response(x, status=status, dumps=functools.partial(json.dumps, ensure_ascii=False, separators=(",", ":"), default=str))


async def bg(fn, *a):
    return await asyncio.get_running_loop().run_in_executor(None, functools.partial(fn, *a))


@web.middleware
async def guard(req, handler):
    host = req.headers.get("Host", "").rsplit(":", 1)[0]
    if host not in ("127.0.0.1", "localhost"):
        return web.Response(status=403, text="forbidden host")
    if req.path.startswith(("/api/", "/ws")):
        tok = req.headers.get("X-Token") or req.query.get("token", "")
        if not secrets.compare_digest(tok.encode(), TOKEN.encode()):
            return js({"error": "權杖無效，請重新整理頁面"}, 403)
    try:
        resp = await handler(req)
    except (FilterError, FormatError, Bad, ValueError, RuntimeError, OSError) as e:
        return js({"error": str(e) or type(e).__name__}, 400)
    if not resp.prepared:
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; frame-ancestors 'none'"
    return resp


@r.get("/")
async def index(req):
    with open(os.path.join(WEB, "index.html"), encoding="utf-8") as f:
        return web.Response(text=f.read().replace("__TOKEN__", TOKEN), content_type="text/html")


# ---------------------------------------------------------------- state
def status():
    s = A.s
    last = sorted(s.buckets)[-60:]
    return {"t": "status", "running": s.running, "loading": s.running and any(getattr(x.source, "lossless", False) for x in s.sources),
            "count": len(s.packets), "bytes": s.bytes, "dropped": s.dropped, "queued": s.queue.qsize(), "epoch": s.epoch, "t0": s.t0 // 1_000_000,
            "t0ns": s.t0 % 1_000_000, "name": s.name, "saved": s.saved, "message": s.message, "started": s.started, "stopped": s.stopped,
            "spark": [[k, *s.buckets.get(k, (0, 0, 0, 0))] for k in (range(last[-1] - 59, last[-1] + 1) if last else ())]}


@r.get("/api/bootstrap")
async def bootstrap(req):
    return js({"app": APP_NAME, "version": __version__, "admin": capture.is_admin(), "windows": capture.WIN, "status": status(),
               "fields": [[k, *v] for k, v in FIELDS.items()] + [[k, FIELDS[v[0]][0], " 或 ".join(v)] for k, v in ALIASES.items()] + [[p, "proto", "協定"] for p in sorted(PROTOCOLS)],
               "colors": A.s.colors, "settings": A.settings, "decoders": {"tcp": sorted(TCP_APPS), "udp": sorted(UDP_APPS)}, "caps": CAPS})


@r.get("/ws")
async def ws(req):
    k = web.WebSocketResponse(heartbeat=20)
    await k.prepare(req)
    A.clients.add(k)
    try:
        await k.send_str(json.dumps(status()))
        async for m in k:
            if m.type == WSMsgType.ERROR:
                break
    finally:
        A.clients.discard(k)
    return k


async def ticker(app):
    async def loop():
        prev = None
        while True:
            await asyncio.sleep(0.25)
            st = status()
            if st != prev:
                prev = st
                msg = json.dumps(st)
                for c in list(A.clients):
                    with contextlib.suppress(ConnectionError, RuntimeError):
                        await c.send_str(msg)
    t = asyncio.create_task(loop())
    yield
    t.cancel()
    if A.s.running:
        A.s.stop()


@r.get("/api/interfaces")
async def ifaces(req):
    return js({"list": await bg(capture.interfaces), "admin": capture.is_admin(), "pcap": capture.pcap_version()})


@r.get("/api/counters")
async def counters(req):
    return js(await bg(capture.nic_counters))


# ---------------------------------------------------------------- capture control
@r.post("/api/capture/start")
async def cap_start(req):
    b = await req.json()
    ids = b.get("interfaces") or []
    if not ids:
        raise Bad("請至少選擇一個介面")
    if A.s.running:
        raise Bad("擷取正在進行中")
    o = b.get("options") or {}
    if o.get("bpf"):
        e = await bg(capture.check_bpf, o["bpf"])
        if e:
            raise Bad(f"擷取過濾器錯誤：{e}")
    known = {i["id"]: i for i in await bg(capture.interfaces)}
    for i in ids:
        if i not in known:
            raise Bad("介面已不存在，請重新整理")
        if not known[i]["ready"]:
            raise Bad(f"{known[i]['name']}：{known[i]['why']}")
    src = [capture.make_source(i, known[i]["name"], o) for i in ids]
    lim = {k: int(o[k]) for k in ("packets", "seconds", "mb") if o.get(k)}
    lim.setdefault("packets", 2_000_000)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    rec = None
    if o.get("record"):
        os.makedirs(CAPS, exist_ok=True)
        rec = Recorder(CAPS, f"rec_{stamp}", int(o.get("rotate_mb") or 0), int(o.get("keep") or 0))
    A.s.start(src, lim, rec, name=f"擷取 {time.strftime('%m-%d %H:%M:%S')}")
    A.settings["last_capture"] = {"interfaces": ids, "options": o}
    A.save_settings()
    return js(status())


@r.post("/api/capture/stop")
async def cap_stop(req):
    A.s.stop()
    await bg(A.s.wait, 5)
    return js(status())


@r.post("/api/capture/clear")
async def cap_clear(req):
    if A.s.running:
        raise Bad("請先停止擷取")
    A.s.reset()
    return js(status())


@r.get("/api/bpf")
async def bpf(req):
    if not capture.pcap_lib():
        return js({"ok": None, "msg": "未安裝 Npcap，無法檢查"})
    e = await bg(capture.check_bpf, req.query.get("q", ""))
    return js({"ok": not e, "msg": e or ""})


# ---------------------------------------------------------------- packets
@r.get("/api/filter")
async def check(req):
    try:
        compile_filter(req.query.get("q", ""))
        return js({"ok": True})
    except FilterError as e:
        return js({"ok": False, "msg": str(e)})


@r.post("/api/view")
async def view(req):
    b = await req.json()
    t = time.time()
    vid, v = await bg(A.s.view, b.get("filter", ""), b.get("sort"), bool(b.get("desc")))
    return js({"id": vid, "count": len(v.idx), "ms": round((time.time() - t) * 1000)})


def row(p, cols):
    x = [p.no, p.rel, p.src, p.dst, p.proto, p.orig, p.info, A.s.color_of(p), int(p.marked), p.comment, p.iface_name, p.proc_name or "", p.delta, p.sev,
         f"{p.stream[0]}/{p.stream[1]}" if p.stream else "", analysis.name_of(A.s, p.src), analysis.name_of(A.s, p.dst), p.sport, p.dport]
    if cols:
        F = p.load()
        x.append([", ".join(show(y) for y in (v if type(v) is list else [v])[:6]) if (v := F.get(c)) is not None else "" for c in cols])
    return x


def show(v):
    return v[:32].hex(":") if isinstance(v, bytes) else str(v)


@r.get("/api/rows")
async def rows(req):
    v = A.s.views.get(req.query["view"])
    if v is None:
        return js({"error": "gone"}, 410)
    v.used = time.time()
    o, n = max(0, int(req.query["o"])), min(500, int(req.query["n"]))
    cols = [c for c in req.query.get("cols", "").split(",") if c]

    def work():
        v.update()
        idx, pk = v.rows(), A.s.packets
        return {"count": len(idx), "epoch": A.s.epoch, "rows": [row(pk[i], cols) for i in idx[o:o + n]]}
    return js(await bg(work))


@r.get("/api/locate")
async def locate(req):
    """Position of a packet in a view, or the next match of a search."""
    v = A.s.views.get(req.query["view"])
    if v is None:
        return js({"error": "gone"}, 410)

    def work():
        idx, pk = v.rows(), A.s.packets
        if "no" in req.query:
            no = int(req.query["no"]) - 1
            if v.sort:
                return {"pos": next((k for k, i in enumerate(idx) if i == no), -1)}
            import bisect
            k = bisect.bisect_left(idx, no)
            return {"pos": k if k < len(idx) and idx[k] == no else -1, "near": min(k, len(idx) - 1)}
        q, mode, start, back = req.query["q"], req.query.get("mode", "text"), int(req.query.get("from", -1)), req.query.get("dir") == "prev"
        if mode == "filter":
            f = compile_filter(q)
            test = f.match if f else (lambda p: False)
        elif mode == "hex":
            hx = bytes.fromhex(re.sub(r"[\s:]|0x", "", q))
            test = lambda p: hx in p.raw()  # noqa: E731
        elif mode == "regex":
            try:
                rx = re.compile(q.encode(), re.I)
            except re.error as e:
                raise Bad(f"正規表示式錯誤：{e}") from None
            test = lambda p: rx.search(p.raw()) or rx.search(p.info.encode())  # noqa: E731
        elif mode == "marked":
            test = lambda p: p.marked or p.comment  # noqa: E731
        else:
            lo = q.lower()
            test = lambda p: lo in p.info.lower() or lo in p.src.lower() or lo in p.dst.lower() or lo.encode() in p.raw().lower()  # noqa: E731
        n = len(idx)
        for k in range(1, n + 1):
            i = (start - k if back else start + k) % n
            if test(pk[idx[i]]):
                return {"pos": i, "no": idx[i] + 1}
        return {"pos": -1}
    return js(await bg(work))


def pkt(req):
    no = int(req.match_info["no"])
    if not 1 <= no <= len(A.s.packets):
        raise Bad("封包不存在")
    return no


@r.get("/api/packet/{no}")
async def packet(req):
    p, c = await bg(A.s.detail, pkt(req))
    name, lt = A.s.ifaces[p.iface]
    prev = {"k": None, "o": 0, "n": p.cap, "s": 0, "t": f"Frame {p.no}: {p.orig} bytes on wire, {p.cap} bytes captured, {name or 'interface ' + str(p.iface)}", "c": [
        {"k": k, "t": f"{l}: {v}", "o": 0, "n": 0, "s": 0, "v": raw} for k, l, v, raw in (
            ("frame.interface_name", "擷取介面", f"{name}（link type {lt}）", name),
            ("frame.time_epoch", "擷取時間", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(p.ts // 10 ** 9)) + f".{p.ts % 10 ** 9:09d}", p.ts / 1e9),
            ("frame.time_delta", "與前一封包間隔", f"{p.delta:.9f} s", p.delta), ("frame.time_relative", "相對時間", f"{p.rel:.9f} s", p.rel),
            ("frame.number", "封包編號", p.no, p.no), ("frame.len", "封包長度", p.orig, p.orig), ("frame.protocols", "協定堆疊", ":".join(p.protos), ":".join(p.protos)))]}
    if p.proc_name:
        prev["c"].append({"k": "process.name", "t": f"本機程序: {p.proc_name} (PID {p.proc_pid})", "o": 0, "n": 0, "s": 0, "v": p.proc_name})
    if p.comment:
        prev["c"].append({"k": "frame.comment", "t": f"註解: {p.comment}", "o": 0, "n": 0, "s": 0, "v": p.comment})
    tree = [prev] + [n.to_json() for n in c.root]
    if c.expert:
        tree.append({"k": None, "t": "專家資訊", "o": 0, "n": 0, "s": 0, "sev": p.sev, "c": [{"k": None, "t": m, "o": 0, "n": 0, "s": 0, "sev": v} for v, m in c.expert]})
    return js({"no": p.no, "tree": tree, "sources": [[n, base64.b64encode(d).decode()] for n, d in c.sources], "comment": p.comment, "marked": p.marked, "info": p.info, "proto": p.proto})


@r.post("/api/packet/{no}/meta")
async def meta(req):
    p, b = A.s.packets[pkt(req) - 1], await req.json()
    if "marked" in b:
        p.marked = bool(b["marked"])
    if "comment" in b:
        p.comment = str(b["comment"])[:4000]
        A.s.saved = False
    return js({"ok": True})


@r.post("/api/mark")
async def mark(req):
    b = await req.json()

    def work():
        pk = A.s.select(b.get("filter", ""))
        for p in pk:
            p.marked = bool(b.get("on", True))
        return len(pk)
    return js({"n": await bg(work)})


# ---------------------------------------------------------------- statistics
STATS = {"summary": lambda s, pk, q: analysis.summary(s, pk), "hierarchy": lambda s, pk, q: analysis.hierarchy(s, pk),
         "conversations": lambda s, pk, q: analysis.conversations(s, pk, q.get("kind", "tcp")), "endpoints": lambda s, pk, q: analysis.endpoints(s, pk, q.get("kind", "ip")),
         "lengths": lambda s, pk, q: analysis.lengths(s, pk), "apps": lambda s, pk, q: analysis.app_stats(s, pk), "processes": lambda s, pk, q: analysis.processes(s, pk),
         "expert": lambda s, pk, q: analysis.expert(s, pk), "insights": lambda s, pk, q: analysis.insights(s, pk), "flow": lambda s, pk, q: analysis.flow_graph(s, pk)}


@r.get("/api/stats/{kind}")
async def stats(req):
    k, q = req.match_info["kind"], req.query
    if k == "io":
        return js(await bg(analysis.io_graph, A.s, q.getall("f", [""]), float(q.get("interval") or 0), q.get("unit", "packets")))
    if k == "tcpgraph":
        return js(await bg(analysis.tcp_graph, A.s, int(q["stream"])))
    if k == "usb":
        return js(await bg(analysis.usb_devices, A.s))
    if k == "hosts":
        return js(sorted(A.s.state.hosts.items(), key=lambda x: x[1]))
    if k not in STATS:
        raise web.HTTPNotFound()
    return js(await bg(lambda: STATS[k](A.s, A.s.select(q.get("filter", "")), q)))


@r.get("/api/usb/system")
async def usb_sys(req):
    return js(await bg(drivers.os_usb_devices))


@r.get("/api/follow")
async def follow(req):
    q = req.query
    f = await bg(analysis.follow, A.s, q["kind"], q["id"])
    want = q.get("dir")
    if q.get("raw"):
        data = b"".join(c["data"] for c in f["chunks"] if not want or str(c["d"]) == want)
        return download(data, f"{q['kind']}_stream_{re.sub(r'[^0-9.]', '', q['id'])}.bin")
    n, out, cut = 0, [], f["truncated"]
    for c in f["chunks"]:
        if n > 2 << 20:
            cut = True
            break
        out.append({"d": c["d"], "no": c["no"], "b": base64.b64encode(c["data"]).decode()})
        n += len(c["data"])
    tot = [sum(len(c["data"]) for c in f["chunks"] if c["d"] == d) for d in (0, 1)]
    return js({"labels": f["labels"], "chunks": out, "truncated": cut, "bytes": tot})


async def get_objects():
    key = (A.s.epoch, len(A.s.packets))
    if A.objects[0] != key:
        A.objects = (key, await bg(analysis.http_objects, A.s))
    return A.objects[1]


@r.get("/api/objects")
async def objects(req):
    return js([{k: v for k, v in o.items() if k != "data"} for o in await get_objects()])


@r.get("/api/objects/{i}")
async def obj(req):
    o = (await get_objects())[int(req.match_info["i"])]
    return download(o["data"], o["name"])


def download(data, name):
    """Always an opaque attachment: captured content must never run in this origin."""
    from urllib.parse import quote
    return web.Response(body=data, content_type="application/octet-stream", headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(name)}"})


# ---------------------------------------------------------------- files
def safe(name):
    name = os.path.basename(str(name).strip())
    if not name or name.startswith(".") or re.search(r'[<>:"/\\|?*\x00-\x1f]', name):
        raise Bad("檔名包含不允許的字元")
    return name


@r.get("/api/files")
async def files(req):
    os.makedirs(CAPS, exist_ok=True)
    out = [{"name": e.name, "size": e.stat().st_size, "mtime": e.stat().st_mtime} for e in os.scandir(CAPS) if e.is_file() and e.name.lower().endswith(EXTS)]
    return js({"dir": CAPS, "list": sorted(out, key=lambda x: -x["mtime"])})


@r.post("/api/files/save")
async def save(req):
    b = await req.json()
    fmt = b.get("format", "pcapng")
    if fmt not in ("pcap", "pcapng"):
        raise Bad("未知格式")
    name = safe(b.get("name") or time.strftime("capture_%Y%m%d_%H%M%S"))
    if not name.lower().endswith("." + fmt):
        name = re.sub(r"\.(pcapng|pcap|cap)$", "", name, flags=re.I) + "." + fmt
    os.makedirs(CAPS, exist_ok=True)
    path = os.path.join(CAPS, name)
    if os.path.exists(path) and not b.get("overwrite"):
        return js({"exists": True, "name": name})
    pk = await bg(A.s.select, b["filter"]) if b.get("filter") else None
    await bg(A.s.save, path, fmt, pk)
    return js({"name": name, "size": os.path.getsize(path)})


@r.post("/api/files/open")
async def fopen(req):
    b = await req.json()
    path = os.path.join(CAPS, safe(b["name"]))
    if not os.path.exists(path):
        raise Bad("檔案不存在")
    return await _open(path, os.path.basename(path))


async def _open(path, name):
    if A.s.running:
        raise Bad("請先停止擷取")
    await bg(A.s.wait, 2)
    A.s.start([FileSource(path)], name=name)
    return js(status())


@r.post("/api/files/upload")
async def upload(req):
    if A.s.running:
        raise Bad("請先停止擷取")
    name = safe(req.query.get("name", "upload.pcapng"))
    if not name.lower().endswith(EXTS):
        raise Bad("僅支援 .pcap / .pcapng / .cap / .gz")
    os.makedirs(CAPS, exist_ok=True)
    stem, ext = os.path.splitext(name)
    path, i = os.path.join(CAPS, name), 1
    while os.path.exists(path):
        path, i = os.path.join(CAPS, f"{stem} ({i}){ext}"), i + 1
    with open(path, "wb") as f:
        async for x in req.content.iter_chunked(1 << 20):
            f.write(x)
    return await _open(path, os.path.basename(path))


@r.post("/api/files/delete")
async def fdel(req):
    os.remove(os.path.join(CAPS, safe((await req.json())["name"])))
    return js({"ok": True})


@r.post("/api/files/rename")
async def fren(req):
    b = await req.json()
    new = safe(b["to"])
    if not new.lower().endswith(EXTS):
        new += os.path.splitext(b["name"])[1]
    dst = os.path.join(CAPS, new)
    if os.path.exists(dst):
        raise Bad("已有同名檔案")
    os.rename(os.path.join(CAPS, safe(b["name"])), dst)
    return js({"name": new})


@r.get("/api/files/download")
async def fdl(req):
    p = os.path.join(CAPS, safe(req.query["name"]))
    if not os.path.isfile(p):
        raise Bad("檔案不存在")
    return web.FileResponse(p, headers={"Content-Disposition": "attachment", "Content-Type": "application/octet-stream"})


@r.get("/api/export")
async def export(req):
    q = req.query
    fmt, cols = q.get("format", "csv"), [c for c in q.get("cols", "").split(",") if c]

    def work():
        pk = A.s.select(q.get("filter", ""))
        if len(pk) > 200_000:
            raise Bad("一次最多匯出 200,000 個封包，請先套用過濾器")
        f = io.StringIO()
        head = ["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info", *cols]

        def cells(p):
            z = row(p, cols)
            return [p.no, f"{p.rel:.9f}", p.src, p.dst, p.proto, p.orig, p.info, *(z[-1] if cols else [])]
        if fmt == "csv":
            w = csv.writer(f, lineterminator="\r\n")
            w.writerow(head)
            for p in pk:     # neutralise spreadsheet formulas coming from packet content
                w.writerow([("'" + c if isinstance(c, str) and c[:1] in "=+-@\t" else c) for c in cells(p)])
            return ("\ufeff" + f.getvalue()).encode()
        if fmt == "json":
            def clean(F):
                return {k: ([show(x) if isinstance(x, bytes) else x for x in v] if type(v) is list else show(v) if isinstance(v, bytes) else v) for k, v in F.items() if k[0] != "_"}
            return json.dumps([{"no": p.no, "time": p.ts / 1e9, "src": p.src, "dst": p.dst, "protocol": p.proto, "length": p.orig, "info": p.info,
                                "layers": p.protos, "process": p.proc_name, "fields": clean(p.load())} for p in pk], ensure_ascii=False, indent=1).encode()
        for p in pk[:20000]:
            f.write("  ".join(str(c) for c in cells(p)) + "\n")
            _, c = A.s.detail(p.no)

            def dump(ns, d):
                for n in ns:
                    f.write("    " * d + n.label + "\n")
                    dump(n.kids, d + 1)
            dump(c.root, 1)
            raw = p.raw()
            for i in range(0, len(raw), 16):
                x = raw[i:i + 16]
                f.write(f"    {i:04x}  {x.hex(' '):<47}  {''.join(chr(y) if 32 <= y < 127 else '.' for y in x)}\n")
            f.write("\n")
        return f.getvalue().encode()
    return download(await bg(work), f"{re.sub(r'[^\w-]+', '_', A.s.name)}.{ {'csv': 'csv', 'json': 'json'}.get(fmt, 'txt') }")


# ---------------------------------------------------------------- settings / system
@r.post("/api/settings")
async def settings(req):
    b = await req.json()
    for k in ("theme", "columns", "saved_filters", "time_format", "resolve", "layout", "recent"):
        if k in b:
            A.settings[k] = b[k]
    A.save_settings()
    return js({"ok": True})


@r.post("/api/colors")
async def colors(req):
    b = await req.json()
    rules = DEFAULT_COLORS if b.get("reset") else [{"name": str(x["name"])[:60], "filter": str(x["filter"]), "bg": hexcol(x["bg"]), "fg": hexcol(x["fg"]), "on": bool(x["on"])} for x in b["rules"]]
    A.s.set_colors([dict(x) for x in rules])
    A.settings["colors"] = A.s.colors
    A.save_settings()
    return js({"colors": A.s.colors})


def hexcol(c):
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", c):
        raise Bad("顏色格式錯誤")
    return c


@r.post("/api/decode_as")
async def decode_as(req):
    if A.s.running:
        raise Bad("請先停止擷取")
    m = {}
    for k, v in (await req.json())["map"].items():
        x = re.fullmatch(r"(tcp|udp)/(\d{1,5})", k)
        if not x or v not in (TCP_APPS if x[1] == "tcp" else UDP_APPS):
            raise Bad(f"無效的規則 {k} → {v}")
        m[k] = v
    A.s.decode_as = A.settings["decode_as"] = m
    A.save_settings()
    await bg(A.s.redissect)
    return js(status())


@r.get("/api/drivers")
async def drv(req):
    return js({"drivers": await bg(drivers.status), "py": await bg(drivers.packages)})


@r.post("/api/drivers/{key}/{action}")
async def drv_act(req):
    k, a = req.match_info["key"], req.match_info["action"]
    if k not in drivers.DRIVERS:
        raise Bad("未知的驅動")
    if a == "install":
        drivers.install(k, os.path.join(DATA, "drivers"))
    elif a == "uninstall":
        await bg(drivers.uninstall, k)
    else:
        await bg(drivers.service, k, a)
    return js({"ok": True})


@r.get("/api/packages/updates")
async def updates(req):
    return js(await bg(drivers.check_updates))


@r.post("/api/packages/upgrade")
async def upg(req):
    return js({"msg": await bg(drivers.upgrade, (await req.json())["name"])})


@r.post("/api/elevate")
async def elevate(req):
    if capture.is_admin():
        raise Bad("目前已是系統管理員")
    if A.s.packets and not A.s.saved and not (await req.json()).get("force"):
        raise Bad("目前的擷取尚未儲存")
    if getattr(sys, "frozen", False):
        exe, args = sys.executable, ""
    else:
        exe, args = sys.executable, f'"{os.path.join(HOME, "run.py")}"'
    await bg(drivers.runas, exe, args)
    asyncio.get_running_loop().call_later(0.5, A.stop.set)
    return js({"ok": True})


@r.post("/api/quit")
async def quit_(req):
    asyncio.get_running_loop().call_later(0.3, A.stop.set)
    return js({"ok": True})


# ---------------------------------------------------------------- entry
def free_port(want):
    for p in [want, *range(8731, 8760), 0]:
        k = socket.socket()
        try:
            if capture.WIN:
                k.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            k.bind(("127.0.0.1", p))
            return k
        except OSError:
            k.close()
    raise RuntimeError("找不到可用的連接埠")


def make_app():
    global A
    A = App()
    app = web.Application(middlewares=[guard], client_max_size=64 << 20)
    app.add_routes(r)
    app.router.add_static("/static", WEB)
    app.cleanup_ctx.append(ticker)
    return app


async def serve(args):
    app = make_app()
    A.stop = asyncio.Event()
    run = web.AppRunner(app, access_log=None, shutdown_timeout=1)
    await run.setup()
    k = free_port(args.port)
    await web.SockSite(run, k).start()
    url = f"http://127.0.0.1:{k.getsockname()[1]}/"
    print(f"{APP_NAME} {__version__}  {url}" + ("  [系統管理員]" if capture.is_admin() else "") + "\n關閉此視窗或按 Ctrl+C 結束程式。", flush=True)
    if args.file:
        A.s.start([FileSource(args.file)], name=os.path.basename(args.file))
    if not args.no_browser:
        webbrowser.open(url)
    try:
        await A.stop.wait()
    finally:
        for c in list(A.clients):
            with contextlib.suppress(Exception):
                await c.close()
        await run.cleanup()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tapline", description="網路與 USB 封包分析器")
    ap.add_argument("file", nargs="?", help="啟動時開啟的擷取檔")
    ap.add_argument("--port", type=int, default=8730)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args(argv)
    for st in (sys.stdout, sys.stderr):
        if st and hasattr(st, "reconfigure"):
            st.reconfigure(encoding="utf-8", errors="replace")
    gc.set_threshold(50_000, 20, 50)     # millions of long-lived packet objects: default thresholds cost ~30 %
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(serve(args))

````
