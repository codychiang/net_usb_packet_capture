# `app/analysis.py`

- SHA-256: `342bc036daca375c948cdde34c95385fe9a429e26cfe27ea23f0a64ffed01dd3`
- EOL: `lf`

````python
"""Statistics, stream reassembly, object extraction and findings."""
import gzip
import re
import zlib
from collections import Counter, defaultdict

from .dissect.names import DNS_RCODES, DNS_TYPES, OUI, SERVICES, TLS_VERSIONS, USB_VENDORS
from .dissect.net import s32
from .filter import compile_filter


def first(v):
    return v[0] if type(v) is list else v


def as_list(v):
    return [] if v is None else v if type(v) is list else [v]


# ---------------------------------------------------------------- overview
def summary(s, pk):
    if not pk:
        return {"count": 0}
    ts = [p.ts for p in pk]
    a, b = min(ts), max(ts)
    dur = (b - a) / 1e9
    by = sum(p.orig for p in pk)
    sev = Counter(p.sev for p in pk if p.sev)
    pr = defaultdict(lambda: [0, 0])
    for p in pk:
        x = pr[p.proto]
        x[0] += 1
        x[1] += p.orig
    ifs = Counter(p.iface for p in pk)
    return {"count": len(pk), "total": len(s.packets), "bytes": by, "first": a / 1e6, "last": b / 1e6, "duration": dur,
            "pps": len(pk) / dur if dur else 0, "bps": by * 8 / dur if dur else 0, "avg": by / len(pk),
            "max": max(p.orig for p in pk), "truncated": sum(p.cap < p.orig for p in pk), "dropped": s.dropped,
            "sev": {str(k): v for k, v in sev.items()}, "name": s.name, "path": s.path,
            "streams": {k: len({p.stream for p in pk if p.stream and p.stream[0] == k}) for k in ("tcp", "udp", "usb")},
            "protocols": sorted(([k, *v] for k, v in pr.items()), key=lambda x: -x[1]),
            "ifaces": [{"name": s.ifaces[i][0], "linktype": s.ifaces[i][1], "count": n} for i, n in ifs.items()]}


def hierarchy(s, pk):
    root = {"n": 0, "b": 0, "end": 0, "kids": {}}
    for p in pk:
        cur = root
        cur["n"] += 1
        cur["b"] += p.orig
        prev = None
        for x in p.protos:
            if x == prev:
                continue
            prev = x
            cur = cur["kids"].setdefault(x, {"n": 0, "b": 0, "end": 0, "kids": {}})
            cur["n"] += 1
            cur["b"] += p.orig
        cur["end"] += 1

    def out(name, d):
        return {"name": name, "n": d["n"], "b": d["b"], "end": d["end"],
                "kids": [out(k, v) for k, v in sorted(d["kids"].items(), key=lambda x: -x[1]["n"])]}
    return out("frame", root)


def _ends(p, kind):
    """(addr a, port a, addr b, port b, filter-id) of a packet for a conversation type, or None."""
    if kind in ("tcp", "udp"):
        return (p.src, p.sport, p.dst, p.dport) if kind in p.protos and p.stream and p.stream[0] == kind else None
    if kind == "ip":
        return (p.src, None, p.dst, None) if "ip" in p.protos or "ipv6" in p.protos else None
    if kind == "usb":
        return (p.src, None, p.dst, None) if "usb" in p.protos else None
    F = p.load()
    return (first(F["eth.src"]), None, first(F["eth.dst"]), None) if "eth.src" in F else None


def conversations(s, pk, kind):
    out = {}
    for p in pk:
        e = _ends(p, kind)
        if not e:
            continue
        a, z = (e[0], e[1] or 0), (e[2], e[3] or 0)
        rev = a > z
        k = (p.stream if kind in ("tcp", "udp") else None, *((z, a) if rev else (a, z)))
        r = out.get(k)
        if r is None:
            r = out[k] = [0, 0, 0, 0, p.ts, p.ts, p.stream[1] if p.stream else None, rev, p.proc_name]
        i = 0 if rev == r[7] else 2
        r[i] += 1
        r[i + 1] += p.orig
        r[5] = p.ts
        if kind in ("tcp", "udp") and p.proto.lower() not in ("tcp", "udp"):
            if len(r) < 10:
                r.append(p.proto)
    rows = []
    for (st, a, z), r in out.items():
        if r[7]:
            a, z = z, a
        rows.append({"a": a[0], "ap": a[1], "b": z[0], "bp": z[1], "pab": r[0], "bab": r[1], "pba": r[2], "bba": r[3], "n": r[0] + r[2],
                     "bytes": r[1] + r[3], "start": (r[4] - s.t0) / 1e9, "dur": (r[5] - r[4]) / 1e9, "stream": r[6] if kind in ("tcp", "udp") else None,
                     "proc": r[8], "app": r[9] if len(r) > 9 else "", "an": name_of(s, a[0]), "bn": name_of(s, z[0])})
    rows.sort(key=lambda x: -x["bytes"])
    return rows[:5000]


def endpoints(s, pk, kind):
    out = defaultdict(lambda: [0, 0, 0, 0])
    for p in pk:
        e = _ends(p, kind)
        if not e:
            continue
        x = out[(e[0], e[1])]
        x[0] += 1
        x[1] += p.orig
        x = out[(e[2], e[3])]
        x[2] += 1
        x[3] += p.orig
    rows = [{"a": a, "ap": pt, "tx": r[0], "txb": r[1], "rx": r[2], "rxb": r[3], "n": r[0] + r[2], "bytes": r[1] + r[3], "an": name_of(s, a),
             "svc": SERVICES.get(pt, "") if pt else ""} for (a, pt), r in out.items()]
    rows.sort(key=lambda x: -x["bytes"])
    return rows[:5000]


def name_of(s, a):
    n = s.state.hosts.get(a)
    if n:
        return n
    if len(a) == 17 and a[2] == ":":
        return OUI.get(a[:8], "")
    p = a.split(".")
    if len(p) == 3:
        try:
            d = s.state.usb_dev.get((int(p[0]), int(p[1])))
            return d.label() if d else ""
        except ValueError:
            pass
    return ""


LEN_BINS = [(0, 19), (20, 39), (40, 79), (80, 159), (160, 319), (320, 639), (640, 1279), (1280, 2559), (2560, 5119), (5120, None)]


def lengths(s, pk):
    out = [{"label": f"{a}–{b}" if b else f"≥ {a}", "lo": a, "hi": b, "n": 0, "b": 0} for a, b in LEN_BINS]
    for p in pk:
        for o in out:
            if o["hi"] is None or p.orig <= o["hi"]:
                o["n"] += 1
                o["b"] += p.orig
                break
    return out


def io_graph(s, series, interval, unit):
    """series: list of display filters. Returns bins relative to the first packet."""
    pk = s.packets
    if not pk:
        return {"interval": 1, "series": []}
    t0 = min(p.ts for p in pk)
    span = max(p.ts for p in pk) - t0
    if not interval:
        interval = next((x for x in (0.001, 0.01, 0.1, 1, 10, 60, 600, 3600) if span / 1e9 / x <= 400), 3600)
    step = int(interval * 1e9)
    n = min(span // step + 1, 20000)
    out = []
    for f in series[:8]:
        bins = [0] * n
        for p in s.select(f):
            i = (p.ts - t0) // step
            if i < n:
                bins[i] += 1 if unit == "packets" else p.orig * 8 if unit == "bits" else p.orig
        out.append({"filter": f, "bins": bins})
    return {"interval": interval, "series": out}


def tcp_graph(s, stream):
    pts = [[], []]
    cli = None
    for p in s.packets:
        if p.stream != ("tcp", stream):
            continue
        F = p.load()
        k = (p.src, p.sport)
        cli = cli or k
        d = 0 if k == cli else 1
        pts[d].append([p.rel, F.get("tcp.seq", 0), F.get("tcp.len", 0), F.get("tcp.window_size", 0), F.get("tcp.analysis.ack_rtt"), p.no,
                       1 if any(x.startswith("tcp.analysis.") and x.split(".")[2] in ("retransmission", "fast_retransmission", "spurious_retransmission", "lost_segment") for x in F) else 0])
    if cli is None:
        return {"dirs": []}
    other = next(((p.dst, p.dport) if (p.src, p.sport) == cli else (p.src, p.sport)) for p in s.packets if p.stream == ("tcp", stream))
    return {"dirs": [{"label": f"{a[0]}:{a[1]} → {b[0]}:{b[1]}", "pts": pts[i][:20000]} for i, (a, b) in enumerate(((cli, other), (other, cli)))]}


def flow_graph(s, pk, limit=400):
    nodes, rows = [], []
    for p in pk[:limit]:
        for a in (p.src, p.dst):
            if a not in nodes:
                nodes.append(a)
        rows.append([p.no, p.rel, nodes.index(p.src), nodes.index(p.dst), p.proto, p.info[:120], p.sport, p.dport])
    return {"nodes": [{"a": n, "n": name_of(s, n)} for n in nodes], "rows": rows, "more": max(0, len(pk) - limit)}


# ---------------------------------------------------------------- application views
def app_stats(s, pk):
    dns, http, tls, rt = defaultdict(lambda: [0, Counter(), 0]), [], {}, []
    codes = Counter()
    for p in pk:
        ps = p.protos
        if "dns" in ps:
            F = p.load()
            q = first(F.get("dns.qry.name"))
            if not F.get("dns.flags.response") and q:
                x = dns[(q, first(F.get("dns.qry.type")))]
                x[0] += 1
            elif q:
                x = dns[(q, first(F.get("dns.qry.type")))]
                x[1][first(F.get("dns.flags.rcode"))] += 1
                x[2] = max(x[2], first(F.get("dns.time")) or 0)
        elif "http" in ps:
            F = p.load()
            if first(F.get("http.request")):
                http.append({"no": p.no, "method": first(F.get("http.request.method")), "uri": first(F.get("http.request.full_uri")), "ua": first(F.get("http.user_agent")) or "", "code": None, "ms": None})
            elif first(F.get("http.response.code")):
                codes[first(F["http.response.code"])] += 1
                rt.append((first(F.get("http.request_in")), first(F["http.response.code"]), first(F.get("http.time")), first(F.get("http.content_type")) or ""))
        elif "tls" in ps:
            F = p.load()
            if "tls.handshake.ja4" in F:
                n = first(F.get("tls.handshake.extensions_server_name")) or "(無 SNI)"
                x = tls.setdefault((n, p.dst), {"sni": n, "ip": p.dst, "n": 0, "ja3": first(F.get("tls.handshake.ja3")), "ja4": first(F["tls.handshake.ja4"]),
                                                "alpn": ", ".join(as_list(F.get("tls.handshake.extensions_alpn_str"))), "quic": "quic" in ps, "ver": "", "proc": p.proc_name, "stream": p.stream})
                x["n"] += 1
            elif "tls.negotiated_version" in F:
                for x in tls.values():
                    if x["stream"] == p.stream:
                        x["ver"] = TLS_VERSIONS.get(first(F["tls.negotiated_version"]), "")
    byno = {h["no"]: h for h in http}
    for no, code, ms, ct in rt:
        if no in byno:
            byno[no].update(code=code, ms=ms, ct=ct)
    return {"dns": sorted(({"name": k[0], "type": DNS_TYPES.get(k[1], k[1]), "q": v[0], "rc": ", ".join(f"{DNS_RCODES.get(c, c)}×{n}" for c, n in v[1].items()), "ms": v[2],
                            "bad": any(c for c in v[1])} for k, v in dns.items()), key=lambda x: -x["q"])[:2000],
            "http": http[:3000], "codes": sorted(codes.items()), "tls": sorted(tls.values(), key=lambda x: -x["n"])[:2000]}


def processes(s, pk):
    out = {}
    for p in pk:
        if not p.stream or p.stream[0] == "usb":
            continue
        k = (p.proc_name or "（未知）", p.proc_pid)
        r = out.setdefault(k, [0, 0, set(), Counter()])
        r[0] += 1
        r[1] += p.orig
        r[2].add(p.stream)
        r[3][p.proto] += 1
    return sorted(({"name": k[0], "pid": k[1], "n": r[0], "bytes": r[1], "streams": len(r[2]), "protos": ", ".join(x for x, _ in r[3].most_common(4))}
                   for k, r in out.items()), key=lambda x: -x["bytes"])


def expert(s, pk):
    g = {}
    for p in pk:
        for sev, msg in p.expert or ():
            k = (sev, re.sub(r"#\d+", "", msg).strip(), p.proto)
            r = g.setdefault(k, [0, []])
            r[0] += 1
            if len(r[1]) < 200:
                r[1].append(p.no)
    return [{"sev": k[0], "msg": k[1], "proto": k[2], "n": r[0], "frames": r[1]} for k, r in sorted(g.items(), key=lambda x: (-x[0][0], -x[1][0]))]


def usb_devices(s):
    out = {}
    for p in s.packets:
        if "usb" not in p.protos:
            continue
        a = p.src if p.src != "host" else p.dst
        bus, dev, ep = map(int, a.split("."))
        r = out.setdefault((bus, dev), {"n": 0, "bytes": 0, "err": 0, "eps": {}})
        r["n"] += 1
        F = p.load()
        n = F.get("_pl", 0)
        r["bytes"] += n
        r["err"] += p.sev >= 3
        e = r["eps"].setdefault(F.get("usb.endpoint_address", ep), [0, 0, F.get("usb.transfer_type")])
        e[0] += 1
        e[1] += n
    rows = []
    for k, r in sorted(out.items()):
        d = s.state.usb_dev.get(k)
        j = d.to_json() if d else {}
        rows.append({**j, "bus": k[0], "dev": k[1], "n": r["n"], "bytes": r["bytes"], "err": r["err"], "vendor": j.get("vendor") or USB_VENDORS.get(j.get("vid"), ""),
                     "traffic": [{"ep": e, "n": v[0], "bytes": v[1], "type": v[2]} for e, v in sorted(r["eps"].items())]})
    return rows


# ---------------------------------------------------------------- streams
def follow(s, kind, sid, limit=8 << 20):
    """Reassembled conversation as [{d: 0|1, no, data}], plus endpoint labels. TCP is ordered and de-duplicated."""
    key = (kind, int(sid) if kind != "usb" else sid)
    chunks, size, a, labels, cut = [], 0, None, None, False
    nxt, held = [None, None], [{}, {}]

    def push(d, no, data):
        nonlocal size
        if data:
            chunks.append({"d": d, "no": no, "data": data})
            size += len(data)
    for p in s.packets:
        if p.stream != key:
            continue
        me = (p.src, p.sport)
        if a is None:
            a = ("host", 0) if kind == "usb" else me
            labels = [f"{p.src}:{p.sport}", f"{p.dst}:{p.dport}"] if kind != "usb" else ["Host", next(x for x in (p.src, p.dst) if x != "host")]
        d = 0 if me == a else 1
        F = p.load()
        if kind != "tcp":
            push(d, p.no, p.payload(F))
        else:
            seq = F["_seq"]
            if F.get("tcp.flags", 0) & 2:
                nxt[d] = (seq + 1) & 0xFFFFFFFF
                continue
            data = p.payload(F)
            if F.get("tcp.analysis.keep_alive"):
                continue
            if not data:
                continue
            if nxt[d] is None:
                nxt[d] = seq
            held[d].setdefault(seq, (p.no, data))
            drain(nxt, held, d, push)
            if len(held[d]) > 256:     # hole that was never filled: skip over it
                nxt[d] = min(held[d], key=lambda q: s32(q - nxt[d]))
                push(d, p.no, "\n[… 缺少未擷取到的資料 …]\n".encode())
                drain(nxt, held, d, push)
        if size > limit:
            cut = True
            break
    for d in (0, 1):
        while held[d] and not cut:
            nxt[d] = min(held[d], key=lambda q: s32(q - nxt[d]))
            push(d, held[d][nxt[d]][0], "\n[… 缺少未擷取到的資料 …]\n".encode())
            drain(nxt, held, d, push)
    return {"labels": labels or ["", ""], "chunks": chunks, "truncated": cut}


def drain(nxt, held, d, push):
    h = held[d]
    moved = True
    while moved and h:
        moved = False
        for q in list(h):
            off = s32(nxt[d] - q)
            if off >= 0:
                no, data = h.pop(q)
                if off < len(data):
                    push(d, no, data[off:])
                    nxt[d] = (q + len(data)) & 0xFFFFFFFF
                moved = True


def http_objects(s):
    """Bodies of HTTP responses and uploads: [{no, host, uri, type, size, data}]."""
    out, total = [], 0
    streams = list(dict.fromkeys(p.stream for p in s.packets if p.stream and p.stream[0] == "tcp" and "http" in p.protos))
    for st in streams:
        fl = follow(s, "tcp", st[1])
        buf, marks = [bytearray(), bytearray()], [[], []]
        for c in fl["chunks"]:
            marks[c["d"]].append((len(buf[c["d"]]), c["no"]))
            buf[c["d"]] += c["data"]
        cli = 0 if re.match(rb"[A-Z]+ \S+ HTTP/", buf[0]) else 1
        reqs = list(_messages(bytes(buf[cli]), []))
        resp = list(_messages(bytes(buf[1 - cli]), [r[0].split(b" ")[0] for r in reqs]))
        for role, items, mk in (("上傳", reqs, marks[cli]), ("下載", resp, marks[1 - cli])):
            for i, (line, h, body, pos) in enumerate(items):
                if not body:
                    continue
                rq = reqs[i] if i < len(reqs) else None
                uri = rq[0].split(b" ")[1].decode("latin1") if rq and rq[0].count(b" ") else ""
                no = next((n for o, n in reversed(mk) if o <= pos), 0)
                fn = re.sub(r"[^\w.\-]+", "_", uri.split("?")[0].rstrip("/").split("/")[-1])[:80] or "index"
                out.append({"no": no, "role": role, "host": (rq[1].get("host", "") if rq else ""), "uri": uri, "type": h.get("content-type", ""), "size": len(body), "name": fn, "data": body})
                total += len(body)
                if total > 256 << 20 or len(out) >= 5000:
                    return out
    return out


def _messages(b, methods):
    o, i = 0, 0
    while o < len(b):
        e = b.find(b"\r\n\r\n", o)
        if e < 0:
            return
        lines = b[o:e].split(b"\r\n")
        if b"HTTP/" not in lines[0]:
            return
        h = {k.strip().lower().decode("latin1"): v.strip().decode("latin1") for k, _, v in (x.partition(b":") for x in lines[1:])}
        start, p = o, e + 4
        is_resp = lines[0].startswith(b"HTTP/")
        code = int(lines[0].split(b" ")[1]) if is_resp and lines[0].split(b" ")[1:2] and lines[0].split(b" ")[1].isdigit() else 0
        head = is_resp and i < len(methods) and methods[i] == b"HEAD"
        if is_resp and (100 <= code < 200):
            o = p
            continue
        if head or code in (204, 304):
            body = b""
        elif "chunked" in h.get("transfer-encoding", "").lower():
            parts = []
            while True:
                q = b.find(b"\r\n", p)
                try:
                    n = int(b[p:q].split(b";")[0], 16) if q > 0 else 0
                except ValueError:
                    n = 0
                if n <= 0:
                    z = b.find(b"\r\n\r\n", p)
                    p = z + 4 if z >= 0 else len(b)
                    break
                parts.append(b[q + 2:q + 2 + n])
                p = q + 2 + n + 2
            body = b"".join(parts)
        elif h.get("content-length", "").isdigit():
            n = int(h["content-length"])
            body, p = b[p:p + n], p + n
        elif is_resp:
            body, p = b[p:], len(b)
        else:
            body = b""
        yield lines[0], h, _decode(body, h.get("content-encoding", "").lower()), start
        o, i = p, i + 1


def _decode(b, enc, cap=64 << 20):
    try:
        if enc in ("gzip", "x-gzip"):
            return zlib.decompressobj(31).decompress(b, cap)
        if enc == "deflate":
            return zlib.decompressobj(-15 if b[:1] != b"\x78" else 15).decompress(b, cap)
    except (zlib.error, gzip.BadGzipFile):
        pass
    return b


# ---------------------------------------------------------------- findings
CRED = [("http.authorization", re.compile(r"^Basic ", re.I), "HTTP Basic 驗證以明文傳送帳密"),
        ("ftp.request.command", re.compile(r"^PASS$"), "FTP 密碼以明文傳送"),
        ("pop.request.command", re.compile(r"^PASS$"), "POP3 密碼以明文傳送")]


def insights(s, pk):
    """Heuristic findings; each carries a filter that shows its evidence."""
    out = []

    def add(level, title, why, flt, n):
        out.append({"level": level, "title": title, "why": why, "filter": flt, "n": n})
    syn, arp, cred, weak = defaultdict(set), defaultdict(set), Counter(), Counter()
    nx, dnsq, retr, tcpn, h5, h4, usberr, rst = 0, 0, 0, 0, 0, 0, Counter(), 0
    slow_dns, zero = 0, 0
    for p in pk:
        ps = p.protos
        if "tcp" in ps:
            tcpn += 1
            F = p.load()
            fl = F.get("tcp.flags", 0)
            if fl & 0x12 == 2:
                syn[(p.src, p.dst)].add(p.dport)
            rst += bool(fl & 4)
            retr += "tcp.analysis.retransmission" in F or "tcp.analysis.fast_retransmission" in F
            zero += "tcp.analysis.zero_window" in F
            for k, rx, msg in CRED:
                v = F.get(k)
                if v is not None and rx.match(str(first(v))):
                    cred[(k, msg)] += 1
            if "http" in ps:
                c = first(F.get("http.response.code")) or 0
                h5 += c >= 500
                h4 += 400 <= c < 500
            v = first(F.get("tls.negotiated_version"))
            if v and v < 0x0303:
                weak[TLS_VERSIONS.get(v, hex(v))] += 1
        elif "arp" in ps:
            F = p.load()
            if first(F.get("arp.opcode")) == 2:
                arp[first(F["arp.src.proto_ipv4"])].add(first(F["arp.src.hw_mac"]))
        elif "dns" in ps:
            F = p.load()
            dnsq += 1
            nx += first(F.get("dns.flags.rcode")) == 3
            slow_dns += (first(F.get("dns.time")) or 0) > 500
        elif "usb" in ps and p.sev >= 3:
            usberr[p.src if p.src != "host" else p.dst] += 1
    for (a, b), ports in syn.items():
        if len(ports) >= 15:
            add("high", f"疑似連接埠掃描：{a} → {b}", f"對 {len(ports)} 個不同連接埠發出 SYN", f"ip.src == {a} && ip.dst == {b} && tcp.flags.syn == 1 && tcp.flags.ack == 0" if ":" not in a else f"ipv6.src == {a} && ipv6.dst == {b} && tcp.flags.syn == 1", len(ports))
    for ip, m in arp.items():
        if len(m) > 1:
            add("high", f"ARP 衝突：{ip} 對應多個 MAC", "、".join(sorted(m)) + "。可能是 ARP 欺騙，也可能是 IP 衝突或備援切換", f"arp.src.proto_ipv4 == {ip}", len(m))
    for (k, msg), n in cred.items():
        add("high", msg, "同網段的任何人都能讀取。建議改用加密通道", f"{k} == \"PASS\"" if "command" in k else k, n)
    if any("telnet" in p.protos for p in pk):
        add("medium", "使用 Telnet", "整個工作階段（含登入）皆未加密", "telnet", sum("telnet" in p.protos for p in pk))
    if any("smb" in p.protos for p in pk):
        add("high", "使用 SMBv1", "已淘汰且有已知重大漏洞的協定版本", "smb", sum("smb" in p.protos for p in pk))
    for v, n in weak.items():
        add("medium", f"協商到過時的 {v}", "建議至少使用 TLS 1.2", "tls.negotiated_version < 0x0303", n)
    if tcpn >= 100 and retr / tcpn > 0.02:
        add("medium", f"TCP 重傳率 {retr / tcpn:.1%}", "超過 2%，可能有封包遺失或鏈路壅塞", "tcp.analysis.retransmission || tcp.analysis.fast_retransmission", retr)
    if zero:
        add("medium", "TCP 接收視窗歸零", "接收端應用程式來不及讀取資料", "tcp.analysis.zero_window", zero)
    if dnsq >= 10 and nx / dnsq > 0.15:
        add("medium", f"DNS 查無網域比例偏高（{nx / dnsq:.0%}）", "可能是設定錯誤的搜尋網域，或惡意軟體的網域產生行為", "dns.flags.rcode == 3", nx)
    if slow_dns:
        add("low", "DNS 回應緩慢", "回應時間超過 500 ms", "dns.time > 500", slow_dns)
    if h5:
        add("medium", "HTTP 伺服器錯誤", "伺服器回應 5xx", "http.response.code >= 500", h5)
    if h4:
        add("low", "HTTP 用戶端錯誤", "伺服器回應 4xx", "http.response.code in {400..499}", h4)
    if rst >= 10:
        add("low", "多次 TCP 連線重設", "連線被拒絕或異常中止", "tcp.flags.reset == 1", rst)
    for d, n in usberr.items():
        add("medium", f"USB 端點 {d} 回報錯誤", "STALL、CRC 或逾時；偶發的 STALL 可能屬正常協商", f"usb.addr == \"{d}\" && _ws.expert.severity >= 3", n)
    lv = {"high": 0, "medium": 1, "low": 2}
    out.sort(key=lambda x: (lv[x["level"]], -x["n"]))
    return out


def validate(text):
    return compile_filter(text)

````
