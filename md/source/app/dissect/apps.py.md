# `app/dissect/apps.py`

- SHA-256: `e5410c40819f30be577016bf690891c9edde2d8c375475c91559bbafc19a668f`
- EOL: `lf`

````python
"""Application-layer dissectors.

TCP handlers take (c, b, o, skip, flow) and return (pending_offset | None, skip):
  pending_offset - start of an incomplete PDU, kept and prefixed to the next segment
  skip           - bytes of the current PDU body still to come (not buffered)
`flow` is None when replaying a packet for the detail view.
"""
import re
import struct
from socket import AF_INET6, inet_ntoa, inet_ntop

from .core import ERRORS, NOTE, WARN, printable
from .names import (DHCP_TYPES, DNS_RCODES, DNS_TYPES, MODBUS_FUNCS, MQTT_TYPES, SMB2_CMDS)

MAX_PEND = 65536
HTTP_REQ = re.compile(rb"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND|REPORT|MKCOL|MOVE|COPY|LOCK|UNLOCK) ")
NOPEND = (None, 0)


def u16(b, o):
    return struct.unpack_from("!H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("!I", b, o)[0]


# ---------------------------------------------------------------- dispatch
def detect_tcp(b, o, sp, dp):
    b0 = b[o]
    if 20 <= b0 <= 24 and len(b) - o >= 3 and b[o + 1] == 3 and b[o + 2] <= 4:
        return "tls"
    head = b[o:o + 16]
    if HTTP_REQ.match(head) or head.startswith(b"HTTP/1."):
        return "http"
    if head.startswith(b"SSH-"):
        return "ssh"
    if head.startswith(b"PRI * HTTP/2"):
        return "http2"
    if b0 == 0x10 and b"MQTT" in head:
        return "mqtt"
    if head[4:8] in (b"\xfeSMB", b"\xffSMB", b"\xfdSMB"):
        return "smb"
    for p in (dp, sp):
        if p in TCP_PORTS:
            return TCP_PORTS[p]
    return None


def tcp_app(c, b, o, sp, dp, flow, d):
    da = c.state.decode_as
    if flow is not None:
        pre, skip, app = d.pend, d.skip, flow.app
        d.pend, d.skip = b"", 0
        forced = (da.get(f"tcp/{dp}") or da.get(f"tcp/{sp}")) if da else None
        if forced:
            app = flow.app = forced
        elif app is None:
            app = flow.app = detect_tcp(b, o, sp, dp)
        if app:
            c.fields["_app"] = app
        if pre:
            c.fields["_pre"] = pre
        if skip:
            c.fields["_skip"] = skip
    else:
        p = c.prior
        pre, skip, app = p.get("_pre", b""), p.get("_skip", 0), p.get("_app")
    h = TCP_APPS.get(app)
    if h is None:
        return c.data(b, o, "TCP payload")
    if pre:
        b = pre + b[o:]
        o = 0
        c.add_source(f"Reassembled TCP ({len(b)} bytes)", b)
    try:
        pend, skip = h(c, b, o, skip, flow)
    except ERRORS as e:
        c.note(WARN, f"Malformed {app.upper()} ({type(e).__name__})")
        c.data(b, o)
        return
    if d is not None:
        d.skip = skip
        if pend is not None and len(b) - pend <= MAX_PEND:
            d.pend = bytes(b[pend:])


def segment(c, b, o, n, proto, what):
    """A chunk of a PDU body that started in an earlier segment."""
    node = c.layer(proto.lower(), f"{proto} {what} ({n} bytes)", o, n)
    if c.build:
        c.f(node, None, "Segment data", b[o:o + n], o, n)
    c.proto, c.info = proto, what


def udp_app(c, b, o, sp, dp):
    from . import tls
    da = c.state.decode_as
    app = (da.get(f"udp/{dp}") or da.get(f"udp/{sp}")) if da else None
    h = UDP_APPS.get(app) if app else None
    if h is None:
        n = len(b) - o
        if n >= 20 and b[o] < 4 and b[o + 4:o + 8] == b"\x21\x12\xa4\x42":
            h = stun
        elif tls.looks_quic(b, o, sp, dp):
            h = tls.quic
        elif n >= 13 and 20 <= b[o] <= 25 and b[o + 1] == 0xFE and b[o + 2] in (0xFF, 0xFD):
            h = tls.dtls
        else:
            h = UDP_PORTS.get(dp) or UDP_PORTS.get(sp)
    if h is None:
        return c.data(b, o, "UDP payload")
    try:
        h(c, b, o)
    except ERRORS as e:
        c.note(WARN, f"Malformed packet ({type(e).__name__})")
        c.data(b, o)


# ---------------------------------------------------------------- HTTP family
HDR_KEYS = {"host": "http.host", "user-agent": "http.user_agent", "content-type": "http.content_type",
            "content-length": "http.content_length_header", "server": "http.server", "location": "http.location",
            "referer": "http.referer", "cookie": "http.cookie", "set-cookie": "http.set_cookie",
            "authorization": "http.authorization", "content-encoding": "http.content_encoding",
            "transfer-encoding": "http.transfer_encoding", "accept": "http.accept", "origin": "http.origin",
            "upgrade": "http.upgrade", "x-forwarded-for": "http.x_forwarded_for", "connection": "http.connection",
            "cache-control": "http.cache_control", "date": "http.date"}


def headers(c, n, b, o, end, keys):
    h = {}
    while o < end:
        e = b.find(b"\n", o, end)
        if e < 0:
            e = end
        line = b[o:e].rstrip(b"\r")
        k, sep, v = line.partition(b":")
        if sep:
            k, v = k.decode("latin1").strip(), v.decode("utf-8", "replace").strip()
            h[k.lower()] = v
            c.f(n, keys.get(k.lower()), k, v, o, len(line))
        o = e + 1
    return h


def http(c, b, o, skip, flow):
    if skip:
        n = min(skip, len(b) - o)
        segment(c, b, o, n, "HTTP", "Body continuation")
        if n < skip or o + n == len(b):
            return None, skip - n
        o += n
    head = b[o:o + 16]
    m = HTTP_REQ.match(head)
    if not m and not head.startswith(b"HTTP/"):
        segment(c, b, o, len(b) - o, "HTTP", "Continuation")
        return NOPEND
    e = b.find(b"\r\n\r\n", o)
    if e < 0:
        c.info += " [segment of a reassembled PDU]"
        return o, 0
    eol = b.find(b"\r\n", o)
    line = b[o:eol].decode("latin1")
    n = c.layer("http", "Hypertext Transfer Protocol", o, e + 4 - o)
    c.proto = "HTTP"
    c.info = line
    parts = line.split(" ", 2)
    if m:
        c.f(n, "http.request", "Request", 1, o, eol - o, line)
        c.f(n, "http.request.method", "Method", parts[0], o, len(parts[0]))
        c.f(n, "http.request.uri", "Request URI", parts[1] if len(parts) > 1 else "", o + len(parts[0]) + 1, len(parts[1]) if len(parts) > 1 else 0)
        c.f(n, "http.request.version", "Version", parts[2] if len(parts) > 2 else "")
    else:
        code = int(parts[1])
        c.f(n, "http.response", "Response", 1, o, eol - o, line)
        c.f(n, "http.response.code", "Status code", code, o + 9, 3)
        c.f(n, "http.response.phrase", "Reason", parts[2] if len(parts) > 2 else "", o + 13, max(0, eol - o - 13))
        if code >= 400:
            c.note(NOTE, f"HTTP {code}")
    h = headers(c, n, b, eol + 2, e + 2, HDR_KEYS)
    if m:
        uri = parts[1] if len(parts) > 1 else ""
        full = uri if "://" in uri or parts[0] == "CONNECT" else f"http://{h.get('host', c.dst)}{uri}"
        c.f(n, "http.request.full_uri", "Full request URI", full)
        if flow:
            flow.http.append((c.no, c.ts, full, parts[0]))
    else:
        def match():
            return list(flow.http.popleft()) if flow and flow.http else None
        rq = c.remember("_rq", match)
        if rq and code >= 200:
            ms = round((c.ts - rq[1]) / 1e6, 3)
            c.f(n, "http.time", "Time since request", ms, 0, 0, f"{ms} ms")
            c.f(n, "http.request_in", "Request in frame", rq[0])
            c.f(n, "http.response_for.uri", "Response for URI", rq[2])
        if code == 101 and h.get("upgrade", "").lower() == "websocket" and flow:
            flow.app = "ws"
    body = len(b) - (e + 4)
    if body:
        c.f(n, "http.file_data_len", "Body in this packet", body, e + 4, body, f"{body} bytes")
        ct = h.get("content-type", "")
        if c.build:
            tn = c.layer("media", f"Body: {ct or 'data'} ({body} bytes)", e + 4, body)
            for ln in b[e + 4:e + 4 + 4096].decode("utf-8", "replace").splitlines()[:60] if re.search(r"text|json|xml|urlencoded|javascript", ct) else [printable(b[e + 4:], 400)]:
                c.f(tn, None, ln[:300] or " ", "", e + 4, body)
            c.protos.pop()
    cl = h.get("content-length", "")
    no_body = not m and (code < 200 or code in (204, 304) or bool(c.fields.get("_rq") and c.fields["_rq"][3] == "HEAD"))
    if cl.isdigit() and not no_body:
        return None, max(0, int(cl) - body)
    return NOPEND


def http2(c, b, o, skip, flow):
    n = c.layer("http2", "HyperText Transfer Protocol 2", o, len(b) - o)
    c.proto, c.info = "HTTP2", ""
    if b[o:o + 14] == b"PRI * HTTP/2.0":
        c.f(n, "http2.magic", "Magic", "PRI * HTTP/2.0", o, 24)
        c.info, o = "Magic ", o + 24
    names = ["DATA", "HEADERS", "PRIORITY", "RST_STREAM", "SETTINGS", "PUSH_PROMISE", "PING", "GOAWAY", "WINDOW_UPDATE", "CONTINUATION"]
    if skip:
        k = min(skip, len(b) - o)
        c.info = "DATA (continued)"
        o += k
        if o == len(b):
            return None, skip - k
    out = []
    while o + 9 <= len(b):
        ln, t, fl, sid = int.from_bytes(b[o:o + 3], "big"), b[o + 3], b[o + 4], u32(b, o + 5) & 0x7FFFFFFF
        nm = names[t] if t < 10 else f"TYPE{t}"
        g = c.group(n, f"Stream: {nm}, Stream ID: {sid}, Length {ln}", o, ln + 9)
        c.f(g, "http2.type", "Type", t, o + 3, 1, nm)
        c.f(g, "http2.streamid", "Stream ID", sid, o + 5, 4)
        c.f(g, "http2.length", "Length", ln, o, 3)
        out.append(f"{nm}[{sid}]")
        o += 9 + ln
    c.info += ", ".join(out)
    return (None, o - len(b)) if o > len(b) else (o, 0) if o < len(b) else NOPEND


def websocket(c, b, o, skip, flow):
    out = []
    if skip:
        k = min(skip, len(b) - o)
        segment(c, b, o, k, "WebSocket", "Payload continuation")
        o += k
        if o >= len(b):
            return None, skip - k
    ops = {0: "Continuation", 1: "Text", 2: "Binary", 8: "Close", 9: "Ping", 10: "Pong"}
    while o < len(b):
        if o + 2 > len(b):
            return o, 0
        s, op, ln = o, b[o] & 15, b[o + 1] & 127
        masked, p = b[o + 1] & 128, o + 2
        if ln == 126:
            ln, p = u16(b, p), p + 2
        elif ln == 127:
            ln, p = struct.unpack_from("!Q", b, p)[0], p + 8
        key = b[p:p + 4] if masked else b""
        p += len(key)
        pl = b[p:p + ln]
        if masked:
            pl = bytes(x ^ key[i & 3] for i, x in enumerate(pl[:4096]))
        nm = ops.get(op, f"Opcode {op}")
        n = c.layer("websocket", f"WebSocket {nm}", s, p + ln - s)
        c.f(n, "websocket.fin", "FIN", b[s] >> 7, s, 1)
        c.f(n, "websocket.opcode", "Opcode", op, s, 1, nm)
        c.f(n, "websocket.payload_length", "Payload length", ln, s + 1, 1)
        if op == 1:
            t = pl.decode("utf-8", "replace")
            c.f(n, "websocket.payload.text", "Text", t[:2048], p, ln)
        out.append(f"{nm} [{'MASKED' if masked else 'FIN'}] {ln} bytes")
        o = p + ln
    c.proto, c.info = "WebSocket", ", ".join(out) or c.info
    return None, max(0, o - len(b))


# ---------------------------------------------------------------- line-based text protocols
def text_proto(name, key):
    def h(c, b, o, skip=0, flow=None):
        n = c.layer(key, name, o, len(b) - o)
        c.proto = name
        lines = b[o:o + 4096].split(b"\r\n")
        p = o
        first = lines[0].decode("utf-8", "replace")
        resp = first[:3].isdigit() or first[:1] in "+-*"
        verb = first[:3] if first[:3].isdigit() else first.split(" ")[0].upper()
        c.f(n, f"{key}.{'response.code' if resp else 'request.command'}", "Code" if resp else "Command",
            int(verb) if resp and verb.isdigit() else verb, o, len(verb))
        for ln in lines[:40]:
            if ln:
                c.f(n, f"{key}.line", "Line", ln.decode("utf-8", "replace")[:500], p, len(ln))
            p += len(ln) + 2
        c.info = f"{'Response' if resp else 'Request'}: {first[:180]}"
        return NOPEND
    return h


def sip(c, b, o, skip=0, flow=None):
    e = b.find(b"\r\n", o)
    line = b[o:e if e > 0 else len(b)].decode("utf-8", "replace")
    if "SIP/2.0" not in line and "RTSP/1.0" not in line:
        c.data(b, o)
        return NOPEND
    nm = "SIP" if "SIP" in line else "RTSP"
    k = nm.lower()
    n = c.layer(k, {"SIP": "Session Initiation Protocol", "RTSP": "Real Time Streaming Protocol"}[nm], o, len(b) - o)
    c.proto, c.info = nm, line
    if line.startswith(nm):
        c.f(n, f"{k}.status_code", "Status code", int(line.split(" ")[1]), o, e - o)
    else:
        c.f(n, f"{k}.method", "Method", line.split(" ")[0], o, e - o)
    end = b.find(b"\r\n\r\n", o)
    headers(c, n, b, e + 2, end if end > 0 else len(b), {"from": f"{k}.from", "to": f"{k}.to", "call-id": f"{k}.call_id", "cseq": f"{k}.cseq", "user-agent": f"{k}.user_agent"})
    return NOPEND


def ssdp(c, b, o):
    e = b.find(b"\r\n", o)
    n = c.layer("ssdp", "Simple Service Discovery Protocol", o, len(b) - o)
    c.proto, c.info = "SSDP", b[o:e if e > 0 else len(b)].decode("latin1")
    c.f(n, "ssdp.method", "Start line", c.info, o, e - o)
    headers(c, n, b, e + 2, len(b), {"st": "ssdp.st", "nt": "ssdp.nt", "usn": "ssdp.usn", "location": "ssdp.location", "server": "ssdp.server"})


def ssh(c, b, o, skip, flow):
    n = c.layer("ssh", "SSH Protocol", o, len(b) - o)
    c.proto = "SSH"
    if b[o:o + 4] == b"SSH-":
        s = b[o:].split(b"\n")[0].strip().decode("latin1")
        c.f(n, "ssh.protocol", "Protocol", s, o, len(s))
        c.info = f"Protocol ({s})"
        return NOPEND
    ln = u32(b, o)
    if ln < 35000 and o + 6 <= len(b) and b[o + 5] in (20, 21, 30, 31, 32, 33, 34) and ln + 4 <= len(b) - o + 2048 and b[o + 4] < 32:
        code = b[o + 5]
        nm = {20: "Key Exchange Init", 21: "New Keys", 30: "ECDH/DH Key Exchange Init", 31: "ECDH/DH Key Exchange Reply"}.get(code, "Key Exchange")
        c.f(n, "ssh.message_code", "Message code", code, o + 5, 1, f"{nm} ({code})")
        c.info = nm
    else:
        c.info = f"Encrypted packet (len={len(b) - o})"
        c.f(n, "ssh.encrypted_packet", "Encrypted packet", b[o:o + 64], o, len(b) - o)
    return NOPEND


def telnet(c, b, o, skip, flow):
    n = c.layer("telnet", "Telnet", o, len(b) - o)
    c.proto = "TELNET"
    neg = b[o] == 0xFF
    t = printable(b[o:], 120)
    c.f(n, None if neg else "telnet.data", "Option negotiation" if neg else "Data", t, o, len(b) - o)
    c.info = "Option negotiation" if neg else f"Data: {t}"
    return NOPEND


# ---------------------------------------------------------------- DNS
def dns_name(b, o, base):
    out, jumped, end, hops = [], False, o, 0
    while True:
        ln = b[o]
        if ln == 0:
            o += 1
            break
        if ln & 0xC0 == 0xC0:
            if not jumped:
                end = o + 2
            jumped = True
            hops += 1
            if hops > 32:
                raise ValueError("DNS compression loop")
            o = base + (u16(b, o) & 0x3FFF)
            continue
        if ln & 0xC0:
            raise ValueError("bad label")
        if o + 1 + ln > len(b):
            raise IndexError
        out.append(b[o + 1:o + 1 + ln].decode("utf-8", "replace"))
        o += 1 + ln
    return ".".join(out) or "<Root>", end if jumped else o


def nb_name(nm):
    s = nm.split(".")[0]
    if len(s) != 32:
        return nm
    raw = "".join(chr(((ord(s[i]) - 65) << 4) | (ord(s[i + 1]) - 65)) for i in range(0, 32, 2))
    return f"{raw[:15].strip()}<{ord(raw[15]):02x}>"


def dns_msg(c, b, o, proto="DNS", key="dns", title="Domain Name System"):
    base = o
    ident, fl, qd, an, ns, ar = struct.unpack_from("!6H", b, o)
    resp = fl >> 15
    n = c.layer(key, f"{title} ({'response' if resp else 'query'})", o, len(b) - o)
    c.proto = proto
    c.f(n, "dns.id", "Transaction ID", ident, o, 2, f"0x{ident:04x}")
    g = c.f(n, "dns.flags", "Flags", fl, o + 2, 2, f"0x{fl:04x}")
    c.f(g, "dns.flags.response", "Response", resp, o + 2, 1)
    c.f(g, "dns.flags.opcode", "Opcode", fl >> 11 & 15, o + 2, 1)
    c.f(g, "dns.flags.authoritative", "Authoritative", fl >> 10 & 1, o + 2, 1)
    c.f(g, "dns.flags.truncated", "Truncated", fl >> 9 & 1, o + 2, 1)
    c.f(g, "dns.flags.recdesired", "Recursion desired", fl >> 8 & 1, o + 2, 1)
    rc = fl & 15
    if resp:
        c.f(g, "dns.flags.rcode", "Reply code", rc, o + 3, 1, f"{DNS_RCODES.get(rc, 'Unknown')} ({rc})")
        if rc:
            c.note(NOTE, f"DNS: {DNS_RCODES.get(rc, rc)}")
    c.f(n, "dns.count.queries", "Questions", qd, o + 4, 2)
    c.f(n, "dns.count.answers", "Answer RRs", an, o + 6, 2)
    o += 12
    qs, ans = [], []
    qg = c.group(n, "Queries", o, 0) if qd else None
    for _ in range(min(qd, 32)):
        s = o
        nm, o = dns_name(b, o, base)
        if key == "nbns":
            nm = nb_name(nm)
        t = u16(b, o)
        o += 4
        q = c.group(qg, f"{nm}: type {DNS_TYPES.get(t, t)}", s, o - s)
        c.f(q, "dns.qry.name", "Name", nm, s, o - 4 - s)
        c.f(q, "dns.qry.type", "Type", t, o - 4, 2, f"{DNS_TYPES.get(t, 'Unknown')} ({t})")
        qs.append(f"{DNS_TYPES.get(t, t)} {nm}")
    for label, cnt in (("Answers", an), ("Authoritative nameservers", ns), ("Additional records", ar)):
        if not cnt:
            continue
        sg = c.group(n, label, o, 0)
        for _ in range(min(cnt, 64)):
            s = o
            nm, o = dns_name(b, o, base)
            if key == "nbns":
                nm = nb_name(nm)
            t, cl, ttl, rl = struct.unpack_from("!HHIH", b, o)
            o += 10
            if o + rl > len(b):
                raise IndexError
            k, v = None, None
            if t == 1 and rl == 4:
                k, v = "dns.a", inet_ntoa(b[o:o + 4])
            elif t == 28 and rl == 16:
                k, v = "dns.aaaa", inet_ntop(AF_INET6, b[o:o + 16])
            elif t in (2, 5, 12):
                k, v = {2: "dns.ns", 5: "dns.cname", 12: "dns.ptr.domain_name"}[t], dns_name(b, o, base)[0]
            elif t == 15:
                k, v = "dns.mx.mail_exchange", dns_name(b, o + 2, base)[0]
            elif t == 16:
                v2, p = [], o
                while p < o + rl:
                    v2.append(b[p + 1:p + 1 + b[p]].decode("utf-8", "replace"))
                    p += 1 + b[p]
                k, v = "dns.txt", " ".join(v2)
            elif t == 33 and key != "nbns":
                k, v = "dns.srv.target", f"{dns_name(b, o + 6, base)[0]}:{u16(b, o + 4)}"
            elif t == 6:
                k, v = "dns.soa.mname", dns_name(b, o, base)[0]
            if t != 41:
                r = c.group(sg, f"{nm}: type {DNS_TYPES.get(t, t)}" + (f", {v}" if v else ""), s, o + rl - s)
                c.f(r, "dns.resp.name", "Name", nm, s, 2)
                c.f(r, "dns.resp.type", "Type", t, o - 10, 2, f"{DNS_TYPES.get(t, 'Unknown')} ({t})")
                c.f(r, "dns.resp.ttl", "Time to live", ttl, o - 6, 4, f"{ttl} s")
                if k:
                    c.f(r, k, "Data", v, o, rl)
                else:
                    c.f(r, None, "Data", b[o:o + rl], o, rl)
            else:
                c.f(sg, None, "OPT pseudo-section, UDP payload size", cl, s, o + rl - s)
            if label == "Answers":
                ans.append(f"{DNS_TYPES.get(t, t)} {v or ''}".strip())
                if c.prior is None and t in (1, 28) and v:
                    # Name shown for an address is the one the client asked for, not the CDN alias.
                    c.state.hosts[v] = (qs[0].split(" ", 1)[1] if qs and key == "dns" else nm)
            o += rl
    if key != "mdns":
        def rt():
            k = ("dns", ident, c.dport if resp else c.sport, c.dst if resp else c.src)
            if not resp:
                c.state.dns[k] = (c.ts, c.no)
                return None
            q = c.state.dns.pop(k, None)
            return [round((c.ts - q[0]) / 1e6, 3), q[1]] if q else None
        m = c.remember("_dnsrt", rt)
        if m:
            c.f(n, "dns.time", "Response time", m[0], 0, 0, f"{m[0]} ms")
            c.f(n, "dns.response_to", "Request in frame", m[1])
    c.info = ("Standard query response" if resp else "Standard query") + f" 0x{ident:04x}" + \
        (f" {DNS_RCODES.get(rc, rc)}" if resp and rc else "") + (" " + ", ".join(qs[:4]) if qs else "") + \
        (" → " + ", ".join(ans[:6]) if ans else "")


def dns_udp(c, b, o):
    dns_msg(c, b, o)


def mdns(c, b, o):
    dns_msg(c, b, o, "mDNS", "mdns", "Multicast Domain Name System")


def llmnr(c, b, o):
    dns_msg(c, b, o, "LLMNR", "llmnr", "Link-local Multicast Name Resolution")


def nbns(c, b, o):
    dns_msg(c, b, o, "NBNS", "nbns", "NetBIOS Name Service")


def dns_tcp(c, b, o, skip, flow):
    while o < len(b):
        if o + 2 > len(b) or o + 2 + u16(b, o) > len(b):
            return o, 0
        ln = u16(b, o)
        dns_msg(c, b[:o + 2 + ln], o + 2)
        o += 2 + ln
    return NOPEND


# ---------------------------------------------------------------- misc UDP
def dhcp(c, b, o):
    op, xid = b[o], u32(b, o + 4)
    n = c.layer("dhcp", "Dynamic Host Configuration Protocol", o, len(b) - o)
    c.proto = "DHCP"
    c.f(n, "dhcp.type", "Message type", op, o, 1, "Boot Request" if op == 1 else "Boot Reply")
    c.f(n, "dhcp.id", "Transaction ID", xid, o + 4, 4, f"0x{xid:08x}")
    for off, k, nm in ((12, "dhcp.ip.client", "Client IP"), (16, "dhcp.ip.your", "Your (client) IP"),
                       (20, "dhcp.ip.server", "Next server IP"), (24, "dhcp.ip.relay", "Relay agent IP")):
        c.f(n, k, nm, inet_ntoa(b[o + off:o + off + 4]), o + off, 4)
    c.f(n, "dhcp.hw.mac_addr", "Client MAC", b[o + 28:o + 34].hex(":"), o + 28, 6)
    p, mt = o + 240, None
    ips = {1: "Subnet mask", 3: "Router", 6: "DNS server", 50: "Requested IP", 54: "DHCP server identifier", 42: "NTP server"}
    while p < len(b) and b[p] != 255:
        t = b[p]
        if t == 0:
            p += 1
            continue
        ln = b[p + 1]
        v = b[p + 2:p + 2 + ln]
        if t == 53:
            mt = v[0]
            c.f(n, "dhcp.option.dhcp", "DHCP message type", mt, p, ln + 2, DHCP_TYPES.get(mt, mt))
        elif t in ips and ln and ln % 4 == 0:
            for i in range(0, ln, 4):
                c.f(n, {50: "dhcp.option.requested_ip_address", 54: "dhcp.option.dhcp_server_id", 3: "dhcp.option.router",
                        6: "dhcp.option.domain_name_server"}.get(t), ips[t], inet_ntoa(v[i:i + 4]), p, ln + 2)
        elif t in (12, 15, 60):
            c.f(n, {12: "dhcp.option.hostname", 15: "dhcp.option.domain_name", 60: "dhcp.option.vendor_class_id"}[t],
                {12: "Host name", 15: "Domain name", 60: "Vendor class"}[t], v.decode("utf-8", "replace"), p, ln + 2)
        elif t == 51:
            c.f(n, "dhcp.option.ip_address_lease_time", "Lease time", u32(v, 0), p, ln + 2, f"{u32(v, 0)} s")
        else:
            c.f(n, None, f"Option {t}", v, p, ln + 2)
        p += 2 + ln
    c.info = f"DHCP {DHCP_TYPES.get(mt, 'BOOTP')} - Transaction ID 0x{xid:x}"


def dhcpv6(c, b, o):
    t = b[o]
    nm = {1: "Solicit", 2: "Advertise", 3: "Request", 4: "Confirm", 5: "Renew", 6: "Rebind", 7: "Reply", 8: "Release",
          9: "Decline", 11: "Information-request", 12: "Relay-forward", 13: "Relay-reply"}.get(t, f"Type {t}")
    xid = int.from_bytes(b[o + 1:o + 4], "big")
    n = c.layer("dhcpv6", "DHCPv6", o, len(b) - o)
    c.f(n, "dhcpv6.msgtype", "Message type", t, o, 1, nm)
    c.f(n, "dhcpv6.xid", "Transaction ID", xid, o + 1, 3, f"0x{xid:06x}")
    c.proto, c.info = "DHCPv6", f"{nm} XID: 0x{xid:06x}"


def ntp(c, b, o):
    v = b[o]
    mode = v & 7
    nm = {1: "symmetric active", 2: "symmetric passive", 3: "client", 4: "server", 5: "broadcast"}.get(mode, f"mode {mode}")
    n = c.layer("ntp", "Network Time Protocol", o, len(b) - o)
    c.f(n, "ntp.flags.vn", "Version", v >> 3 & 7, o, 1)
    c.f(n, "ntp.flags.mode", "Mode", mode, o, 1, nm)
    c.f(n, "ntp.stratum", "Stratum", b[o + 1], o + 1, 1)
    if c.build:
        from datetime import datetime, timezone
        for i, l in ((16, "Reference"), (24, "Origin"), (32, "Receive"), (40, "Transmit")):
            s = u32(b, o + i)
            c.f(n, None, f"{l} timestamp", datetime.fromtimestamp(s - 2208988800, timezone.utc).isoformat() if s > 2208988800 else "0", o + i, 8)
    c.proto, c.info = "NTP", f"NTP Version {v >> 3 & 7}, {nm}"


def _ber(b, o):
    t, ln = b[o], b[o + 1]
    o += 2
    if ln & 0x80:
        k = ln & 0x7F
        ln, o = int.from_bytes(b[o:o + k], "big"), o + k
    return t, o, ln


def snmp(c, b, o):
    n = c.layer("snmp", "Simple Network Management Protocol", o, len(b) - o)
    c.proto = "SNMP"
    _, p, _ = _ber(b, o)
    _, p, ln = _ber(b, p)
    ver = int.from_bytes(b[p:p + ln], "big")
    c.f(n, "snmp.version", "Version", ver, p, ln, {0: "v1", 1: "v2c", 3: "v3"}.get(ver, ver))
    p += ln
    if ver == 3:
        c.info = "SNMPv3"
        return
    _, p, ln = _ber(b, p)
    c.f(n, "snmp.community", "Community", b[p:p + ln].decode("latin1"), p, ln)
    t, p, ln = _ber(b, p + ln)
    nm = {0xA0: "get-request", 0xA1: "get-next-request", 0xA2: "get-response", 0xA3: "set-request", 0xA4: "trap",
          0xA5: "getBulkRequest", 0xA6: "informRequest", 0xA7: "snmpV2-trap"}.get(t, f"0x{t:02x}")
    c.f(n, "snmp.pdu_type", "PDU type", t, p, ln, nm)
    oids = []
    for _ in range(3):
        _, p, ln = _ber(b, p)
        p += ln
    _, p, ln = _ber(b, p)
    end = p + ln
    while p < end and len(oids) < 20:
        _, q, ln = _ber(b, p)
        nxt = q + ln
        _, q, ln = _ber(b, q)
        v, cur = [b[q] // 40, b[q] % 40], 0
        for x in b[q + 1:q + ln]:
            cur = cur << 7 | x & 0x7F
            if not x & 0x80:
                v.append(cur)
                cur = 0
        oid = ".".join(map(str, v))
        c.f(n, "snmp.name", "Object name", oid, q, ln)
        oids.append(oid)
        p = nxt
    c.info = f"{nm} {' '.join(oids[:4])}"


def tftp(c, b, o):
    op = u16(b, o)
    nm = {1: "Read Request", 2: "Write Request", 3: "Data Packet", 4: "Acknowledgement", 5: "Error Code", 6: "Option Ack"}.get(op, str(op))
    n = c.layer("tftp", "Trivial File Transfer Protocol", o, len(b) - o)
    c.f(n, "tftp.opcode", "Opcode", op, o, 2, nm)
    c.proto, c.info = "TFTP", nm
    if op in (1, 2):
        f = b[o + 2:].split(b"\0")[0].decode("latin1")
        c.f(n, "tftp.file", "File", f, o + 2, len(f))
        c.info += f", File: {f}"
    elif op in (3, 4):
        c.f(n, "tftp.block", "Block", u16(b, o + 2), o + 2, 2)
        c.info += f", Block: {u16(b, o + 2)}"


def syslog(c, b, o):
    s = b[o:].decode("utf-8", "replace").strip()
    n = c.layer("syslog", "Syslog", o, len(b) - o)
    m = re.match(r"<(\d{1,3})>", s)
    if m:
        c.f(n, "syslog.facility", "Facility", int(m[1]) >> 3, o, len(m[0]))
        c.f(n, "syslog.level", "Severity", int(m[1]) & 7, o, len(m[0]))
    c.f(n, "syslog.msg", "Message", s, o, len(b) - o)
    c.proto, c.info = "Syslog", s[:200]


def stun(c, b, o):
    t, ln = u16(b, o), u16(b, o + 2)
    cls = {0: "Request", 0x10: "Indication", 0x100: "Success Response", 0x110: "Error Response"}[t & 0x110]
    m = {1: "Binding", 3: "Allocate", 4: "Refresh", 6: "Send", 7: "Data", 8: "CreatePermission", 9: "ChannelBind"}.get(t & 0x0F, f"0x{t & 15:x}")
    n = c.layer("stun", "Session Traversal Utilities for NAT", o, len(b) - o)
    c.f(n, "stun.type", "Message type", t, o, 2, f"{m} {cls}")
    c.f(n, "stun.length", "Length", ln, o + 2, 2)
    c.proto, c.info = "STUN", f"{m} {cls}"
    p = o + 20
    while p + 4 <= len(b):
        at, al = u16(b, p), u16(b, p + 2)
        if at == 0x20 and b[p + 5] == 1:
            ip = inet_ntoa(bytes(x ^ y for x, y in zip(b[p + 8:p + 12], b"\x21\x12\xa4\x42")))
            port = u16(b, p + 6) ^ 0x2112
            c.f(n, "stun.att.ipv4", "XOR-MAPPED-ADDRESS", ip, p, al + 4, f"{ip}:{port}")
            c.info += f" XOR-MAPPED-ADDRESS: {ip}:{port}"
        else:
            c.f(n, None, f"Attribute 0x{at:04x}", b[p + 4:p + 4 + al], p, al + 4)
        p += 4 + (al + 3 & ~3)


def vxlan(c, b, o):
    from .net import ethernet
    vni = int.from_bytes(b[o + 4:o + 7], "big")
    n = c.layer("vxlan", f"Virtual eXtensible LAN, VNI: {vni}", o, 8)
    c.f(n, "vxlan.vni", "VNI", vni, o + 4, 3)
    ethernet(c, b, o + 8)


def wireguard(c, b, o):
    t = b[o]
    nm = {1: "Handshake Initiation", 2: "Handshake Response", 3: "Cookie Reply", 4: "Transport Data"}.get(t)
    if nm is None or b[o + 1:o + 4] != b"\0\0\0":
        return c.data(b, o)
    n = c.layer("wg", "WireGuard Protocol", o, len(b) - o)
    c.f(n, "wg.type", "Type", t, o, 1, nm)
    c.proto, c.info = "WireGuard", nm


def coap(c, b, o):
    v, code, mid = b[o], b[o + 1], u16(b, o + 2)
    ty = ["CON", "NON", "ACK", "RST"][v >> 4 & 3]
    nm = {0: "Empty", 1: "GET", 2: "POST", 3: "PUT", 4: "DELETE"}.get(code, f"{code >> 5}.{code & 31:02d}")
    n = c.layer("coap", "Constrained Application Protocol", o, len(b) - o)
    c.f(n, "coap.type", "Type", v >> 4 & 3, o, 1, ty)
    c.f(n, "coap.code", "Code", code, o + 1, 1, nm)
    c.f(n, "coap.mid", "Message ID", mid, o + 2, 2)
    c.proto, c.info = "CoAP", f"{ty}, MID:{mid}, {nm}"


# ---------------------------------------------------------------- MQTT / Modbus / SMB
def mqtt(c, b, o, skip, flow):
    out = []
    if skip:
        k = min(skip, len(b) - o)
        segment(c, b, o, k, "MQTT", "Payload continuation")
        o += k
        if o >= len(b):
            return None, skip - k
    while o < len(b):
        s, h, p, ln, sh = o, b[o], o + 1, 0, 0
        while True:
            if p >= len(b):
                return s, 0
            ln |= (b[p] & 127) << sh
            sh += 7
            p += 1
            if not b[p - 1] & 128:
                break
            if sh > 21:
                raise ValueError
        t = h >> 4
        nm = MQTT_TYPES.get(t, f"Type {t}")
        if p + ln > len(b) and ln < 16384:
            if out:
                break
            c.info += " [segment of a reassembled PDU]"
            return s, 0
        n = c.layer("mqtt", f"MQ Telemetry Transport, {nm}", s, p + ln - s)
        c.f(n, "mqtt.msgtype", "Message type", t, s, 1, nm)
        c.f(n, "mqtt.len", "Remaining length", ln, s + 1, p - s - 1)
        txt = nm
        if t == 3:
            tl = u16(b, p)
            topic = b[p + 2:p + 2 + tl].decode("utf-8", "replace")
            c.f(n, "mqtt.qos", "QoS", h >> 1 & 3, s, 1)
            c.f(n, "mqtt.retain", "Retain", h & 1, s, 1)
            c.f(n, "mqtt.topic", "Topic", topic, p, tl + 2)
            q = p + 2 + tl + (2 if h >> 1 & 3 else 0)
            c.f(n, "mqtt.msg", "Message", b[q:p + ln].decode("utf-8", "replace")[:1024], q, p + ln - q)
            txt += f" [{topic}]"
        elif t == 1:
            q = p + 2 + u16(b, p)
            c.f(n, "mqtt.ver", "Version", b[q], q, 1)
            fl = b[q + 1]
            c.f(n, "mqtt.kalive", "Keep alive", u16(b, q + 2), q + 2, 2)
            if b[q] < 5:
                cid = b[q + 6:q + 6 + u16(b, q + 4)].decode("utf-8", "replace")
                c.f(n, "mqtt.clientid", "Client ID", cid, q + 4, len(cid) + 2)
                txt += f" ({cid})"
            if fl & 0x40:
                c.f(n, "mqtt.conflag.passwd", "Password flag", 1, q + 1, 1)
        elif t == 8 and ln > 4:
            topic = b[p + 4:p + 4 + u16(b, p + 2)].decode("utf-8", "replace")
            c.f(n, "mqtt.topic", "Topic", topic, p + 2, len(topic) + 2)
            txt += f" [{topic}]"
        out.append(txt)
        o = p + ln
    c.proto, c.info = "MQTT", ", ".join(out) or c.info
    return (o, 0) if o < len(b) else (None, o - len(b))


def modbus(c, b, o, skip, flow):
    out = []
    while o < len(b):
        if o + 8 > len(b) or o + 6 + u16(b, o + 4) > len(b):
            break
        tid, pid, ln, unit, fc = struct.unpack_from("!HHHBB", b, o)
        if pid:
            raise ValueError("not modbus")
        nm = MODBUS_FUNCS.get(fc & 127, f"Function {fc & 127}")
        n = c.layer("modbus", "Modbus/TCP", o, 6 + ln)
        c.f(n, "mbtcp.trans_id", "Transaction ID", tid, o, 2)
        c.f(n, "mbtcp.unit_id", "Unit ID", unit, o + 6, 1)
        c.f(n, "modbus.func_code", "Function code", fc & 127, o + 7, 1, f"{nm} ({fc & 127})")
        if fc & 128:
            c.f(n, "modbus.exception_code", "Exception code", b[o + 8], o + 8, 1)
            c.note(WARN, f"Modbus exception {b[o + 8]}")
        elif c.dport == 502 and ln >= 6 and fc in (1, 2, 3, 4, 5, 6, 15, 16):
            c.f(n, "modbus.reference_num", "Reference number", u16(b, o + 8), o + 8, 2)
            c.f(n, "modbus.word_cnt", "Data" if fc in (5, 6) else "Count", u16(b, o + 10), o + 10, 2)
        else:
            c.f(n, "modbus.data", "Data", b[o + 8:o + 6 + ln], o + 8, ln - 2)
        out.append(f"{'Query' if c.dport == 502 else 'Response'}: Trans: {tid}; Unit: {unit}; {nm}" + (" [Exception]" if fc & 128 else ""))
        o += 6 + ln
    if out:
        c.proto, c.info = "Modbus/TCP", " | ".join(out)
    return (o, 0) if o < len(b) else NOPEND


def smb(c, b, o, skip, flow):
    if skip:
        k = min(skip, len(b) - o)
        segment(c, b, o, k, "SMB2", "Data continuation")
        o += k
        if o >= len(b):
            return None, skip - k
    out, dialect = [], "SMB2"
    while o < len(b):
        if o + 4 > len(b):
            return o, 0
        ln = int.from_bytes(b[o + 1:o + 4], "big")
        p, sig = o + 4, b[o + 4:o + 8]
        if sig == b"\xfeSMB":
            if p + 64 > len(b):
                return o, 0
            cmd, st, fl = struct.unpack_from("<H", b, p + 12)[0], struct.unpack_from("<I", b, p + 8)[0], struct.unpack_from("<I", b, p + 16)[0]
            nm = SMB2_CMDS[cmd] if cmd < len(SMB2_CMDS) else f"Command {cmd}"
            n = c.layer("smb2", "SMB2 (Server Message Block Protocol version 2)", p, min(ln, len(b) - p))
            c.f(n, "smb2.cmd", "Command", cmd, p + 12, 2, f"{nm} ({cmd})")
            c.f(n, "smb2.flags.response", "Response", fl & 1, p + 16, 4)
            c.f(n, "smb2.nt_status", "NT Status", st, p + 8, 4, f"0x{st:08x}")
            c.f(n, "smb2.msg_id", "Message ID", struct.unpack_from("<Q", b, p + 24)[0], p + 24, 8)
            out.append(f"{nm} {'Response' if fl & 1 else 'Request'}")
        elif sig == b"\xfdSMB":
            c.layer("smb2", "SMB2 Encrypted", p, min(ln, len(b) - p))
            out.append("Encrypted SMB3")
        elif sig == b"\xffSMB":
            c.layer("smb", "SMB1 (Server Message Block Protocol)", p, min(ln, len(b) - p))
            c.note(WARN, "Obsolete SMBv1 in use")
            dialect = "SMB"
            out.append(f"SMB1 command 0x{b[p + 4]:02x}")
        else:
            segment(c, b, o, len(b) - o, "NBSS", "Session message / continuation")
            return NOPEND
        o += 4 + ln
    c.proto, c.info = dialect, ", ".join(out) or c.info
    return None, max(0, o - len(b))


def rdp(c, b, o, skip, flow):
    if b[o] == 3 and b[o + 1] == 0:
        n = c.layer("tpkt", "TPKT / RDP", o, len(b) - o)
        t = b[o + 5]
        c.f(n, "tpkt.length", "Length", u16(b, o + 2), o + 2, 2)
        c.f(n, "cotp.type", "COTP PDU type", t, o + 5, 1, f"0x{t:02x}")
        c.proto, c.info = "RDP", {0xE0: "Connection Request", 0xD0: "Connection Confirm", 0xF0: "Data"}.get(t, "PDU")
    else:
        c.data(b, o)
    return NOPEND


def tls_tcp(c, b, o, skip, flow):
    from .tls import tls
    return tls(c, b, o, skip, flow)


ftp, smtp = text_proto("FTP", "ftp"), text_proto("SMTP", "smtp")
pop, imap = text_proto("POP", "pop"), text_proto("IMAP", "imap")
irc = text_proto("IRC", "irc")
TCP_APPS = {"tls": tls_tcp, "http": http, "http2": http2, "ws": websocket, "ftp": ftp, "smtp": smtp, "pop": pop, "imap": imap,
            "irc": irc, "sip": sip, "ssh": ssh, "telnet": telnet, "dns": dns_tcp, "mqtt": mqtt, "modbus": modbus, "smb": smb, "rdp": rdp}
TCP_PORTS = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 587: "smtp", 53: "dns", 110: "pop", 143: "imap", 443: "tls",
             445: "smb", 502: "modbus", 554: "sip", 1883: "mqtt", 3389: "rdp", 5060: "sip", 6667: "irc", 8883: "tls",
             853: "tls", 993: "tls", 995: "tls", 465: "tls"}


def _u(name):
    def h(c, b, o):
        from . import tls
        getattr(tls, name)(c, b, o)
    return h


UDP_APPS = {"dns": dns_udp, "mdns": mdns, "llmnr": llmnr, "nbns": nbns, "dhcp": dhcp, "dhcpv6": dhcpv6, "ntp": ntp, "snmp": snmp,
            "tftp": tftp, "syslog": syslog, "stun": stun, "vxlan": vxlan, "wireguard": wireguard, "coap": coap, "ssdp": ssdp,
            "sip": sip, "quic": _u("quic"), "dtls": _u("dtls")}
UDP_PORTS = {53: dns_udp, 5353: mdns, 5355: llmnr, 137: nbns, 67: dhcp, 68: dhcp, 546: dhcpv6, 547: dhcpv6, 123: ntp, 161: snmp,
             162: snmp, 69: tftp, 514: syslog, 1900: ssdp, 4789: vxlan, 51820: wireguard, 5683: coap, 5060: sip}

````
