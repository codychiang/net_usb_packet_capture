# `app/dissect/tls.py`

- SHA-256: `d97b98c552b45768f7b0b15d72243a3566b3ca19054ec32301366234886293cf`
- EOL: `lf`

````python
"""TLS / DTLS / QUIC. QUIC Initial packets are decrypted (their keys derive from the wire) to reveal SNI."""
import hashlib
import hmac
import struct

from .core import ERRORS, NOTE, WARN
from .names import TLS_ALERTS, TLS_CIPHERS, TLS_CONTENT, TLS_EXTS, TLS_GROUPS, TLS_HANDSHAKE, TLS_VERSIONS

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # still useful without it: only cert details and QUIC SNI are lost
    x509 = AESGCM = None


def u16(b, o):
    return struct.unpack_from("!H", b, o)[0]


def grease(v):
    return v & 0x0F0F == 0x0A0A and v >> 8 == v & 0xFF


def ver_name(v):
    return "GREASE" if grease(v) else TLS_VERSIONS.get(v, f"0x{v:04x}")


def tls(c, b, o, skip, flow):
    if skip:
        k = min(skip, len(b) - o)
        n = c.layer("tls", f"TLS record continuation ({k} bytes)", o, k)
        if c.build:
            c.f(n, None, "Encrypted data", b[o:o + k], o, k)
        c.proto, c.info = "TLS", "Application Data [continued]"
        o += k
        if o >= len(b):
            return None, skip - k
    out, node, started = [], None, False
    while o < len(b):
        if len(b) - o < 5:
            if not out:
                c.info += " [segment of a reassembled PDU]"
            return finish(c, out, o, 0)
        t, v, ln = struct.unpack_from("!BHH", b, o)
        if not (20 <= t <= 24 and v >> 8 == 3 and ln <= 18432):
            if not out:
                c.layer("tls", "TLS continuation data", o, len(b) - o)
                c.proto, c.info = "TLS", "Continuation Data"
            return finish(c, out, None, 0)
        if t != 23 and o + 5 + ln > len(b):
            if not out:
                c.info += " [segment of a reassembled PDU]"
            return finish(c, out, o, 0)
        if not started:
            started = True
            node = c.layer("tls", "Transport Layer Security", o, len(b) - o)
            c.proto = "TLS"
        g = c.group(node, f"TLS Record: {TLS_CONTENT[t]}, {ver_name(v)}, Length {ln}", o, min(5 + ln, len(b) - o))
        c.f(g, "tls.record.content_type", "Content type", t, o, 1, f"{TLS_CONTENT[t]} ({t})")
        c.f(g, "tls.record.version", "Version", v, o + 1, 2, ver_name(v))
        c.f(g, "tls.record.length", "Length", ln, o + 3, 2)
        if t == 22:
            out.append(handshake(c, g, b[:o + 5 + ln], o + 5))
        elif t == 21 and ln == 2:
            lv, d = b[o + 5], b[o + 6]
            nm = TLS_ALERTS.get(d, d)
            c.f(g, "tls.alert_message.level", "Level", lv, o + 5, 1, {1: "Warning", 2: "Fatal"}.get(lv, lv))
            c.f(g, "tls.alert_message.desc", "Description", d, o + 6, 1, nm)
            out.append(f"Alert ({nm})")
            if lv == 2:
                c.note(WARN, f"TLS fatal alert: {nm}")
        else:
            if t == 23 and c.build:
                c.f(g, None, "Encrypted application data", b[o + 5:o + 5 + ln], o + 5, min(ln, len(b) - o - 5))
            out.append(TLS_CONTENT[t] if t != 21 else "Encrypted Alert")
        o += 5 + ln
    return finish(c, out, None, max(0, o - len(b)))


def finish(c, out, pend, skip):
    if out:
        c.info = ", ".join(out)
    return pend, skip


def handshake(c, g, b, o):
    out = []
    while o + 4 <= len(b):
        t, ln = b[o], int.from_bytes(b[o + 1:o + 4], "big")
        if t not in TLS_HANDSHAKE or o + 4 + ln > len(b):
            return ", ".join(out + ["Encrypted Handshake Message"])
        nm = TLS_HANDSHAKE[t]
        h = c.group(g, f"Handshake Protocol: {nm}", o, 4 + ln)
        c.f(h, "tls.handshake.type", "Handshake type", t, o, 1, f"{nm} ({t})")
        c.f(h, "tls.handshake.length", "Length", ln, o + 1, 3)
        e = b[:o + 4 + ln]
        if t == 1:
            sni = client_hello(c, h, e, o + 4, "t")
            nm += f" (SNI={sni})" if sni else ""
        elif t == 2:
            server_hello(c, h, e, o + 4)
        elif t == 11:
            certs(c, h, e, o + 4)
        out.append(nm)
        o += 4 + ln
    return ", ".join(out)


def client_hello(c, n, b, o, transport):
    """Parse a ClientHello body; adds SNI/ALPN/JA3/JA4 fields. Returns the SNI."""
    v = u16(b, o)
    c.f(n, "tls.handshake.version", "Version", v, o, 2, ver_name(v))
    c.f(n, "tls.handshake.random", "Random", b[o + 2:o + 34], o + 2, 32)
    p = o + 34
    c.f(n, "tls.handshake.session_id_length", "Session ID length", b[p], p, 1)
    p += 1 + b[p]
    cl = u16(b, p)
    ciphers = [u16(b, i) for i in range(p + 2, p + 2 + cl, 2)]
    g = c.group(n, f"Cipher suites ({len(ciphers)})", p, cl + 2)
    for i, x in enumerate(ciphers):
        c.f(g, "tls.handshake.ciphersuite", "Cipher suite", x, p + 2 + i * 2, 2, f"{'GREASE' if grease(x) else TLS_CIPHERS.get(x, 'Unknown')} (0x{x:04x})")
    p += 2 + cl
    p += 1 + b[p]
    exts, sni, alpn, vers, groups, pf, sigs = [], "", [], [], [], [], []
    if p + 2 <= len(b):
        p += 2
        while p + 4 <= len(b):
            t, ln = u16(b, p), u16(b, p + 2)
            d = p + 4
            exts.append(t)
            x = c.group(n, f"Extension: {'GREASE' if grease(t) else TLS_EXTS.get(t, 'unknown')} (len={ln})", p, ln + 4)
            c.f(x, "tls.handshake.extension.type", "Type", t, p, 2)
            if t == 0 and ln > 5:
                sni = b[d + 5:d + 5 + u16(b, d + 3)].decode("ascii", "replace")
                c.f(x, "tls.handshake.extensions_server_name", "Server Name", sni, d + 5, len(sni))
            elif t == 16:
                q = d + 2
                while q < d + ln:
                    s = b[q + 1:q + 1 + b[q]].decode("latin1")
                    alpn.append(s)
                    c.f(x, "tls.handshake.extensions_alpn_str", "ALPN protocol", s, q, len(s) + 1)
                    q += 1 + b[q]
            elif t == 43:
                for q in range(d + 1, d + 1 + b[d], 2):
                    vers.append(u16(b, q))
                    c.f(x, "tls.handshake.extensions.supported_version", "Supported version", vers[-1], q, 2, ver_name(vers[-1]))
            elif t == 10:
                for q in range(d + 2, d + ln, 2):
                    groups.append(u16(b, q))
                    c.f(x, "tls.handshake.extensions_supported_group", "Group", groups[-1], q, 2, "GREASE" if grease(groups[-1]) else TLS_GROUPS.get(groups[-1], f"0x{groups[-1]:04x}"))
            elif t == 11:
                pf = list(b[d + 1:d + 1 + b[d]])
            elif t == 13:
                sigs = [u16(b, q) for q in range(d + 2, d + ln, 2)]
            elif t == 0xFE0D:
                c.f(x, "tls.ech", "Encrypted ClientHello present", 1, d, ln)
            p = d + ln

    def j(xs):
        return "-".join(str(x) for x in xs if not grease(x))
    ja3 = f"{v},{j(ciphers)},{j(exts)},{j(groups)},{'-'.join(map(str, pf))}"
    c.f(n, "tls.handshake.ja3", "JA3", hashlib.md5(ja3.encode(), usedforsecurity=False).hexdigest())
    c.f(n, "tls.handshake.ja4", "JA4", ja4(transport, v, ciphers, exts, alpn, vers, sigs))
    top = max([x for x in vers if not grease(x)] or [v])
    if top < 0x0303:
        c.note(WARN, f"Client only offers obsolete {ver_name(top)}")
    return sni


def ja4(transport, v, ciphers, exts, alpn, vers, sigs):
    cs, ex = [x for x in ciphers if not grease(x)], [x for x in exts if not grease(x)]
    top = max([x for x in vers if not grease(x)] or [v])
    vs = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}.get(top, "00")
    a = alpn[0] if alpn else ""
    a = a[0] + a[-1] if a else "00"

    def h(s):
        return hashlib.sha256(s.encode()).hexdigest()[:12] if s else "0" * 12
    e = ",".join(f"{x:04x}" for x in sorted(ex) if x not in (0, 16))
    if sigs:
        e += "_" + ",".join(f"{x:04x}" for x in sigs)
    return f"{transport}{vs}{'d' if 0 in ex else 'i'}{min(len(cs), 99):02d}{min(len(ex), 99):02d}{a}_{h(','.join(f'{x:04x}' for x in sorted(cs)))}_{h(e)}"


def server_hello(c, n, b, o):
    v = u16(b, o)
    c.f(n, "tls.handshake.version", "Version", v, o, 2, ver_name(v))
    rnd = b[o + 2:o + 34]
    c.f(n, "tls.handshake.random", "Random", rnd, o + 2, 32)
    p = o + 35 + b[o + 34]
    cs = u16(b, p)
    c.f(n, "tls.handshake.ciphersuite", "Cipher suite", cs, p, 2, f"{TLS_CIPHERS.get(cs, 'Unknown')} (0x{cs:04x})")
    p += 3
    sel = v
    if p + 2 <= len(b):
        p += 2
        while p + 4 <= len(b):
            t, ln = u16(b, p), u16(b, p + 2)
            x = c.group(n, f"Extension: {TLS_EXTS.get(t, 'unknown')} (len={ln})", p, ln + 4)
            c.f(x, "tls.handshake.extension.type", "Type", t, p, 2)
            if t == 43:
                sel = u16(b, p + 4)
                c.f(x, "tls.handshake.extensions.supported_version", "Supported version", sel, p + 4, 2, ver_name(sel))
            elif t == 16:
                s = b[p + 7:p + 7 + b[p + 6]].decode("latin1")
                c.f(x, "tls.handshake.extensions_alpn_str", "ALPN protocol", s, p + 7, len(s))
            elif t == 51 and ln >= 2:
                gp = u16(b, p + 4)
                c.f(x, "tls.handshake.extensions_key_share_group", "Key share group", gp, p + 4, 2, TLS_GROUPS.get(gp, f"0x{gp:04x}"))
            p += 4 + ln
    c.f(n, "tls.negotiated_version", "Negotiated version", sel, 0, 0, ver_name(sel))
    if sel < 0x0303:
        c.note(WARN, f"Obsolete {ver_name(sel)} negotiated")


def certs(c, n, b, o):
    end = o + 3 + int.from_bytes(b[o:o + 3], "big")
    p = o + 3
    i = 0
    while p + 3 <= min(end, len(b)) and i < 10:
        ln = int.from_bytes(b[p:p + 3], "big")
        g = c.group(n, f"Certificate #{i + 1} ({ln} bytes)", p, ln + 3)
        if x509:
            try:
                x = x509.load_der_x509_certificate(b[p + 3:p + 3 + ln])
                c.f(g, "x509.subject", "Subject", x.subject.rfc4514_string(), p + 3, ln)
                c.f(g, "x509.issuer", "Issuer", x.issuer.rfc4514_string(), p + 3, ln)
                c.f(g, "x509.serial", "Serial", f"{x.serial_number:x}", p + 3, ln)
                c.f(g, "x509.not_before", "Not before", str(x.not_valid_before_utc), p + 3, ln)
                c.f(g, "x509.not_after", "Not after", str(x.not_valid_after_utc), p + 3, ln)
                if x.not_valid_after_utc.timestamp() < c.ts / 1e9:
                    c.note(WARN, "Expired certificate")
            except Exception as e:  # malformed certificates raise many different types
                c.f(g, None, "Unparsable certificate", str(e)[:120], p + 3, ln)
        p += 3 + ln
        i += 1


def dtls(c, b, o):
    n = c.layer("dtls", "Datagram Transport Layer Security", o, len(b) - o)
    out = []
    while o + 13 <= len(b):
        t, v, ln = b[o], u16(b, o + 1), u16(b, o + 11)
        nm = TLS_CONTENT.get(t, f"Type {t}")
        if t == 22 and o + 13 < len(b) and u16(b, o + 3) == 0:
            nm = TLS_HANDSHAKE.get(b[o + 13], nm)
        g = c.group(n, f"DTLS Record: {nm}, {ver_name(v)}", o, 13 + ln)
        c.f(g, "dtls.record.content_type", "Content type", t, o, 1)
        c.f(g, "dtls.record.version", "Version", v, o + 1, 2, ver_name(v))
        out.append(nm)
        o += 13 + ln
    c.proto, c.info = "DTLS", ", ".join(out)


# ---------------------------------------------------------------- QUIC
QV1, QV2 = 1, 0x6B3343CF
SALT = {QV1: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), QV2: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")}


def looks_quic(b, o, sp, dp):
    b0 = b[o]
    if b0 & 0x80 and len(b) - o >= 7:
        v = struct.unpack_from("!I", b, o + 1)[0]
        return (v in SALT or v >> 8 == 0xFF0000 or v == 0 and 443 in (sp, dp)) and b[o + 5] <= 20
    return b0 & 0x40 and 443 in (sp, dp) and len(b) - o > 20


def varint(b, o):
    k = 1 << (b[o] >> 6)
    return int.from_bytes(b[o:o + k], "big") & ((1 << (8 * k - 2)) - 1), o + k


def _expand(secret, label, n):
    info = struct.pack("!HB", n, len(label) + 6) + b"tls13 " + label + b"\0"
    return hmac.digest(secret, info + b"\1", "sha256")[:n]


def quic_open(b, pn_off, end, ver, dcid, client, start):
    """Remove header protection and decrypt an Initial packet; returns plaintext or None."""
    sec = hmac.digest(SALT[ver], dcid, "sha256")
    sec = _expand(sec, b"client in" if client else b"server in", 32)
    pre = b"quicv2 " if ver == QV2 else b"quic "
    key, iv, hp = _expand(sec, pre + b"key", 16), _expand(sec, pre + b"iv", 12), _expand(sec, pre + b"hp", 16)
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = enc.update(b[pn_off + 4:pn_off + 20])
    b0 = b[start] ^ (mask[0] & 0x0F)
    k = (b0 & 3) + 1
    pn = bytes(x ^ y for x, y in zip(b[pn_off:pn_off + k], mask[1:]))
    aad = bytes([b0]) + b[start + 1:pn_off] + pn
    nonce = bytes(x ^ y for x, y in zip(iv, pn.rjust(12, b"\0")))
    try:
        return AESGCM(key).decrypt(nonce, bytes(b[pn_off + k:end]), aad)
    except Exception:  # InvalidTag: not decryptable with these keys
        return None


def quic(c, b, o):
    c.proto = "QUIC"
    if not b[o] & 0x80:
        n = c.layer("quic", "QUIC IETF (short header)", o, len(b) - o)
        c.f(n, "quic.header_form", "Header form", 0, o, 1, "Short Header")
        c.info = "Protected Payload (KP0)"
        return
    out, sni_txt = [], ""
    names1, names2 = ["Initial", "0-RTT", "Handshake", "Retry"], ["Retry", "Initial", "0-RTT", "Handshake"]
    while o < len(b) and b[o] & 0x80:
        s, ver = o, struct.unpack_from("!I", b, o + 1)[0]
        dl = b[o + 5]
        dcid = b[o + 6:o + 6 + dl]
        p = o + 6 + dl
        scid = b[p + 1:p + 1 + b[p]]
        p += 1 + b[p]
        ty = "Version Negotiation" if ver == 0 else (names2 if ver == QV2 else names1)[b[o] >> 4 & 3]
        end, tok = len(b), 0
        if ty in ("Initial", "0-RTT", "Handshake"):
            if ty == "Initial":
                tok, p = varint(b, p)
                p += tok
            ln, p = varint(b, p)
            end = min(len(b), p + ln)
        n = c.layer("quic", f"QUIC IETF, {ty}", s, end - s)
        c.f(n, "quic.header_form", "Header form", 1, s, 1, "Long Header")
        c.f(n, "quic.version", "Version", ver, s + 1, 4, {1: "1", QV2: "2"}.get(ver, f"0x{ver:08x}"))
        c.f(n, "quic.long.packet_type", "Packet type", ty, s, 1)
        c.f(n, "quic.dcid", "Destination connection ID", dcid.hex(), s + 6, dl)
        c.f(n, "quic.scid", "Source connection ID", scid.hex(), s + 7 + dl, len(scid))
        out.append(ty)
        if ty == "Initial" and AESGCM and ver in SALT and end - p >= 20:
            hello = c.remember("_qch", lambda: _quic_hello(c, b, p, end, ver, dcid, s))
            if hello and not sni_txt:
                src_i = c.src_i
                c.add_source("Decrypted QUIC CRYPTO", hello)
                sni = client_hello(c, c.layer("tls", "TLS Client Hello (decrypted QUIC Initial)", 0, len(hello)), hello, 4, "q")
                c.src_i = src_i
                sni_txt = f", Client Hello (SNI={sni})"
        o = end
        if ty in ("Retry", "Version Negotiation"):
            break
    c.proto, c.info = "QUIC", ", ".join(out) + sni_txt


def _quic_hello(c, b, p, end, ver, dcid, s):
    st = c.state.quic
    key = c.stream
    q = st.get(key)
    if q is None:
        if len(b) < 1000:
            return None
        q = st[key] = {"dcid": dcid, "cli": (c.src, c.sport), "cr": {}, "done": False}
    if q["done"] or (c.src, c.sport) != q["cli"]:
        return None
    pt = quic_open(b, p, end, ver, q["dcid"], True, s)
    if pt is None and dcid != q["dcid"]:   # new connection on the same 5-tuple
        pt = quic_open(b, p, end, ver, dcid, True, s)
        if pt is not None:
            q["dcid"], q["cr"] = dcid, {}
    if pt is None:
        return None
    o, cr = 0, q["cr"]
    try:
        while o < len(pt):
            t = pt[o]
            if t in (0, 1):
                o += 1
            elif t == 6:
                off, o = varint(pt, o + 1)
                ln, o = varint(pt, o)
                cr[off] = pt[o:o + ln]
                o += ln
            elif t in (2, 3):
                _, o = varint(pt, o + 1)
                _, o = varint(pt, o)
                cnt, o = varint(pt, o)
                for _ in range(1 + 2 * cnt + (3 if t == 3 else 0)):
                    _, o = varint(pt, o)
            else:
                break
    except ERRORS:
        return None
    out = bytearray()
    for off in sorted(cr):
        if off > len(out):
            return None
        out[off:off + len(cr[off])] = cr[off]
    if len(out) < 4 or out[0] != 1 or len(out) < 4 + int.from_bytes(out[1:4], "big"):
        return None
    q["done"] = True
    q["cr"] = {}
    return bytes(out[:4 + int.from_bytes(out[1:4], "big")])

````
