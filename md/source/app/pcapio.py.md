# `app/pcapio.py`

- SHA-256: `96b870d36e52493683aea8ff5d4cdbd55c775b3941e4d26c3cb80ebeb935b2de`
- EOL: `lf`

````python
"""pcap / pcapng reading and writing."""
import gzip
import struct


class FormatError(ValueError):
    pass


def open_any(path):
    f = open(path, "rb")
    if f.read(2) == b"\x1f\x8b":
        f.close()
        f = gzip.open(path, "rb")
    f.seek(0)
    return f


def read_exact(f, n):
    """Read n bytes from a file or pipe; short only at EOF."""
    out = f.read(n)
    if out is None:
        out = b""
    while len(out) < n:
        x = f.read(n - len(out))
        if not x:
            break
        out += x
    return out


def read_capture(f, on_iface):
    """Yield (iface_id, ts_ns, raw, orig_len, comment). on_iface(name, linktype) -> iface_id."""
    head = read_exact(f, 4)
    if head == b"\x0a\x0d\x0d\x0a":
        yield from _read_ng(f, on_iface)
    elif head in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        yield from _read_pcap(f, head, on_iface)
    else:
        raise FormatError("不支援的檔案格式（支援 .pcap / .pcapng / .gz）")


def _read_pcap(f, head, on_iface):
    e = "<" if head[0] in (0xD4, 0x4D) else ">"
    mul = 1 if b"\x3c" in head else 1000
    h = read_exact(f, 20)
    if len(h) < 20:
        raise FormatError("pcap 標頭不完整")
    lt = struct.unpack(e + "HHiIII", h)[5] & 0xFFFF
    iface = on_iface("", lt)
    rec = struct.Struct(e + "IIII")
    while True:
        h = read_exact(f, 16)
        if len(h) < 16:
            return
        s, us, cap, orig = rec.unpack(h)
        if cap > 0x8000000:
            raise FormatError("封包長度異常，檔案可能損毀")
        raw = read_exact(f, cap)
        if len(raw) < cap:
            return
        yield iface, s * 1_000_000_000 + us * mul, raw, orig, ""


def _opts(b, e):
    o, out = 0, {}
    while o + 4 <= len(b):
        t, ln = struct.unpack_from(e + "HH", b, o)
        if t == 0:
            break
        out.setdefault(t, b[o + 4:o + 4 + ln])
        o += 4 + (ln + 3 & ~3)
    return out


def _read_ng(f, on_iface):
    e, ifaces, first = "<", [], True
    while True:
        if first:
            bt, first = 0x0A0D0D0A, False
        else:
            h = read_exact(f, 4)
            if len(h) < 4:
                return
            bt = struct.unpack(e + "I", h)[0]
        if bt == 0x0A0D0D0A:
            h = read_exact(f, 8)
            if len(h) < 8:
                return
            e = "<" if h[4:8] == b"\x4d\x3c\x2b\x1a" else ">"
            ln = struct.unpack(e + "I", h[:4])[0]
            read_exact(f, ln - 12)
            ifaces = []
            continue
        h = read_exact(f, 4)
        if len(h) < 4:
            return
        ln = struct.unpack(e + "I", h)[0]
        if ln < 12 or ln & 3 or ln > 0x8000000:
            raise FormatError("pcapng 區塊長度異常，檔案可能損毀")
        body = read_exact(f, ln - 8)
        if len(body) < ln - 8:
            return
        body = body[:-4]
        if bt == 1:
            lt, _, snap = struct.unpack_from(e + "HHI", body)
            o = _opts(body[8:], e)
            res = o.get(9, b"\x06")[0]
            tick = (1 << (res & 127)) if res & 128 else 10 ** res
            name = (o.get(2) or o.get(3) or b"").decode("utf-8", "replace").rstrip("\0")
            off = struct.unpack(e + "q", o[14])[0] if len(o.get(14, b"")) == 8 else 0
            ifaces.append((on_iface(name, lt), tick, off, snap))
        elif bt == 6:
            i, hi, lo, cap, orig = struct.unpack_from(e + "IIIII", body)
            if i >= len(ifaces):
                raise FormatError("pcapng 參照了不存在的介面")
            gid, tick, off, _ = ifaces[i]
            c = _opts(body[20 + (cap + 3 & ~3):], e).get(1, b"").decode("utf-8", "replace")
            yield gid, (hi << 32 | lo) * 1_000_000_000 // tick + off * 1_000_000_000, body[20:20 + cap], orig, c
        elif bt == 3 and ifaces:
            orig = struct.unpack_from(e + "I", body)[0]
            cap = min(orig, ifaces[0][3] or orig)
            yield ifaces[0][0], 0, body[4:4 + cap], orig, ""


class PcapWriter:
    def __init__(self, f, linktype, snaplen=262144):
        self.f = f
        f.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, snaplen, linktype))

    def write(self, iface, ts, raw, orig, comment=""):
        self.f.write(struct.pack("<IIII", ts // 1_000_000_000, ts % 1_000_000_000, len(raw), orig) + raw)


class PcapngWriter:
    def __init__(self, f, app="Tapline"):
        self.f = f
        self.map = {}
        self._block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + self._opt(4, app.encode()) + b"\0\0\0\0")

    @staticmethod
    def _opt(t, v):
        return struct.pack("<HH", t, len(v)) + v + b"\0" * (-len(v) % 4)

    def _block(self, t, body):
        n = len(body) + 12
        self.f.write(struct.pack("<II", t, n) + body + struct.pack("<I", n))

    def write(self, iface, ts, raw, orig, comment=""):
        """iface is (id, name, linktype); its description block is written on first use."""
        key, name, lt = iface
        i = self.map.get(key)
        if i is None:
            i = self.map[key] = len(self.map)
            self._block(1, struct.pack("<HHI", lt, 0, 0) + (self._opt(2, name.encode()[:1000]) if name else b"") + self._opt(9, b"\x09") + b"\0\0\0\0")
        body = struct.pack("<IIIII", i, ts >> 32, ts & 0xFFFFFFFF, len(raw), orig) + raw + b"\0" * (-len(raw) % 4)
        if comment:
            body += self._opt(1, comment.encode()[:60000]) + b"\0\0\0\0"
        self._block(6, body)

````
