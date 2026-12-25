# `app/dissect/core.py`

- SHA-256: `a1781de37b359cf12c5b157b8dab85129aed7b7dc519b169e5369f0cf87fd268`
- EOL: `lf`

````python
"""Dissection context.

Every packet goes through the same dissector code twice at most:
  * once on arrival (build=False) - collects flat fields + summary, mutates stream State
  * again when the user opens it (build=True, prior=<stored fields>) - builds the detail tree and
    reads anything that depends on earlier packets from `prior` instead of State.
"""
import struct

WARN, NOTE, CHAT, ERROR = 3, 2, 1, 4
MAX_VALUES = 64


class Node:
    __slots__ = ("key", "label", "off", "len", "src", "kids", "val")

    def __init__(self, key, label, off, ln, src, val=None):
        self.key, self.label, self.off, self.len, self.src, self.val = key, label, off, ln, src, val
        self.kids = []

    def to_json(self):
        v = self.val
        if isinstance(v, (bytes, bytearray)):
            v = v[:256].hex(":")
        d = {"k": self.key, "t": self.label, "o": self.off, "n": self.len, "s": self.src}
        if v is not None:
            d["v"] = v
        if self.kids:
            d["c"] = [k.to_json() for k in self.kids]
        return d


class State:
    """Everything remembered across packets of one capture."""

    def __init__(self, decode_as=None):
        self.tcp = {}
        self.tcp_count = 0
        self.udp = {}
        self.quic = {}
        self.dns = {}
        self.frags = {}
        self.usb_irp = {}
        self.usb_dev = {}      # (bus, addr) -> UsbDev
        self.hosts = {}        # ip -> learned name
        self.decode_as = decode_as or {}   # "tcp/8081" -> "http"


class Ctx:
    __slots__ = ("raw", "no", "ts", "state", "prior", "build", "fields", "protos", "root", "sources", "src_i",
                 "info", "proto", "src", "dst", "sport", "dport", "expert", "stream")

    def __init__(self, raw, no, ts, state, prior=None, build=False):
        self.raw, self.no, self.ts, self.state, self.prior, self.build = raw, no, ts, state, prior, build
        self.fields = {}
        self.protos = []
        self.root = []
        self.sources = [("Frame", raw)]
        self.src_i = 0
        self.info = ""
        self.proto = "Data"
        self.src = self.dst = ""
        self.sport = self.dport = 0
        self.expert = []
        self.stream = None

    def layer(self, key, label, off, ln):
        self.protos.append(key)
        if not self.build:
            return None
        n = Node(key, label, off, ln, self.src_i)
        self.root.append(n)
        return n

    def f(self, parent, key, name, value, off=0, ln=0, disp=None):
        """Record a field; `key` of None makes it display-only."""
        if key:
            fl = self.fields
            old = fl.get(key)
            if old is None:
                fl[key] = value
            elif type(old) is list:
                if len(old) < MAX_VALUES:
                    old.append(value)
            else:
                fl[key] = [old, value]
        if not self.build:
            return None
        if disp is None:
            disp = value[:64].hex(" ") + (" …" if len(value) > 64 else "") if isinstance(value, bytes) else value
        n = Node(key, f"{name}: {disp}" if disp != "" else name, off, ln, self.src_i, value if key else None)
        if parent is not None:
            parent.kids.append(n)
        return n

    def group(self, parent, label, off=0, ln=0):
        if not self.build:
            return None
        n = Node(None, label, off, ln, self.src_i)
        parent.kids.append(n)
        return n

    def remember(self, key, fn):
        """Value derived from State on first pass, replayed from `prior` afterwards."""
        v = fn() if self.prior is None else self.prior.get(key)
        if v is not None:
            self.fields[key] = v
        return v

    def add_source(self, name, data):
        self.sources.append((name, data))
        self.src_i = len(self.sources) - 1

    def note(self, sev, msg):
        self.expert.append((sev, msg))

    def data(self, b, o, label="Data"):
        n = len(b) - o
        if n <= 0:
            return
        node = self.layer("data", f"{label} ({n} bytes)", o, n)
        self.f(node, "data.len", "Length", n, o, n)
        if self.build:
            self.f(node, None, "Data", b[o:], o, n)


ERRORS = (struct.error, IndexError, ValueError, KeyError, TypeError, OverflowError)


def printable(b, limit=200):
    return "".join(chr(x) if 32 <= x < 127 else "." for x in b[:limit])

````
