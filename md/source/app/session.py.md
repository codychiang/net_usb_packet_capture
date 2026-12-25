# `app/session.py`

- SHA-256: `41271d3a6e44254b0fb0849a6da74f9094ddf6df25b7c496a3cc82895bbb42ce`
- EOL: `lf`

````python
"""Capture session: packet store, live processing thread, filtered views, colouring, saving."""
import itertools
import marshal
import os
import queue
import tempfile
import threading
import time
from array import array

from .dissect import State, dissect
from .filter import FilterError, compile_filter
from .pcapio import FormatError, PcapngWriter, PcapWriter, open_any, read_capture

DEFAULT_COLORS = [
    {"name": "錯誤封包", "filter": "_ws.expert.severity == 4", "bg": "#ff8f9b", "fg": "#40060d", "on": True},
    {"name": "TCP 異常", "filter": "tcp.analysis.retransmission || tcp.analysis.fast_retransmission || tcp.analysis.lost_segment || tcp.analysis.out_of_order || tcp.analysis.zero_window || tcp.analysis.duplicate_ack", "bg": "#ffd3d3", "fg": "#7a1420", "on": True},
    {"name": "TCP RST", "filter": "tcp.flags.reset == 1", "bg": "#f2a0a5", "fg": "#3d0b10", "on": True},
    {"name": "USB 錯誤", "filter": "usb && _ws.expert.severity >= 3", "bg": "#f2a0a5", "fg": "#3d0b10", "on": True},
    {"name": "ICMP 錯誤", "filter": "icmp.type in {3, 4, 5, 11} || icmpv6.type in {1..4}", "bg": "#d3e8a8", "fg": "#22300c", "on": True},
    {"name": "ARP", "filter": "arp", "bg": "#faf0d7", "fg": "#2b2410", "on": True},
    {"name": "ICMP", "filter": "icmp || icmpv6", "bg": "#fce0ff", "fg": "#2c1430", "on": True},
    {"name": "HTTP", "filter": "http || http2 || websocket", "bg": "#e4ffc7", "fg": "#16260a", "on": True},
    {"name": "DNS", "filter": "dns || mdns || llmnr || nbns", "bg": "#d6ecff", "fg": "#0b2236", "on": True},
    {"name": "TLS / QUIC", "filter": "tls || quic || dtls", "bg": "#e8e4fb", "fg": "#1e1838", "on": True},
    {"name": "TCP SYN/FIN", "filter": "tcp.flags & 3", "bg": "#a9adb8", "fg": "#101218", "on": True},
    {"name": "TCP", "filter": "tcp", "bg": "#eceaf4", "fg": "#191825", "on": True},
    {"name": "UDP", "filter": "udp", "bg": "#dbeeff", "fg": "#0e2030", "on": True},
    {"name": "USB 控制傳輸", "filter": "usb.transfer_type == control", "bg": "#fdebcf", "fg": "#33230a", "on": True},
    {"name": "USB 儲存裝置", "filter": "usbms", "bg": "#d9f3ea", "fg": "#0b2a20", "on": True},
    {"name": "USB HID", "filter": "usbhid", "bg": "#f1e9dc", "fg": "#2a2114", "on": True},
]


class Packet:
    __slots__ = ("s", "no", "ts", "cap", "orig", "off", "iface", "proto", "src", "dst", "sport", "dport", "info", "protos", "blob",
                 "delta", "sev", "expert", "stream", "marked", "comment", "color", "color_v")

    def load(self):
        return marshal.loads(self.blob)

    def raw(self):
        return self.s.spool_read(self.off, self.cap)

    def payload(self, F=None):
        F = F or self.load()
        n = F.get("_pl", 0)
        if not n:
            return b""
        src = F.get("_frag") if F.get("_ps") else self.raw()
        o = F["_po"]
        return src[o:o + n] if src else b""

    @property
    def rel(self):
        return (self.ts - self.s.t0) / 1e9

    @property
    def iface_name(self):
        return self.s.ifaces[self.iface][0]

    @property
    def proc_name(self):
        x = self.s.stream_proc.get(self.stream)
        return x[1] if x else None

    @property
    def proc_pid(self):
        x = self.s.stream_proc.get(self.stream)
        return x[0] if x else None


class View:
    def __init__(self, s, text, sort=None, desc=False):
        self.s, self.text, self.filter = s, text, compile_filter(text)
        self.idx = array("I")
        self.upto = 0
        self.sort, self.desc = sort, desc
        self.order = None
        self.lock = threading.Lock()
        self.used = time.time()
        self.epoch = s.epoch

    def update(self, limit=None):
        with self.lock:
            if self.epoch != self.s.epoch:
                self.idx, self.upto, self.order, self.epoch = array("I"), 0, None, self.s.epoch
            pk = self.s.packets
            n = len(pk)
            if self.upto >= n:
                return
            if self.filter is None:
                self.idx.extend(range(self.upto, n))
            else:
                m, ap = self.filter.match, self.idx.append
                for i in range(self.upto, n):
                    if m(pk[i]):
                        ap(i)
            self.upto = n
            self.order = None

    def rows(self):
        if not self.sort:
            return self.idx
        if self.order is None:
            pk, k = self.s.packets, self.sort
            get = {"no": lambda p: p.no, "time": lambda p: p.ts, "src": lambda p: ip_key(p.src), "dst": lambda p: ip_key(p.dst),
                   "proto": lambda p: p.proto, "len": lambda p: p.orig, "info": lambda p: p.info, "delta": lambda p: p.delta,
                   "proc": lambda p: p.proc_name or "", "iface": lambda p: p.iface}.get(k)
            if get is None:
                def get(p):
                    v = p.load().get(k)
                    v = v[0] if type(v) is list else v
                    return (v is None, 0 if isinstance(v, (int, float)) else 1, v if v is not None else 0)
            self.order = array("I", sorted(self.idx, key=lambda i: get(pk[i]), reverse=self.desc))
        return self.order


def ip_key(a):
    p = a.split(".")
    if len(p) == 4 and all(x.isdigit() for x in p):
        return (0, tuple(map(int, p)), "")
    return (1, (), a)


class Recorder:
    """Continuously writes accepted packets to disk with optional rotation."""

    def __init__(self, folder, prefix, rotate_mb=0, keep=0):
        self.folder, self.prefix, self.rot, self.keep = folder, prefix, rotate_mb * 1048576, keep
        self.files, self.n, self.f, self.w = [], 0, None, None
        self._open()

    def _open(self):
        self.n += 1
        p = os.path.join(self.folder, f"{self.prefix}_{self.n:04d}.pcapng" if self.rot else f"{self.prefix}.pcapng")
        self.f = open(p, "wb")
        self.w = PcapngWriter(self.f)
        self.files.append(p)
        while self.keep and len(self.files) > self.keep:
            try:
                os.remove(self.files.pop(0))
            except OSError:
                pass

    def write(self, *a):
        self.w.write(*a)
        if self.rot and self.f.tell() >= self.rot:
            self.f.close()
            self._open()

    def close(self):
        self.f.close()


class Session:
    MAX_QUEUE = 200_000

    def __init__(self, colors=None):
        self.epoch = 0
        self.decode_as = {}
        self.colors = colors or [dict(c) for c in DEFAULT_COLORS]
        self.color_v = 0
        self._compile_colors()
        self.spool = None
        self.spool_lock = threading.Lock()
        self.lock = threading.RLock()
        self.sources = []
        self.queue = queue.Queue(self.MAX_QUEUE)
        self.views = {}
        self.view_ids = itertools.count(1)
        self.last_proc = 0
        self.recorder = None
        self.message = ""
        self.reset()

    # ------------------------------------------------------------ lifecycle
    def reset(self):
        with self.lock:
            self.epoch += 1
            self.packets = []
            self.ifaces = []          # (name, linktype)
            self.state = State(self.decode_as)
            self.stream_proc = {}
            self.conn_map = {}
            self.t0 = 0
            self.bytes = 0
            self.dropped = 0
            self.buckets = {}         # second -> [pkts, bytes, net bytes, usb bytes]
            self.name = "未命名擷取"
            self.path = None
            self.saved = True
            self.limits = {}
            self.started = self.stopped = None
            with self.spool_lock:
                if self.spool:
                    self.spool.close()
                self.spool = tempfile.TemporaryFile(prefix="tapline_", buffering=0)
                self.spool_end = self.tail_at = 0
                self.tail = bytearray()

    def close(self):
        self.stop()
        with self.spool_lock:
            if self.spool:
                self.spool.close()

    @property
    def running(self):
        return any(s.alive for s in self.sources)

    def add_iface(self, name, lt):
        self.ifaces.append((name, lt))
        return len(self.ifaces) - 1

    def start(self, sources, limits=None, recorder=None, name=None, append=False):
        """sources: objects with run(emit, stop_event) and .name."""
        if self.running:
            raise RuntimeError("擷取正在進行中")
        self.sources = []
        self.queue = queue.Queue(self.MAX_QUEUE)
        if not append:
            self.reset()
        self.limits = limits or {}
        self.recorder = recorder
        self.message = ""
        if name:
            self.name = name
        self.started, self.stopped = time.time(), None
        self.sources = [Runner(self, s) for s in sources]
        for r in self.sources:
            r.start()
        threading.Thread(target=self._process, args=(self.sources, self.queue), daemon=True).start()

    def stop(self):
        for r in self.sources:
            r.stop.set()
            r.source.interrupt()

    def wait(self, timeout=None):
        t = time.time()
        while self.stopped is None and self.started and (timeout is None or time.time() - t < timeout):
            time.sleep(0.01)
        return self.stopped is not None

    # ------------------------------------------------------------ processing
    def _process(self, sources, q):
        lossless = all(getattr(r.source, "lossless", False) for r in sources)
        nproc = 0
        while True:
            batch = []
            try:
                batch.append(q.get(timeout=0.1))
                while len(batch) < 1000:
                    batch.append(q.get_nowait())
            except queue.Empty:
                pass
            if batch:
                with self.lock:
                    for item in batch:
                        self._add(*item)
                lim = self.limits
                n = len(self.packets)
                why = ""
                if lim.get("packets") and n >= lim["packets"]:
                    why = f"已達封包數上限 {lim['packets']:,}"
                elif lim.get("mb") and self.bytes >= lim["mb"] * 1048576:
                    why = f"已達容量上限 {lim['mb']} MB"
                if why and not self.message:
                    self.message = why
                    self.stop()
                    if lossless:
                        break
            if self.limits.get("seconds") and time.time() - self.started >= self.limits["seconds"] and not self.message:
                self.message = f"已達時間上限 {self.limits['seconds']} 秒"
                self.stop()
            if not lossless and time.time() - nproc > 1.0:
                nproc = time.time()
                self._scan_processes()
            if not batch and not any(r.alive for r in sources) and q.empty():
                break
        errs = [r.error for r in sources if r.error]
        if errs:
            self.message = "；".join(errs)
        if self.recorder:
            self.recorder.close()
            self.recorder = None
        self.stopped = time.time()

    def _add(self, iface, ts, raw, orig, comment=""):
        lim = self.limits.get("packets")
        if lim and len(self.packets) >= lim:
            return
        no = len(self.packets) + 1
        if no == 1:
            self.t0 = ts
        name, lt = self.ifaces[iface]
        c = dissect(raw, no, ts, lt, self.state)
        p = Packet()
        p.s, p.no, p.ts, p.cap, p.orig, p.iface = self, no, ts, len(raw), orig, iface
        p.proto, p.src, p.dst, p.sport, p.dport, p.info = c.proto, c.src, c.dst, c.sport, c.dport, c.info[:400]
        p.protos, p.stream, p.expert = PROTO_CACHE.setdefault(t := tuple(c.protos), t), c.stream, c.expert or None
        p.sev = max((e[0] for e in c.expert), default=0)
        p.delta = (ts - self.packets[-1].ts) / 1e9 if self.packets else 0.0
        p.marked, p.comment, p.color, p.color_v = False, comment, None, -1
        p.blob = marshal.dumps(c.fields, 2)
        with self.spool_lock:
            p.off = self.spool_end
            self.tail += raw
            self.spool_end += len(raw)
            if len(self.tail) >= 1 << 20:
                self.spool.seek(self.tail_at)
                self.spool.write(self.tail)
                self.tail_at, self.tail = self.spool_end, bytearray()
        self.packets.append(p)
        self.bytes += orig
        self.saved = False
        b = self.buckets.setdefault(ts // 1_000_000_000, [0, 0, 0, 0])
        b[0] += 1
        b[1] += orig
        b[3 if lt in (249, 189, 220) else 2] += orig
        if c.stream and c.stream not in self.stream_proc and self.conn_map:
            self._attach_proc(p)
        if self.recorder:
            self.recorder.write((iface, name, lt), ts, raw, orig)

    def spool_read(self, off, n):
        with self.spool_lock:
            if off >= self.tail_at:      # newest packets are still in memory
                o = off - self.tail_at
                return bytes(self.tail[o:o + n])
            self.spool.seek(off)
            return self.spool.read(n)

    # ------------------------------------------------------------ process attribution
    def _attach_proc(self, p):
        k = p.stream[0]
        if k == "usb":
            return
        m = self.conn_map
        x = m.get((k, p.src, p.sport)) or m.get((k, p.dst, p.dport)) or (m.get((k, "*", p.sport)) or m.get((k, "*", p.dport)) if k == "udp" else None)
        if x:
            self.stream_proc[p.stream] = x

    def _scan_processes(self):
        try:
            import psutil
            names, m = {}, {}
            for c in psutil.net_connections("inet"):
                if not c.pid or not c.laddr:
                    continue
                if c.pid not in names:
                    try:
                        names[c.pid] = psutil.Process(c.pid).name()
                    except psutil.Error:
                        names[c.pid] = f"PID {c.pid}"
                kind = "tcp" if c.type == 1 else "udp"
                ip = c.laddr.ip
                m[(kind, "*" if ip in ("0.0.0.0", "::") else ip, c.laddr.port)] = (c.pid, names[c.pid])
        except Exception:   # process info is best effort; capture must go on
            return
        with self.lock:
            self.conn_map = m
            for p in self.packets[self.last_proc if self.last_proc <= len(self.packets) else 0:]:
                if p.stream and p.stream not in self.stream_proc:
                    self._attach_proc(p)
            self.last_proc = max(0, len(self.packets) - 2000)

    # ------------------------------------------------------------ views
    def view(self, text="", sort=None, desc=False):
        v = View(self, text, sort, desc)
        vid = str(next(self.view_ids))
        self.views[vid] = v
        if len(self.views) > 24:
            old = min(self.views, key=lambda k: self.views[k].used)
            if old != vid:
                self.views.pop(old, None)
        v.update()
        return vid, v

    def select(self, text=""):
        """Packets matching a display filter."""
        v = View(self, text)
        v.update()
        pk = self.packets
        return [pk[i] for i in v.idx]

    # ------------------------------------------------------------ colours / detail
    def _compile_colors(self):
        out = []
        for r in self.colors:
            if r.get("on"):
                try:
                    out.append((compile_filter(r["filter"]), r["bg"], r["fg"]))
                except FilterError:
                    pass
        self._crules = out

    def set_colors(self, rules):
        for r in rules:
            compile_filter(r["filter"])
        self.colors = rules
        self.color_v += 1
        self._compile_colors()

    def color_of(self, p):
        if p.color_v != self.color_v:
            p.color = next(([bg, fg] for f, bg, fg in self._crules if f and f.match(p)), None)
            p.color_v = self.color_v
        return p.color

    def detail(self, no):
        p = self.packets[no - 1]
        raw = p.raw()
        name, lt = self.ifaces[p.iface]
        c = dissect(raw, no, p.ts, lt, self.state, p.load(), True)
        return p, c

    def redissect(self):
        """Re-run every packet (after 'Decode As' changes)."""
        with self.lock:
            old, conn, proc = self.packets, self.conn_map, self.stream_proc
            self.state = State(self.decode_as)
            self.packets = []
            self.epoch += 1
            for p in old:
                c = dissect(p.raw(), p.no, p.ts, self.ifaces[p.iface][1], self.state)
                p.proto, p.src, p.dst, p.sport, p.dport, p.info = c.proto, c.src, c.dst, c.sport, c.dport, c.info[:400]
                p.protos, p.stream, p.expert = PROTO_CACHE.setdefault(t := tuple(c.protos), t), c.stream, c.expert or None
                p.sev = max((e[0] for e in c.expert), default=0)
                p.blob, p.color_v = marshal.dumps(c.fields, 2), -1
            self.packets = old

    # ------------------------------------------------------------ files
    def save(self, path, fmt="pcapng", packets=None):
        pk = self.packets[:] if packets is None else packets
        whole = packets is None
        tmp = path + ".part"
        try:
            with open(tmp, "wb") as f:
                if fmt == "pcap":
                    lts = {self.ifaces[p.iface][1] for p in pk} or {1}
                    if len(lts) > 1:
                        raise FormatError("擷取包含多種連結層類型（例如網路 + USB），請改用 pcapng 格式")
                    w = PcapWriter(f, lts.pop())
                else:
                    w = PcapngWriter(f)
                for p in pk:
                    w.write((p.iface, *self.ifaces[p.iface]), p.ts, p.raw(), p.orig, p.comment)
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
        if whole:
            self.saved, self.path, self.name = True, path, os.path.basename(path)


PROTO_CACHE = {}


class Runner(threading.Thread):
    """Runs one capture source and feeds the session queue."""

    def __init__(self, session, source):
        super().__init__(daemon=True)
        self.session, self.source, self.stop, self.error, self.done = session, source, threading.Event(), "", False
        self.q = session.queue

    @property
    def alive(self):
        return not self.done

    def run(self):
        s, q, block = self.session, self.q, getattr(self.source, "lossless", False)

        def emit(item):
            if block:
                while not self.stop.is_set():
                    try:
                        return q.put(item, timeout=0.2)
                    except queue.Full:
                        pass
            else:
                try:
                    q.put_nowait(item)
                except queue.Full:
                    s.dropped += 1
        try:
            self.source.run(s, emit, self.stop)
        except Exception as e:
            self.error = f"{self.source.name}：{e}"
        finally:
            self.done = True


class FileSource:
    lossless = True

    def __init__(self, path):
        self.path, self.name = path, os.path.basename(path)

    def interrupt(self):
        pass

    def run(self, s, emit, stop):
        with open_any(self.path) as f:
            for item in read_capture(f, s.add_iface):
                if stop.is_set():
                    return
                emit(item)

````
