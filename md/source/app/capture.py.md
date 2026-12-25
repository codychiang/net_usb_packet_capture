# `app/capture.py`

- SHA-256: `460fccb1bfe7475c7801a0708f53de3c2af84c9b0993d0324961c1b543c98d85`
- EOL: `lf`

````python
"""Live capture back-ends: libpcap/Npcap (ctypes), Windows raw sockets, USBPcap."""
import ctypes as C
import ctypes.util
import os
import re
import socket
import subprocess
import sys
import time

import psutil

from .pcapio import read_capture

WIN = sys.platform == "win32"
NOWIN = 0x08000000 if WIN else 0


def is_admin():
    if WIN:
        return bool(C.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


# ---------------------------------------------------------------- libpcap
class timeval(C.Structure):
    _fields_ = [("sec", C.c_long), ("usec", C.c_long)]


class pkthdr(C.Structure):
    _fields_ = [("ts", timeval), ("caplen", C.c_uint32), ("len", C.c_uint32)]


class sockaddr(C.Structure):
    _fields_ = [("family", C.c_ushort), ("data", C.c_ubyte * 26)]


class pcap_addr(C.Structure):
    pass


pcap_addr._fields_ = [("next", C.POINTER(pcap_addr)), ("addr", C.POINTER(sockaddr)), ("netmask", C.c_void_p),
                      ("broadaddr", C.c_void_p), ("dstaddr", C.c_void_p)]


class pcap_if(C.Structure):
    pass


pcap_if._fields_ = [("next", C.POINTER(pcap_if)), ("name", C.c_char_p), ("description", C.c_char_p),
                    ("addresses", C.POINTER(pcap_addr)), ("flags", C.c_uint32)]


class bpf_program(C.Structure):
    _fields_ = [("bf_len", C.c_uint), ("bf_insns", C.c_void_p)]


class pcap_stat(C.Structure):
    _fields_ = [("recv", C.c_uint), ("drop", C.c_uint), ("ifdrop", C.c_uint), ("extra", C.c_uint * 8)]


_lib = None


def pcap_lib(retry=True):
    """Load Npcap/libpcap; None when absent. Re-probes so a fresh install is picked up without restart."""
    global _lib
    if _lib is not None:
        return _lib
    try:
        if WIN:
            d = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap")
            if not os.path.exists(os.path.join(d, "wpcap.dll")):
                return None
            os.add_dll_directory(d)
            lib = C.CDLL(os.path.join(d, "wpcap.dll"))
        else:
            lib = C.CDLL(ctypes.util.find_library("pcap") or "libpcap.so.1")
    except OSError:
        return None
    P, S, I = C.c_void_p, C.c_char_p, C.c_int
    sig = {"pcap_findalldevs": (I, [C.POINTER(C.POINTER(pcap_if)), S]), "pcap_freealldevs": (None, [C.POINTER(pcap_if)]),
           "pcap_create": (P, [S, S]), "pcap_set_snaplen": (I, [P, I]), "pcap_set_promisc": (I, [P, I]),
           "pcap_set_timeout": (I, [P, I]), "pcap_set_buffer_size": (I, [P, I]), "pcap_activate": (I, [P]),
           "pcap_geterr": (S, [P]), "pcap_close": (None, [P]), "pcap_datalink": (I, [P]), "pcap_breakloop": (None, [P]),
           "pcap_next_ex": (I, [P, C.POINTER(C.POINTER(pkthdr)), C.POINTER(P)]), "pcap_stats": (I, [P, C.POINTER(pcap_stat)]),
           "pcap_compile": (I, [P, C.POINTER(bpf_program), S, I, C.c_uint32]), "pcap_setfilter": (I, [P, C.POINTER(bpf_program)]),
           "pcap_freecode": (None, [C.POINTER(bpf_program)]), "pcap_open_dead": (P, [I, I]), "pcap_lib_version": (S, [])}
    for n, (r, a) in sig.items():
        f = getattr(lib, n)
        f.restype, f.argtypes = r, a
    _lib = lib
    return lib


def pcap_version():
    lib = pcap_lib()
    return lib.pcap_lib_version().decode("utf-8", "replace") if lib else None


def check_bpf(expr, lt=1):
    """Return an error message, or None when valid / not checkable."""
    lib = pcap_lib()
    if not lib or not expr:
        return None
    h = lib.pcap_open_dead(lt, 65535)
    prog = bpf_program()
    try:
        if lib.pcap_compile(h, C.byref(prog), expr.encode(), 1, 0xFFFFFFFF):
            return lib.pcap_geterr(h).decode("utf-8", "replace")
        lib.pcap_freecode(C.byref(prog))
        return None
    finally:
        lib.pcap_close(h)


def _pcap_devs():
    lib = pcap_lib()
    if not lib:
        return []
    head, err = C.POINTER(pcap_if)(), C.create_string_buffer(256)
    if lib.pcap_findalldevs(C.byref(head), err):
        return []
    out, p = [], head
    while p:
        d, addrs, a = p.contents, [], p.contents.addresses
        while a:
            sa = a.contents.addr
            if sa:
                raw = bytes(sa.contents.data)
                if sa.contents.family == 2:
                    addrs.append(socket.inet_ntoa(raw[2:6]))
                elif sa.contents.family == socket.AF_INET6:
                    addrs.append(socket.inet_ntop(socket.AF_INET6, raw[6:22]))
            a = a.contents.next
        out.append({"dev": d.name.decode(), "desc": (d.description or b"").decode("utf-8", "replace"), "addrs": addrs, "flags": d.flags})
        p = d.next
    lib.pcap_freealldevs(head)
    return out


class PcapSource:
    def __init__(self, dev, name, bpf="", promisc=True, snaplen=262144, buffer_mb=16):
        self.dev, self.name, self.bpf, self.promisc, self.snaplen, self.buf = dev, name, bpf, promisc, snaplen, buffer_mb

    def interrupt(self):
        pass    # pcap_next_ex returns at least every 100 ms, so the stop event is enough

    def run(self, s, emit, stop):
        lib = pcap_lib()
        if not lib:
            raise RuntimeError("未安裝 Npcap / libpcap")
        err = C.create_string_buffer(256)
        h = lib.pcap_create(self.dev.encode(), err)
        if not h:
            raise RuntimeError(err.value.decode("utf-8", "replace"))
        try:
            lib.pcap_set_snaplen(h, self.snaplen)
            lib.pcap_set_promisc(h, int(self.promisc))
            lib.pcap_set_timeout(h, 100)
            lib.pcap_set_buffer_size(h, self.buf * 1048576)
            r = lib.pcap_activate(h)
            if r < 0:
                raise RuntimeError(lib.pcap_geterr(h).decode("utf-8", "replace") or f"pcap_activate = {r}")
            if self.bpf:
                prog = bpf_program()
                if lib.pcap_compile(h, C.byref(prog), self.bpf.encode(), 1, 0xFFFFFFFF):
                    raise RuntimeError("擷取過濾器錯誤：" + lib.pcap_geterr(h).decode("utf-8", "replace"))
                lib.pcap_setfilter(h, C.byref(prog))
                lib.pcap_freecode(C.byref(prog))
            i = s.add_iface(self.name, lib.pcap_datalink(h))
            hdr, data = C.POINTER(pkthdr)(), C.c_void_p()
            st, last, seen = pcap_stat(), time.time(), 0
            while not stop.is_set():
                r = lib.pcap_next_ex(h, C.byref(hdr), C.byref(data))
                if r == 1:
                    k = hdr.contents
                    emit((i, (k.ts.sec & 0xFFFFFFFF if WIN else k.ts.sec) * 1_000_000_000 + k.ts.usec * 1000, C.string_at(data, k.caplen), k.len))
                elif r < 0:
                    raise RuntimeError(lib.pcap_geterr(h).decode("utf-8", "replace"))
                if time.time() - last > 1:
                    last = time.time()
                    if lib.pcap_stats(h, C.byref(st)) == 0:
                        s.dropped += max(0, st.drop - seen)
                        seen = st.drop
        finally:
            lib.pcap_close(h)


# ---------------------------------------------------------------- raw socket (no driver)
class RawSource:
    """Windows SIO_RCVALL: IPv4 only, needs Administrator, no link-layer header."""

    def __init__(self, ip, name):
        self.ip, self.name = ip, name

    def interrupt(self):
        pass

    def run(self, s, emit, stop):
        try:
            k = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        except PermissionError:
            raise RuntimeError("Raw Socket 需要系統管理員權限") from None
        with k:
            k.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
            k.bind((self.ip, 0))
            k.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            k.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            k.settimeout(0.2)
            i = s.add_iface(self.name, 101)
            try:
                while not stop.is_set():
                    try:
                        raw = k.recv(65535)
                    except TimeoutError:
                        continue
                    emit((i, time.time_ns(), raw, len(raw)))
            finally:
                k.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)


# ---------------------------------------------------------------- USBPcap
def usbpcap_cmd():
    for base in (os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramW6432", "")):
        for sub in ("USBPcap", r"Wireshark\extcap"):
            p = os.path.join(base, sub, "USBPcapCMD.exe")
            if base and os.path.exists(p):
                return p
    return None


def usbpcap_devs():
    cmd = usbpcap_cmd()
    if not cmd:
        return []
    try:
        out = subprocess.run([cmd, "--extcap-interfaces"], capture_output=True, timeout=8, creationflags=NOWIN).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired):
        return []
    return re.findall(r"interface \{value=([^}]+)\}\{display=([^}]+)\}", out)


class UsbPcapSource:
    def __init__(self, dev, name, snaplen=65535, buffer_mb=16, devices=""):
        self.dev, self.name, self.snaplen, self.buf, self.devices, self.p = dev, name, snaplen, buffer_mb, devices, None

    def interrupt(self):
        if self.p and self.p.poll() is None:
            self.p.terminate()

    def argv(self):
        a = [usbpcap_cmd(), "-d", self.dev, "-o", "-", "-s", str(self.snaplen), "-b", str(min(self.buf, 128) * 1048576), "--inject-descriptors"]
        return a + (["--devices", self.devices] if self.devices else ["--capture-from-all-devices"])

    def run(self, s, emit, stop):
        if not is_admin():
            raise RuntimeError("USB 擷取需要系統管理員權限，請以管理員身分重新啟動")
        self.p = subprocess.Popen(self.argv(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=NOWIN)
        got = 0
        try:
            if stop.is_set():
                return
            for item in read_capture(self.p.stdout, lambda n, lt: s.add_iface(self.name, lt)):
                got += 1
                emit(item)
                if stop.is_set():
                    break
        except ValueError:
            if not stop.is_set():
                self.interrupt()
                raise RuntimeError("USBPcap 未輸出資料：" + (self.p.stderr.read().decode("utf-8", "replace").strip()[:200] or "驅動可能尚未啟用（安裝後需重新開機）")) from None
        finally:
            self.interrupt()
        if not stop.is_set():
            raise RuntimeError("USBPcap 程序意外結束")


# ---------------------------------------------------------------- interface list
def interfaces():
    out, admin = [], is_admin()
    nics, stats = psutil.net_if_addrs(), psutil.net_if_stats()
    by_ip = {a.address.split("%")[0]: n for n, xs in nics.items() for a in xs if a.family in (socket.AF_INET, socket.AF_INET6)}
    for d in _pcap_devs():
        if d["dev"].startswith("usbmon"):
            out.append({"id": "pcap:" + d["dev"], "kind": "usb", "name": d["dev"], "desc": d["desc"], "addrs": [], "up": True, "ready": True})
            continue
        fr = next((by_ip[a] for a in d["addrs"] if a in by_ip), None)
        loop = "Loopback" in d["dev"] or d["dev"] == "lo"
        up = loop or (stats[fr].isup if fr in stats else bool(d["addrs"]))
        out.append({"id": "pcap:" + d["dev"], "kind": "loopback" if loop else "net", "name": fr or ("Loopback" if loop else d["desc"] or d["dev"]),
                    "desc": d["desc"], "addrs": d["addrs"], "up": up, "ready": True, "engine": "Npcap" if WIN else "libpcap", "nic": fr})
    if WIN:
        for n, xs in nics.items():
            for a in xs:
                if a.family == socket.AF_INET and (n in stats and stats[n].isup):
                    out.append({"id": "raw:" + a.address, "kind": "raw", "name": n, "desc": "免驅動 Raw Socket（僅 IPv4，無乙太網路標頭）",
                                "addrs": [a.address], "up": True, "ready": admin, "why": "" if admin else "需要管理員權限", "engine": "Raw Socket", "nic": n})
        for dev, disp in usbpcap_devs():
            out.append({"id": "usb:" + dev, "kind": "usb", "name": disp, "desc": "USB 根集線器", "addrs": [], "up": True, "ready": admin,
                        "why": "" if admin else "需要管理員權限", "engine": "USBPcap"})
    out.append({"id": "demo:mixed", "kind": "demo", "name": "模擬流量", "desc": "內建的合成網路 + USB 封包，不接觸真實介面", "addrs": [], "up": True,
                "ready": True, "engine": "Demo"})
    order = {"net": 0, "loopback": 1, "usb": 2, "raw": 3, "demo": 4}
    out.sort(key=lambda x: (order[x["kind"]], not x["up"]))
    return out


def nic_counters():
    return {n: [c.bytes_recv + c.bytes_sent, c.packets_recv + c.packets_sent] for n, c in psutil.net_io_counters(pernic=True).items()}


def make_source(iid, name, opt):
    kind, _, dev = iid.partition(":")
    snap, buf = int(opt.get("snaplen") or 262144), int(opt.get("buffer") or 16)
    if kind == "pcap":
        return PcapSource(dev, name, "" if dev.startswith("usbmon") else opt.get("bpf", ""), opt.get("promisc", True), snap, buf)
    if kind == "raw":
        if opt.get("bpf"):
            raise ValueError("Raw Socket 不支援 BPF 擷取過濾器；請清空它，改用顯示過濾器，或安裝 Npcap")
        return RawSource(dev, name)
    if kind == "usb":
        dv = str(opt.get("usb_devices") or "").replace(" ", "")
        if dv and not re.fullmatch(r"\d{1,3}(,\d{1,3})*", dv):
            raise ValueError("USB 裝置位址格式應為以逗號分隔的數字，例如 3,5")
        return UsbPcapSource(dev, name, min(snap, 262144), buf, dv)
    if kind == "demo":
        from .demo import DemoSource
        return DemoSource()
    raise ValueError(f"未知的介面 {iid}")

````
