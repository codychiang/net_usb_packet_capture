# `app/dissect/net.py`

- SHA-256: `04b08a3d6151845b74bbdbd029a034a834ba2094dafbd35072094130385c406a`
- EOL: `lf`

````python
"""Link, network and transport layers."""
import struct
from collections import deque
from functools import lru_cache
from socket import AF_INET6, inet_ntoa, inet_ntop

from . import apps
from .core import CHAT, ERROR, ERRORS, NOTE, WARN
from .names import ETHERTYPES, ICMP6_TYPES, ICMP_TYPES, ICMP_UNREACH, IP_PROTOS, OUI

ip4s = lru_cache(65536)(inet_ntoa)
ip6s = lru_cache(65536)(lambda b: inet_ntop(AF_INET6, b))
macs = lru_cache(16384)(lambda b: b.hex(":"))
u16 = struct.Struct("!H").unpack_from
u32 = struct.Struct("!I").unpack_from

LINKTYPES = {0: "NULL", 1: "Ethernet", 12: "Raw IP", 14: "Raw IP", 101: "Raw IP", 108: "Loopback", 113: "Linux SLL",
             127: "802.11 Radiotap", 105: "802.11", 189: "USB Linux", 220: "USB Linux (mmapped)", 228: "Raw IPv4",
             229: "Raw IPv6", 249: "USBPcap", 276: "Linux SLL2"}


def mac_label(m):
    v = OUI.get(m[:8])
    return f"{m} ({v})" if v else "Broadcast (ff:ff:ff:ff:ff:ff)" if m == "ff:ff:ff:ff:ff:ff" else m


# ---------------------------------------------------------------- link layer
def link(c, b, lt):
    if lt == 1:
        ethernet(c, b, 0)
    elif lt in (101, 12, 14, 228, 229):
        raw_ip(c, b, 0)
    elif lt in (0, 108):
        fam = int.from_bytes(b[:4], "little" if lt == 0 else "big")
        n = c.layer("null", "Null/Loopback", 0, 4)
        c.f(n, "null.family", "Family", fam, 0, 4)
        c.proto = "NULL"
        raw_ip(c, b, 4)
    elif lt == 113:
        n = c.layer("sll", "Linux cooked capture v1", 0, 16)
        t = u16(b, 14)[0]
        c.f(n, "sll.etype", "Protocol", t, 14, 2, f"{ETHERTYPES.get(t, '?')} (0x{t:04x})")
        ethertype(c, b, 16, t)
    elif lt == 276:
        n = c.layer("sll", "Linux cooked capture v2", 0, 20)
        t = u16(b, 0)[0]
        c.f(n, "sll.etype", "Protocol", t, 0, 2, f"{ETHERTYPES.get(t, '?')} (0x{t:04x})")
        ethertype(c, b, 20, t)
    else:
        c.proto = LINKTYPES.get(lt, f"DLT {lt}")
        c.info = f"Unsupported link type {lt}"
        c.data(b, 0)


def raw_ip(c, b, o):
    v = b[o] >> 4
    if v == 4:
        ipv4(c, b, o)
    elif v == 6:
        ipv6(c, b, o)
    else:
        c.info = "Unknown IP version"
        c.data(b, o)


def ethernet(c, b, o):
    dst, src, t = macs(b[o:o + 6]), macs(b[o + 6:o + 12]), u16(b, o + 12)[0]
    if not c.build and t >= 1536 and "eth.src" not in c.fields:      # hot path: same fields, no labels
        c.protos.append("eth")
        fl = c.fields
        fl["eth.dst"], fl["eth.src"], fl["eth.type"] = dst, src, t
        if b[o] & 1:
            fl["eth.ig"] = 1
        c.src, c.dst, c.proto = src, dst, "Ethernet"
        return ethertype(c, b, o + 14, t)
    n = c.layer("eth", f"Ethernet II, Src: {mac_label(src)}, Dst: {mac_label(dst)}", o, 14)
    c.f(n, "eth.dst", "Destination", dst, o, 6, mac_label(dst))
    c.f(n, "eth.src", "Source", src, o + 6, 6, mac_label(src))
    if b[o] & 1:
        c.f(n, "eth.ig", "Multicast/Broadcast", 1, o, 1, "Yes")
    c.src, c.dst, c.proto = src, dst, "Ethernet"
    if t < 1536:
        c.f(n, "eth.len", "Length", t, o + 12, 2)
        return llc(c, b[:o + 14 + t], o + 14)
    c.f(n, "eth.type", "Type", t, o + 12, 2, f"{ETHERTYPES.get(t, 'Unknown')} (0x{t:04x})")
    ethertype(c, b, o + 14, t)


def ethertype(c, b, o, t):
    if t == 0x0800:
        ipv4(c, b, o)
    elif t == 0x86DD:
        ipv6(c, b, o)
    elif t == 0x0806:
        arp(c, b, o)
    elif t in (0x8100, 0x88A8):
        tci, t2 = struct.unpack_from("!HH", b, o)
        n = c.layer("vlan", f"802.1Q Virtual LAN, ID: {tci & 0xFFF}", o, 4)
        c.f(n, "vlan.priority", "Priority", tci >> 13, o, 1)
        c.f(n, "vlan.id", "VLAN ID", tci & 0xFFF, o, 2)
        c.f(n, "vlan.etype", "Type", t2, o + 2, 2, f"{ETHERTYPES.get(t2, 'Unknown')} (0x{t2:04x})")
        c.proto = "VLAN"
        ethertype(c, b, o + 4, t2)
    elif t in (0x8863, 0x8864):
        code, sid, ln = struct.unpack_from("!xBHH", b, o)
        n = c.layer("pppoe", "PPP-over-Ethernet", o, 6)
        c.f(n, "pppoe.code", "Code", code, o + 1, 1, f"0x{code:02x}")
        c.f(n, "pppoe.session_id", "Session ID", sid, o + 2, 2)
        c.proto = "PPPoE"
        c.info = {0x09: "PADI", 0x07: "PADO", 0x19: "PADR", 0x65: "PADS", 0xA7: "PADT"}.get(code, "Session")
        if t == 0x8864:
            p = u16(b, o + 6)[0]
            if p == 0x21:
                ipv4(c, b, o + 8)
            elif p == 0x57:
                ipv6(c, b, o + 8)
            else:
                c.info = f"PPP protocol 0x{p:04x}"
    elif t == 0x88CC:
        lldp(c, b, o)
    elif t == 0x8847:
        n = c.layer("mpls", "MultiProtocol Label Switching", o, 4)
        while True:
            v = u32(b, o)[0]
            c.f(n, "mpls.label", "Label", v >> 12, o, 4)
            o += 4
            if v & 0x100:
                break
        raw_ip(c, b, o)
    elif t == 0x888E:
        n = c.layer("eapol", "802.1X Authentication", o, len(b) - o)
        c.f(n, "eapol.type", "Type", b[o + 1], o + 1, 1)
        c.proto = "EAPOL"
        c.info = {0: "EAP Packet", 1: "Start", 2: "Logoff", 3: "Key"}.get(b[o + 1], "Unknown")
    else:
        c.proto = ETHERTYPES.get(t, f"0x{t:04x}")
        c.info = f"Ethertype 0x{t:04x}, {len(b) - o} bytes"
        c.data(b, o)


def llc(c, b, o):
    n = c.layer("llc", "Logical-Link Control", o, 3)
    dsap = b[o]
    c.f(n, "llc.dsap", "DSAP", dsap, o, 1, f"0x{dsap:02x}")
    c.proto = "LLC"
    if dsap == 0x42:
        o += 3
        n = c.layer("stp", "Spanning Tree Protocol", o, len(b) - o)
        c.proto = "STP"
        c.f(n, "stp.version", "Version", b[o + 2], o + 2, 1)
        c.f(n, "stp.type", "BPDU type", b[o + 3], o + 3, 1, f"0x{b[o + 3]:02x}")
        if b[o + 3] != 0x80:
            root = f"{u16(b, o + 5)[0]}/{macs(b[o + 7:o + 13])}"
            c.f(n, "stp.root", "Root ID", root, o + 5, 8)
            cost = u32(b, o + 13)[0]
            c.f(n, "stp.cost", "Root path cost", cost, o + 13, 4)
            c.info = f"Root = {root}  Cost = {cost}"
        else:
            c.info = "Topology Change Notification"
    else:
        c.info = f"DSAP 0x{dsap:02x}"
        c.data(b, o + 3)


def lldp(c, b, o):
    n = c.layer("lldp", "Link Layer Discovery Protocol", o, len(b) - o)
    c.proto = "LLDP"
    names = {1: "Chassis ID", 2: "Port ID", 3: "TTL", 4: "Port description", 5: "System name", 6: "System description"}
    while o + 2 <= len(b):
        h = u16(b, o)[0]
        t, ln = h >> 9, h & 0x1FF
        if t == 0:
            break
        v = b[o + 2:o + 2 + ln]
        if t in (4, 5, 6):
            s = v.decode("utf-8", "replace")
            c.f(n, {4: "lldp.port.desc", 5: "lldp.system.name", 6: "lldp.system.desc"}[t], names[t], s, o, ln + 2)
            if t == 5:
                c.info = f"System name = {s}"
        else:
            c.f(n, None, names.get(t, f"TLV {t}"), v, o, ln + 2)
        o += 2 + ln


def arp(c, b, o):
    op = u16(b, o + 6)[0]
    sm, si, tm, ti = macs(b[o + 8:o + 14]), ip4s(b[o + 14:o + 18]), macs(b[o + 18:o + 24]), ip4s(b[o + 24:o + 28])
    n = c.layer("arp", "Address Resolution Protocol", o, 28)
    c.f(n, "arp.opcode", "Opcode", op, o + 6, 2, {1: "request (1)", 2: "reply (2)"}.get(op, op))
    c.f(n, "arp.src.hw_mac", "Sender MAC address", sm, o + 8, 6)
    c.f(n, "arp.src.proto_ipv4", "Sender IP address", si, o + 14, 4)
    c.f(n, "arp.dst.hw_mac", "Target MAC address", tm, o + 18, 6)
    c.f(n, "arp.dst.proto_ipv4", "Target IP address", ti, o + 24, 4)
    c.proto = "ARP"
    if op == 1:
        c.info = f"Gratuitous ARP for {si}" if si == ti else f"Who has {ti}? Tell {si}"
    else:
        c.info = f"{si} is at {sm}"


# ---------------------------------------------------------------- network layer
def cksum(data):
    if len(data) & 1:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s & 0xFFFF) + (s >> 16)
    return ~((s & 0xFFFF) + (s >> 16)) & 0xFFFF


def ipv4(c, b, o):
    vh, tos, tl, ident, ff, ttl, proto, ck = struct.unpack_from("!BBHHHBBH", b, o)
    hl = (vh & 15) * 4
    src, dst = ip4s(b[o + 12:o + 16]), ip4s(b[o + 16:o + 20])
    if not c.build and not ff & 0x3FFF and "ip.src" not in c.fields:     # hot path: unfragmented, outermost header
        c.protos.append("ip")
        c.fields.update({"ip.hdr_len": hl, "ip.dsfield.dscp": tos >> 2, "ip.len": tl, "ip.id": ident, "ip.flags.df": ff >> 14 & 1, "ip.flags.mf": 0,
                         "ip.frag_offset": 0, "ip.ttl": ttl, "ip.proto": proto, "ip.src": src, "ip.dst": dst})
        c.src, c.dst, c.proto = src, dst, "IPv4"
        return ip_payload(c, b[:o + tl] if tl >= hl and o + tl < len(b) else b, o + hl, proto)
    n = c.layer("ip", f"Internet Protocol Version 4, Src: {src}, Dst: {dst}", o, hl)
    c.f(n, None, "Version", vh >> 4, o, 1)
    c.f(n, "ip.hdr_len", "Header length", hl, o, 1, f"{hl} bytes")
    c.f(n, "ip.dsfield.dscp", "DSCP", tos >> 2, o + 1, 1)
    c.f(n, "ip.len", "Total length", tl, o + 2, 2)
    c.f(n, "ip.id", "Identification", ident, o + 4, 2, f"0x{ident:04x} ({ident})")
    fl = c.group(n, f"Flags: 0x{ff >> 13:x}" + (", Don't fragment" if ff & 0x4000 else "") + (", More fragments" if ff & 0x2000 else ""), o + 6, 1)
    c.f(fl, "ip.flags.df", "Don't fragment", ff >> 14 & 1, o + 6, 1)
    c.f(fl, "ip.flags.mf", "More fragments", ff >> 13 & 1, o + 6, 1)
    fo = (ff & 0x1FFF) * 8
    c.f(n, "ip.frag_offset", "Fragment offset", fo, o + 6, 2)
    c.f(n, "ip.ttl", "Time to live", ttl, o + 8, 1)
    c.f(n, "ip.proto", "Protocol", proto, o + 9, 1, f"{IP_PROTOS.get(proto, 'Unknown')} ({proto})")
    if c.build:
        # A zero checksum on locally sent packets is normal: the NIC fills it in after capture.
        state = "not computed (offload)" if ck == 0 else "correct" if cksum(b[o:o + hl]) == 0 else "incorrect"
        c.f(n, None, "Header checksum", ck, o + 10, 2, f"0x{ck:04x} [{state}]")
    c.f(n, "ip.src", "Source address", src, o + 12, 4)
    c.f(n, "ip.dst", "Destination address", dst, o + 16, 4)
    c.src, c.dst, c.proto = src, dst, "IPv4"
    if tl >= hl and o + tl < len(b):   # trailing Ethernet padding; tl==0 means TSO
        b = b[:o + tl]
    if fo or ff & 0x2000:
        full = c.remember("_frag", lambda: _defrag(c, (src, dst, ident, proto), fo, bool(ff & 0x2000), b[o + hl:]))
        if full is None:
            c.info = f"Fragmented IP protocol (proto={IP_PROTOS.get(proto, proto)}, off={fo}, ID={ident:04x})"
            return c.data(b, o + hl, "Fragment")
        c.add_source("Reassembled IPv4", full)
        return ip_payload(c, full, 0, proto)
    ip_payload(c, b, o + hl, proto)


def _defrag(c, key, off, more, data):
    fr = c.state.frags
    if len(fr) > 512:
        fr.pop(next(iter(fr)))
    parts = fr.setdefault(key, {})
    parts[off] = data
    if not more:
        parts["end"] = off + len(data)
    end = parts.get("end")
    if end is None:
        return None
    out, pos = [], 0
    while pos < end:
        p = parts.get(pos)
        if not p:
            return None
        out.append(p)
        pos += len(p)
    del fr[key]
    return b"".join(out)


def ipv6(c, b, o):
    vtf, pl, nh, hop = struct.unpack_from("!IHBB", b, o)
    src, dst = ip6s(b[o + 8:o + 24]), ip6s(b[o + 24:o + 40])
    n = c.layer("ipv6", f"Internet Protocol Version 6, Src: {src}, Dst: {dst}", o, 40)
    c.f(n, "ipv6.tclass", "Traffic class", vtf >> 20 & 0xFF, o, 2)
    c.f(n, "ipv6.flow", "Flow label", vtf & 0xFFFFF, o + 1, 3, f"0x{vtf & 0xFFFFF:05x}")
    c.f(n, "ipv6.plen", "Payload length", pl, o + 4, 2)
    c.f(n, "ipv6.nxt", "Next header", nh, o + 6, 1, f"{IP_PROTOS.get(nh, 'Unknown')} ({nh})")
    c.f(n, "ipv6.hlim", "Hop limit", hop, o + 7, 1)
    c.f(n, "ipv6.src", "Source address", src, o + 8, 16)
    c.f(n, "ipv6.dst", "Destination address", dst, o + 24, 16)
    c.src, c.dst, c.proto = src, dst, "IPv6"
    if pl and o + 40 + pl < len(b):
        b = b[:o + 40 + pl]
    o += 40
    while nh in (0, 43, 44, 60):
        nxt = b[o]
        if nh == 44:
            fo = u16(b, o + 2)[0]
            c.f(n, "ipv6.fragment.offset", "Fragment offset", fo & 0xFFF8, o + 2, 2)
            if fo & 0xFFF8:
                c.info = f"IPv6 fragment (off={fo & 0xFFF8})"
                return c.data(b, o + 8, "Fragment")
            ln = 8
        else:
            ln = (b[o + 1] + 1) * 8
            c.f(n, None, "Extension header", nh, o, ln, IP_PROTOS.get(nh))
        nh, o = nxt, o + ln
    ip_payload(c, b, o, nh)


def ip_payload(c, b, o, proto):
    h = _IP.get(proto)
    if h:
        return h(c, b, o)
    c.proto = IP_PROTOS.get(proto, f"IP/{proto}")
    c.info = f"{c.proto} ({len(b) - o} bytes)"
    c.data(b, o, c.proto)


def icmp(c, b, o):
    t, code = b[o], b[o + 1]
    n = c.layer("icmp", "Internet Control Message Protocol", o, len(b) - o)
    c.f(n, "icmp.type", "Type", t, o, 1, f"{t} ({ICMP_TYPES.get(t, 'Unknown')})")
    c.f(n, "icmp.code", "Code", code, o + 1, 1)
    c.proto = "ICMP"
    c.info = ICMP_TYPES.get(t, f"Type {t}")
    if t in (0, 8):
        ident, seq = struct.unpack_from("!HH", b, o + 4)
        c.f(n, "icmp.ident", "Identifier", ident, o + 4, 2)
        c.f(n, "icmp.seq", "Sequence number", seq, o + 6, 2)
        c.info += f"  id=0x{ident:04x}, seq={seq}"
        _ping_rtt(c, n, t == 8, ident, seq, "icmp.resptime")
        c.data(b, o + 8)
    elif t == 3:
        c.info += f" ({ICMP_UNREACH.get(code, code)})"
        c.note(NOTE, c.info)
    elif t == 11:
        c.note(NOTE, c.info)


def _ping_rtt(c, n, is_req, ident, seq, key):
    def calc():
        d = c.state.dns
        k = ("ping", ident, seq) + ((c.src, c.dst) if is_req else (c.dst, c.src))
        if is_req:
            d[k] = c.ts
            return None
        t0 = d.pop(k, None)
        return None if t0 is None else round((c.ts - t0) / 1e6, 3)
    ms = c.remember(key, calc)
    if ms is not None:
        c.f(n, None, "Response time", ms, 0, 0, f"{ms} ms")
        c.info += f", {ms} ms"


def icmpv6(c, b, o):
    t, code = b[o], b[o + 1]
    n = c.layer("icmpv6", "Internet Control Message Protocol v6", o, len(b) - o)
    c.f(n, "icmpv6.type", "Type", t, o, 1, f"{t} ({ICMP6_TYPES.get(t, 'Unknown')})")
    c.f(n, "icmpv6.code", "Code", code, o + 1, 1)
    c.proto = "ICMPv6"
    c.info = ICMP6_TYPES.get(t, f"Type {t}")
    if t in (128, 129):
        ident, seq = struct.unpack_from("!HH", b, o + 4)
        c.info += f"  id=0x{ident:04x}, seq={seq}"
        _ping_rtt(c, n, t == 128, ident, seq, "icmpv6.resptime")
    elif t in (135, 136):
        tgt = ip6s(b[o + 8:o + 24])
        c.f(n, "icmpv6.nd.target_address", "Target address", tgt, o + 8, 16)
        c.info += f" for {tgt}" if t == 135 else f" {tgt}"
    elif t in (1, 3):
        c.note(NOTE, c.info)


def igmp(c, b, o):
    t = b[o]
    n = c.layer("igmp", "Internet Group Management Protocol", o, len(b) - o)
    c.f(n, "igmp.type", "Type", t, o, 1, f"0x{t:02x}")
    c.proto = "IGMP"
    c.info = {0x11: "Membership Query", 0x12: "Membership Report v1", 0x16: "Membership Report v2",
              0x17: "Leave Group", 0x22: "Membership Report v3"}.get(t, f"Type 0x{t:02x}")
    if t != 0x22:
        g = ip4s(b[o + 4:o + 8])
        c.f(n, "igmp.maddr", "Multicast address", g, o + 4, 4)
        c.info += f" {g}"


def gre(c, b, o):
    fl, t = struct.unpack_from("!HH", b, o)
    ln = 4 + (4 if fl & 0x8000 else 0) + (4 if fl & 0x2000 else 0) + (4 if fl & 0x1000 else 0)
    n = c.layer("gre", "Generic Routing Encapsulation", o, ln)
    c.f(n, "gre.proto", "Protocol type", t, o + 2, 2, f"{ETHERTYPES.get(t, 'Unknown')} (0x{t:04x})")
    c.proto = "GRE"
    if t == 0x6558:
        return ethernet(c, b, o + ln)
    ethertype(c, b, o + ln, t)


# ---------------------------------------------------------------- UDP
def udp(c, b, o):
    sp, dp, ln, ck = struct.unpack_from("!HHHH", b, o)
    n = c.layer("udp", f"User Datagram Protocol, Src Port: {sp}, Dst Port: {dp}", o, 8)
    c.f(n, "udp.srcport", "Source port", sp, o, 2)
    c.f(n, "udp.dstport", "Destination port", dp, o + 2, 2)
    c.f(n, "udp.length", "Length", ln, o + 4, 2)
    c.f(n, None, "Checksum", ck, o + 6, 2, f"0x{ck:04x}")
    c.sport, c.dport, c.proto = sp, dp, "UDP"
    if 8 <= ln < len(b) - o:
        b = b[:o + ln]

    def stream():
        a, z = (c.src, sp), (c.dst, dp)
        k = (a, z) if a <= z else (z, a)
        return c.state.udp.setdefault(k, len(c.state.udp))
    s = c.remember("udp.stream", stream)
    c.f(n, None, "Stream index", s, 0, 0, f"[{s}]")
    c.stream = ("udp", s)
    pl = len(b) - o - 8
    c.fields["_po"], c.fields["_pl"], c.fields["_ps"] = o + 8, pl, c.src_i
    c.info = f"{sp} → {dp}  Len={pl}"
    if pl > 0:
        apps.udp_app(c, b, o + 8, sp, dp)


# ---------------------------------------------------------------- TCP
class Dir:
    __slots__ = ("isn", "nxt", "ack", "dup", "win", "scale", "unack", "ts", "pend", "skip", "ka", "gap", "sync")

    def __init__(self):
        self.isn = self.nxt = self.ack = self.win = self.scale = None
        self.dup = self.skip = 0
        self.unack = deque(maxlen=256)
        self.ts = 0
        self.pend = b""
        self.ka = self.gap = False
        self.sync = True


class Flow:
    __slots__ = ("idx", "d", "app", "syn", "http", "closed", "irtt")

    def __init__(self, idx):
        self.idx, self.d, self.app, self.syn, self.irtt = idx, (Dir(), Dir()), None, None, None
        self.http = deque(maxlen=64)
        self.closed = False


def s32(x):
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


FLAGS = [(0x01, "FIN", "fin"), (0x02, "SYN", "syn"), (0x04, "RST", "reset"), (0x08, "PSH", "push"), (0x10, "ACK", "ack"),
         (0x20, "URG", "urg"), (0x40, "ECE", "ece"), (0x80, "CWR", "cwr")]
FLAG_STR = [", ".join(nm for bit, nm, _ in FLAGS if i & bit) for i in range(256)]
FLAG_FIELDS = [{"tcp.flags." + key: 1 if i & bit else 0 for bit, _, key in FLAGS} for i in range(256)]
OPT_NAMES = {2: "Maximum segment size", 3: "Window scale", 4: "SACK permitted", 5: "SACK", 8: "Timestamps"}

ANALYSIS = {  # key -> (label, severity)
    "tcp.analysis.retransmission": ("TCP Retransmission", NOTE),
    "tcp.analysis.fast_retransmission": ("TCP Fast Retransmission", NOTE),
    "tcp.analysis.spurious_retransmission": ("TCP Spurious Retransmission", NOTE),
    "tcp.analysis.out_of_order": ("TCP Out-Of-Order", WARN),
    "tcp.analysis.lost_segment": ("TCP Previous segment not captured", WARN),
    "tcp.analysis.duplicate_ack": ("TCP Dup ACK", NOTE),
    "tcp.analysis.zero_window": ("TCP ZeroWindow", WARN),
    "tcp.analysis.window_update": ("TCP Window Update", CHAT),
    "tcp.analysis.keep_alive": ("TCP Keep-Alive", NOTE),
    "tcp.analysis.keep_alive_ack": ("TCP Keep-Alive ACK", NOTE),
}
ANALYSIS_ORDER = {k: i for i, k in enumerate(ANALYSIS)}
REPLAY = ("tcp.stream", "tcp.seq", "tcp.ack", "tcp.window_size", "tcp.analysis.ack_rtt", "tcp.analysis.initial_rtt",
          "tcp.analysis.bytes_in_flight", "_app", "_pre", "_skip") + tuple(ANALYSIS)


def _tcp_track(c, sp, dp, seq, ack, fl, win, scale, pl):
    """Sequence analysis. Returns (flow, direction index, dict of derived fields)."""
    st = c.state
    a, z = (c.src, sp), (c.dst, dp)
    rev = a > z
    k = (z, a) if rev else (a, z)
    flow = st.tcp.get(k)
    syn_only = fl & 0x12 == 0x02
    if flow is None or (syn_only and (flow.closed or (flow.d[rev].isn is not None and flow.d[rev].isn != seq))):
        flow = st.tcp[k] = Flow(st.tcp_count)
        st.tcp_count += 1
    d, r = flow.d[rev], flow.d[not rev]
    out = {"tcp.stream": flow.idx}
    seglen = pl + (fl & 1) + (fl >> 1 & 1)
    in_order = True
    if d.nxt is None:
        d.isn = seq if fl & 2 else (seq - 1) & 0xFFFFFFFF
        d.nxt = (seq + seglen) & 0xFFFFFFFF
        d.sync = bool(fl & 2)
    else:
        diff = s32(seq - d.nxt)
        if diff == -1 and pl <= 1 and not fl & 7:
            out["tcp.analysis.keep_alive"] = 1
            d.ka = True
            in_order = False
        elif seglen and diff < 0:
            in_order = False
            end = seq + seglen
            if r.ack is not None and s32(end - r.ack) <= 0:
                out["tcp.analysis.spurious_retransmission"] = 1
            elif r.dup >= 2 and seq == r.ack:
                out["tcp.analysis.fast_retransmission"] = 1
            elif d.gap and c.ts - d.ts < 3_000_000:
                out["tcp.analysis.out_of_order"] = 1
            else:
                out["tcp.analysis.retransmission"] = 1
            if s32(end - d.nxt) > 0:
                d.nxt = end & 0xFFFFFFFF
        else:
            if diff > 0 and not fl & 4:
                out["tcp.analysis.lost_segment"] = 1
                d.gap, d.sync, d.pend, d.skip = True, False, b"", 0
            if seglen:
                d.nxt = (seq + seglen) & 0xFFFFFFFF
    d.ts = c.ts
    if scale is not None and fl & 2:
        d.scale = scale
    if seglen and in_order:
        d.unack.append((d.nxt, c.ts))
        if r.ack is not None and pl:
            fly = s32(d.nxt - r.ack)
            if fly > 0:
                out["tcp.analysis.bytes_in_flight"] = fly
    real_win = win if fl & 2 or d.scale is None or r.scale is None else win << d.scale
    if fl & 0x10:
        if d.ack is None or s32(ack - d.ack) > 0:
            rtt = None
            while r.unack and s32(r.unack[0][0] - ack) <= 0:
                rtt = c.ts - r.unack.popleft()[1]
            if rtt is not None:
                out["tcp.analysis.ack_rtt"] = round(rtt / 1e6, 3)
            d.dup, d.ack = 0, ack
        elif ack == d.ack and not seglen and not fl & 4:
            if r.ka:
                out["tcp.analysis.keep_alive_ack"] = 1
                r.ka = False
            elif win == d.win and r.nxt is not None and s32(r.nxt - ack) > 0:
                d.dup += 1
                out["tcp.analysis.duplicate_ack"] = d.dup
            elif d.win is not None and win != d.win and win:
                out["tcp.analysis.window_update"] = 1
    if win == 0 and not fl & 7:
        out["tcp.analysis.zero_window"] = 1
    d.win = win
    if syn_only:
        flow.syn = c.ts
    elif flow.irtt is None and flow.syn is not None and fl & 0x12 == 0x10:
        flow.irtt = out["tcp.analysis.initial_rtt"] = round((c.ts - flow.syn) / 1e6, 3)
    if fl & 5:
        flow.closed = True
    out["tcp.seq"] = (seq - d.isn) & 0xFFFFFFFF
    if fl & 0x10:
        out["tcp.ack"] = (ack - r.isn) & 0xFFFFFFFF if r.isn is not None else 1
    out["tcp.window_size"] = real_win
    return flow, d, out, in_order


def tcp(c, b, o):
    sp, dp, seq, ack, off, fl, win, ck, urg = struct.unpack_from("!HHIIBBHHH", b, o)
    hl = (off >> 4) * 4
    pl = max(0, len(b) - o - hl)
    opts, mss, scale = [], None, None
    p, e = o + 20, min(o + hl, len(b))
    while p < e:
        k = b[p]
        if k == 0:
            break
        if k == 1:
            p += 1
            continue
        ln = b[p + 1] if p + 1 < e else 0
        if ln < 2:
            break
        opts.append((k, p, ln))
        if k == 2:
            mss = u16(b, p + 2)[0]
        elif k == 3:
            scale = b[p + 2]
        p += ln

    flow = d = None
    in_order = True
    if c.prior is None:
        flow, d, an, in_order = _tcp_track(c, sp, dp, seq, ack, fl, win, scale, pl)
    else:
        an = {k: c.prior[k] for k in REPLAY if k in c.prior}
        in_order = "_app" in an or "_skip" in an
    c.fields.update(an)
    c.sport, c.dport, c.proto = sp, dp, "TCP"
    c.stream = ("tcp", an["tcp.stream"])
    rs, ra = an["tcp.seq"], an.get("tcp.ack", 0)

    n = c.layer("tcp", f"Transmission Control Protocol, Src Port: {sp}, Dst Port: {dp}, Seq: {rs}, Ack: {ra}, Len: {pl}" if c.build else "", o, hl)
    c.f(n, "tcp.srcport", "Source port", sp, o, 2)
    c.f(n, "tcp.dstport", "Destination port", dp, o + 2, 2)
    c.fields["tcp.len"] = pl
    c.fields["tcp.flags"] = fl
    c.fields.update(FLAG_FIELDS[fl])
    if c.build:
        from .core import Node
        s = c.src_i

        def add(par, key, label, off_, ln_, v=None):
            nd = Node(key, label, off_, ln_, s, v)
            par.kids.append(nd)
            return nd
        add(n, "tcp.stream", f"[Stream index: {an['tcp.stream']}]", 0, 0, an["tcp.stream"])
        add(n, "tcp.len", f"[TCP segment length: {pl}]", 0, 0, pl)
        add(n, "tcp.seq", f"Sequence number: {rs} (relative)  raw: {seq}", o + 4, 4, rs)
        add(n, "tcp.ack", f"Acknowledgment number: {ra} (relative)  raw: {ack}", o + 8, 4, ra)
        add(n, "tcp.hdr_len", f"Header length: {hl} bytes", o + 12, 1, hl)
        fg = add(n, "tcp.flags", f"Flags: 0x{fl:03x} ({FLAG_STR[fl]})", o + 13, 1, fl)
        for bit, nm, key in reversed(FLAGS):
            add(fg, "tcp.flags." + key, f"{nm}: {'Set' if fl & bit else 'Not set'}", o + 13, 1, 1 if fl & bit else 0)
        add(n, "tcp.window_size", f"Window: {win}  [calculated: {an['tcp.window_size']}]", o + 14, 2, an["tcp.window_size"])
        add(n, None, f"Checksum: 0x{ck:04x}", o + 16, 2)
        if fl & 0x20:
            add(n, None, f"Urgent pointer: {urg}", o + 18, 2)
        if opts:
            og = add(n, None, f"Options: ({hl - 20} bytes)", o + 20, hl - 20)
            for k, p, ln in opts:
                v = b[p + 2:p + ln]
                txt = (f"{mss} bytes" if k == 2 else f"{scale} (multiply by {1 << scale})" if k == 3 else "" if k == 4 else
                       "TSval {}, TSecr {}".format(*struct.unpack("!II", v)) if k == 8 and len(v) == 8 else
                       " ".join(str(x) for x in struct.unpack(f"!{len(v) // 4}I", v)) if k == 5 else v.hex(" "))
                add(og, {2: "tcp.options.mss_val", 3: "tcp.options.wscale"}.get(k), f"{OPT_NAMES.get(k, f'Option {k}')}: {txt}".rstrip(": "),
                    p, ln, mss if k == 2 else scale if k == 3 else None)
        ag = add(n, None, "[SEQ/ACK analysis]", 0, 0)
        for k in ("tcp.analysis.initial_rtt", "tcp.analysis.ack_rtt"):
            if k in an:
                add(ag, k, f"{'Initial RTT' if 'initial' in k else 'RTT to ACK'}: {an[k]} ms", 0, 0, an[k])
        if "tcp.analysis.bytes_in_flight" in an:
            v = an["tcp.analysis.bytes_in_flight"]
            add(ag, "tcp.analysis.bytes_in_flight", f"Bytes in flight: {v}", 0, 0, v)
        for k, (lbl, _) in ANALYSIS.items():
            if k in an:
                add(ag, k, f"[{lbl}]", 0, 0, an[k])
        if not ag.kids:
            n.kids.remove(ag)
    if mss is not None:
        c.fields["tcp.options.mss_val"] = mss
    if scale is not None:
        c.fields["tcp.options.wscale"] = scale

    tags = []
    for k in sorted((x for x in an if x in ANALYSIS), key=ANALYSIS_ORDER.get):
        lbl, sev = ANALYSIS[k]
        if k == "tcp.analysis.duplicate_ack":
            lbl += f" #{an[k]}"
        tags.append(lbl)
        c.note(sev, lbl)
    if fl & 4:
        c.note(WARN, "Connection reset (RST)")
    elif fl & 2:
        c.note(CHAT, "Connection establish " + ("acknowledge (SYN+ACK)" if fl & 16 else "request (SYN)"))
    elif fl & 1:
        c.note(CHAT, "Connection finish (FIN)")

    c.fields["_po"], c.fields["_pl"], c.fields["_ps"] = o + hl, pl, c.src_i
    c.fields["_seq"] = seq
    c.info = (f"[{', '.join(tags)}] " if tags else "") + f"{sp} → {dp} [{FLAG_STR[fl]}] Seq={rs}" + \
        (f" Ack={ra}" if fl & 16 else "") + f" Win={an['tcp.window_size']} Len={pl}" + \
        (f" MSS={mss}" if mss else "") + (f" WS={1 << scale}" if scale is not None else "")
    if pl and in_order:
        before = c.info
        apps.tcp_app(c, b, o + hl, sp, dp, flow, d)
        if tags and c.info != before:
            c.info = f"[{', '.join(tags)}] {c.info}"
    elif pl:
        c.data(b, o + hl, "TCP payload")


def sctp(c, b, o):
    sp, dp = struct.unpack_from("!HH", b, o)
    n = c.layer("sctp", f"Stream Control Transmission Protocol, Src Port: {sp}, Dst Port: {dp}", o, len(b) - o)
    c.f(n, "sctp.srcport", "Source port", sp, o, 2)
    c.f(n, "sctp.dstport", "Destination port", dp, o + 2, 2)
    c.sport, c.dport, c.proto = sp, dp, "SCTP"
    names = {0: "DATA", 1: "INIT", 2: "INIT ACK", 3: "SACK", 4: "HEARTBEAT", 5: "HEARTBEAT ACK", 6: "ABORT", 7: "SHUTDOWN",
             10: "COOKIE ECHO", 11: "COOKIE ACK"}
    p, out = o + 12, []
    while p + 4 <= len(b):
        t, ln = b[p], u16(b, p + 2)[0]
        c.f(n, "sctp.chunk_type", "Chunk", t, p, ln, names.get(t, t))
        out.append(str(names.get(t, t)))
        p += max(4, ln + 3 & ~3)
    c.info = ", ".join(out)


_IP = {1: icmp, 2: igmp, 4: ipv4, 6: tcp, 17: udp, 41: ipv6, 47: gre, 58: icmpv6, 132: sctp}

````
