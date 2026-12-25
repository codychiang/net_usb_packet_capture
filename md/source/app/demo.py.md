# `app/demo.py`

- SHA-256: `54a0e2a69693cc4eb56cd90f4278518eb6e4d9137e479fca5764e34144537c27`
- EOL: `lf`

````python
"""Synthetic but protocol-correct traffic, for trying the UI without drivers and for tests."""
import gzip
import random
import struct
import time
from socket import inet_aton

from .dissect.net import cksum


def eth(src, dst, t, pl):
    return bytes.fromhex(dst.replace(":", "")) + bytes.fromhex(src.replace(":", "")) + struct.pack("!H", t) + pl


def ip4(src, dst, proto, pl, ident=0, ttl=64, ff=0x4000):
    h = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(pl), ident & 0xFFFF, ff, ttl, proto, 0) + inet_aton(src) + inet_aton(dst)
    return h[:10] + struct.pack("!H", cksum(h)) + h[12:] + pl


def udp(sp, dp, pl):
    return struct.pack("!HHHH", sp, dp, 8 + len(pl), 0) + pl


def tcp(sp, dp, seq, ack, fl, pl=b"", win=64240, opts=b""):
    opts += b"\1" * (-len(opts) % 4)
    return struct.pack("!HHIIBBHHH", sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, (20 + len(opts)) // 4 << 4, fl, win, 0, 0) + opts + pl


def qname(n):
    return b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0"


def dns_q(i, n, t=1):
    return struct.pack("!6H", i, 0x0100, 1, 0, 0, 0) + qname(n) + struct.pack("!HH", t, 1)


def dns_r(i, n, addr=None, rcode=0):
    b = struct.pack("!6H", i, 0x8180 | rcode, 1, 1 if addr else 0, 0, 0) + qname(n) + struct.pack("!HH", 1, 1)
    return b + (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + inet_aton(addr) if addr else b"")


def client_hello(sni, alpn=("h2", "http/1.1"), pad=0, body_only=False):
    def ext(t, v):
        return struct.pack("!HH", t, len(v)) + v
    cs = [0x0A0A, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x9C, 0x9D, 0x2F, 0x35]
    al = b"".join(bytes([len(a)]) + a.encode() for a in alpn)
    n = sni.encode()
    ex = ext(0, struct.pack("!HBH", len(n) + 3, 0, len(n)) + n) + ext(23, b"") + ext(0xFF01, b"\0") + ext(10, struct.pack("!H4H", 8, 0x0A0A, 4588, 29, 23)) + \
        ext(11, b"\1\0") + ext(35, b"") + ext(16, struct.pack("!H", len(al)) + al) + ext(13, struct.pack("!H4H", 8, 0x0403, 0x0804, 0x0401, 0x0503)) + \
        ext(43, b"\4" + struct.pack("!HH", 0x0304, 0x0303)) + (ext(51, random.randbytes(pad)) if pad else b"")
    b = struct.pack("!H", 0x0303) + random.randbytes(32) + b"\x20" + random.randbytes(32) + struct.pack("!H", len(cs) * 2) + struct.pack(f"!{len(cs)}H", *cs) + \
        b"\1\0" + struct.pack("!H", len(ex)) + ex
    hs = b"\1" + len(b).to_bytes(3, "big") + b
    return hs if body_only else b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def server_hello():
    ex = struct.pack("!HHH", 43, 2, 0x0304) + struct.pack("!HHHH", 51, 36, 29, 32) + random.randbytes(32)
    b = struct.pack("!H", 0x0303) + random.randbytes(32) + b"\0" + struct.pack("!HB", 0x1301, 0) + struct.pack("!H", len(ex)) + ex
    hs = b"\2" + len(b).to_bytes(3, "big") + b
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs + b"\x14\x03\x03\0\1\1"


def app_data(n):
    return b"\x17\x03\x03" + struct.pack("!H", n) + random.randbytes(n)


def quic_initial(sni):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import hmac
    from .dissect.tls import SALT, _expand
    dcid = random.randbytes(8)
    ch = client_hello(sni, ("h3",), body_only=True)
    pt = b"\x06\0" + struct.pack("!H", 0x4000 | len(ch)) + ch
    pt += b"\0" * (1162 - len(pt))
    sec = _expand(hmac.digest(SALT[1], dcid, "sha256"), b"client in", 32)
    key, iv, hp = _expand(sec, b"quic key", 16), _expand(sec, b"quic iv", 12), _expand(sec, b"quic hp", 16)
    hdr = b"\xc3\0\0\0\1\x08" + dcid + b"\0\0" + struct.pack("!H", 0x4000 | (4 + len(pt) + 16)) + b"\0\0\0\1"
    ct = AESGCM(key).encrypt(iv[:-1] + bytes([iv[-1] ^ 1]), pt, hdr)
    e = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    m = e.update(ct[:16])
    return bytes([hdr[0] ^ m[0] & 15]) + hdr[1:-4] + bytes(a ^ b for a, b in zip(hdr[-4:], m[1:])) + ct


# ---------------------------------------------------------------- USB
DEVS = {
    3: ("Logitech", "USB Receiver", 0x046D, 0xC52B, [(3, 1, 1, [(0x81, 3, 8)]), (3, 1, 2, [(0x82, 3, 8)])]),
    4: ("SanDisk", "Ultra USB 3.0", 0x0781, 0x5591, [(8, 6, 0x50, [(0x81, 2, 512), (0x02, 2, 512)])]),
    5: ("FTDI", "FT232R USB UART", 0x0403, 0x6001, [(10, 0, 0, [(0x81, 2, 64), (0x02, 2, 64)])]),
}


class Gen:
    ME, GW = ("192.168.1.23", "a4:c3:f0:12:34:56"), ("192.168.1.1", "00:11:32:aa:bb:cc")

    def __init__(self, emit, clock, seed=None):
        self.emit, self.t, self.irp, self.port, self.ident = emit, clock, 0xFFFFA00112340010, 50100, 1
        if seed is not None:
            random.seed(seed)

    def wait(self, ms):
        self.t += int(ms * 1e6)

    def net(self, out, proto, pl, peer, ttl=57, **k):
        self.ident += 1
        a, b = (self.ME[0], peer) if out else (peer, self.ME[0])
        m, n = (self.ME[1], self.GW[1]) if out else (self.GW[1], self.ME[1])
        self.emit(0, self.t, eth(m, n, 0x0800, ip4(a, b, proto, pl, self.ident, 64 if out else ttl, **k)))

    def dns(self, name, addr, rcode=0):
        i, sp = random.getrandbits(16), random.randint(49152, 65000)
        self.net(True, 17, udp(sp, 53, dns_q(i, name)), "192.168.1.1")
        self.wait(random.uniform(4, 40))
        self.net(False, 17, udp(53, sp, dns_r(i, name, addr, rcode)), "192.168.1.1", ttl=64)
        self.wait(1)

    def session(self, peer, dport, script, loss=False, rtt=12):
        """script: [(from_client, bytes)]"""
        self.port += 1
        sp, a, b = self.port, random.getrandbits(32), random.getrandbits(32)
        o = b"\2\4" + struct.pack("!H", 1460) + b"\1\3\3\x08\1\1\4\2"
        self.net(True, 6, tcp(sp, dport, a, 0, 2, opts=o), peer)
        self.wait(rtt)
        self.net(False, 6, tcp(dport, sp, b, a + 1, 0x12, opts=o), peer)
        self.wait(0.1)
        a, b = a + 1, b + 1
        self.net(True, 6, tcp(sp, dport, a, b, 0x10, win=1026), peer)
        for cli, data in script:
            self.wait(random.uniform(0.3, 3) if cli else rtt)
            segs = [data[i:i + 1460] for i in range(0, len(data), 1460)]
            for i, sg in enumerate(segs):
                fl = 0x18 if i == len(segs) - 1 else 0x10
                if cli:
                    self.net(True, 6, tcp(sp, dport, a, b, fl, sg, 1026), peer)
                    a += len(sg)
                elif loss and i == 1 and len(segs) > 4:      # drop, dup acks, fast retransmit
                    hole, hs = b, sg
                    b += len(sg)
                    for sg2 in segs[2:5]:
                        self.net(False, 6, tcp(dport, sp, b, a, 0x10, sg2, 501), peer)
                        b += len(sg2)
                        self.wait(0.05)
                        self.net(True, 6, tcp(sp, dport, a, hole, 0x10, win=1026), peer)
                    self.wait(rtt)
                    self.net(False, 6, tcp(dport, sp, hole, a, 0x10, hs, 501), peer)
                elif loss and 2 <= i <= 4 and len(segs) > 4:
                    continue
                else:
                    self.net(False, 6, tcp(dport, sp, b, a, fl, sg, 501), peer)
                    b += len(sg)
                self.wait(0.05)
            self.wait(rtt if cli else 0.2)
            if cli:
                self.net(False, 6, tcp(dport, sp, b, a, 0x10, win=501), peer)
            else:
                self.net(True, 6, tcp(sp, dport, a, b, 0x10, win=1026), peer)
        self.net(True, 6, tcp(sp, dport, a, b, 0x11, win=1026), peer)
        self.wait(rtt)
        self.net(False, 6, tcp(dport, sp, b, a + 1, 0x11, win=501), peer)
        self.wait(0.1)
        self.net(True, 6, tcp(sp, dport, a + 1, b + 1, 0x10, win=1026), peer)

    # -- scenarios
    def web(self):
        self.dns("shop.example.com", "203.0.113.10")
        html = gzip.compress(("<!doctype html><title>Demo Shop</title>" + "".join(f"<p>Item {i} {random.random()}</p>" for i in range(420))).encode())
        js = b'{"cart":[{"sku":"A-100","qty":2}],"total":1280}'
        h = b" HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: DemoBrowser/1.0\r\nAccept: */*\r\n"
        self.session("203.0.113.10", 80, [
            (True, b"GET /index.html" + h + b"Cookie: sid=demo\r\n\r\n"),
            (False, b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(html) + html),
            (True, b"POST /api/cart" + h + b"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(js) + js),
            (False, b"HTTP/1.1 201 Created\r\nServer: nginx\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}"),
            (True, b"GET /missing.png" + h + b"\r\n"),
            (False, b"HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nNot found")], loss=True)

    def https(self):
        n, ip = random.choice([("www.example.org", "203.0.113.20"), ("api.example.net", "198.51.100.7"), ("cdn.example.com", "198.51.100.44")])
        self.dns(n, ip)
        self.session(ip, 443, [(True, client_hello(n, pad=random.choice((0, 1800)))), (False, server_hello() + app_data(2300)), (True, app_data(90) + app_data(420)),
                               (False, app_data(random.randint(3000, 16000))), (True, app_data(60)), (False, app_data(random.randint(400, 9000)))], loss=random.random() < .3)

    def quic(self):
        self.dns("video.example.com", "198.51.100.80")
        sp = random.randint(50000, 60000)
        self.net(True, 17, udp(sp, 443, quic_initial("video.example.com")), "198.51.100.80")
        for i in range(12):
            self.wait(random.uniform(.2, 6))
            up = i % 5 == 0
            pl = bytes([0x40 | random.getrandbits(5)]) + random.randbytes(80 if up else 1200)
            self.net(up, 17, udp(sp, 443, pl) if up else udp(443, sp, pl), "198.51.100.80")

    def misc(self):
        me, gw = self.ME, self.GW
        self.emit(0, self.t, eth(me[1], "ff:ff:ff:ff:ff:ff", 0x0806, struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + bytes.fromhex(me[1].replace(":", "")) + inet_aton(me[0]) + b"\0" * 6 + inet_aton(gw[0])))
        self.wait(0.6)
        self.emit(0, self.t, eth(gw[1], me[1], 0x0806, struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + bytes.fromhex(gw[1].replace(":", "")) + inet_aton(gw[0]) + bytes.fromhex(me[1].replace(":", "")) + inet_aton(me[0])))
        for q in range(1, 4):
            for t in (8, 0):
                b = struct.pack("!BBHHH", t, 0, 0, 0x1234, q) + b"abcdefghijklmnopqrstuvwabcdefghi"
                self.net(t == 8, 1, b[:2] + struct.pack("!H", cksum(b)) + b[4:], "203.0.113.10")
                self.wait(11)
        self.dns("wpad.corp.example", None, 3)
        self.net(True, 17, udp(123, 123, b"\x23\0\6\xec" + b"\0" * 44), "203.0.113.123")
        self.wait(20)
        self.net(False, 17, udp(123, 123, b"\x24\1\0\xec" + b"\0" * 12 + struct.pack("!I", 3950000000) * 8), "203.0.113.123")
        self.emit(0, self.t, eth(me[1], "01:00:5e:7f:ff:fa", 0x0800, ip4(me[0], "239.255.255.250", 17, udp(51000, 1900, b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"))))
        self.session("192.168.1.50", 1883, [(True, b"\x10\x10\0\4MQTT\4\2\0\x3c\0\4demo"), (False, b"\x20\2\0\0"), (True, b"\x30\x18\0\x0fhome/temp/study" + b"23.6 C\x0a")], rtt=2)
        self.session("192.168.1.60", 502, [(True, struct.pack("!HHHBBHH", 1, 0, 6, 1, 3, 100, 2)), (False, struct.pack("!HHHBBBHH", 1, 0, 7, 1, 3, 4, 230, 501))], rtt=2)
        self.session("192.168.1.70", 21, [(False, b"220 Demo FTP ready\r\n"), (True, b"USER demo\r\n"), (False, b"331 Password required\r\n"), (True, b"PASS not-a-real-password\r\n"), (False, b"230 Logged in\r\n")], rtt=2)

    # -- USB
    def usb(self, dev, ep, tt, data=b"", setup=None, stage=None, done=False, status=0, fn=None):
        hl = 28 if tt == 2 else 27
        h = struct.pack("<HQIHBHHBBI", hl, self.irp, status, fn if fn is not None else {2: 0x0B, 3: 9, 1: 9}[tt], int(done), 1, dev, ep, tt, len(setup or b"") + len(data))
        if tt == 2:
            h += bytes([stage])
        self.emit(1, self.t, h + (setup or b"") + data)

    def xfer(self, dev, ep, tt, out=b"", inp=b"", status=0, ms=0.3):
        self.irp += 0x40
        self.usb(dev, ep, tt, out)
        self.wait(ms)
        self.usb(dev, ep, tt, inp, done=True, status=status)
        self.wait(0.1)

    def ctrl(self, dev, setup, inp=b"", out=b"", status=0):
        self.irp += 0x40
        ep = 0x80 if setup[0] & 0x80 else 0
        self.usb(dev, ep, 2, out, setup, 0)
        self.wait(0.2)
        self.usb(dev, ep, 2, inp, None, 3, True, status)
        self.wait(0.1)

    def enumerate(self):
        for a, (v, p, vid, pid, ifs) in DEVS.items():
            self.ctrl(a, b"\x80\6\0\1\0\0\x12\0", struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x200, 0, 0, 0, 64, vid, pid, 0x1201, 1, 2, 3, 1))
            body = b""
            for i, (c, s, pr, eps) in enumerate(ifs):
                body += bytes([9, 4, i, 0, len(eps), c, s, pr, 0]) + b"".join(struct.pack("<BBBBHB", 7, 5, e, at, mx, 1 if at == 3 else 0) for e, at, mx in eps)
            self.ctrl(a, b"\x80\6\0\2\0\0\xff\0", struct.pack("<BBHBBBBB", 9, 2, 9 + len(body), len(ifs), 1, 0, 0xA0, 49) + body)
            for i, s in ((1, v), (2, p), (3, f"DEMO{a:04d}")):
                u = s.encode("utf-16-le")
                self.ctrl(a, bytes([0x80, 6, i, 3, 9, 4, 255, 0]), bytes([len(u) + 2, 3]) + u)
            self.ctrl(a, b"\0\x09\1\0\0\0\0\0")
        self.ctrl(5, b"\x21\x20\0\0\0\0\7\0", out=struct.pack("<IBBB", 115200, 0, 0, 8))

    def hid(self):
        for _ in range(random.randint(4, 12)):
            self.xfer(3, 0x82, 1, inp=struct.pack("Bbbb", random.choice((0, 0, 0, 1)), random.randint(-9, 9), random.randint(-9, 9), 0), ms=8)
        for k in random.sample(range(4, 30), 2):
            self.xfer(3, 0x81, 1, inp=bytes([0, 0, k, 0, 0, 0, 0, 0]), ms=30)
            self.xfer(3, 0x81, 1, inp=bytes(8), ms=30)

    def disk(self):
        lba, n, tag = random.randint(2048, 99999), 8, random.getrandbits(32)
        wr = random.random() < .3
        cdb = struct.pack(">BBIBHB", 0x2A if wr else 0x28, 0, lba, 0, n, 0)
        self.xfer(4, 2, 3, out=b"USBC" + struct.pack("<IIBBB", tag, n * 512, 0 if wr else 0x80, 0, 10) + cdb.ljust(16, b"\0"))
        d = random.randbytes(n * 512)
        self.xfer(4, 2 if wr else 0x81, 3, out=d if wr else b"", inp=b"" if wr else d, ms=1.5)
        self.xfer(4, 0x81, 3, inp=b"USBS" + struct.pack("<IIB", tag, 0, 0))

    def serial(self):
        self.xfer(5, 2, 3, out=b"AT+TEMP?\r\n")
        self.xfer(5, 0x81, 3, inp=f"+TEMP: {random.uniform(20, 26):.1f}\r\nOK\r\n".encode(), ms=12)
        if random.random() < .15:
            self.xfer(5, 0x81, 3, status=0xC0000004)

    def round(self):
        for f in random.choices((self.web, self.https, self.quic, self.misc, self.hid, self.disk, self.serial), (1, 4, 2, 1, 4, 4, 3), k=5):
            yield f


class DemoSource:
    name = "模擬流量"

    def interrupt(self):
        pass

    def run(self, s, emit, stop):
        ids = [s.add_iface("模擬網路", 1), s.add_iface("模擬 USB", 249)]
        pend = []
        g = Gen(lambda i, t, raw: pend.append((ids[i], t, raw, len(raw))), time.time_ns())
        g.enumerate()
        g.misc()
        g.web()
        while not stop.is_set():
            for item in pend:
                lag = (item[1] - time.time_ns()) / 1e9
                if lag > 0.005 and stop.wait(lag):
                    return
                emit(item)
            pend.clear()
            g.t = max(g.t, time.time_ns())
            random.choice(list(g.round()))()
            g.wait(random.uniform(5, 120))


def generate(rounds=40, seed=7):
    """Deterministic list of (iface, ts, raw) for tests and the sample file."""
    out = []
    g = Gen(lambda *a: out.append(a), 1_767_225_600_000_000_000, seed)
    g.enumerate()
    g.misc()
    g.web()
    g.https()
    g.quic()
    for _ in range(rounds):
        for f in g.round():
            f()
            g.wait(random.uniform(1, 200))
    return out

````
