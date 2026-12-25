# `tests/test_core.py`

- SHA-256: `044ec18b9f18b693335dbf18943560f6439627aae1308f4702a1a19241dc63e3`
- EOL: `lf`

````python
"""Run: python -m unittest discover -s tests"""
import hashlib
import io
import os
import random
import struct
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import analysis, demo  # noqa: E402
from app.dissect import State, dissect  # noqa: E402
from app.dissect.tls import ja4  # noqa: E402
from app.fields import FIELDS, PROTOCOLS  # noqa: E402
from app.filter import FilterError, compile_filter  # noqa: E402
from app.session import FileSource, Session  # noqa: E402


class ListSource:
    lossless, name = True, "list"

    def __init__(self, items, lts=(1, 249)):
        self.items, self.lts = items, lts

    def interrupt(self):
        pass

    def run(self, s, emit, stop):
        ids = [s.add_iface(f"if{i}", lt) for i, lt in enumerate(self.lts)]
        for i, ts, raw in self.items:
            emit((ids[i], ts, raw, len(raw)))


def load(items, lts=(1, 249), **kw):
    s = Session()
    s.start([ListSource(items, lts)], **kw)
    assert s.wait(60)
    return s


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.items = demo.generate(30)
        cls.s = load(cls.items)

    def n(self, f):
        return len(self.s.select(f))


class TestDissect(Base):
    def test_counts_and_no_malformed(self):
        self.assertEqual(len(self.s.packets), len(self.items))
        bad = [p.info for p in self.s.packets if p.sev == 4 or "alformed" in p.info]
        self.assertEqual(bad, [])

    def test_fields_registered_with_right_type(self):
        py = {"int": int, "str": str, "ip": str, "mac": str, "bytes": bytes, "float": (float, int)}
        for p in self.s.packets:
            for k, v in p.load().items():
                if k.startswith("_"):
                    continue
                self.assertIn(k, FIELDS, k)
                for x in v if type(v) is list else [v]:
                    self.assertIsInstance(x, py[FIELDS[k][0]], k)
            for x in p.protos:
                self.assertIn(x, PROTOCOLS)

    def test_detail_replay_matches_live(self):
        """Opening a packet must reproduce exactly what the live pass showed."""
        for p in self.s.packets:
            _, c = self.s.detail(p.no)
            self.assertEqual((c.proto, c.info[:400], tuple(c.protos)), (p.proto, p.info, p.protos), p.no)
            a, b = p.load(), {k: v for k, v in c.fields.items()}
            self.assertEqual({k: v for k, v in b.items() if k in a}, {k: v for k, v in a.items() if k in b}, p.no)
            self.assertEqual({k for k in a if k[0] != "_"} ^ {k for k in b if k[0] != "_"}, set(), p.no)
            for n in walk(c.root):
                self.assertLessEqual(n.off + n.len, len(c.sources[n.src][1]), (p.no, n.label))
                self.assertGreaterEqual(n.len, 0)

    def test_tls_reassembly_and_quic(self):
        self.assertTrue(self.n('tls.handshake.extensions_server_name contains "example"'))
        multi = [p for p in self.s.select("tls.handshake.type == 1 && tcp") if "_pre" in p.load()]
        self.assertTrue(multi, "a ClientHello split over two segments must be reassembled")
        q = self.s.select('quic && tls.handshake.extensions_server_name == "video.example.com"')
        self.assertTrue(q)
        self.assertIn("SNI=video.example.com", q[0].info)
        self.assertTrue(first(q[0].load()["tls.handshake.ja4"]).startswith("q13d"))

    def test_quic_rfc9001_keys(self):
        from app.dissect.tls import SALT, _expand
        import hmac
        ini = hmac.digest(SALT[1], bytes.fromhex("8394c8f03e515708"), "sha256")
        cs = _expand(ini, b"client in", 32)
        self.assertEqual(_expand(cs, b"quic key", 16).hex(), "1f369613dd76d5467730efcbe3b1a22d")
        self.assertEqual(_expand(cs, b"quic iv", 12).hex(), "fa044b2f42a3fd3b46fb255c")
        self.assertEqual(_expand(cs, b"quic hp", 16).hex(), "9f50449e04a0e810283a1e9933adedd2")

    def test_ja4_reference(self):
        """Published example from the JA4 specification."""
        cs = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x9C, 0x9D, 0x2F, 0x35]
        ex = [0x1B, 0, 0x33, 0x10, 0x4469, 0x17, 0x2D, 0x0D, 5, 0x23, 0x12, 0x2B, 0xFF01, 0x0B, 0x0A, 0x15]
        sg = [0x403, 0x804, 0x401, 0x503, 0x805, 0x501, 0x806, 0x601]
        self.assertEqual(ja4("t", 0x303, cs, ex, ["h2"], [0x304, 0x303], sg), "t13d1516h2_8daaf6152771_e5627efa2ab1")

    def test_tcp_analysis(self):
        self.assertTrue(self.n("tcp.analysis.lost_segment"))
        self.assertTrue(self.n("tcp.analysis.duplicate_ack"))
        self.assertTrue(self.n("tcp.analysis.fast_retransmission"))
        self.assertTrue(self.n("tcp.analysis.initial_rtt > 0"))
        syn = self.s.select("tcp.flags.syn == 1 && tcp.flags.ack == 0")
        self.assertTrue(all(p.load()["tcp.seq"] == 0 for p in syn))

    def test_usb(self):
        d = {(x["bus"], x["dev"]): x for x in analysis.usb_devices(self.s)}
        self.assertEqual((d[1, 4]["vid"], d[1, 4]["product"]), (0x0781, "Ultra USB 3.0"))
        self.assertEqual(d[1, 5]["serial"], "DEMO0005")
        self.assertEqual({e["type"] for e in d[1, 3]["endpoints"]}, {"INTERRUPT"})
        self.assertTrue(self.n("scsi.opcode == 0x28"))
        self.assertTrue(self.n('usbhid && _ws.col.info contains "Mouse"'))
        self.assertTrue(self.n("usbcdc.dwDTERate == 115200"))
        self.assertTrue(all(p.load().get("usb.time") is not None for p in self.s.select("usb.irp_info.direction == 1")))

    def test_usbmon(self):
        h = struct.pack("<QBBBBHBBqiiII", 0xABC, ord("S"), 2, 0x80, 7, 1, 0, ord("<"), 0, 0, -115, 18, 0) + b"\x80\6\0\1\0\0\x12\0" + bytes(16)
        r = struct.pack("<QBBBBHBBqiiII", 0xABC, ord("C"), 2, 0x80, 7, 1, ord("-"), 0, 0, 0, 0, 18, 18) + bytes(24) + \
            struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x200, 0, 0, 0, 64, 0x1050, 0x407, 0x100, 0, 0, 0, 1)
        st = State()
        dissect(h, 1, 0, 220, st)
        c = dissect(r, 2, 10 ** 6, 220, st)
        self.assertEqual((c.fields["usb.idVendor"], c.fields["usb.time"]), (0x1050, 1.0))

    def test_fuzz(self):
        """Corrupted and truncated input never raises and never blocks later packets."""
        rnd, st = random.Random(1), State()
        t = time.time()
        k = 0
        while time.time() - t < 6:
            i, ts, raw = self.items[rnd.randrange(len(self.items))]
            b = bytearray(raw[:rnd.randint(0, len(raw))] if rnd.random() < .5 else raw)
            for _ in range(rnd.randint(0, 6)):
                if b:
                    b[rnd.randrange(len(b))] = rnd.getrandbits(8)
            k += 1
            c = dissect(bytes(b), k, ts, (1, 249)[i], st)
            dissect(bytes(b), k, ts, (1, 249)[i], st, c.fields, True)
        self.assertGreater(k, 1000)

    def test_nested_ip_bomb(self):
        raw = b""
        for _ in range(1500):
            raw = demo.ip4("1.1.1.1", "2.2.2.2", 4, raw)[:65000]
        self.assertTrue(dissect(raw, 1, 0, 101, State()).expert)


def first(v):
    return v[0] if type(v) is list else v


def walk(ns):
    for n in ns:
        yield n
        yield from walk(n.kids)


class TestFilter(Base):
    def test_equivalences(self):
        eq = [("tcp.port == 443", "tcp.srcport == 443 || tcp.dstport == 443"), ("ip.addr == 192.168.1.0/24", "ip.src == 192.168.1.0/24 or ip.dst == 192.168.1.0/24"),
              ("tcp.port in {80, 443}", "tcp.port==80||tcp.port==443"), ("tcp.dstport in {80..90}", "tcp.dstport >= 80 && tcp.dstport <= 90"),
              ("!tcp", "not tcp"), ("dns.qry.type == A", "dns.qry.type == 1"), ("usb.transfer_type == bulk", "usb.transfer_type == 3"),
              ("203.0.113.10", "host == 203.0.113.10"), ("usb.idvendor", "usb.idVendor"), ("tcp.flags & 0x02", "tcp.flags.syn == 1"),
              ("tcp.flags & 0x12 == 0x02", "tcp.flags.syn == 1 && tcp.flags.ack == 0")]
        for a, b in eq:
            self.assertEqual(self.n(a), self.n(b), a)
            self.assertGreater(self.n(a), 0, a)

    def test_semantics(self):
        self.assertEqual(self.n("tcp") + self.n("!tcp"), len(self.s.packets))
        self.assertEqual(self.n("ip.addr != 192.168.1.1"), self.n("ip && !(ip.addr == 192.168.1.1)"))
        self.assertTrue(self.n("eth.src[0:3] == 00:11:32"))
        self.assertTrue(self.n('frame contains "DemoBrowser"'))
        self.assertTrue(self.n('tcp.payload matches "^get /index"'))
        self.assertTrue(self.n("len(udp.payload) > 1000"))
        self.assertTrue(self.n('lower(http.host) == "shop.example.com" and http.request.method == "POST"'))
        self.assertTrue(self.n("frame.number <= 10 and frame.len > 0"))
        self.assertEqual(self.n("frame.number in {1..5, 9}"), 6)

    def test_errors(self):
        for f in ("tcp.prt == 1", "tcp.port ==", "(tcp", "tcp udp", "ip.addr == 1.2.3", "tcp.port == abc", 'http.host matches "("', "tcp.port in {}", "== 5",
                  "tcp == 5", "eth.src[x] == 1", '"', "ip.addr > 10.0.0.0/8", "tcp.port in {80", "tcp &&"):
            with self.assertRaises(FilterError, msg=f):
                compile_filter(f)


class TestFiles(Base):
    def roundtrip(self, fmt, pk=None):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "x." + fmt)
        self.s.save(path, fmt, pk)
        t = Session()
        t.start([FileSource(path)])
        self.assertTrue(t.wait(60))
        self.assertEqual(t.message, "")
        os.remove(path)
        os.rmdir(d)
        return t

    def test_pcapng(self):
        self.s.packets[4].comment = "註解 ok"
        t = self.roundtrip("pcapng")
        self.assertEqual(digest(t.packets), digest(self.s.packets))
        self.assertEqual(t.packets[4].comment, "註解 ok")
        self.assertEqual([i[1] for i in t.ifaces], [249, 1])
        self.s.packets[4].comment = ""

    def test_pcap(self):
        from app.pcapio import FormatError
        with self.assertRaises(FormatError):
            self.roundtrip("pcap")
        t = self.roundtrip("pcap", self.s.select("usb"))
        self.assertEqual(digest(t.packets), digest(self.s.select("usb")))

    def test_bad_files(self):
        from app.pcapio import FormatError, read_capture
        for b in (b"", b"hello world", b"\xd4\xc3\xb2\xa1\0"):
            with self.assertRaises(FormatError):
                list(read_capture(io.BytesIO(b), lambda *a: 0))


def digest(pk):
    h = hashlib.sha256()
    for p in pk:
        h.update(struct.pack("<qI", p.ts, p.orig) + p.raw())
    return h.hexdigest()


class TestAnalysis(Base):
    def test_follow_is_ordered_despite_loss(self):
        p = self.s.select('http.request.uri == "/index.html"')[0]
        fl = analysis.follow(self.s, *p.stream)
        cli = b"".join(c["data"] for c in fl["chunks"] if c["d"] == 0)
        srv = b"".join(c["data"] for c in fl["chunks"] if c["d"] == 1)
        self.assertTrue(cli.startswith(b"GET /index.html") and b"POST /api/cart" in cli)
        self.assertNotIn("缺少".encode(), srv)
        self.assertTrue(srv.endswith(b"Not found"))

    def test_objects(self):
        o = analysis.http_objects(self.s)
        html = next(x for x in o if x["uri"] == "/index.html")
        self.assertTrue(html["data"].startswith(b"<!doctype html>") and html["data"].endswith(b"</p>"))
        self.assertTrue(any(x["role"] == "上傳" and b"cart" in x["data"] for x in o))

    def test_stats_add_up(self):
        pk = self.s.packets
        self.assertEqual(sum(x["n"] for x in analysis.lengths(self.s, pk)), len(pk))
        self.assertEqual(analysis.hierarchy(self.s, pk)["n"], len(pk))
        self.assertEqual(sum(c["n"] for c in analysis.conversations(self.s, pk, "tcp")), self.n("tcp"))
        self.assertEqual(sum(e["tx"] for e in analysis.endpoints(self.s, pk, "ip")), self.n("ip"))
        g = analysis.io_graph(self.s, ["", "tcp"], 0, "packets")
        self.assertEqual([sum(x["bins"]) for x in g["series"]], [len(pk), self.n("tcp")])

    def test_app_and_insights(self):
        a = analysis.app_stats(self.s, self.s.packets)
        self.assertTrue(any(h["code"] == 404 for h in a["http"]))
        self.assertTrue(any(t["quic"] for t in a["tls"]))
        self.assertTrue(all(t["ver"] == "TLS 1.3" for t in a["tls"] if not t["quic"]))
        titles = " ".join(x["title"] for x in analysis.insights(self.s, self.s.packets))
        self.assertIn("FTP", titles)
        for x in analysis.insights(self.s, self.s.packets):
            self.assertGreater(self.n(x["filter"]), 0, x["filter"])
        self.assertTrue(analysis.expert(self.s, self.s.packets))

    def test_limits_views_decode_as(self):
        s = load(self.items, limits={"packets": 50})
        self.assertEqual(len(s.packets), 50)
        s = load(self.items)
        _, v = s.view("tcp", "len", True)
        L = [s.packets[i].orig for i in v.rows()]
        self.assertEqual(L, sorted(L, reverse=True))
        s.decode_as = {"tcp/80": "ssh"}
        s.redissect()
        self.assertFalse(s.select("http"))
        self.assertTrue(s.select("ssh"))



class TestUsbPipe(unittest.TestCase):
    """UsbPcapSource against a stand-in process that streams a pcap to stdout like USBPcapCMD does."""

    def run_source(self, script):
        from unittest import mock
        from app import capture
        src = capture.UsbPcapSource("x", "USBPcap1")
        src.argv = lambda: [sys.executable, "-c", script]
        with mock.patch.object(capture, "is_admin", lambda: True):
            s = Session()
            s.start([src])
            t = time.time()
            while len(s.packets) < 5 and s.stopped is None and time.time() - t < 15:
                time.sleep(.02)
            n = len(s.packets)
            s.stop()
            self.assertTrue(s.wait(10))
        self.addCleanup(s.close)
        return s, n, src

    def test_stream_and_stop(self):
        pk = [r for i, _, r in demo.generate(1) if i == 1][:5]
        s, n, src = self.run_source(f"""
import struct,sys,time
o=sys.stdout.buffer; o.write(struct.pack('<IHHiIII',0xA1B2C3D4,2,4,0,0,65535,249))
for r in {pk!r}:
    b=struct.pack('<IIII',1700000000,5,len(r),len(r))+r; o.write(b[:20]); o.flush(); time.sleep(.02); o.write(b[20:]); o.flush()
time.sleep(60)""")
        self.assertEqual((n, s.message, s.ifaces), (5, "", [("USBPcap1", 249)]))
        self.assertIsNotNone(src.p.wait(5))

    def test_early_exit_is_reported(self):
        s, n, _ = self.run_source("import sys; sys.stderr.write('Couldn\\'t open device')")
        self.assertEqual(n, 0)
        self.assertIn("open device", s.message)


if __name__ == "__main__":
    unittest.main()

````
