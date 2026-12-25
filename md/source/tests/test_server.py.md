# `tests/test_server.py`

- SHA-256: `f33dd6011e206188b0843b11a976d882476f4ad92ba7e78b0d641303b9badb91`
- EOL: `lf`

````python
"""End-to-end API checks against a real server process on an isolated copy of the data folders."""
import json
import os
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from app import server  # noqa: E402


class TestServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import asyncio
        import threading
        cls.tmp = tempfile.mkdtemp(prefix="tapline_test_")
        server.CAPS, server.DATA = os.path.join(cls.tmp, "c"), os.path.join(cls.tmp, "d")
        server.SETTINGS = os.path.join(server.DATA, "settings.json")
        ready = threading.Event()

        def go():
            async def m():
                from aiohttp import web
                app = server.make_app()
                server.A.stop = asyncio.Event()
                run = web.AppRunner(app)
                await run.setup()
                k = server.free_port(0)
                cls.port = k.getsockname()[1]
                await web.SockSite(run, k).start()
                ready.set()
                await server.A.stop.wait()
                await run.cleanup()
            asyncio.run(m())
        cls.th = threading.Thread(target=go, daemon=True)
        cls.th.start()
        assert ready.wait(10)

    @classmethod
    def tearDownClass(cls):
        cls().call("quit", {})
        cls.th.join(5)
        server.A.s.close()
        import shutil
        shutil.rmtree(cls.tmp)

    def runTest(self):
        pass

    def call(self, path, body=None, token=server.TOKEN, host=None, raw=False):
        rq = urllib.request.Request(f"http://127.0.0.1:{self.port}/api/{path}", None if body is None else json.dumps(body).encode(), {"X-Token": token, **({"Host": host} if host else {})})
        d = urllib.request.urlopen(rq, timeout=30).read()
        return d if raw else json.loads(d)

    def fails(self, code, *a, **k):
        with self.assertRaises(urllib.error.HTTPError) as e:
            self.call(*a, **k)
        self.assertEqual(e.exception.code, code)
        e.exception.close()

    def test_flow(self):
        self.fails(403, "bootstrap", token="x")
        self.fails(403, "bootstrap", host="evil.example:80")
        self.assertIn("ip.src", {f[0] for f in self.call("bootstrap")["fields"]})
        self.assertTrue(any(i["id"] == "demo:mixed" for i in self.call("interfaces")["list"]))
        self.fails(400, "capture/start", {"interfaces": []})
        self.call("capture/start", {"interfaces": ["demo:mixed"], "options": {"record": True}})
        self.fails(400, "capture/start", {"interfaces": ["demo:mixed"]})
        t = time.time()
        # demo traffic is random: also wait for the USB serial endpoint that is followed below
        while (self.call("bootstrap")["status"]["count"] < 250 or not self.call("follow?kind=usb&id=1.5.2")["chunks"]) and time.time() - t < 40:
            time.sleep(.2)
        st = self.call("capture/stop", {})
        self.assertFalse(st["running"])
        self.assertGreaterEqual(st["count"], 250)
        q = urllib.parse.quote
        v = self.call("view", {"filter": "tcp", "sort": "len", "desc": True})
        r = self.call(f"rows?view={v['id']}&o=0&n=50&cols=tcp.stream,ip.ttl")
        self.assertEqual(r["count"], v["count"])
        self.assertTrue(all(len(x) == 20 and len(x[19]) == 2 for x in r["rows"]))
        no = r["rows"][0][0]
        d = self.call(f"packet/{no}")
        self.assertGreater(len(d["tree"]), 3)
        self.call(f"packet/{no}/meta", {"comment": "hi", "marked": True})
        self.assertEqual(self.call(f"locate?view={v['id']}&no={no}")["pos"], 0)
        for m, s in (("text", "example"), ("hex", "45 00"), ("regex", "GET|POST"), ("filter", "http"), ("marked", "x")):
            self.assertGreaterEqual(self.call(f"locate?view={v['id']}&q={q(s)}&mode={m}&from=-1")["pos"], 0, m)
        self.fails(400, "view", {"filter": "bad.field == 1"})
        self.fails(400, "packet/99999999")
        for k in ("summary", "hierarchy", "conversations?kind=tcp", "conversations?kind=eth", "conversations?kind=usb", "endpoints?kind=ip", "lengths", "apps", "processes",
                  "expert", "insights", "flow", "usb", "hosts", "io?f=&f=tcp&unit=bits", "tcpgraph?stream=0"):
            self.assertTrue(self.call("stats/" + k) is not None, k)
        self.assertTrue(self.call("follow?kind=tcp&id=0")["chunks"])
        self.assertTrue(self.call("follow?kind=usb&id=1.5.2")["chunks"])
        o = self.call("objects")
        self.assertIn(b"</p>", self.call(f"objects/{next(i for i, x in enumerate(o) if 'html' in x['type'])}", raw=True))
        for f in ("csv", "json", "txt"):
            self.assertGreater(len(self.call(f"export?format={f}&filter=http", raw=True)), 100)
        self.assertEqual(self.call("files/save", {"name": "t1", "format": "pcapng"})["name"], "t1.pcapng")
        self.assertTrue(self.call("files/save", {"name": "t1", "format": "pcapng"})["exists"])
        self.fails(400, "files/save", {"name": "bad|name"})
        self.fails(400, "files/open", {"name": "../../run.py"})
        self.assertEqual({f["name"].split("_")[0] for f in self.call("files")["list"]}, {"t1.pcapng", "rec"})
        self.call("files/open", {"name": "t1.pcapng"})
        server.A.s.wait(20)
        self.assertEqual(self.call("bootstrap")["status"]["count"], st["count"])
        self.call("decode_as", {"map": {"tcp/80": "ssh"}})
        self.assertEqual(self.call("view", {"filter": "http"})["count"], 0)
        self.call("colors", {"reset": True})
        self.call("files/rename", {"name": "t1.pcapng", "to": "t2"})
        self.call("files/delete", {"name": "t2.pcapng"})
        self.call("capture/clear", {})
        self.assertEqual({x["id"] for x in self.call("drivers")["drivers"]}, {"npcap", "usbpcap"})


if __name__ == "__main__":
    unittest.main()

````
