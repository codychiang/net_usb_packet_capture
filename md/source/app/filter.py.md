# `app/filter.py`

- SHA-256: `4693bcb587d3fb3d63f29dd2e4fb46e48f25e211e108797c745e80eadd9a5e97`
- EOL: `lf`

````python
"""Display filter language (Wireshark-compatible subset).

    ip.addr == 10.0.0.0/8 && tcp.port in {80, 443, 8000..8100}
    http.host contains "example" || dns.qry.name matches "^api"
    eth.src[0:3] == 00:0c:29 and not arp and len(udp.payload) > 100
"""
import difflib
import ipaddress
import re
from functools import lru_cache

from .fields import ALIASES, ENUMS, FIELDS, PROTOCOLS

TOKEN = re.compile(r"""\s*(?:
    (?P<str>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*') |
    (?P<op>===|!==|==|!=|~=|>=|<=|&&|\|\||[()\[\]{},!<>&]) |
    (?P<word>[^\s()\[\]{},!<>=&|"'~]+)
)""", re.X)
CMP = {"==": "==", "eq": "==", "===": "==", "!=": "!=", "ne": "!=", "!==": "~=", "~=": "~=", ">": ">", "gt": ">", "<": "<", "lt": "<",
       ">=": ">=", "ge": ">=", "<=": "<=", "le": "<=", "contains": "contains", "matches": "matches", "in": "in", "&": "&"}
FUNCS = {"len", "count", "upper", "lower"}
FRAME = {  # answered from the packet record, without loading its fields
    "frame.number": lambda p: p.no, "frame.len": lambda p: p.orig, "frame.cap_len": lambda p: p.cap,
    "frame.time_epoch": lambda p: p.ts / 1e9, "frame.time_relative": lambda p: p.rel, "frame.time_delta": lambda p: p.delta,
    "frame.protocols": lambda p: ":".join(p.protos), "frame.interface_name": lambda p: p.iface_name,
    "frame.comment": lambda p: p.comment, "frame.marked": lambda p: 1 if p.marked else 0,
    "process.name": lambda p: p.proc_name, "process.pid": lambda p: p.proc_pid, "_ws.col.info": lambda p: p.info,
    "_ws.col.protocol": lambda p: p.proto, "_ws.expert.severity": lambda p: p.sev or None}


CANON = {k.lower(): k for k in FIELDS}


class FilterError(ValueError):
    pass


class Filter:
    def __init__(self, text, fn, needs):
        self.text, self.fn, self.needs = text, fn, needs

    def match(self, p):
        return self.fn(p, p.load() if self.needs else None)


@lru_cache(4096)
def _ip(s):
    try:
        return ipaddress.ip_address(s)
    except ValueError:
        return None


def tokenize(s):
    out, i = [], 0
    s = s.rstrip()
    while i < len(s):
        m = TOKEN.match(s, i)
        if not m:
            raise FilterError(f"無法解析的字元「{s[i:i + 8].strip()}」")
        out.append((m.lastgroup, m.group(m.lastgroup)))
        i = m.end()
    return out


class Parser:
    def __init__(self, text):
        self.t, self.i, self.needs = tokenize(text), 0, False

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def next(self):
        x = self.peek()
        self.i += 1
        return x

    def accept(self, *vals):
        k, v = self.peek()
        if k in ("op", "word") and v.lower() in vals:
            self.i += 1
            return True
        return False

    def expect(self, v):
        if not self.accept(v):
            raise FilterError(f"預期「{v}」，但得到「{self.peek()[1] or '結尾'}」")

    def expr(self):
        fs = [self.conj()]
        while self.accept("||", "or"):
            fs.append(self.conj())
        return fs[0] if len(fs) == 1 else lambda p, F: any(f(p, F) for f in fs)

    def conj(self):
        fs = [self.neg()]
        while self.accept("&&", "and"):
            fs.append(self.neg())
        return fs[0] if len(fs) == 1 else lambda p, F: all(f(p, F) for f in fs)

    def neg(self):
        if self.accept("!", "not"):
            f = self.neg()
            return lambda p, F: not f(p, F)
        if self.accept("("):
            f = self.expr()
            self.expect(")")
            return f
        return self.cmp()

    # -- operands
    def field(self):
        k, v = self.next()
        if k is None:
            raise FilterError("運算式不完整")
        if k != "word":
            raise FilterError(f"此處應為欄位名稱，但得到「{v}」")
        if v.lower() in FUNCS and self.peek()[1] == "(":
            fn = v.lower()
            self.next()
            get, ty = self.field()
            self.expect(")")
            if fn == "count":
                return (lambda p, F: (len(get(p, F)),)), "int"
            if fn == "len":
                return (lambda p, F: [len(x) if isinstance(x, (bytes, str)) else len(str(x)) for x in get(p, F)]), "int"
            m = str.upper if fn == "upper" else str.lower
            return (lambda p, F: [m(str(x)) for x in get(p, F)]), "str"
        get, ty = self.resolve(v)
        if self.peek() == ("op", "["):
            self.next()
            _, spec = self.next()
            self.expect("]")
            sl = parse_slice(spec or "")
            g0, t0 = get, ty
            return (lambda p, F: [to_bytes(x, t0)[sl] for x in g0(p, F)]), "bytes"
        return get, ty

    def resolve(self, name):
        n = name.lower()
        if n in FRAME:
            f = FRAME[n]

            def frame_get(p, F):
                v = f(p)
                return () if v is None or v == "" else (v,)
            return frame_get, FIELDS[n][0]
        if n == "frame":
            return (lambda p, F: (p.raw(),)), "bytes"
        if n in ("tcp.payload", "udp.payload", "usb.payload"):
            self.needs = True
            proto = n[:3]

            def pl(p, F):
                return (p.payload(F),) if proto in p.protos and F.get("_pl") else ()
            return pl, "bytes"
        if n in ALIASES:
            self.needs = True
            keys = ALIASES[n]

            def multi(p, F):
                out = []
                for k in keys:
                    v = F.get(k)
                    if v is not None:
                        out.extend(v) if type(v) is list else out.append(v)
                return out
            return multi, FIELDS[keys[0]][0]
        if n in CANON:
            self.needs = True
            key = CANON[n]

            def get(p, F):
                v = F.get(key)
                return () if v is None else v if type(v) is list else (v,)
            return get, FIELDS[key][0]
        if n in PROTOCOLS:
            return (lambda p, F: (1,) if n in p.protos else ()), "proto"
        close = difflib.get_close_matches(n, [*FIELDS, *ALIASES, *PROTOCOLS], 3, 0.6)
        raise FilterError(f"未知欄位「{name}」" + (f"，是否為 {'、'.join(close)}？" if close else ""))

    def cmp(self):
        get, ty = self.field()
        k, v = self.peek()
        op = CMP.get(v.lower()) if k in ("op", "word") and v else None
        if op is None:
            return lambda p, F: bool(get(p, F))
        self.next()
        if op == "&":
            k, v = self.next()
            mask = to_int(v)
            nxt = CMP.get((self.peek()[1] or "").lower())
            if nxt in ("==", "!=", ">", "<", ">=", "<="):
                self.next()
                test = make_test(nxt, self.next()[1], "int")
                return lambda p, F: any(test(x & mask) for x in get(p, F))
            return lambda p, F: any(x & mask for x in get(p, F))
        if ty == "proto":
            raise FilterError("協定名稱不能直接比較，請使用該協定的欄位")
        if op == "in":
            self.expect("{")
            tests = []
            while not self.accept("}"):
                k, v = self.next()
                if k is None:
                    raise FilterError("集合缺少「}」")
                if v == ",":
                    continue
                if k == "word" and ".." in v:
                    lo, hi = v.split("..", 1)
                    a, b = make_test(">=", lo, ty), make_test("<=", hi, ty)
                    tests.append(lambda x, a=a, b=b: a(x) and b(x))
                else:
                    tests.append(make_test("==", unq(k, v), ty, self.key_of()))
            if not tests:
                raise FilterError("集合不可為空")
            return lambda p, F: any(t(x) for x in get(p, F) for t in tests)
        key = self.key_of()
        k, v = self.next()
        if k is None:
            raise FilterError("缺少比較值")
        if k == "op":
            raise FilterError(f"此處應為比較值，但得到「{v}」")
        if k == "word" and "." in v and op not in ("contains", "matches") and (v.lower() in CANON or v.lower() in ALIASES or v.lower() in FRAME):
            rget, _ = self.resolve(v)
            cmpf = PYOP[op]

            def ff(p, F):
                b = rget(p, F)
                a = get(p, F)
                return bool(a) and bool(b) and (all if op == "!=" else any)(type(x) is type(y) and cmpf(x, y) for x in a for y in b)
            return ff
        v = unq(k, v)
        if op == "!=":   # Wireshark 4 semantics: every occurrence must differ
            eq = make_test("==", v, ty, key)

            def ne(p, F):
                xs = get(p, F)
                return bool(xs) and not any(eq(x) for x in xs)
            return ne
        t = make_test("==" if op == "~=" else op, v, ty, key)
        if op == "~=":
            return lambda p, F: any(not t(x) for x in get(p, F))
        return lambda p, F: any(t(x) for x in get(p, F))

    def key_of(self):
        """Field name nearest to the left, used to look up symbolic values."""
        for k, v in reversed(self.t[:self.i]):
            if k == "word" and "." in v and v.lower() in ENUMS:
                return v.lower()
        return None


PYOP = {"==": lambda a, b: a == b, "!=": lambda a, b: a != b, "~=": lambda a, b: a != b, ">": lambda a, b: a > b,
        "<": lambda a, b: a < b, ">=": lambda a, b: a >= b, "<=": lambda a, b: a <= b}


def unq(k, v):
    if k != "str":
        return v
    return re.sub(r"\\(x[0-9a-fA-F]{2}|.)", lambda m: chr(int(m[1][1:], 16)) if len(m[1]) == 3 else m[1] if m[1] in "\"'\\" else m[0], v[1:-1])


def to_int(v):
    s = str(v).lower()
    if s in ("true", "false"):
        return int(s == "true")
    try:
        return int(s, 0)
    except ValueError:
        try:
            return int(s)
        except ValueError:
            raise FilterError(f"「{v}」不是有效的數字") from None


def hexbytes(v):
    s = re.sub(r"[:\-. ]", "", v)
    if s.lower().startswith("0x"):
        s = s[2:]
    try:
        return bytes.fromhex(s)
    except ValueError:
        return None


def to_bytes(x, ty):
    if isinstance(x, (bytes, bytearray)):
        return bytes(x)
    if ty == "mac":
        return bytes.fromhex(x.replace(":", ""))
    if ty == "ip":
        return _ip(x).packed
    return str(x).encode()


def parse_slice(s):
    try:
        if ":" in s:
            a, n = s.split(":")
            a = int(a or 0)
            return slice(a, a + int(n) if n else None)
        if "-" in s[1:]:
            a, b = s.split("-")
            return slice(int(a), int(b) + 1)
        return slice(int(s), int(s) + 1 or None)
    except ValueError:
        raise FilterError(f"無效的位元組範圍 [{s}]") from None


def make_test(op, v, ty, key=None):
    if op == "matches":
        try:
            rb, rs = re.compile(v.encode("latin1", "replace"), re.I | re.S), re.compile(v, re.I)
        except re.error as e:
            raise FilterError(f"正規表示式錯誤：{e}") from None
        return lambda x: bool(rb.search(x) if isinstance(x, bytes) else rs.search(str(x)))
    if op == "contains":
        if ty == "bytes":
            hx = hexbytes(v) if re.fullmatch(r"[0-9a-fA-F]{2}([:\-][0-9a-fA-F]{2})+|0x[0-9a-fA-F]+", v) else None
            b = hx if hx is not None else v.encode()
            return lambda x: b in x
        return lambda x: v in str(x)
    f = PYOP[op]
    if ty == "ip":
        if "/" in v:
            try:
                net = ipaddress.ip_network(v, strict=False)
            except ValueError:
                raise FilterError(f"「{v}」不是有效的網段") from None
            if op != "==":
                raise FilterError("網段只能使用 == 或 !=")
            return lambda x: (a := _ip(x)) is not None and a.version == net.version and a in net
        a = _ip(v)
        if a is None:
            raise FilterError(f"「{v}」不是有效的 IP 位址")
        if op == "==":
            s = str(a)
            return lambda x: x == s
        return lambda x: (b := _ip(x)) is not None and b.version == a.version and f(b, a)
    if ty == "mac":
        s = v.lower().replace("-", ":")
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", s):
            raise FilterError(f"「{v}」不是有效的 MAC 位址")
        return lambda x: f(x, s)
    if ty == "bytes":
        b = hexbytes(v)
        if b is None:
            b = v.encode()
        return lambda x: f(x, b)
    if ty == "float":
        try:
            n = float(v)
        except ValueError:
            raise FilterError(f"「{v}」不是有效的數字") from None
        return lambda x: f(x, n)
    if ty == "int":
        en = ENUMS.get(key, {})
        n = en[v.lower()] if v.lower() in en else to_int(v)
        return lambda x: f(x, n)
    return lambda x: f(str(x), v)


@lru_cache(256)
def compile_filter(text):
    text = (text or "").strip()
    if not text:
        return None
    if _ip(text):          # convenience: a bare address means "this host"
        text = f"host == {text}"
    ps = Parser(text)
    fn = ps.expr()
    if ps.i < len(ps.t):
        raise FilterError(f"多餘的內容「{ps.peek()[1]}」（缺少 && 或 ||？）")
    return Filter(text, fn, ps.needs)

````
