# `app/dissect/usb.py`

- SHA-256: `614920f06f82a7b35ab34e146b018e8f4fb090478d94ee7770218f16bc06cf30`
- EOL: `lf`

````python
"""USB: USBPcap (DLT 249) and Linux usbmon (DLT 189/220) with class decoders."""
import struct

from .core import ERRORS, NOTE, WARN
from .names import (SCSI_OPS, URB_FUNCTIONS, USB_CDC_REQUESTS, USB_CLASSES, USB_DESC, USB_HID_REQUESTS, USB_MSC_REQUESTS,
                    USB_REQUESTS, USB_VENDORS, USBD_STATUS)

XFER = {0: "ISOCHRONOUS", 1: "INTERRUPT", 2: "CONTROL", 3: "BULK", 0xFE: "IRP INFO", 0xFF: "UNKNOWN"}
STAGES = {0: "Setup", 1: "Data", 2: "Status", 3: "Complete"}
KEYS = {**{4 + i: ch for i, ch in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZ")}, **{30 + i: ch for i, ch in enumerate("1234567890")},
        40: "Enter", 41: "Esc", 42: "Backspace", 43: "Tab", 44: "Space", 45: "-", 46: "=", 47: "[", 48: "]", 49: "\\", 51: ";",
        52: "'", 53: "`", 54: ",", 55: ".", 56: "/", 57: "CapsLock", **{58 + i: f"F{i + 1}" for i in range(12)}, 73: "Insert",
        74: "Home", 75: "PageUp", 76: "Delete", 77: "End", 78: "PageDown", 79: "Right", 80: "Left", 81: "Down", 82: "Up"}
MODS = ["LCtrl", "LShift", "LAlt", "LGui", "RCtrl", "RShift", "RAlt", "RGui"]


# bmAttributes transfer type
ATTR_XFER = {0: "CONTROL", 1: "ISOCHRONOUS", 2: "BULK", 3: "INTERRUPT"}


class UsbDev:
    """What we know about a device, learned from descriptors on the wire."""

    def __init__(self):
        self.vid = self.pid = None
        self.cls = 0
        self.usb = self.bcd = ""
        self.stridx = {}
        self.strings = {}
        self.eps = {}       # endpoint address -> [class, sub, proto, attr, max packet]
        self.ifaces = []
        self.scsi = None

    @property
    def product(self):
        return self.strings.get(self.stridx.get("product"), "")

    @property
    def vendor(self):
        return self.strings.get(self.stridx.get("vendor"), "") or USB_VENDORS.get(self.vid, "")

    def label(self):
        if self.vid is None:
            return ""
        return f"{self.vid:04x}:{self.pid:04x} {self.vendor} {self.product}".strip()

    def to_json(self):
        cl = {i[0] for i in self.ifaces} or {self.cls}
        return {"vid": self.vid, "pid": self.pid, "vendor": self.vendor, "product": self.product,
                "serial": self.strings.get(self.stridx.get("serial"), ""), "usb": self.usb, "bcd": self.bcd,
                "classes": [USB_CLASSES.get(x, f"0x{x:02x}") for x in sorted(cl)],
                "endpoints": [{"ep": f"0x{e:02x}", "dir": "IN" if e & 128 else "OUT", "type": ATTR_XFER[v[3] & 3],
                               "class": USB_CLASSES.get(v[0], f"0x{v[0]:02x}"), "max": v[4]} for e, v in sorted(self.eps.items())]}


def usbpcap(c, b, o):
    hl, irp, st, fn, info, bus, dev, ep, tt, dl = struct.unpack_from("<HQIHBHHBBI", b, o)
    if not c.build and tt in (1, 3):      # hot path for interrupt / bulk
        c.protos.append("usb")
        done = info & 1
        c.fields.update({"usb.usbpcap_header_len": hl, "usb.irp_id": f"0x{irp:016x}", "usb.usbd_status": st, "usb.function": fn, "usb.irp_info.direction": done,
                         "usb.bus_id": bus, "usb.device_address": dev, "usb.endpoint_address": ep, "usb.endpoint_address.number": ep & 15,
                         "usb.endpoint_address.direction": ep >> 7, "usb.transfer_type": tt, "usb.data_len": dl})
        err = USBD_STATUS.get(st, hex(st)) if done and st else ""
        if err and st != 0xC0010000:
            c.note(WARN, f"USB error: {err}")
        return common(c, None, b, o + hl, irp, bool(done), bus, dev, ep, tt, None, dl, o + hl, err)
    n = c.layer("usb", f"USB URB (USBPcap), {XFER.get(tt, tt)} {'IN' if ep & 128 else 'OUT'}", o, hl)
    done = info & 1
    c.f(n, "usb.usbpcap_header_len", "USBPcap header length", hl, o, 2)
    c.f(n, "usb.irp_id", "IRP ID", f"0x{irp:016x}", o + 2, 8)
    c.f(n, "usb.usbd_status", "IRP USBD_STATUS", st, o + 10, 4, f"{USBD_STATUS.get(st, 'Unknown')} (0x{st:08x})")
    c.f(n, "usb.function", "URB Function", fn, o + 14, 2, f"{URB_FUNCTIONS.get(fn, 'Unknown')} (0x{fn:04x})")
    c.f(n, "usb.irp_info.direction", "Direction", done, o + 16, 1, "PDO → FDO (completion)" if done else "FDO → PDO (submission)")
    addr(c, n, bus, dev, ep, (o + 17, o + 19, o + 21))
    c.f(n, "usb.transfer_type", "Transfer type", tt, o + 22, 1, f"URB_{XFER.get(tt, tt)}")
    c.f(n, "usb.data_len", "Packet data length", dl, o + 23, 4)
    stage = None
    if tt == 2 and hl >= 28:
        stage = b[o + 27]
        c.f(n, "usb.control_stage", "Control transfer stage", stage, o + 27, 1, STAGES.get(stage, stage))
    elif tt == 0 and hl >= 39:
        sf, np, ec = struct.unpack_from("<III", b, o + 27)
        c.f(n, "usb.iso.start_frame", "Isoch start frame", sf, o + 27, 4)
        c.f(n, "usb.iso.numdesc", "Isoch packets", np, o + 31, 4)
        c.f(n, "usb.iso.error_count", "Isoch errors", ec, o + 35, 4)
        if c.build:
            for i in range(min(np, 256)):
                a, l, s = struct.unpack_from("<III", b, o + 39 + i * 12)
                c.f(n, None, f"Packet {i}", f"offset {a}, length {l}, status {USBD_STATUS.get(s, hex(s))}", o + 39 + i * 12, 12)
        if done and ec:
            c.note(WARN, f"{ec} isochronous packet errors")
    if done and st and st != 0xC0010000:
        c.note(WARN, f"USB error: {USBD_STATUS.get(st, hex(st))}")
    setup = b[o + hl:o + hl + 8] if tt == 2 and stage == 0 else None
    common(c, n, b, o + hl + (8 if setup else 0), irp, bool(done), bus, dev, ep, tt, setup, dl, o + hl,
           USBD_STATUS.get(st, hex(st)) if done and st else "")


def usbmon(c, b, o, hl):
    irp, ty, tt, ep, dev, bus, fs, fd = struct.unpack_from("<QBBBBHBB", b, o)
    st, ln, cap = struct.unpack_from("<iII", b, o + 28)
    n = c.layer("usb", f"USB URB, {XFER.get(tt, tt)} {'IN' if ep & 128 else 'OUT'}", o, hl)
    c.f(n, "usb.irp_id", "URB id", f"0x{irp:016x}", o, 8)
    c.f(n, "usb.urb_type", "URB type", chr(ty), o + 8, 1, {"S": "Submit", "C": "Complete", "E": "Error"}.get(chr(ty), chr(ty)))
    c.f(n, "usb.transfer_type", "Transfer type", tt, o + 9, 1, f"URB_{XFER.get(tt, tt)}")
    addr(c, n, bus, dev, ep, (o + 12, o + 11, o + 10))
    c.f(n, "usb.urb_status", "URB status", st, o + 28, 4, {0: "Success (0)", -115: "In progress (-115)", -32: "Broken pipe / STALL (-32)", -2: "Cancelled (-2)"}.get(st, st))
    c.f(n, "usb.urb_len", "URB length", ln, o + 32, 4)
    c.f(n, "usb.data_len", "Data length", cap, o + 36, 4)
    done = ty != 83
    if done and st < 0 and st not in (-115, -2, -104, -108):
        c.note(WARN, f"USB error: status {st}")
    setup = b[o + 40:o + 48] if tt == 2 and fs == 0 else None
    d = o + hl
    if tt == 0 and hl == 64:
        d += struct.unpack_from("<I", b, o + 60)[0] * 16
    common(c, n, b, d, irp, done, bus, dev, ep, tt, setup, ln, o + 40, f"status {st}" if done and st else "")


def addr(c, n, bus, dev, ep, offs):
    c.f(n, "usb.bus_id", "Bus ID", bus, offs[0], 2)
    c.f(n, "usb.device_address", "Device address", dev, offs[1], 1)
    g = c.f(n, "usb.endpoint_address", "Endpoint", ep, offs[2], 1, f"0x{ep:02x}, {'IN' if ep & 128 else 'OUT'}")
    c.f(g, "usb.endpoint_address.number", "Endpoint number", ep & 15, offs[2], 1)
    c.f(g, "usb.endpoint_address.direction", "Direction", ep >> 7, offs[2], 1, "IN" if ep & 128 else "OUT")


def common(c, n, b, d, irp, done, bus, dev, ep, tt, setup, dl, setup_off, err):
    st = c.state
    me = f"{bus}.{dev}.{ep & 15}"
    c.src, c.dst = (me, "host") if done else ("host", me)
    c.f(n, "usb.src", "Source", c.src)
    c.f(n, "usb.dst", "Destination", c.dst)
    c.proto = "USB"
    c.stream = ("usb", f"{bus}.{dev}.{ep & 15}")
    rec = None
    if c.prior is None:
        rec = st.usb_dev.get((bus, dev))
        if rec is None:
            rec = st.usb_dev[(bus, dev)] = UsbDev()

    def match():
        if not done:
            st.usb_irp[irp] = (c.no, c.ts, bytes(setup) if setup else None)
            if len(st.usb_irp) > 20000:
                st.usb_irp.pop(next(iter(st.usb_irp)))
            return None
        q = st.usb_irp.pop(irp, None)
        return [q[0], round((c.ts - q[1]) / 1e6, 3), q[2]] if q else None
    m = c.remember("_irp", match)
    if m:
        c.f(n, "usb.request_in", "Request in frame", m[0])
        c.f(n, "usb.time", "Time from request", m[1], 0, 0, f"{m[1]} ms")
    dirn = "in" if ep & 128 else "out"
    c.info = f"URB_{XFER.get(tt, tt)} {dirn}" + (f" [{err}]" if err else "")
    payload = b[d:]
    c.fields["_po"], c.fields["_pl"], c.fields["_ps"] = d, len(payload), 0

    if tt == 2:
        req = setup or (m[2] if m else None)
        if req and len(req) == 8:
            control(c, n, b, d, req, setup is not None, setup_off, payload, rec, done, err)
        elif payload:
            capdata(c, b, d)
    else:
        def ifc():
            v = rec.eps.get(ep)
            return v[:3] if v else [rec.cls, 0, 0] if rec.cls and rec.cls not in (0xEF, 9) else None
        cl = c.remember("_ifc", ifc)
        if cl:
            c.f(n, "usb.bInterfaceClass", "Interface class", cl[0], 0, 0, USB_CLASSES.get(cl[0], f"0x{cl[0]:02x}"))
        if payload:
            try:
                bulk(c, b, d, payload, cl, rec, tt, dirn)
            except ERRORS as e:
                c.note(WARN, f"Malformed USB class data ({type(e).__name__})")
                capdata(c, b, d)
    lab = c.remember("usb.device", lambda: rec.label() or None)
    if lab:
        c.f(n, None, "Device", lab)


def capdata(c, b, d):
    v = b[d:]
    n = c.layer("usb.data", f"Leftover Capture Data ({len(v)} bytes)", d, len(v))
    c.f(n, "usb.capdata", "Data", bytes(v[:512]), d, len(v))


def control(c, n, b, d, s, is_req, so, payload, rec, done, err):
    rt, rq, val, idx, ln = struct.unpack("<BBHHH", s)
    ty, to = rt >> 5 & 3, rt & 31
    if ty == 0:
        nm = USB_REQUESTS.get(rq, f"Request {rq}")
    elif ty == 1:
        # Class requests share numbers; the recipient's class decides. Unknown class falls back to unambiguous ones.
        nm = (USB_HID_REQUESTS.get(rq) if to == 1 and rq < 0x20 else USB_CDC_REQUESTS.get(rq) if rq < 0x30 else USB_MSC_REQUESTS.get(rq)) \
            if to == 1 else {0: "GET_STATUS", 1: "CLEAR_FEATURE", 3: "SET_FEATURE", 6: "GET_DESCRIPTOR"}.get(rq)
        nm = nm or f"Class request 0x{rq:02x}"
    else:
        nm = f"Vendor request 0x{rq:02x}"
    if ty == 0 and rq in (6, 7):
        nm += f" {USB_DESC.get(val >> 8, hex(val >> 8))}"
    if is_req:
        g = c.group(n, f"Setup Data: {nm}", so, 8)
        x = c.f(g, "usb.bmRequestType", "bmRequestType", rt, so, 1, f"0x{rt:02x}")
        c.f(x, "usb.bmRequestType.direction", "Direction", rt >> 7, so, 1, "Device-to-host" if rt & 128 else "Host-to-device")
        c.f(x, "usb.bmRequestType.type", "Type", ty, so, 1, ["Standard", "Class", "Vendor", "Reserved"][ty])
        c.f(x, "usb.bmRequestType.recipient", "Recipient", to, so, 1, {0: "Device", 1: "Interface", 2: "Endpoint", 3: "Other"}.get(to, to))
        c.f(g, "usb.setup.bRequest", "bRequest", rq, so + 1, 1, f"{nm} ({rq})")
        c.f(g, "usb.setup.wValue", "wValue", val, so + 2, 2, f"0x{val:04x}")
        c.f(g, "usb.setup.wIndex", "wIndex", idx, so + 4, 2)
        c.f(g, "usb.setup.wLength", "wLength", ln, so + 6, 2)
    c.info = f"{nm} {'Response' if done else 'Request'}" + (f" [{err}]" if err else "")
    if ty == 0 and rq == 5 and is_req:
        c.info += f" → {val}"
    if ty == 0 and rq == 9 and is_req:
        c.info += f" #{val}"
    if not payload:
        return
    if ty == 0 and rq == 6 and rt & 128:
        extra = descriptors(c, b, d, rec, val)
        if extra:
            c.info += f"  {extra}"
    elif ty == 1 and rq in (0x20, 0x21) and len(payload) >= 7:
        baud, stop, par, bits = struct.unpack_from("<IBBB", payload)
        g = c.layer("usbcdc", "USB CDC Line Coding", d, 7)
        c.f(g, "usbcdc.dwDTERate", "Baud rate", baud, d, 4)
        c.f(g, None, "Stop bits", ["1", "1.5", "2"][stop] if stop < 3 else stop, d + 4, 1)
        c.f(g, None, "Parity", ["None", "Odd", "Even", "Mark", "Space"][par] if par < 5 else par, d + 5, 1)
        c.f(g, None, "Data bits", bits, d + 6, 1)
        c.info += f"  {baud} baud"
    else:
        capdata(c, b, d)


def descriptors(c, b, o, rec, val):
    info, cur = "", (0, 0, 0)
    while o + 2 <= len(b):
        ln, t = b[o], b[o + 1]
        if ln < 2 or val >> 8 == 0x22:
            capdata(c, b, o)
            break
        full = o + ln <= len(b)
        n = c.layer("usb.desc", f"{USB_DESC.get(t, f'0x{t:02x}')} DESCRIPTOR", o, min(ln, len(b) - o))
        if c.protos.count("usb.desc") > 1:
            c.protos.pop()
        c.f(n, "usb.bLength", "bLength", ln, o, 1)
        c.f(n, "usb.bDescriptorType", "bDescriptorType", t, o + 1, 1, f"{USB_DESC.get(t, 'Unknown')} (0x{t:02x})")
        if t == 1 and full and ln >= 18:
            usbv, cl, sub, pr, mp, vid, pid, bcd, im, ip, isn, nc = struct.unpack_from("<HBBBBHHHBBBB", b, o + 2)
            c.f(n, "usb.bcdUSB", "bcdUSB", usbv, o + 2, 2, f"{usbv >> 8}.{usbv >> 4 & 15}{usbv & 15}")
            c.f(n, "usb.bDeviceClass", "bDeviceClass", cl, o + 4, 1, f"{USB_CLASSES.get(cl, 'Unknown')} (0x{cl:02x})")
            c.f(n, "usb.bDeviceSubClass", "bDeviceSubClass", sub, o + 5, 1)
            c.f(n, "usb.bDeviceProtocol", "bDeviceProtocol", pr, o + 6, 1)
            c.f(n, "usb.bMaxPacketSize0", "bMaxPacketSize0", mp, o + 7, 1)
            c.f(n, "usb.idVendor", "idVendor", vid, o + 8, 2, f"{USB_VENDORS.get(vid, 'Unknown')} (0x{vid:04x})")
            c.f(n, "usb.idProduct", "idProduct", pid, o + 10, 2, f"0x{pid:04x}")
            c.f(n, "usb.bcdDevice", "bcdDevice", bcd, o + 12, 2, f"0x{bcd:04x}")
            c.f(n, "usb.iManufacturer", "iManufacturer", im, o + 14, 1)
            c.f(n, "usb.iProduct", "iProduct", ip, o + 15, 1)
            c.f(n, "usb.iSerialNumber", "iSerialNumber", isn, o + 16, 1)
            c.f(n, "usb.bNumConfigurations", "bNumConfigurations", nc, o + 17, 1)
            if rec is not None:
                if (rec.vid, rec.pid) != (vid, pid):     # address reused by another device
                    rec.__init__()
                rec.vid, rec.pid, rec.cls = vid, pid, cl
                rec.usb, rec.bcd = f"{usbv >> 8}.{usbv >> 4 & 15}", f"{bcd >> 8:x}.{bcd & 255:02x}"
                rec.stridx = {k: v for k, v in (("vendor", im), ("product", ip), ("serial", isn)) if v}
            info = f"{vid:04x}:{pid:04x} {USB_VENDORS.get(vid, '')}".strip()
        elif t == 2 and full and ln >= 9:
            tl, ni, cv, ic, at, mp = struct.unpack_from("<HBBBBB", b, o + 2)
            c.f(n, "usb.wTotalLength", "wTotalLength", tl, o + 2, 2)
            c.f(n, "usb.bNumInterfaces", "bNumInterfaces", ni, o + 4, 1)
            c.f(n, "usb.bConfigurationValue", "bConfigurationValue", cv, o + 5, 1)
            c.f(n, "usb.bmAttributes", "bmAttributes", at, o + 7, 1, f"0x{at:02x}" + (" self-powered" if at & 0x40 else " bus-powered") + (", remote wakeup" if at & 0x20 else ""))
            c.f(n, "usb.bMaxPower", "bMaxPower", mp, o + 8, 1, f"{mp * 2} mA")
            info = f"{ni} interface(s), {mp * 2} mA"
        elif t == 4 and full and ln >= 9:
            num, alt, ne, cl, sub, pr, ii = struct.unpack_from("<7B", b, o + 2)
            c.f(n, "usb.bInterfaceNumber", "bInterfaceNumber", num, o + 2, 1)
            c.f(n, "usb.bAlternateSetting", "bAlternateSetting", alt, o + 3, 1)
            c.f(n, "usb.bNumEndpoints", "bNumEndpoints", ne, o + 4, 1)
            c.f(n, "usb.bInterfaceClass", "bInterfaceClass", cl, o + 5, 1, f"{USB_CLASSES.get(cl, 'Unknown')} (0x{cl:02x})")
            c.f(n, "usb.bInterfaceSubClass", "bInterfaceSubClass", sub, o + 6, 1)
            c.f(n, "usb.bInterfaceProtocol", "bInterfaceProtocol", pr, o + 7, 1)
            cur = (cl, sub, pr)
            if rec is not None and cur not in rec.ifaces:
                rec.ifaces.append(cur)
        elif t == 5 and full and ln >= 7:
            ep, at, mp, iv = struct.unpack_from("<BBHB", b, o + 2)
            c.f(n, "usb.bEndpointAddress", "bEndpointAddress", ep, o + 2, 1, f"0x{ep:02x} {'IN' if ep & 128 else 'OUT'}")
            c.f(n, None, "Transfer type", ATTR_XFER[at & 3], o + 3, 1)
            c.f(n, "usb.wMaxPacketSize", "wMaxPacketSize", mp & 0x7FF, o + 4, 2)
            c.f(n, "usb.bInterval", "bInterval", iv, o + 6, 1)
            if rec is not None:
                rec.eps[ep] = [*cur, at, mp & 0x7FF]
        elif t == 3:
            if val & 255 == 0:
                c.f(n, None, "Language IDs", b[o + 2:o + ln], o + 2, ln - 2)
            else:
                s = b[o + 2:o + ln].decode("utf-16-le", "replace").rstrip("\0")
                c.f(n, "usb.bString", "bString", s, o + 2, ln - 2)
                if rec is not None:
                    rec.strings[val & 255] = s
                info = f'"{s}"'
        else:
            c.f(n, None, "Data", b[o + 2:o + ln], o + 2, max(0, min(ln, len(b) - o) - 2))
        o += ln
    return info


def bulk(c, b, d, p, cl, rec, tt, dirn):
    kl = cl[0] if cl else None
    n_ = len(p)
    if n_ >= 31 and p[:4] == b"USBC":
        tag, xl, fl, lun, cblen = struct.unpack_from("<IIBBB", p, 4)
        cdb = p[15:15 + (cblen & 31)]
        op = SCSI_OPS.get(cdb[0], f"SCSI 0x{cdb[0]:02x}")
        n = c.layer("usbms", "USB Mass Storage - Command Block Wrapper", d, 31)
        c.f(n, "usbms.dCBWTag", "Tag", tag, d + 4, 4, f"0x{tag:08x}")
        c.f(n, "usbms.dCBWDataTransferLength", "Data transfer length", xl, d + 8, 4)
        c.f(n, "usbms.bCBWLUN", "LUN", lun & 15, d + 13, 1)
        s = c.layer("scsi", f"SCSI CDB {op}", d + 15, len(cdb))
        c.f(s, "scsi.opcode", "Opcode", cdb[0], d + 15, 1, f"{op} (0x{cdb[0]:02x})")
        c.proto, c.info = "USBMS", f"SCSI: {op} LUN: {lun & 15:02d}"
        if cdb[0] in (0x28, 0x2A):
            lba, cnt = struct.unpack_from(">I", cdb, 2)[0], struct.unpack_from(">H", cdb, 7)[0]
            c.f(s, "scsi.lba", "Logical block address", lba, d + 17, 4)
            c.f(s, "scsi.xferlen", "Transfer length (blocks)", cnt, d + 22, 2)
            c.info += f" (LBA: 0x{lba:08x}, Len: {cnt})"
        if rec is not None:
            rec.scsi = op
    elif n_ == 13 and p[:4] == b"USBS":
        tag, res, st = struct.unpack_from("<IIB", p, 4)
        n = c.layer("usbms", "USB Mass Storage - Command Status Wrapper", d, 13)
        c.f(n, "usbms.dCSWTag", "Tag", tag, d + 4, 4, f"0x{tag:08x}")
        c.f(n, "usbms.dCSWDataResidue", "Data residue", res, d + 8, 4)
        c.f(n, "usbms.bCSWStatus", "Status", st, d + 12, 1, {0: "Passed", 1: "Failed", 2: "Phase error"}.get(st, st))
        op = c.remember("_scsi", lambda: rec.scsi)
        c.proto, c.info = "USBMS", f"SCSI: Response ({op or '?'}) {'Good' if st == 0 else 'Check Condition' if st == 1 else 'Phase Error'}"
        if rec is not None:
            rec.scsi = None
        if st:
            c.note(NOTE, "SCSI command failed")
    elif kl == 8:
        op = c.remember("_scsi", lambda: rec.scsi)
        c.proto, c.info = "USBMS", f"SCSI: Data {'In' if dirn == 'in' else 'Out'} ({op or '?'}) {n_} bytes"
        n = c.layer("usbms", f"USB Mass Storage - Data ({n_} bytes)", d, n_)
        c.f(n, "usb.capdata", "Data", bytes(p[:512]), d, n_)
    elif kl == 3:
        n = c.layer("usbhid", "Human Interface Device report", d, n_)
        c.f(n, "usbhid.data", "HID Data", bytes(p), d, n_)
        c.proto, c.info = "USBHID", f"HID report {dirn} [{p[:16].hex(' ')}]"
        if cl[1] == 1 and cl[2] == 1 and n_ == 8:
            mods = [MODS[i] for i in range(8) if p[0] >> i & 1]
            keys = [KEYS.get(k, f"0x{k:02x}") for k in p[2:8] if k > 3]
            c.f(n, "usbhid.boot_report.keyboard.modifiers", "Modifiers", p[0], d, 1, " + ".join(mods) or "none")
            c.f(n, "usbhid.boot_report.keyboard.keys", "Keys", ", ".join(keys), d + 2, 6)
            c.info = f"Keyboard report: {' + '.join(mods + keys) or 'released'}"
        elif cl[1] == 1 and cl[2] == 2 and n_ >= 3:
            x, y = struct.unpack_from("bb", p, 1)
            btn = [nm for i, nm in enumerate(("Left", "Right", "Middle")) if p[0] >> i & 1]
            c.f(n, "usbhid.boot_report.mouse.buttons", "Buttons", p[0] & 7, d, 1, ", ".join(btn) or "none")
            c.f(n, "usbhid.boot_report.mouse.x_displacement", "X displacement", x, d + 1, 1)
            c.f(n, "usbhid.boot_report.mouse.y_displacement", "Y displacement", y, d + 2, 1)
            c.info = f"Mouse report: dx={x} dy={y}" + (f" [{', '.join(btn)}]" if btn else "")
    elif kl in (2, 10):
        n = c.layer("usbcdc", f"USB CDC Data ({n_} bytes)", d, n_)
        t = bytes(p[:512])
        c.f(n, "usb.capdata", "Data", t, d, n_)
        c.proto = "USBCDC"
        c.info = f"Serial data {dirn}: " + "".join(chr(x) if 32 <= x < 127 else "·" for x in t[:80])
    else:
        c.info += f"  {n_} bytes" + (f" ({USB_CLASSES[kl]})" if kl in USB_CLASSES and kl else "")
        capdata(c, b, d)

````
