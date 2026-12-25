# `app/dissect/__init__.py`

- SHA-256: `18fd990e2012fbb574479783be26789caf4e321179dda4627c5b1a64474d0a48`
- EOL: `lf`

````python
from . import net, usb
from .core import ERROR, Ctx, State


def dissect(raw, no, ts, lt, state, prior=None, build=False):
    c = Ctx(raw, no, ts, state, prior, build)
    try:
        if lt == 249:
            usb.usbpcap(c, raw, 0)
        elif lt == 220:
            usb.usbmon(c, raw, 0, 64)
        elif lt == 189:
            usb.usbmon(c, raw, 0, 48)
        else:
            net.link(c, raw, lt)
    except Exception as e:  # hostile input must never stop a capture (includes RecursionError)
        c.note(ERROR, f"Malformed packet ({type(e).__name__})")
        c.info = (c.info + " " if c.info else "") + "[Malformed packet]"
    return c

````
