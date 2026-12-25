# `tools/make_icon.py`

- SHA-256: `093b48021a096fd05b07fddfee7ac30e6c92f32f2a30a9399c8608cbe13e3011`
- EOL: `lf`

````python
"""Renders the application icon (same drawing as web/icon.svg) to an .ico file."""
import sys

from PIL import Image, ImageDraw


def main(out):
    k = 16
    im = Image.new("RGBA", (32 * k, 32 * k))
    d = ImageDraw.Draw(im)

    def line(pts, col):
        w = int(2.6 * k)
        pts = [(x * k, y * k) for x, y in pts]
        d.line(pts, fill=col, width=w, joint="curve")
        for x, y in pts:
            d.ellipse((x - w / 2, y - w / 2, x + w / 2, y + w / 2), fill=col)
    d.rounded_rectangle((0, 0, 32 * k - 1, 32 * k - 1), 7 * k, fill="#14323f")
    line([(4, 12), (28, 12)], "#7fb4c9")
    line([(16, 12), (16, 17), (12, 21), (12, 25)], "#f47230")
    line([(16, 17), (20, 21), (20, 25)], "#f47230")
    d.ellipse(((16 - 3.4) * k, (12 - 3.4) * k, (16 + 3.4) * k, (12 + 3.4) * k), fill="white")
    im.resize((256, 256), Image.LANCZOS).save(out, sizes=[(s, s) for s in (16, 24, 32, 48, 64, 128, 256)])


if __name__ == "__main__":
    main(sys.argv[1])

````
