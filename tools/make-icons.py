#!/usr/bin/env python3
"""Makes the app's icons -> assets/*.png: a dark tile with a light-blue crescent moon and a small
   play arrow. Pure Python (no Pillow): writes the PNGs straight with zlib."""
import math
import os
import struct
import zlib

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(HERE, "assets")


def png(path, w, h, pixel):
    raw = b""
    for y in range(h):
        raw += b"\0" + b"".join(struct.pack("BBBB", *pixel(x, y)) for x in range(w))
    def chunk(tag, data):
        c = tag + data
        return struct.pack(">I", len(data)) + c + struct.pack(">I", zlib.crc32(c))
    png_bytes = (b"\x89PNG\r\n\x1a\n"
                 + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
                 + chunk(b"IDAT", zlib.compress(raw, 9))
                 + chunk(b"IEND", b""))
    open(path, "wb").write(png_bytes)
    print(path, w, h)


def make(size, pad):
    """one icon of `size` px with `pad` margin: moon + arrow"""
    cx = cy = size / 2
    r = (size - 2 * pad) * 0.46
    bx, by = cx + r * 0.38, cy - r * 0.30                    # the crescent's bite
    rb = r * 0.82
    ax, ay = cx + r * 0.15, cy + r * 0.15                    # arrow centre-ish
    ar = r * 0.42

    def pixel(x, y):
        d = math.hypot(x - cx, y - cy)
        base = (16, 20, 24, 255)
        if d < r * 1.18:
            base = (22, 30, 40, 255) if d < r * 1.14 else (16, 20, 24, 255)
        inmoon = d < r and math.hypot(x - bx, y - by) > rb
        # arrow: a right-pointing triangle around (ax, ay)
        lx, ly = (x - ax) / ar, (y - ay) / ar
        inarrow = -1.0 <= lx <= 1.0 and abs(ly) <= (1.0 - lx) * 0.9
        if inarrow and math.hypot(x - bx, y - by) > rb:
            return (255, 150, 60, 255)
        if inmoon:
            return (200, 225, 255, 255)
        return base
    return pixel


os.makedirs(OUT, exist_ok=True)
make_pngs = [(("app_pane.png",), 84, 6), (("icon.png",), 84, 6), (("mini.png",), 80, 5), (("tile_icon.png",), 176, 10)]
for (name,), size, pad in make_pngs:
    png(os.path.join(OUT, name), size, size, make(size, pad))
