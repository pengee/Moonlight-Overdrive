#!/usr/bin/env python3
"""One-off: hexdump first real member of ws2.lib + parse archive symbol index."""
import struct

d = open("build/arm/lib/ws2.lib", "rb").read()
o = 8
first = None
idx = None
while o + 60 <= len(d):
    name = d[o:o + 16].decode("ascii", "replace").strip()
    size = int(d[o + 48:o + 58].decode().strip() or 0)
    data = d[o + 60:o + 60 + size]
    if name.startswith("/") or name == "__.SYMDEF":
        if idx is None:
            idx = (name, data, o)
    elif first is None:
        first = (name, data, o)
    o += 60 + size + (size & 1)

name, data, off = first
print("first member @%d name=%r size=%d" % (off, name, len(data)))
print(data.hex(" "))
print()

# GNU archive index: n entries (u32), offsets (n x u32), then names
inm, idata, ioff = idx
n = struct.unpack_from("<I", idata, 0)[0]
print("index @%d name=%r entries=%d" % (ioff, inm, n))
strs = 4 + 4 * n
seen = {}
for i in range(min(n, 8)):
    so = struct.unpack_from("<I", idata, 4 + 4 * i)[0]
    mo = struct.unpack_from("<I", idata, 4 + 4 * n + 4 * i)[0]
    nm = idata[strs + so:idata.index(b"\0", strs + so)]
    print("   %-24s -> member @%d" % (nm.decode(), mo))
