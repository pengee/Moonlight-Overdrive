#!/usr/bin/env python3
"""pe_relocs.py - list base-relocation entries of the linked ARM PE by type, with the bytes at
each flagged site (disassemble externally around the RVAs)."""
import struct
import sys

path = sys.argv[1]
want = int(sys.argv[2]) if len(sys.argv) > 2 else 7
d = open(path, "rb").read()
pe = struct.unpack_from("<I", d, 0x3C)[0]
machine, nsec = struct.unpack_from("<HH", d, pe + 4)
sizeopt = struct.unpack_from("<H", d, pe + 20)[0]
opt = pe + 24
magic = struct.unpack_from("<H", d, opt)[0]
dd_off = opt + (112 if magic == 0x10B else 112)          # both PE32/PE32+ ... ARM PE32: 96+16
dd = struct.unpack_from("<II", d, opt + 96 + 5 * 8)        # data dir entry 5 = base relocs
secs = []
so = opt + sizeopt
for i in range(nsec):
    name = d[so:so + 8].rstrip(b"\0").decode()
    # Name[8] VirtualSize(8) VirtualAddress(12) SizeOfRawData(16) PointerToRawData(20)
    vs, va, raw, praw = struct.unpack_from("<IIII", d, so + 8)
    secs.append((name, va, vs, raw, praw))
    so += 40
print("sections:", [(n, hex(v), r) for n, v, _, r, _ in secs])
print("basereloc dir: rva=%x size=%x" % dd)


def to_off(rva):
    for _, va, vs, raw, praw in secs:
        if va <= rva < va + max(vs, raw):
            return praw + (rva - va)
    return None


hits, total = [], 0
p = to_off(dd[0])
end = p + dd[1]
while p < end:
    page, block = struct.unpack_from("<II", d, p)
    for i in range(4, block, 2):
        w = struct.unpack_from("<H", d, p + i)[0]
        t, o = w >> 12, w & 0xFFF
        if t == 0:
            continue
        total += 1
        if t == want:
            rva = page + o
            hits.append((rva, to_off(rva)))
    p += block
print("total non-abs entries: %d; type %d hits: %d" % (total, want, len(hits)))
for rva, off in hits[:40]:
    raw = d[off - 4:off + 12] if off and off >= 4 else b""
    print("  rva %06x off %06x bytes %s" % (rva, off or -1, raw.hex(" ")))
