#!/usr/bin/env python3
"""imp_slot.py - map an IAT slot RVA to its imported name (parse import dir + ILT correctly)."""
import struct
import sys

path, want = sys.argv[1], int(sys.argv[2], 0)
d = open(path, "rb").read()
pe = struct.unpack_from("<I", d, 0x3C)[0]
optsz = struct.unpack_from("<H", d, pe + 20)[0]
nsec = struct.unpack_from("<H", d, pe + 6)[0]
opt = pe + 24
secs = []
so = opt + optsz
for i in range(nsec):
    vs, va, raw, praw = struct.unpack_from("<IIII", d, so + 8)
    secs.append((va, max(vs, raw), praw))
    so += 40


def off(rva):
    for va, span, praw in secs:
        if va <= rva < va + span:
            return praw + (rva - va)
    return None


imp_rva, imp_sz = struct.unpack_from("<II", d, opt + 96 + 1 * 8)
p = off(imp_rva)
while True:
    oft, name1, ft, lookup, addr = struct.unpack_from("<IIIII", d, p)
    if name1 == 0 and oft == 0 and ft == 0:
        break
    no = off(name1)
    nm = d[no:d.index(b"\0", no)].decode()
    ilt = oft or lookup
    ro = off(ilt)
    idx = 0
    while True:
        th = struct.unpack_from("<I", d, ro + 4 * idx)[0]
        slot = ilt + 4 * idx
        if th == 0:
            break
        if not (th & 0x80000000):
            no2 = off(th + 2)
            fname = d[no2:d.index(b"\0", no2)].decode()
            if slot == want:
                print("HIT: %s!%s at IAT slot %x (ILT %s)" % (nm, fname, slot, "orig"))
            if addr + 4 * idx == want:
                print("HIT: %s!%s at IAT (thunk) slot %x" % (nm, fname, want))
        idx += 1
    p += 20
