#!/usr/bin/env python3
"""find_callers.py - every Thumb BL/B.W in .text whose target is the given RVA."""
import struct
import sys

path, target = sys.argv[1], int(sys.argv[2], 0)
d = open(path, "rb").read()
pe = struct.unpack_from("<I", d, 0x3C)[0]
optsz = struct.unpack_from("<H", d, pe + 20)[0]
nsec = struct.unpack_from("<H", d, pe + 6)[0]
so = pe + 24 + optsz
t_va = t_off = t_span = None
for i in range(nsec):
    vs, va, raw, praw = struct.unpack_from("<IIII", d, so + 8)
    if d[so:so + 5] == b".text":
        t_va, t_span, t_off = va, max(vs, raw), praw
    so += 40
base = t_va
for i in range(0, t_span - 4, 2):
    hw1 = struct.unpack_from("<H", d, t_off + i)[0]
    if hw1 & 0xF800 == 0xF000:
        hw2 = struct.unpack_from("<H", d, t_off + i + 2)[0]
        if hw2 & 0xD000 == 0xD000:                       # BL / B.W (cond-16)
            s = (hw2 >> 10) & 1
            j1 = (hw2 >> 7) & 1
            j2 = (hw2 >> 9) & 1
            i1 = 1 - (j1 ^ s) if False else None
            imm10 = hw1 & 0x3FF
            imm11 = hw2 & 0x7FF
            i1 = (~(j1 ^ s)) & 1
            i2 = (~(j2 ^ s)) & 1
            off = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
            if s:
                off -= 1 << 25
            tgt = base + i + 4 + off
            if tgt == target:
                kind = "BL" if (hw2 & 0x4000) else "B.W"
                print("%s from %x (file %x)" % (kind, base + i, t_off + i))
