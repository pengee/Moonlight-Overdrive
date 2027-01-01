#!/usr/bin/env python3
"""disasm_at.py - thumb-2 disassembly around an RVA in Moonshine.exe + decode MOVW/MOVT pairs."""
import capstone
import struct
import sys

path, rva = sys.argv[1], int(sys.argv[2], 0)
back = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x40
fwd = int(sys.argv[4], 0) if len(sys.argv) > 4 else 0x40
d = open(path, "rb").read()
pe = struct.unpack_from("<I", d, 0x3C)[0]
optsz = struct.unpack_from("<H", d, pe + 20)[0]
nsec = struct.unpack_from("<H", d, pe + 6)[0]
so = pe + 24 + optsz
secs = []
for i in range(nsec):
    vs, va, raw, praw = struct.unpack_from("<IIII", d, so + 8)
    secs.append((va, max(vs, raw), praw))
    so += 40
off = None
for va, span, praw in secs:
    if va <= rva < va + span:
        off = praw + (rva - va)
print("rva %x -> off %x" % (rva, off))
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True
start = off - back
for ins in md.disasm(d[start:off + fwd], rva - back):
    mark = "  <<< reloc" if ins.address == rva else ""
    print("%06x: %-10s %s %s%s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str, mark))
