#!/usr/bin/env python3
"""coff_relocs.py - relocation types used by COFF objects, per section. Default: flag anything
that is not ABSOLUTE(0)/HIGHLOW(6) - the loader gate of toolchain.check() on object level."""
import struct
import sys


def scan(path, want=None):
    d = open(path, "rb").read()
    machine, nsec = struct.unpack_from("<HH", d, 0)
    size_opt = struct.unpack_from("<H", d, 16)[0]
    off = 20 + size_opt
    report = []
    for i in range(nsec):
        so = off + 40 * i
        name = d[so:so + 8].rstrip(b"\0").decode("ascii", "replace").lstrip("/")
        # layout: Name[8] VSize VAddr SizeRaw PtrRaw PtrReloc(24) PtrLin(28) NumRel(32) NumLin Flags
        ptr_reloc = struct.unpack_from("<I", d, so + 24)[0]
        nreloc = struct.unpack_from("<I", d, so + 32)[0]
        types = {}
        for r in range(nreloc):
            t = struct.unpack_from("<H", d, ptr_reloc + 10 * r + 8)[0]
            types[t] = types.get(t, 0) + 1
            if want is not None and t == want:
                rva = struct.unpack_from("<I", d, ptr_reloc + 10 * r)[0]
                sym_i = struct.unpack_from("<I", d, ptr_reloc + 10 * r + 4)[0]
                report.append("%s: type %d at %08X sym %d" % (name, t, rva, sym_i))
        bad = {t: c for t, c in types.items() if t not in (0, 6)}
        if bad and want is None:
            report.append("%s: types %s" % (name, bad))
    return report


if __name__ == "__main__":
    args = sys.argv[1:]
    want = None
    if args and args[0].startswith("-t"):
        want = int(args[0][2:]); args = args[1:]
    for p in args:
        out = scan(p, want)
        if out:
            print("== %s" % p)
            for line in out[:12]:
                print("   " + line)
