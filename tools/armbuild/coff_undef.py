#!/usr/bin/env python3
"""coff_undef.py - undefined EXTERNAL symbols of a COFF object (zig 0.17 ships no nm)."""
import struct
import sys


def undefs(path):
    d = open(path, "rb").read()
    machine, nsec = struct.unpack_from("<HH", d, 0)
    # FileHeader: Machine(0) NSections(2) TimeDateStamp(4) PtrSymbolTable(8) nSymbols(12)
    ptr_sym, nsym = struct.unpack_from("<II", d, 8)
    size_opt = struct.unpack_from("<H", d, 16)[0]
    off = 20 + size_opt + 40 * nsec
    if off != ptr_sym:       # section padding between headers and symtab is fine - trust ptr_sym
        pass
    out = []
    i = 0
    while i < nsym:
        e = ptr_sym + 18 * i
        zero = struct.unpack_from("<I", d, e)[0]       # Name[8]: 0 + strtab offset = long name
        sec = struct.unpack_from("<h", d, e + 12)[0]   # SectionNumber: 0 = undefined
        sclass = d[e + 16]                             # 2 = IMAGE_SYM_CLASS_EXTERNAL
        name = d[e:e + 8].rstrip(b"\0")
        if zero == 0:                                  # long name via string table
            str_off = struct.unpack_from("<I", d, e + 4)[0]
            end = d.index(b"\0", ptr_sym + 18 * nsym + str_off)
            name = d[ptr_sym + 18 * nsym + str_off:end]
        name = name.decode("ascii", "replace")
        if sclass == 2 and sec == 0:                   # EXTERNAL undefined
            out.append(name)
        i += 1 + d[e + 17]                             # skip auxiliary entries
    return sorted(set(out))


if __name__ == "__main__":
    for p in sys.argv[1:]:
        print("== %s" % p)
        for u in undefs(p):
            print("   U %s" % u)
