#!/usr/bin/env python3
"""coff_lib.py - COFF archive member/symbol dumper (zig's dlltool output forensics)."""
import struct
import sys


def members(path):
    d = open(path, "rb").read()
    assert d[:8] == b"!<arch>\n", "not an archive"
    o, out = 8, []
    while o + 60 <= len(d):
        name = d[o:o + 16].decode("ascii", "replace").strip()
        size = int(d[o + 48:o + 58].decode().strip() or 0)
        data = d[o + 60:o + 60 + size]
        out.append((name, data))
        o += 60 + size + (size & 1)
    return out


def obj_symbols(data):
    machine, nsec = struct.unpack_from("<HH", data, 0)
    ptr_sym, nsym = struct.unpack_from("<II", data, 6)
    if not nsym or ptr_sym + 18 * nsym > len(data):
        return [], []
    strs_off = ptr_sym + 18 * nsym
    syms, secs = [], []
    for i in range(nsec):
        so = 20 + struct.unpack_from("<H", data, 16)[0] + 40 * i
        secs.append(data[so:so + 8].rstrip(b"\0").decode("ascii", "replace"))
    for i in range(nsym):
        e = ptr_sym + 18 * i
        zero = struct.unpack_from("<I", data, e)[0]
        nm = data[e:e + 8].rstrip(b"\0")
        if zero == 0:
            so = struct.unpack_from("<I", data, e + 4)[0]
            nm = data[strs_off + so:data.index(b"\0", strs_off + so)]
        sec = struct.unpack_from("<h", data, e + 12)[0]
        cls = data[e + 16]
        naux = data[e + 17]
        if cls == 2:
            syms.append((nm.decode("ascii", "replace"), sec))
        i += naux
    return syms, secs


if __name__ == "__main__":
    for p in sys.argv[1:]:
        print("== %s" % p)
        for name, data in members(p):
            if name.startswith("/") or name == "__.SYMDEF":
                print("   [index member] %d bytes" % len(data))
                continue
            if data[:2] in (b"\xc2\x01", b"\xc4\x01", b"\x1c\x01", b"\x20\x01"):
                syms, secs = obj_symbols(data)
                print("   member %-24s sections=%s" % (name, secs))
                for nm, sec in syms[:6]:
                    print("       %s sec=%d" % (nm, sec))
            else:
                print("   member %-24s %d bytes (not COFF obj)" % (name, len(data)))
