#!/usr/bin/env python3
"""check_exports.py - list the export names of a captured IHU module (PE export directory).

usage: python check_exports.py <dll> [name ...]      # with names: report each present/absent
Ground-truth source: ihu-dump-analysis/out/RAMIMAGE/modules/<module> (captured RAMIMAGE).
"""
import struct
import sys


def exports(path):
    d = open(path, "rb").read()
    e_lfanew = struct.unpack_from("<I", d, 0x3C)[0]
    assert d[e_lfanew:e_lfanew + 4] == b"PE\0\0", "not a PE"
    nsec = struct.unpack_from("<H", d, e_lfanew + 6)[0]
    opt_off = e_lfanew + 24
    magic = struct.unpack_from("<H", d, opt_off)[0]
    ddir = opt_off + (96 if magic == 0x10B else 112)
    exp_rva, exp_size = struct.unpack_from("<II", d, ddir + 8 * 0)
    secs = []
    for i in range(nsec):
        so = opt_off + struct.unpack_from("<H", d, e_lfanew + 20)[0] + 40 * i
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", d, so + 8)
        secs.append((vaddr, vsize, rawptr))

    def r2o(rva):
        for vaddr, vsize, rawptr in secs:
            if vaddr <= rva < vaddr + max(vsize, 1):
                return rawptr + (rva - vaddr)
        raise ValueError("rva %08X outside sections" % rva)

    base = r2o(exp_rva)
    num_names = struct.unpack_from("<I", d, base + 24)[0]
    names_rva = struct.unpack_from("<I", d, base + 32)[0]
    no = r2o(names_rva)
    out = []
    for i in range(num_names):
        nrva = struct.unpack_from("<I", d, no + 4 * i)[0]
        end = d.index(b"\0", r2o(nrva))
        out.append(d[r2o(nrva):end].decode("ascii", "replace"))
    return sorted(out)


if __name__ == "__main__":
    path = sys.argv[1]
    names = exports(path)
    if len(sys.argv) > 2:
        for want in sys.argv[2:]:
            print("%-24s %s" % (want, "PRESENT" if want in names else "absent"))
    else:
        print("\n".join(names))
