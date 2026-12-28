# pe-check.py - structural sanity for a built IHU exe: the things that decide whether
# the WinCE loader on the unit takes it. Entry must be Thumb for this toolchain,
# relocs must be HIGHLOW(3) only, imports must be coredll/Qt5* only (ws2/fwpuclnt/IVI
# are loaded at run time, never linked in).
import struct
import sys

import pefile


def check(path):
    pe = pefile.PE(path)
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    print("== %s" % path)
    print("  machine %04x  entry %x (thumb bit=%d)  imagebase %x" %
          (pe.FILE_HEADER.Machine, ep, ep & 1, pe.OPTIONAL_HEADER.ImageBase))
    for s in pe.sections:
        name = s.Name.rstrip(b"\0").decode("latin-1")
        print("  section %-8s va=%08x vs=%7d raw=%7d" % (name, s.VirtualAddress,
                                                         s.Misc_VirtualSize, s.SizeOfRawData))
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    raw = pe.get_data(d.VirtualAddress, d.Size)
    types = set()
    n = 0
    o = 0
    while o + 8 <= len(raw):
        brva, bsz = struct.unpack_from("<II", raw, o)
        if bsz < 8:
            break
        for k in range(8, bsz, 2):
            e = struct.unpack_from("<H", raw, o + k)[0]
            types.add(e >> 12)
            n += 1
        o += bsz
    print("  reloc entries %d, types %s (WinCE needs only 3=HIGHLOW)" % (n, sorted(types)))
    bad = types - {3}
    if bad:
        print("  BAD reloc types: %s" % sorted(bad))
    dlls = [entry.dll.decode() for entry in pe.DIRECTORY_ENTRY_IMPORT]
    print("  imported dlls: %s" % ", ".join(dlls))
    for dll in dlls:
        if not (dll.lower() == "coredll.dll" or dll.lower().startswith("qt5")
                or dll.lower() == "iviextension.dll"):
            print("  NOTE: unexpected link-time import %s" % dll)
    # entry must land in a code section and be thumb (odd RVA for this toolchain)
    code = [s for s in pe.sections if (s.Characteristics & 0x20000000) and s.Name.rstrip(b"\0") == b".text"]
    if code:
        s = code[0]
        inside = s.VirtualAddress <= ep < s.VirtualAddress + s.Misc_VirtualSize
        print("  entry in .text: %s   thumb: %s" % (inside, bool(ep & 1)))


if __name__ == "__main__":
    for p in sys.argv[1:]:
        check(p)
