# meta-check.py - does the compiled binary carry the string-table offsets that match its own texts?
# The connect failures of 2026-12-27 were three mistyped offsets; this makes sure a rebuild never ships that again.
import struct
import sys

f = open(sys.argv[1], "rb").read()
texts = f.find(b"ProbeShell\0onWill\0\0onDid\0onFull\0onRunAll\0onFrame\0noop\0")
if texts < 0:
    sys.exit("the string table's texts are not in the binary at all")
names = ["ProbeShell", "onWill", "", "onDid", "onFull", "onRunAll", "onFrame", "noop"]
pos = 0
positions = []
for n in names:
    positions.append(pos)
    pos += len(n) + 1
bad = 0
for i in range(8):
    # the entry for i is a QByteArrayData of 16 bytes; text = own address + offset -> scan window for the tuple
    want_off = (texts - 0)  # unknown absolute; instead verify by trying every entry start near the texts
# brute force: the data[] array sits just before the texts (chars right after data[8])
base = texts - 8 * 16
for i in range(8):
    ref, size, extra, off = struct.unpack_from("<iiii", f, base + 16 * i)
    at = base + 16 * i + off
    got = f[at:f.find(b"\0", at)].decode("latin-1")
    mark = "ok " if got == names[i] else "WRONG"
    if got != names[i]:
        bad += 1
    print("%s entry %d: name=%r wants=%r (size field %d, text %s)" % (mark, i, got, names[i], size, hex(at)))
sys.exit(1 if bad else 0)
