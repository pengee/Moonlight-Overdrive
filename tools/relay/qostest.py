# Variant probe: which socket setup does QOSAddSocketToFlow accept on this PC?
import ctypes, os, socket

dll = ctypes.WinDLL(os.path.join(os.path.dirname(os.path.abspath(__file__)), "qosmark.dll"))
dll.qos_init.restype = ctypes.c_int
dll.qos_mark_qwave.restype = ctypes.c_int
dll.qos_mark_qwave.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint16, ctypes.c_uint32]
print("init:", dll.qos_init())

DST = ("10.10.10.21", 47999)
ip_int = struct_unpack = int.from_bytes(socket.inet_aton(DST[0]), "big")


def mark(s, tag, dst=DST):
    r = dll.qos_mark_qwave(s.fileno(), ip_int, dst[1], 5)
    print("%-28s -> %d" % (tag, r))


s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
mark(s, "fresh unconnected")          # no connect: expect failure mode?
s.connect(DST)
r = dll.qos_mark_qwave(s.fileno(), ip_int, DST[1], 5)
print("%-28s -> %d (same sock after connect)" % ("after connect", r))

s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s2.bind(("0.0.0.0", 0))
s2.connect(DST)
mark(s2, "bind + connect")

s3 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s3.connect(DST)
s3.bind(("0.0.0.0", 0))   # bind after connect is illegal; do reverse anyway to see code
mark(s3, "connect then bind (late)")

# C tester did: socket -> connect -> mark, and got flow 13. s above re-marked a socket that
# already had a flow; s3 is the closest to fresh but bound late. One truly fresh:
s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s4.connect(DST)
mark(s4, "socket connect mark (C order)")
