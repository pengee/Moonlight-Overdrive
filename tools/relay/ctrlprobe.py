#!/usr/bin/env python3
# ctrlprobe.py - ENet 47999 delivery probe, run WHILE a Sunshine session is live.
#
# Fires deliberately-mismatched ENet CONNECTs (random connect_data, so the session slot
# cannot be claimed) from several socket faces:
#   plain-any   - 0.0.0.0-bound, unmarked            (equivalent of a vanilla client socket)
#   pinned      - bound to the route's source IP     (what relay.py control uses)
#   marked      - pinned + qWAVE TT=Control          (relay.py's exact face)
#   connected   - connected UDP: ICMP port-unreachable surfaces as an OSError here,
#                 which UNCONNECTED sockets (including all earlier probes!) silently swallow
# Any DISCONNECT/VERIFY reply = the datagram reached Sunshine's ENet host (iterate() would
# log 'Rejected connection' and enet_peer_disconnect_now() answers the source port).
#
# Usage:  python tools/relay/ctrlprobe.py [--sunshine 10.10.10.21] [--seconds 8] [--capture FILE]
# --capture: hex of a real CONNECT (relay RELAY_CTRLHEX_FILE) - replayed verbatim, so wire
# shape matches exactly; otherwise a synthetic CONNECT of the same shape is used.

import argparse
import ctypes
import os
import random
import select
import socket
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def default_src(dst_ip):
    p = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        p.connect((dst_ip, 1))
        return p.getsockname()[0]
    except OSError:
        return "0.0.0.0"
    finally:
        p.close()


def load_qos():
    path = os.path.join(HERE, "qosmark.dll")
    if not os.path.isfile(path):
        return None
    try:
        dll = ctypes.WinDLL(path)
        dll.qos_init.restype = ctypes.c_int
        dll.qos_mark_qwave.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32]
        dll.qos_mark_qwave.restype = ctypes.c_int
        dll.qos_mark_tos.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint16, ctypes.c_ubyte]
        dll.qos_mark_tos.restype = ctypes.c_int
        dll.qos_send_ecn.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int,
                                     ctypes.c_uint32, ctypes.c_uint16]
        dll.qos_send_ecn.restype = ctypes.c_int
        dll.qos_send_ecn6.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int,
                                      ctypes.c_uint32, ctypes.c_uint16]
        dll.qos_send_ecn6.restype = ctypes.c_int
        # relay.py's loader calls qos_init(); ours never did -> every standalone run had
        # pAdd==NULL and silently sent "marked" faces UNMARKED (flow=-1). Fixed 2027-01-01.
        if not dll.qos_init():
            return None
        return dll
    except OSError:
        return None


def synth_connect():
    # ENet CONNECT, same shape as the bench's wire packets (dump_5):
    # hdr: peerID 8fff + sentTime; CONNECT|ACK chan ff seq 1; peerID 0; sessions ff ff;
    # mtu 900; window 65536; channels 0x30; bw 0/0; throttle 5000/2/2; connectID; data.
    pkt = bytearray()
    pkt += bytes([0x8F, 0xFF])
    pkt += struct.pack("!H", random.randrange(0x10000))
    pkt += bytes([0x82, 0xFF, 0x00, 0x01])
    pkt += bytes([0x00, 0x00, 0xFF, 0xFF])
    pkt += struct.pack("!IIII", 900, 0x10000, 0x30, 0)
    pkt += struct.pack("!III", 0, 5000, 2)
    pkt += struct.pack("!I", 2)
    pkt += struct.pack("!I", random.randrange(0x100000000))   # connectID
    pkt += struct.pack("!I", random.randrange(0x100000000))   # data: mismatched on purpose
    return bytes(pkt)


def make_faces(sunshine, dst):
    """Returns a list of (name, socket, send_fn). send_fn(payload) -> bytes sent or -err.
    NOTE: sockets bind via default-args - late-binding closures over `s` is a footgun."""
    faces = []
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 0))
    faces.append(("plain-any", s, lambda p, _s=s: _s.sendto(p, dst)))
    src = default_src(sunshine)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((src, 0))
    faces.append(("pinned", s, lambda p, _s=s: _s.sendto(p, dst)))
    dll = load_qos()
    ip_int = struct.unpack("!I", socket.inet_aton(sunshine))[0]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((src, 0))
    if dll:
        rq = dll.qos_mark_qwave(s.fileno(), ip_int, 47999, 5)
        print("[probe] marked face: qwave flow=%d (0xE0 on wire)" % rq)
    else:
        print("[probe] marked face: qosmark.dll missing - UNMARKED")
    faces.append(("marked", s, lambda p, _s=s: _s.sendto(p, dst)))
    # ecn-v4: Moonlight PC's EXACT recipe - qWAVE TT=Control (DSCP 56) PLUS the per-datagram
    # IP_ECN cmsg the vendored fork appends (enet/win32.c, "0x01 = ECT(1) (L4S)") -> wire byte
    # 0xE1, verified from Moonlight's own packets. Every face ever fired from our side lacked
    # the ECN bit (0x00 unmarked or 0xE0 qwave-only) and stayed silent on 47999.
    # ecn-v4's plain-AF_INET WSASendMsg+IP_ECN answers WSAEINVAL -10022 on this Windows;
    # the fork's real socket is dual-stack with v4-mapped dests (IPV6_ECN cmsg) - that's ecn-v6.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((src, 0))
    if dll:
        rq = dll.qos_mark_qwave(s.fileno(), ip_int, 47999, 5)
        print("[probe] ecn-v4 face: qwave flow=%d + IP_ECN sendmsg (expect WSAEINVAL)" % rq)
        faces.append(("ecn-v4", s,
                      lambda p, _s=s: dll.qos_send_ecn(_s.fileno(), p, len(p), ip_int, dst[1])))
    else:
        print("[probe] ecn-v4 face: qosmark.dll missing - SKIPPED")
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", 0))
    if dll:
        rq = dll.qos_mark_qwave(s.fileno(), ip_int, 47999, 5)
        print("[probe] ecn-v6 face: qwave flow=%d + IPV6_ECN sendmsg (fork's exact flavor)" % rq)
        faces.append(("ecn-v6", s,
                      lambda p, _s=s: dll.qos_send_ecn6(_s.fileno(), p, len(p), ip_int, dst[1])))
    else:
        print("[probe] ecn-v6 face: qosmark.dll missing - SKIPPED")
    # opt-ecn: NO cmsg (this box refuses them from non-Moonlight processes) - qwave flow for
    # DSCP 56 plus the Windows-11 IP_ECN SOCKET OPTION (setsockopt(IPPROTO_IP,50,ECT(1))).
    # If the stack stamps ECT per-datagram from socket state, this emits 0xE1 with plain sendto.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((src, 0))
    if dll:
        rq = dll.qos_mark_qwave(s.fileno(), ip_int, 47999, 5)
        try:
            s.setsockopt(socket.IPPROTO_IP, 50, struct.pack("=I", 1))   # IP_ECN = ECT(1), native int
            print("[probe] opt-ecn face: qwave flow=%d + setsockopt(IP_ECN)" % rq)
            faces.append(("opt-ecn", s, lambda p, _s=s: _s.sendto(p, dst)))
        except OSError as e:
            print("[probe] opt-ecn face: setsockopt(IP_ECN) failed %r - face DROPPED" % e)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((sunshine, 47999))
    s.setblocking(False)
    faces.append(("connected", s, lambda p, _s=s: _s.send(p)))
    return faces


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sunshine", default="10.10.10.21")
    ap.add_argument("--seconds", type=float, default=8.0)
    ap.add_argument("--capture", default=None)
    a = ap.parse_args()

    connect = synth_connect()
    src = "synthetic"
    if a.capture and os.path.isfile(a.capture):
        try:
            connect = bytes.fromhex(open(a.capture).read().strip())
            if len(connect) == 52:
                src = a.capture
            else:
                print("[probe] capture wrong size %d - using synthetic" % len(connect))
        except ValueError:
            print("[probe] capture unreadable - using synthetic")
    print("[probe] CONNECT source: %s (%d bytes)" % (src, len(connect)))

    faces = make_faces(a.sunshine, (a.sunshine, 47999))
    got = set()
    t_end = time.time() + a.seconds
    rnd = 0
    while time.time() < t_end:
        rnd += 1
        for name, sk, send in faces:
            try:
                ret = send(connect)
                if isinstance(ret, int) and ret < 0:
                    print("[probe] %s round %d send WSAerr %d" % (name, rnd, ret), flush=True)
            except OSError as e:
                print("[probe] %s round %d send ERR %r" % (name, rnd, e))
        for name, sk, send in faces:
            if name in got:
                continue
            try:
                r, _, _ = select.select([sk], [], [], 0.25)
                if r:
                    data, addr = sk.recvfrom(2048)
                    got.add(name)
                    print("[probe] %s round %d REPLY %d bytes from %s: %s"
                          % (name, rnd, len(data), addr[0], data[:16].hex()), flush=True)
            except (ConnectionRefusedError, ConnectionResetError, OSError) as e:
                # connected face: this is the ICMP port-unreachable surfacing
                got.add(name)
                print("[probe] %s round %d ICMP/ERR %r" % (name, rnd, e), flush=True)
        time.sleep(0.4)
    for name, sk, send in faces:
        if name not in got:
            print("[probe] %s: silence (%d rounds)" % (name, rnd))
    for name, sk, send in faces:
        try:
            sk.close()
        except OSError:
            pass


if __name__ == "__main__":
    main()
