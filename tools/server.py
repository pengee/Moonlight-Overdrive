#!/usr/bin/env python3
"""The PC side of Moon Probe: one script, three jobs, on the Wi-Fi the car joins.

    python server.py                  echo + flood + silent-drop checks on port 54123
    python server.py --port 54123     another port (must match the unit, default 54123)

Every arrival prints a line with milliseconds; the unit's log and this console together are the record.
The protocol (plain text on UDP 54123, echoed verbatim on TCP):
    MPING n      -> answered with "MPONG n" to the sender
    FLOOD n s    -> n bytes of numbered s-sized datagrams back to the sender
    SILENT p     -> five unprompted datagrams to <sender>:p (the drop check: the unit expects none
                    while it has no rule, and answers anyway while its leave is up)
"""
import argparse
import socket
import struct
import sys
import threading
import time

T0 = time.time()


def ts():
    return "%7.3fs" % (time.time() - T0)


def udp_server(port, bind):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind, port))
    print("%s udp: listening on %s:%d" % (ts(), bind, port))
    while True:
        data, peer = s.recvfrom(2048)
        text = data.decode("latin-1")
        if text.startswith("MPING"):
            s.sendto(("MPONG" + text[5:]).encode("latin-1"), peer)
        elif text.startswith("FLOOD"):
            _, size = text.split()[0], None
            parts = text.split()
            want, size = int(parts[1]), int(parts[2]) if len(parts) > 2 else 1400
            t0 = time.time()
            sent = 0
            for seq in range(want // size + 1):
                payload = struct.pack("<I", seq) + b"F" * (size - 4)
                s.sendto(payload, peer)
                sent += 1
            ms = (time.time() - t0) * 1000
            print("%s flood: %d datagrams of %d to %s:%d in %.0f ms" % (ts(), sent, size, peer[0], peer[1], ms))
        elif text.startswith("SILENT"):
            port2 = int(text.split()[1])
            for i in range(5):
                s.sendto(b"UNSOLICITED %d" % i, (peer[0], port2))
                time.sleep(0.05)
            print("%s silent: 5 datagrams to %s:%d (the unit must NOT count them unless a leave is up)" % (ts(), peer[0], port2))
        else:
            print("%s udp?: %r from %s" % (ts(), text[:40], peer))


def tcp_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(4)
    print("%s tcp: listening on %d" % (ts(), port))
    while True:
        c, peer = s.accept()
        print("%s tcp: from %s" % (ts(), peer))
        def serve(c=c):
            try:
                while True:
                    data = c.recv(1024)
                    if not data:
                        break
                    for line in data.split(b"\n"):
                        if line.startswith(b"MTCP"):
                            c.sendall(b"OK " + line[5:].strip() + b"\n")
            except OSError:
                pass
            finally:
                c.close()
        threading.Thread(target=serve, daemon=True).start()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=54123)
    ap.add_argument("--bind", default="0.0.0.0",
                    help="address to listen on; the unit reaches 0.0.0.0 (the default). Only the PC-side "
                         "protocol test needs a narrower bind, so the test client can take the same port "
                         "on a second loopback address.")
    a = ap.parse_args()
    threading.Thread(target=tcp_server, args=(a.port,), daemon=True).start()
    try:
        udp_server(a.port, a.bind)
    except KeyboardInterrupt:
        sys.exit(0)
