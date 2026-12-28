# protocol-test.py - drives tools/server.py exactly the way probe.c will drive it from the unit,
# so the PC half is proven before the car trip. Same strings, same ports, same expectations:
#   MPING 0..11  -> 12 MPONGs      FLOOD 262144 1400 -> counted, numbered datagrams
#   SILENT 54124 -> five datagrams the unit may or may not see
# Run server.py first (same machine is fine):  python tools/server.py --bind 127.0.0.1
import socket
import struct
import sys
import time

PORT = 54123
SILENT = 54124


def ms(t0):
    return (time.time() - t0) * 1000.0


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    fails = 0

    # 1) TCP control: MTCP n -> "OK n"
    s = socket.create_connection((host, PORT), timeout=3)
    good = 0
    for i in range(1, 5):
        s.sendall(("MTCP %d\n" % i).encode())
        line = s.recv(100)
        if line.startswith(b"OK"):
            good += 1
    s.close()
    print("tcp echo: %d/4  %s" % (good, "OK" if good == 4 else "FAIL"))
    fails += good != 4

    # 2) udp echo: 12 MPINGs, every one answered, like udp_echo()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 0))
    got = set()
    t0 = time.time()
    for i in range(12):
        s.sendto(("MPING %d" % i).encode(), (host, PORT))
        time.sleep(0.1)
        s.settimeout(0.05)
        try:
            while True:
                d, _ = s.recvfrom(100)
                if d.startswith(b"MPONG "):
                    got.add(int(d[6:]))
        except socket.timeout:
            pass
    s.settimeout(0.4)
    try:
        while True:
            d, _ = s.recvfrom(100)
            if d.startswith(b"MPONG "):
                got.add(int(d[6:]))
    except socket.timeout:
        pass
    print("udp echo (ephemeral port): %d/12 in %.0f ms  %s"
          % (len(got), ms(t0), "OK" if len(got) == 12 else "FAIL"))
    fails += len(got) != 12

    # 3) flood down onto a bound port, like flood_down(): numbered, counted, loss %
    # On the unit the bound port 54123 and the server's 54123 live on different hosts, which is fine;
    # on one PC they collide, so this leg takes a second loopback address - start the server with
    # --bind 127.0.0.1 for it.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.2", PORT))
    t_send = time.time()
    s.sendto(b"FLOOD 262144 1400", (host, PORT))
    seen = 0
    total = 0
    high = 0
    s.settimeout(2.0)
    t0 = time.time()
    while time.time() - t0 < 5.0:
        try:
            d, _ = s.recvfrom(2000)
        except socket.timeout:
            if seen:
                break
            continue
        if len(d) >= 4:
            seq = struct.unpack("<I", d[:4])[0]
            high = max(high, seq)
            seen += 1
            total += len(d)
    took = ms(t0)
    kbps = total * 8 / took if took else 0
    loss = (high + 1 - seen) * 100 // (high + 1) if high + 1 else 0
    ok = seen > 150 and loss < 20                       # 262144/1400 = 188 datagrams
    print("flood down: %d datagrams, %d kB in %.0f ms = %.0f kbit/s, loss %d%%  %s"
          % (seen, total // 1024, took, kbps, loss, "OK" if ok else "FAIL"))
    fails += not ok

    # 4) unasked traffic onto a fresh port, like stranger()
    s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s2.bind(("0.0.0.0", SILENT))
    s2.sendto(("SILENT %d" % SILENT).encode(), (host, PORT))
    arrived = 0
    s2.settimeout(2.0)
    t0 = time.time()
    while time.time() - t0 < 2.0:
        try:
            d, _ = s2.recvfrom(100)
            arrived += 1
        except socket.timeout:
            pass
    print("unasked traffic: %d/5 arrived on %d (a PC host firewall aside, this is what the unit "
          "counts as the baseline)%s" % (arrived, SILENT, "  OK" if arrived == 5 else "  NOTE"))
    # not counted as a failure: on a PC the host firewall may eat them; on the unit that is the answer

    print("protocol test: %s" % ("all good - the server speaks what probe.c expects" if not fails
                                 else "%d part(s) failed" % fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
