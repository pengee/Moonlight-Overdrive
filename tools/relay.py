#!/usr/bin/env python3
"""The PC end of the TCP carrier (tools/tunnel-design.md): stands beside Sunshine and turns one
TCP connection from the unit into the loopback UDP+TCP world Sunshine expects.

    python relay.py [--tunnel-port 47990] [--sunshine 127.0.0.1]

Frames: u8 stream | u16be len | payload. Streams: 0 rtsp, 1 control, 2 video, 3 audio, 4 status.
Sunshine derives the media destination from the RTSP peer (rtsp.cpp:1351) - so we ARE its peer:
RTSP rides stream 0 to 127.0.0.1:47989, we watch its SETUP lines for the client_port values and
catch the RTP on those loopback ports; the control ENet rides stream 1 to 47999. Pairing (47984,
mTLS) is not our business: the app dials it direct.
"""
import argparse
import asyncio
import re
import socket
import struct
import sys

ST_RTSP, ST_CONTROL, ST_VIDEO, ST_AUDIO, ST_STATUS = 0, 1, 2, 3, 4
MEDIA = {ST_VIDEO: "video", ST_AUDIO: "audio"}
CLIENT_PORT_RE = re.compile(rb"client_port=(\d+)", re.I)      # it rides the Transport header, not the SETUP line
STREAMID_RE = re.compile(rb"streamid=([A-Za-z0-9]+)", re.I)   # new protocol: streamid=video/0/0 or audio/0/0
MEDIA_SEND_PORT = {ST_VIDEO: 47998, ST_AUDIO: 48000}          # Sunshine receives pings on its RTP ports


def frame(stream: int, payload: bytes) -> bytes:
    return struct.pack(">BH", stream, len(payload)) + payload


_qos_dll = None


def load_qos():
    """qosmark.dll: qWAVE + legacy SIO_SET_QOS, the two mechanisms modern Windows actually
    honours for DSCP marking (IP_TOS is a silent no-op since Vista)."""
    global _qos_dll
    if _qos_dll is None:
        import ctypes
        import os
        try:
            here = os.path.dirname(os.path.abspath(__file__))    # .../tools, relay.py sits here
            dll = ctypes.WinDLL(os.path.join(here, "relay", "qosmark.dll"))  # the DLL sits in tools/relay
            # Default ctypes marshalling passes the SOCKET as 32-bit int and leaves the upper
            # half of the register garbage -> WSAEINVAL. Declare the real signatures.
            dll.qos_init.restype = ctypes.c_int
            dll.qos_mark_qwave.restype = ctypes.c_int
            dll.qos_mark_qwave.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                           ctypes.c_uint16, ctypes.c_uint32]
            _qos_dll = dll if dll.qos_init() else False
        except OSError:
            _qos_dll = False
    return _qos_dll


def default_src(dst_ip):
    """Source address the route to Sunshine uses - the bind Moonlight's sockets implicitly have.
    Historically our 0.0.0.0-bound reply path drew no answers while Moonlight's 10.10.10.10-bound
    ones did (tcp_dump_2 era), so we replicate it explicitly instead of gambling on ephemerals."""
    p = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        p.connect((dst_ip, 1))
        return p.getsockname()[0]
    except OSError:
        return "0.0.0.0"
    finally:
        p.close()


def qos_socket(bind_addr, dst=None, mark=True):
    """UDP socket marked exactly like Moonlight PC on the wire (tos 0xe1 up, observed; its
    responses arrive 0xb9). Dozer's container path answers Moonlight's marked control
    datagrams and stayed deaf to byte-identical unmarked ones (tcp_dump_2/4/5/connect).
    mark=False leaves the byte 0x00 on purpose - Moonlight PC marks only its ENet control
    socket (enet/win32.c), so media pings ride unmarked too."""
    if bind_addr[0] == "0.0.0.0" and dst:
        bind_addr = (default_src(dst[0]), bind_addr[1])   # pin the Moonlight-PC source address
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(bind_addr)
    if dst and mark:
        # qWAVE wants the destination as ITS argument, on an UNCONNECTED socket (measured:
        # flow accepted unconnected, WSAEINVAL after connect() - qostest.py). Moonlight's fork
        # likewise sends unconnected via WSASendMsg; its connect() dance is only for v4-in-v6.
        dll = load_qos()
        if dll:
            ip_int = struct.unpack("!I", socket.inet_aton(dst[0]))[0]
            keep = s.fileno()                       # transport adopts the handle; fileno must live
            rq = dll.qos_mark_qwave(keep, ip_int, dst[1], 5)   # QOSTrafficTypeControl (qos2.h enum)
            print("[qos] %s:%d qwave flow=%d" % (dst[0], dst[1], rq))
        else:
            print("[qos] qosmark.dll unavailable - sockets leave UNMARKED")
    return s


class Tunnel:
    """One unit connection: multiplexes frames and the Sunshine legs it implies."""

    def __init__(self, reader, writer, sunshine: str, catch_ip: str = "127.0.0.1", rtsp_port: int = 47989):
        self.reader, self.writer = reader, writer
        self.sunshine = sunshine
        # Sunshine sends RTP to its RTSP peer = whoever runs this relay: loopback when Sunshine is
        # local, the LAN interface (0.0.0.0) when it lives on another machine.
        self.catch_ip = catch_ip
        self.rtsp_port = rtsp_port           # base+0 on old Sunshine; new Sunshine moved RTSP to base+21
        self.setups = 0                      # legacy order (video, then audio) when no streamid is present
        self.udp = {}                        # stream -> (endpoint, transport) catchers on SETUP client_port
        self.udp_out = {}                    # stream -> (endpoint, transport) ping-reflection faces (new Sunshine)
        self.rtsp_to = None                  # (reader, writer) to the RTSP port
        self.control_sock = None             # relay-side ENet face

    async def run(self):
        hello = await self.reader.readline()
        if not hello.startswith(b"MOOLT1"):
            self.writer.close()
            return
        self.writer.write(b"MOOLT1 OK\n")
        await self.writer.drain()
        print("[tunnel] unit said hello:", hello.decode(errors="replace").strip())
        try:
            while True:
                head = await self.reader.readexactly(3)
                stream, size = struct.unpack(">BH", head)
                payload = await self.reader.readexactly(size)
                try:
                    await self.dispatch(stream, payload)
                except Exception as e:        # a broken leg must not kill the tunnel
                    print("[tunnel] stream %d error: %r" % (stream, e))
        except (asyncio.IncompleteReadError, ConnectionResetError, OSError) as e:
            print("[tunnel] unit connection ended: %r" % (e,))   # bench exited: the server lives on

    async def dispatch(self, stream, payload):
        if stream == ST_RTSP:
            await self.rtsp_client_bytes(payload)
        elif stream == ST_CONTROL:
            await self.control_out(payload)
        elif stream in (ST_VIDEO, ST_AUDIO):
            await self.media_out(stream, payload)
        else:
            print("[tunnel] unexpected stream %d (%d bytes)" % (stream, len(payload)))

    # ---- RTSP: forward to Sunshine, mine the SETUP lines on the way ----
    async def rtsp_client_bytes(self, payload):
        if self.rtsp_to is None:
            r, w = await asyncio.open_connection(self.sunshine, self.rtsp_port)
            self.rtsp_to = (r, w)
            print("[rtsp] connected to Sunshine RTSP at %s:%d" % (self.sunshine, self.rtsp_port))
            asyncio.get_event_loop().create_task(self.rtsp_sunshine_bytes(r))
        head = payload[:64].decode(errors="replace").replace("\r\n", " | ")
        print("[rtsp] unit->sunshine %d bytes: %s" % (len(payload), head))
        if b"SETUP" in payload.upper():
            sid = None
            m_sid = STREAMID_RE.search(payload)
            if m_sid:
                sid = m_sid.group(1).lower()
            for m in CLIENT_PORT_RE.finditer(payload):
                port = int(m.group(1))
                if sid in (b"video", b"0"):       # new protocol names the stream; old SDP order does not
                    want = ST_VIDEO
                elif sid in (b"audio", b"1"):
                    want = ST_AUDIO
                else:
                    want = ST_VIDEO if self.setups == 0 else ST_AUDIO
                self.setups += 1
                await self.bind_media(want, port)    # bind BEFORE forwarding: Sunshine may push
        self.rtsp_to[1].write(payload)               # RTP the moment the 200 OK leaves
        await self.rtsp_to[1].drain()

    async def rtsp_sunshine_bytes(self, reader):
        total = 0
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    print("[rtsp] Sunshine closed the RTSP leg (after %d bytes back)" % total)
                    break
                total += len(data)
                print("[rtsp] sunshine->unit %d bytes" % len(data))
                self.writer.write(frame(ST_RTSP, data))
                await self.writer.drain()
            # Tell the unit its side is closed too: a 0-length frame is the carrier's EOF marker.
            # common-c reads the RTSP response "until the server closes the connection" - without
            # this the response is complete but the recv loop waits for a close that never arrives.
            self.writer.write(frame(ST_RTSP, b""))
            await self.writer.drain()
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, OSError) as e:
            print("[rtsp] cannot report leg end to unit: %r" % (e,))   # unit went first; nothing to do
        self.rtsp_to = None                 # next SETUP/OPTIONS from the unit opens a fresh leg

    async def bind_media(self, stream, port):
        bound = self.udp.get(stream)
        if bound and bound[2] == port:
            return                                  # already catching exactly this port
        if bound:
            bound[1].close()                        # SETUP re-negotiated the port
        loop = asyncio.get_event_loop()
        try:
            transport, proto = await loop.create_datagram_endpoint(
                lambda: _UDPToTunnel(self, stream), sock=qos_socket((self.catch_ip, port)))
        except OSError as e:                        # another stream holds this port (new Sunshine
            print("[media] cannot catch %s on %s:%d: %r" % (MEDIA[stream], self.catch_ip, port, e))
            return
        self.udp[stream] = (proto, transport, port)
        print("[media] %s caught on %s:%d" % (MEDIA[stream], self.catch_ip, port))
        self.writer.write(frame(ST_STATUS, ('{"bound":"%s","port":%d}' % (MEDIA[stream], port)).encode()))
        await self.writer.drain()

    # ---- media out (new Sunshine): RTP destination is learned from the source of our pings, so
    # frames leave on a socket of their own and everything that comes back rides the same stream ----
    async def media_out(self, stream, payload):
        if stream not in self.udp_out:
            loop = asyncio.get_event_loop()
            transport, proto = await loop.create_datagram_endpoint(
                lambda: _UDPToTunnel(self, stream),
                sock=qos_socket((self.catch_ip, 0), (self.sunshine, MEDIA_SEND_PORT[stream]), mark=False))
            self.udp_out[stream] = (transport, proto)
            print("[media] ping face for %s on %s:%d -> %s:%d" % (
                MEDIA[stream], self.catch_ip, transport.get_extra_info("sockname")[1],
                self.sunshine, MEDIA_SEND_PORT[stream]))
        self.udp_out[stream][0].sendto(payload, (self.sunshine, MEDIA_SEND_PORT[stream]))

    # ---- control: frames <-> loopback ENet (Sunshine accepts any source; clientrandom binds it) ----
    async def control_out(self, payload):
        loop = asyncio.get_event_loop()
        if self.control_sock is None:
            transport, proto = await loop.create_datagram_endpoint(
                lambda: _ControlFace(self),
                sock=qos_socket((self.catch_ip, 0), (self.sunshine, 47999)))
            self.control_sock = (transport, proto)
            print("[control] face open: %s -> %s:47999" % (
                transport.get_extra_info("sockname"), self.sunshine))
        self.control_n_out = getattr(self, "control_n_out", 0) + 1
        if self.control_n_out <= 3:
            print("[control] unit->sunshine #%d %d bytes" % (self.control_n_out, len(payload)))
        self.control_sock[1].transport.sendto(payload, (self.sunshine, 47999))

    def control_back(self, payload):
        self.control_n_in = getattr(self, "control_n_in", 0) + 1
        if self.control_n_in <= 3:
            print("[control] sunshine->unit #%d %d bytes" % (self.control_n_in, len(payload)))
        self.writer.write(frame(ST_CONTROL, payload))


class _UDPToTunnel(asyncio.DatagramProtocol):
    def __init__(self, tunnel, stream):
        self.tunnel, self.stream = tunnel, stream

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.tunnel.writer.write(frame(self.stream, data))


class _ControlFace(asyncio.DatagramProtocol):
    def __init__(self, tunnel):
        self.tunnel = tunnel

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.tunnel.control_back(data)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tunnel-port", type=int, default=47990)
    ap.add_argument("--sunshine", default="127.0.0.1")
    ap.add_argument("--catch-ip", default="127.0.0.1",
                    help="interface the RTP catch sockets bind to: loopback when Sunshine runs "
                         "beside the relay, 0.0.0.0 when it is on another machine")
    ap.add_argument("--rtsp-port", type=int, default=47989,
                    help="Sunshine's RTSP port: base+0 on old Sunshine (default), base+21 = 48010 "
                         "on current main (it moved RTSP off the GameStream HTTP port)")
    a = ap.parse_args()
    server = await asyncio.start_server(
        lambda r, w: Tunnel(r, w, a.sunshine, a.catch_ip, a.rtsp_port).run(), "0.0.0.0", a.tunnel_port)
    print("[relay] tunnel listening on %d, Sunshine at %s (pairing 47984 goes direct, not through us)"
          % (a.tunnel_port, a.sunshine))
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
