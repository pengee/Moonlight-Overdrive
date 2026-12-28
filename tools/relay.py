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
import struct
import sys

ST_RTSP, ST_CONTROL, ST_VIDEO, ST_AUDIO, ST_STATUS = 0, 1, 2, 3, 4
MEDIA = {ST_VIDEO: "video", ST_AUDIO: "audio"}
CLIENT_PORT_RE = re.compile(rb"client_port=(\d+)", re.I)      # it rides the Transport header, not the SETUP line


def frame(stream: int, payload: bytes) -> bytes:
    return struct.pack(">BH", stream, len(payload)) + payload


class Tunnel:
    """One unit connection: multiplexes frames and the Sunshine legs it implies."""

    def __init__(self, reader, writer, sunshine: str, catch_ip: str = "127.0.0.1"):
        self.reader, self.writer = reader, writer
        self.sunshine = sunshine
        # Sunshine sends RTP to its RTSP peer = whoever runs this relay: loopback when Sunshine is
        # local, the LAN interface (0.0.0.0) when it lives on another machine.
        self.catch_ip = catch_ip
        self.setups = 0                      # video first, then audio - like the SDP
        self.udp = {}                        # stream -> (endpoint, transport) catchers
        self.rtsp_to = None                  # (reader, writer) to 47989
        self.control_sock = None             # relay-side ENet face

    async def run(self):
        hello = await self.reader.readline()
        if not hello.startswith(b"MOOLT1"):
            self.writer.close()
            return
        self.writer.write(b"MOOLT1 OK\n")
        await self.writer.drain()
        print("[tunnel] unit said hello:", hello.decode(errors="replace").strip())
        while True:
            head = await self.reader.readexactly(3)
            stream, size = struct.unpack(">BH", head)
            payload = await self.reader.readexactly(size)
            try:
                await self.dispatch(stream, payload)
            except Exception as e:            # a broken leg must not kill the tunnel
                print("[tunnel] stream %d error: %r" % (stream, e))

    async def dispatch(self, stream, payload):
        if stream == ST_RTSP:
            await self.rtsp_client_bytes(payload)
        elif stream == ST_CONTROL:
            await self.control_out(payload)
        else:
            print("[tunnel] unexpected stream %d (%d bytes)" % (stream, len(payload)))

    # ---- RTSP: forward to Sunshine, mine the SETUP lines on the way ----
    async def rtsp_client_bytes(self, payload):
        if self.rtsp_to is None:
            r, w = await asyncio.open_connection(self.sunshine, 47989)
            self.rtsp_to = (r, w)
            asyncio.get_event_loop().create_task(self.rtsp_sunshine_bytes(r))
        if b"SETUP" in payload.upper():
            for m in CLIENT_PORT_RE.finditer(payload):
                port = int(m.group(1))
                want = ST_VIDEO if self.setups == 0 else ST_AUDIO
                self.setups += 1
                await self.bind_media(want, port)    # bind BEFORE forwarding: Sunshine may push
        self.rtsp_to[1].write(payload)               # RTP the moment the 200 OK leaves
        await self.rtsp_to[1].drain()

    async def rtsp_sunshine_bytes(self, reader):
        while True:
            data = await reader.read(65536)
            if not data:
                break
            self.writer.write(frame(ST_RTSP, data))
            await self.writer.drain()

    async def bind_media(self, stream, port):
        loop = asyncio.get_event_loop()
        transport, proto = await loop.create_datagram_endpoint(
            lambda: _UDPToTunnel(self, stream), local_addr=(self.catch_ip, port))
        self.udp[stream] = (proto, transport)
        print("[media] %s caught on %s:%d" % (MEDIA[stream], self.catch_ip, port))
        self.writer.write(frame(ST_STATUS, ('{"bound":"%s","port":%d}' % (MEDIA[stream], port)).encode()))
        await self.writer.drain()

    # ---- control: frames <-> loopback ENet (Sunshine accepts any source; clientrandom binds it) ----
    async def control_out(self, payload):
        loop = asyncio.get_event_loop()
        if self.control_sock is None:
            transport, proto = await loop.create_datagram_endpoint(
                lambda: _ControlFace(self), local_addr=("127.0.0.1", 0))
            self.control_sock = (transport, proto)
        self.control_sock[1].transport.sendto(payload, (self.sunshine, 47999))

    def control_back(self, payload):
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
    a = ap.parse_args()
    server = await asyncio.start_server(
        lambda r, w: Tunnel(r, w, a.sunshine, a.catch_ip).run(), "0.0.0.0", a.tunnel_port)
    print("[relay] tunnel listening on %d, Sunshine at %s (pairing 47984 goes direct, not through us)"
          % (a.tunnel_port, a.sunshine))
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
