# relay-selftest.py - proves the carrier's mechanics without a unit or Sunshine: a fake Sunshine
# (TCP 47989 + UDP 47999) and a fake unit over the tunnel. Run relay.py first:  python tools/relay.py
import asyncio
import socket
import struct
import sys

ST_RTSP, ST_CONTROL, ST_VIDEO, ST_AUDIO, ST_STATUS = 0, 1, 2, 3, 4


def frame(stream, payload):
    return struct.pack(">BH", stream, len(payload)) + payload


async def read_frame(reader):
    head = await reader.readexactly(3)
    stream, size = struct.unpack(">BH", head)
    return stream, await reader.readexactly(size)


async def fake_sunshine_tcp():
    async def handle(r, w):
        while True:
            data = await r.read(4096)
            if not data:
                break
            w.write(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nTransport: RTP/AVP/RMPT;server_port=47998-47999\r\n\r\n")
            await w.drain()
    srv = await asyncio.start_server(handle, "127.0.0.1", 47989)
    return srv


class UdpEcho(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(b"E:" + data, addr)


async def main():
    srv = await fake_sunshine_tcp()
    loop = asyncio.get_event_loop()
    await loop.create_datagram_endpoint(UdpEcho, local_addr=("127.0.0.1", 47999))

    r, w = await asyncio.open_connection("127.0.0.1", 47990)
    w.write(b"MOOLT1 000000d5\n")
    await w.drain()
    ok = await r.readline()
    assert ok.strip() == b"MOOLT1 OK", ok

    # video SETUP -> relay binds 5000 and reports it
    w.write(frame(ST_RTSP, b"SETUP rtsp://x/streamid=0 RTP/AVP/RMPT\r\nCSeq: 2\r\nTransport: RTP/AVP/RMPT;client_port=5000-5001\r\n\r\n"))
    await w.drain()
    st, payload = await read_frame(r)
    assert (st, b"video" in payload) == (ST_STATUS, True), (st, payload)
    st, payload = await read_frame(r)
    assert st == ST_RTSP and b"200 OK" in payload, (st, payload)

    # "Sunshine" pushes a video datagram to the port the relay caught -> framed video back
    vs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    vs.sendto(b"VIDFRAME-1", ("127.0.0.1", 5000))
    st, payload = await read_frame(r)
    assert (st, payload) == (ST_VIDEO, b"VIDFRAME-1"), (st, payload)

    # control round trip through 47999
    w.write(frame(ST_CONTROL, b"ENET-PING"))
    await w.drain()
    st, payload = await read_frame(r)
    assert (st, payload) == (ST_CONTROL, b"E:ENET-PING"), (st, payload)

    print("relay self-test: handshake, SETUP-parse, video catch, control round trip - all green")
    w.close()


if __name__ == "__main__":
    asyncio.run(main())
