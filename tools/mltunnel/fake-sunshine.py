# fake-sunshine.py - the Sunshine stand for the mltunnel test: RTSP on 47989 answering everything
# with 200 OK, control ENet face on 47999 echoing. Run relay.py too.
import asyncio


class Echo(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(b"E:" + data, addr)


async def rtsp(r, w):
    while True:
        data = await r.read(4096)
        if not data:
            break
        w.write(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n")
        await w.drain()


async def main():
    srv = await asyncio.start_server(rtsp, "127.0.0.1", 47989)
    await asyncio.get_event_loop().create_datagram_endpoint(Echo, local_addr=("127.0.0.1", 47999))
    print("[fake-sunshine] rtsp 47989, control 47999")
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
