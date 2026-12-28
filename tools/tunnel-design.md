# The TCP carrier: how Moonlight's datagrams cross a bridge that carries none

The unit's IP path hands TCP through but swallows every UDP datagram (PoC-0, 2026-12-27).
Moonlight needs four datagram channels. The answer is one TCP connection that **carries datagrams**
between the unit and a relay beside Sunshine, with the framing kept so thin that moonlight-common-c
and its vendored ENet compile unmodified: their BSD-style calls (`bind/sendto/recvfrom/select`,
`AF_INET + SOCK_DGRAM`) are answered by a fake-socket shim that turns each datagram into a frame.

## The one frame

```
byte 0     stream id
byte 1..2  payload length, u16 big endian (datagrams are <= 1472; the frame fits any MTU story)
byte 3..   the datagram, exactly as sendto() saw it
```

Stream ids (client ↔ relay): `0 rtsp` (bytes of the RTSP TCP session - yes, RTSP rides the tunnel
too, see why below), `1 control` (ENet packets), `2 video`, `3 audio`, `4 status` (JSON the relay
sends the app: bound ports, errors - the shim and the app both read it).

The connection opens with the literal line `MOOLT1 <appid-hex>\n`, and the relay answers `MOOLT1 OK\n`.

## Why the relay terminates RTSP

Sunshine builds the media session from the **RTSP TCP peer address** (`rtsp.cpp:1351`,
`session::start(..., sock.remote_endpoint().address()...)`): RTP goes to that IP at the
`client_port` the SETUP header names. So the relay must be Sunshine's RTSP peer:

* relay listens for the tunnel (default TCP 47990) and for direct TLS pairing passthrough
  (it can also just be told "pairing goes direct" - the app talks to 47984 straight; Sunshine
  pairs by certificate, not IP, so direct is fine and simpler);
* `0 rtsp` frames are relayed to 127.0.0.1:47989 - Sunshine sees a local peer;
* the relay watches the RTSP bytes for `SETUP ... client_port=X-Y` (video, then audio) and binds
  loopback UDP sockets at those exact ports; datagrams that arrive there are framed as `2`/`3`;
* `1 control` frames are sent as UDP from the relay to 127.0.0.1:47999 and the reverse
  (Sunshine's ENet accepts any source; the session is matched by clientrandom inside);
* Sunshine's loopback peer means "trusted local" for its TLS-mode logic - keep TLS on the
  pairing leg only; the tunnel leg is already inside a TCP the car initiated, and the RTSP/RTP
  payloads are encrypted by Moonlight's own session keys regardless.

## The client side (IHU) is a socket-provider swap, not a patch

MoonProbe already proves the app-side pattern: ws2 functions reached through hand-written import
thunks loaded at run time. For the Moonlight build, `socket()/bind()/sendto()/recvfrom()/select()`
for `SOCK_DGRAM` become the tunnel (a fake descriptor = a stream id + a queue); `SOCK_STREAM`
goes to the real ws2 except RTSP to port 47989, which is routed as stream `0`. Vendored ENet's
`win32.c` and the two `sendto` sites (`VideoStream.c`, `ControlStream.c`) need no edits - they
call the same names. `SimpleStun`/`ConnectionTester` stay off via `LiStartConnection` settings.
The same shim compiles into a PC bench build (export-hijacked `ws2_32.dll` beside the bench exe,
forwarding to the real library except for datagrams) so the whole path is proven before any ARM.

## What this does not fix

TCP retransmits stall every stream on one lost packet (head-of-line blocking). On the measured
6-8 ms home band with AA+ as precedent this is invisible; the flood test's loss figure from
MoonProbe is the pre-flight check, and the relay logs per-second frame counts so a trip's radio
quality is readable from the log afterwards.
