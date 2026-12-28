/* mltunnel - the client half of the TCP carrier (tools/tunnel-design.md): one TCP connection to
 * the relay, Moonlight's datagrams as frames. Portable C, four calls above the socket, no deps:
 * the same file compiles into the PC bench shim and into the unit's socket-provider thunks.
 *
 * Frame on the wire: u8 stream | u16be length | payload. Handshake: "MOOLT1 <id>\n" -> "MOOLT1 OK\n".
 * A 0-length frame is the relay's EOF marker for that stream (its Sunshine peer hung up). */
#ifndef MLTUNNEL_H
#define MLTUNNEL_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct mtunnel mtunnel;

/* Connects, handshakes, starts the reader thread. NULL + err text on failure. */
mtunnel *mt_open(const char *host, int port, char *err, int errlen);

/* One datagram out (framed; safe from several threads). 0 ok, -1 gone. */
int mt_send(mtunnel *t, int stream, const void *data, int len);

/* One datagram in from the stream's queue: >0 length, 0 none within timeout_ms,
 * -2 the stream is closed for good (relay's 0-length EOF frame, queue drained), -1 tunnel dead.
 * RTSP is the stream that closes: Sunshine hangs it up per request. */
int mt_recv(mtunnel *t, int stream, void *buf, int cap, int timeout_ms);

/* Bytes waiting - or the stream is at EOF (still "readable": a read must deliver the -2).
 * Lets a poll() emulator answer POLLIN for a fake datagram socket. */
int mt_readable(mtunnel *t, int stream);

int mt_alive(mtunnel *t);
void mt_close(mtunnel *t);

#ifdef __cplusplus
}
#endif
#endif
