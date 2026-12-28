/* mltunnel - the client half of the TCP carrier (tools/tunnel-design.md): one TCP connection to
 * the relay, Moonlight's datagrams as frames. Portable C, four calls above the socket, no deps:
 * the same file compiles into the PC bench shim and into the unit's socket-provider thunks.
 *
 * Frame on the wire: u8 stream | u16be length | payload. Handshake: "MOOLT1 <id>\n" -> "MOOLT1 OK\n". */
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

/* One datagram in from the stream's queue: >0 length, 0 none within timeout_ms, -1 tunnel dead. */
int mt_recv(mtunnel *t, int stream, void *buf, int cap, int timeout_ms);

/* Bytes waiting? (lets a poll() emulator answer POLLIN for a fake datagram socket.) */
int mt_readable(mtunnel *t, int stream);

int mt_alive(mtunnel *t);
void mt_close(mtunnel *t);

#ifdef __cplusplus
}
#endif
#endif
