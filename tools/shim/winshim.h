/* winshim.h - bench-only transport shim (tools/tunnel-design.md).
 *
 * Compiled with `-include winshim.h` into every TU of moonlight-common-c and vendored ENet, it
 * rebinds the BSD socket names those sources use onto the ml_shim_* functions below, so every
 * AF_INET+SOCK_DGRAM datagram - and the RTSP TCP session to port 47989 - rides the mltunnel TCP
 * carrier to relay.py, while everything else (notably TLS to 47984) falls through to winsock.
 * No thirdparty source is touched.
 *
 * Include-safe after winsock2.h: we pull winsock2/ws2tcpip in first, so the real prototypes are
 * parsed BEFORE the function-like macros below exist (re-includes are guard no-ops). The shim
 * functions are declared here with plain prototypes; call sites only ever see the macros.
 *
 * Fake handles live in the range [0x7F000000, 0x7F00000F] (16 slots) so every shim entry can tell
 * fake from real at a glance. A TCP socket that connect()s to port 47989 is converted in place:
 * its real socket is closed and the REAL handle value is remembered in a side map pointing at a
 * fake slot (stream 0), because common-c keeps using the handle it got from socket().
 *
 * The stream a datagram fake rides is derived from the WIRE (so unmodified common-c threads work):
 * relay STATUS frames {"bound":"video","port":N} map the fake slot whose synthetic local port
 * (getsockname: 40000+slot) equals N onto that media's stream, and a sendto()/WSASendMsg() to
 * :47999/:47998/:48000 maps the sending socket onto control/video/audio (STATUS wins). The
 * per-thread registration below survives only as the bench-harness fallback for sockets that have
 * neither (video 2, audio 3, control/ENet 1; default 0 = rtsp/main).
 *
 * Note: we deliberately do NOT macro `close` - on Windows that name is the CRT file-close;
 * common-c/enet close sockets with closesocket() there, which we do cover.
 */
#ifndef ML_WINSHIM_H
#define ML_WINSHIM_H

#ifdef ML_ARM
#include "wsce.h"               /* head unit: hand-written winsock subset (zig mingw has no arm32
                                 * headers; every name here is a verified ws2.dll/coredll export) */
#else
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>            /* WSAID_WSARECVMSG (the same include enet/win32.c uses) */
#endif
#include "mltunnel.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- lifecycle (call WSAStartup first; the tunnel is opened exactly once, globally) ---- */
int ml_shim_init(const char *relay_host, int relay_port);   /* 0 ok, -1 failed */
void ml_shim_shutdown(void);
mtunnel *ml_shim_tunnel(void);                              /* NULL before init */

/* ---- thread -> stream registration: FALLBACK only (wire-derived mapping wins); 0 = rtsp/main ---- */
void ml_shim_thread_stream(int id);
int ml_shim_thread_stream_get(void);

/* ---- datagrams the shim has delivered off each stream (0..4) - bench instrumentation ---- */
unsigned long ml_shim_stream_rx_count(int stream);

/* ---- shim entry points (reached through the macros at the bottom) ---- */
SOCKET ml_shim_socket(int af, int type, int proto);
int ml_shim_bind(SOCKET s, const struct sockaddr *name, int namelen);
int ml_shim_connect(SOCKET s, const struct sockaddr *name, int namelen);
int ml_shim_sendto(SOCKET s, const char *d, int len, int flags, const struct sockaddr *to, int tolen);
int ml_shim_recvfrom(SOCKET s, char *d, int len, int flags, struct sockaddr *from, int *fromlen);
int ml_shim_send(SOCKET s, const char *d, int len, int flags);
int ml_shim_recv(SOCKET s, char *d, int len, int flags);
int ml_shim_select(int nfds, fd_set *readSet, fd_set *writeSet, fd_set *exceptSet, const struct timeval *timeout);
int ml_shim_closesocket(SOCKET s);
int ml_shim_setsockopt(SOCKET s, int level, int optname, const char *optval, int optlen);
int ml_shim_getsockopt(SOCKET s, int level, int optname, char *optval, int *optlen);
int ml_shim_ioctlsocket(SOCKET s, long cmd, u_long *argp);
int ml_shim_getsockname(SOCKET s, struct sockaddr *name, int *namelen);
int ml_shim_shutdown_sock(SOCKET s, int how);
int ml_shim_WSAIoctl(SOCKET s, unsigned long dwIoControlCode, const void *lpvInBuffer, unsigned long cbInBuffer,
                     void *lpvOutBuffer, unsigned long cbOutBuffer, unsigned long *lpcbBytesReturned,
                     LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
int ml_shim_WSASendMsg(SOCKET s, LPWSAMSG lpMsg, unsigned long dwFlags, LPDWORD lpNumberOfBytesSent,
                       LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
int ml_shim_WSARecvMsg(SOCKET s, LPWSAMSG lpMsg, LPDWORD lpNumberOfBytesRecvd,
                       LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);

/* ---- the rebind itself ---- */
#define socket(a, b, c) ml_shim_socket(a, b, c)
#define bind(a, b, c) ml_shim_bind(a, b, c)
#define connect(a, b, c) ml_shim_connect(a, b, c)
#define sendto(a, b, c, d, e, f) ml_shim_sendto(a, b, c, d, e, f)
#define recvfrom(a, b, c, d, e, f) ml_shim_recvfrom(a, b, c, d, e, f)
#define send(a, b, c, d) ml_shim_send(a, b, c, d)
#define recv(a, b, c, d) ml_shim_recv(a, b, c, d)
#define select(a, b, c, d, e) ml_shim_select(a, b, c, d, e)
#define closesocket(a) ml_shim_closesocket(a)
#define setsockopt(a, b, c, d, e) ml_shim_setsockopt(a, b, c, d, e)
#define getsockopt(a, b, c, d, e) ml_shim_getsockopt(a, b, c, d, e)
#define ioctlsocket(a, b, c) ml_shim_ioctlsocket(a, b, c)
#define getsockname(a, b, c) ml_shim_getsockname(a, b, c)
#define shutdown(a, b) ml_shim_shutdown_sock(a, b)
/* ENet's win32.c does its datagram I/O through WSASendMsg and a pfnWSARecvMsg it resolves via
 * WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER); intercept all three so fake handles work there. */
#define WSAIoctl(a, b, c, d, e, f, g, h, i) ml_shim_WSAIoctl(a, b, c, d, e, f, g, h, i)
#define WSASendMsg(a, b, c, d, e, f) ml_shim_WSASendMsg(a, b, c, d, e, f)
#define WSARecvMsg(a, b, c, d, e) ml_shim_WSARecvMsg(a, b, c, d, e)

#ifdef __cplusplus
}
#endif
#endif /* ML_WINSHIM_H */
