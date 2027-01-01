/* winshim.c - implementation of the bench transport shim; see winshim.h for the contract.
 *
 * Compiled WITHOUT -include: it includes winshim.h itself and then #undefs the rebinds, so its
 * own calls hit the real winsock. Nothing here needs winsock started - ml_shim_init() expects the
 * caller to have run WSAStartup (common-c does it in initializePlatformSockets()).
 */
#include "winshim.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#undef socket
#undef bind
#undef connect
#undef sendto
#undef recvfrom
#undef send
#undef recv
#undef select
#undef closesocket
#undef setsockopt
#undef getsockopt
#undef ioctlsocket
#undef getsockname
#undef shutdown
#undef WSAIoctl
#undef WSASendMsg
#undef WSARecvMsg
#ifdef ML_ARM
#include "ws2_rebind.h"   /* unit build: with winshim.h's rebinds gone, the "real" calls below
                           * bind to the ihu_x_ thunks - the plain import names would pull lld's
                           * movw/movt IAT thunk, which the head unit's loader cannot apply */
#endif

#define ML_FAKE_BASE   0x7F000000u          /* fake handles: ML_FAKE_BASE | slot */
#define ML_FAKE_MAX    16
#define ML_IS_FAKE(h)  ((h) >= (SOCKET)ML_FAKE_BASE && (h) <= (SOCKET)(ML_FAKE_BASE + ML_FAKE_MAX - 1))
#define ML_FAKE_SLOT(h) ((int)((h) - (SOCKET)ML_FAKE_BASE))

#define ML_RTSP_PORT   47989                /* the one TCP port that converts to a fake stream-0 socket */
#define ML_DEFAULT_RCV_MS 5000              /* recvfrom on a fake with no SO_RCVTIMEO */
#define ML_MAP_WAIT_MS 1000                 /* first recvfrom on an unmapped datagram socket waits this
                                                 long for the relay STATUS that names its stream */
#define ML_SELECT_SLICE_MS 2                /* fake-readiness re-check cadence */
#define ML_REAL_SLICE_MS 50                 /* longest real-select slice while fakes are also watched */

#define ML_SYNTH_PORT_BASE 40000            /* getsockname() on a fake: 127.0.0.1:(40000+slot) */
#define ML_PEER_PORT   47998                /* recvfrom() on a fake reports the peer from here */

#define ML_PORT_VIDEO    47998              /* common-c pings/sends media here - the destination names */
#define ML_PORT_CONTROL  47999              /* the stream: ping the video port -> stream 2, and so on */
#define ML_PORT_AUDIO    48000

#define ML_STREAM_RTSP     0
#define ML_STREAM_CONTROL  1
#define ML_STREAM_VIDEO    2
#define ML_STREAM_AUDIO    3
#define ML_STREAM_STATUS   4

typedef struct {
    int used;
    int is_stream;                          /* 1: converted TCP-to-47989 fake (fixed stream 0) */
    int stream;                             /* fixed stream when is_stream */
    int wire_stream;                        /* stream learned from a relay STATUS frame (0 = none) */
    int guess_stream;                       /* stream inferred from a sendto() destination port (0 = none) */
    int rcv_ms;                             /* SO_RCVTIMEO in ms, -1 = unset */
    int nonblocking;                        /* from ioctlsocket(FIONBIO) */
    struct sockaddr_storage dest;           /* last sendto()/WSASendMsg() destination ... */
    int destlen;                            /* ... so replies can look like they came FROM it */
} ml_slot;

typedef struct { int used; SOCKET real; int slot; } ml_map;

static ml_slot g_slots[ML_FAKE_MAX];
static ml_map g_map[ML_FAKE_MAX];           /* real handle -> fake slot (connect-converted RTSP) */
static CRITICAL_SECTION g_crit;
static volatile LONG g_crit_state;          /* 0 fresh, 1 initializing, 2 ready */

static mtunnel *g_tunnel;
static volatile LONG g_inited;
static volatile LONG g_rx_count[ML_STREAM_STATUS + 1];   /* datagrams delivered per resolved stream */

typedef int (WINAPI *ml_recvmsg_fn)(SOCKET, LPWSAMSG, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef int (WINAPI *ml_sendmsg_fn)(SOCKET, LPWSAMSG, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef int (WINAPI *ml_wsaioctl_fn)(SOCKET, DWORD, const void *, DWORD, void *, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
static ml_recvmsg_fn g_real_recvmsg;
static ml_sendmsg_fn g_real_sendmsg;
static ml_wsaioctl_fn g_real_wsaioctl;

/* ---------------- per-thread stream ---------------- */

static DWORD g_tls_index = TLS_OUT_OF_INDEXES;
static volatile LONG g_tls_state;           /* 0 fresh, 1 allocating, 2 ready-or-given-up */

static void ml_shim_tls_init(void)
{
    if (g_tls_state == 2) return;
    if (InterlockedCompareExchange(&g_tls_state, 1, 0) == 0) {
        g_tls_index = TlsAlloc();           /* TLS_OUT_OF_INDEXES on failure -> everyone is stream 0 */
        InterlockedExchange(&g_tls_state, 2);
    } else {
        while (g_tls_state != 2) Sleep(0);
    }
}

void ml_shim_thread_stream(int id)
{
    BOOL ok;
    ml_shim_tls_init();
    ok = FALSE;
    if (g_tls_index != TLS_OUT_OF_INDEXES) {
        ok = TlsSetValue(g_tls_index, (LPVOID)(INT_PTR)(id + 1));  /* +1: unset reads as 0 -> stream 0 */
    }
#ifdef ML_DEBUG
    fprintf(stderr, "[shim] thread %lu registers stream %d (tls=%lu set=%d)\n",
            GetCurrentThreadId(), id, g_tls_index, ok);
#endif
}

int ml_shim_thread_stream_get(void)
{
    INT_PTR v;
    if (g_tls_state != 2 || g_tls_index == TLS_OUT_OF_INDEXES) return 0;
    v = (INT_PTR)TlsGetValue(g_tls_index);
    return v ? (int)v - 1 : 0;
}

/* ---------------- lifecycle ---------------- */

int ml_shim_init(const char *relay_host, int relay_port)
{
    char err[160];
    HMODULE ws2;

    if (InterlockedCompareExchange(&g_inited, 1, 0) != 0) {
        return g_tunnel ? 0 : -1;           /* second call: still up, or failed before */
    }
    ml_shim_tls_init();
#ifndef ML_ARM
    ws2 = GetModuleHandleA("ws2_32.dll");
    if (ws2) {
        g_real_recvmsg = (ml_recvmsg_fn)(void *)GetProcAddress(ws2, "WSARecvMsg");
        g_real_sendmsg = (ml_sendmsg_fn)(void *)GetProcAddress(ws2, "WSASendMsg");
        g_real_wsaioctl = (ml_wsaioctl_fn)(void *)GetProcAddress(ws2, "WSAIoctl");
    }
#else
    (void)ws2;                                  /* the unit has no dynamic-import surface at all;
                                                 * g_real_* stay NULL and the designed fallbacks
                                                 * hold: every ENet socket here is a carrier fake
                                                 * (WSAIoctl hands out ml_shim_WSARecvMsg), and the
                                                 * TLS passthrough only needs send/recv. */
#endif

    g_tunnel = mt_open(relay_host, relay_port, err, sizeof err);
    if (!g_tunnel) {
        InterlockedExchange(&g_inited, 0);
        return -1;
    }
    return 0;
}

void ml_shim_shutdown(void)
{
    if (InterlockedCompareExchange(&g_inited, 0, 1) == 1) {
        mtunnel *t = g_tunnel;
        g_tunnel = NULL;
        mt_close(t);
    }
}

mtunnel *ml_shim_tunnel(void) { return g_tunnel; }

/* ---------------- slot table ---------------- */

static void ml_crit_init(void)
{
    if (g_crit_state == 2) return;
    if (InterlockedCompareExchange(&g_crit_state, 1, 0) == 0) {
        InitializeCriticalSection(&g_crit);
        InterlockedExchange(&g_crit_state, 2);
    } else {
        while (g_crit_state != 2) Sleep(0);
    }
}

static void ml_lock(void) { ml_crit_init(); EnterCriticalSection(&g_crit); }
static void ml_unlock(void) { LeaveCriticalSection(&g_crit); }

/* Allocate a fake slot; when from_real != INVALID_SOCKET, also map that dead real handle to it
 * (the RTSP conversion). Returns the fake magic handle, or INVALID_SOCKET when full. */
static SOCKET ml_slot_alloc(int is_stream, SOCKET from_real)
{
    SOCKET h = INVALID_SOCKET;
    int i;
    ml_lock();
    for (i = 0; i < ML_FAKE_MAX; i++) {
        if (!g_slots[i].used) {
            ml_slot *sl = &g_slots[i];
            sl->used = 1;
            sl->is_stream = is_stream;
            sl->stream = 0;
            sl->wire_stream = 0;
            sl->guess_stream = 0;
            sl->rcv_ms = -1;
            sl->nonblocking = 0;
            h = (SOCKET)(ML_FAKE_BASE + (unsigned)i);
            if (from_real != INVALID_SOCKET) {
                g_map[i].used = 1;
                g_map[i].real = from_real;
                g_map[i].slot = i;
            }
            break;
        }
    }
    ml_unlock();
    return h;
}

static void ml_slot_free(int idx)
{
    SOCKET real = INVALID_SOCKET;
    ml_lock();
    g_slots[idx].used = 0;
    g_slots[idx].wire_stream = 0;
    g_slots[idx].guess_stream = 0;
    if (g_map[idx].used) {
        real = g_map[idx].real;
        g_map[idx].used = 0;
        g_map[idx].real = INVALID_SOCKET;
    }
    ml_unlock();
    /* Close the retained real handle only now: while the slot lived, keeping it allocated stopped
     * winsock from handing the same value to a fresh socket that ml_resolve() would then map onto
     * this fake slot (an ABA collision that silently hijacks datagrams). */
    if (real != INVALID_SOCKET) closesocket(real);
}

/* Resolve any handle (fake magic OR converted-real) to a live slot, or NULL for plain real. */
static ml_slot *ml_resolve(SOCKET h)
{
    ml_slot *sl = NULL;
    int i;
    if (h == INVALID_SOCKET) return NULL;
    if (ML_IS_FAKE(h)) {
        sl = &g_slots[ML_FAKE_SLOT(h)];
        return sl->used ? sl : NULL;
    }
    ml_lock();
    for (i = 0; i < ML_FAKE_MAX; i++) {
        if (g_map[i].used && g_map[i].real == h) {
            sl = &g_slots[g_map[i].slot];
            break;
        }
    }
    ml_unlock();
    return (sl && sl->used) ? sl : NULL;
}

static int ml_slot_index(ml_slot *sl) { return (int)(sl - g_slots); }

/* Which tunnel stream does this slot ride? Priority: a fixed stream (converted RTSP TCP), then
 * the stream learned from the relay's STATUS frames (wire truth - the relay told us which media
 * port it bound and that port is this slot's synthetic one), then the stream guessed from a
 * sendto()/WSASendMsg() destination port (common-c pings the video port on its video socket, the
 * audio port on its audio socket, ENet hits the control port), and finally the thread's
 * registered stream (the bench-harness fallback). */
static int ml_slot_stream(ml_slot *sl)
{
    if (sl->is_stream) return sl->stream;
    if (sl->wire_stream) return sl->wire_stream;
    if (sl->guess_stream) return sl->guess_stream;
    return ml_shim_thread_stream_get();
}

static unsigned short ml_port_of(const struct sockaddr *name);   /* below, near connect() */

/* Drain the status queue without blocking and apply every {"bound":"video","port":N} announcement:
 * the relay just bound loopback port N for that media, and the fake slot whose synthetic port
 * (getsockname's 40000+slot) equals N must ride that media's stream. Cheap: called before any
 * fake recvfrom()/recv()/select() so even unregistered common-c threads see the right stream. */
static void ml_pump_status(void)
{
    char buf[192];
    int n;

    if (!g_tunnel) return;
    while ((n = mt_recv(g_tunnel, ML_STREAM_STATUS, buf, (int)sizeof buf - 1, 0)) > 0) {
        const char *bound, *bend, *pp;
        int port, stream;

        buf[n] = 0;
        bound = strstr(buf, "\"bound\":\"");
        if (!bound) continue;
        bound += 9;                         /* past "bound":" */
        bend = strchr(bound, '"');
        if (!bend) continue;
        pp = strstr(buf, "\"port\":");
        if (!pp) continue;
        port = (int)strtol(pp + 7, NULL, 10);
        if (port <= 0 || port > 65535) continue;
        stream = 0;
        if (bend - bound == 5 && memcmp(bound, "video", 5) == 0) stream = ML_STREAM_VIDEO;
        else if (bend - bound == 5 && memcmp(bound, "audio", 5) == 0) stream = ML_STREAM_AUDIO;
        if (!stream) continue;
        ml_lock();
        {
            int i;
            for (i = 0; i < ML_FAKE_MAX; i++) {
                if (g_slots[i].used && !g_slots[i].is_stream &&
                    ML_SYNTH_PORT_BASE + i == port) {
                    g_slots[i].wire_stream = stream;   /* STATUS wins over any guess */
#ifdef ML_DEBUG
                    fprintf(stderr, "[shim] STATUS binds slot %d to stream %d (port %d)\n", i, stream, port);
#endif
                    break;
                }
            }
        }
        ml_unlock();
    }
}

/* The destination of a datagram names its stream (47999 control, 47998 video, 48000 audio).
 * Record that on the sending socket unless the wire already said better. */
static void ml_note_dest(ml_slot *sl, const struct sockaddr *to, int tolen)
{
    int stream;
    unsigned short port;

    if (!to) return;
    port = ml_port_of(to);

    /* The reply must look like it came from the peer we sent to: ENet matches connect
     * answers against the address it dialed and throws anything else at another peer. */
    if (tolen == (int)sizeof(struct sockaddr_in) || tolen == (int)sizeof(struct sockaddr_in6)) {
        ml_lock();
        if (sl->used) { memcpy(&sl->dest, to, (size_t)tolen); sl->destlen = tolen; }
        ml_unlock();
    }

    switch (port) {
    case ML_PORT_CONTROL: stream = ML_STREAM_CONTROL; break;
    case ML_PORT_VIDEO:   stream = ML_STREAM_VIDEO;   break;
    case ML_PORT_AUDIO:   stream = ML_STREAM_AUDIO;   break;
    default: return;
    }
    ml_lock();
    if (sl->used && !sl->is_stream && !sl->wire_stream) sl->guess_stream = stream;
    ml_unlock();
}

unsigned long ml_shim_stream_rx_count(int stream)
{
    if (stream < 0 || stream > ML_STREAM_STATUS) return 0;
    return (unsigned long)g_rx_count[stream];
}

static int ml_slot_wait_ms(ml_slot *sl)
{
    if (sl->nonblocking) return 0;
    return sl->rcv_ms >= 0 ? sl->rcv_ms : ML_DEFAULT_RCV_MS;
}

static void ml_fill_in4(struct sockaddr *a, int *len, int port)
{
    struct sockaddr_in in;
    memset(&in, 0, sizeof in);
    in.sin_family = AF_INET;
    in.sin_port = htons((unsigned short)port);
    in.sin_addr.s_addr = htonl(0x7F000001);
    if (a && len) {
        if (*len > (int)sizeof in) *len = (int)sizeof in;
        memcpy(a, &in, *len);
    }
}

/* Source address for a fake recv: the last destination we sent to (loopback-of-ourselves),
 * falling back to the Sunshine peer port for sockets that never sent anything. */
static void ml_fill_from(ml_slot *sl, struct sockaddr *a, int *len)
{
    if (sl->destlen > 0) {
        if (a && len) {
            int n = sl->destlen;
            if (*len > n) *len = n;
            memcpy(a, &sl->dest, (size_t)n);
        }
    } else {
        ml_fill_in4(a, len, ML_PEER_PORT);
    }
}

/* ---------------- creation / teardown ---------------- */

SOCKET ml_shim_socket(int af, int type, int proto)
{
    if (type == SOCK_DGRAM) {
        SOCKET h = ml_slot_alloc(0, INVALID_SOCKET);
        if (h == INVALID_SOCKET) SetLastError(WSAENOBUFS);
        return h;
    }
    return socket(af, type, proto);         /* real: TLS, and RTSP until connect() converts it */
}

int ml_shim_closesocket(SOCKET s)
{
    if (ML_IS_FAKE(s)) {
        ml_slot_free(ML_FAKE_SLOT(s));      /* the tunnel socket is never touched */
        return 0;
    }
    {
        int i;
        ml_lock();
        for (i = 0; i < ML_FAKE_MAX; i++) {
            if (g_map[i].used && g_map[i].real == s) {
                ml_unlock();
                ml_slot_free(i);            /* converted RTSP handle: free the fake; nothing real left open */
                return 0;
            }
        }
        ml_unlock();
    }
    return closesocket(s);
}

int ml_shim_shutdown_sock(SOCKET s, int how)
{
    (void)how;
    if (ML_IS_FAKE(s) || ml_resolve(s)) return 0;
    return shutdown(s, how);
}

/* ---------------- options ---------------- */

int ml_shim_bind(SOCKET s, const struct sockaddr *name, int namelen)
{
    if (ml_resolve(s)) return 0;            /* recorded notionally: the tunnel answers for addressing */
    (void)name; (void)namelen;
    return bind(s, name, namelen);
}

int ml_shim_setsockopt(SOCKET s, int level, int optname, const char *optval, int optlen)
{
    ml_slot *sl = ml_resolve(s);
    if (sl) {
        if (level == SOL_SOCKET && optname == SO_RCVTIMEO && optval && optlen >= (int)sizeof(int)) {
            sl->rcv_ms = *(const int *)optval;   /* Windows: milliseconds */
        }
        return 0;
    }
    return setsockopt(s, level, optname, optval, optlen);
}

int ml_shim_getsockopt(SOCKET s, int level, int optname, char *optval, int *optlen)
{
    ml_slot *sl = ml_resolve(s);
    if (sl) {
        int v = 0;
        if (level == SOL_SOCKET && optname == SO_RCVTIMEO) v = sl->rcv_ms < 0 ? ML_DEFAULT_RCV_MS : sl->rcv_ms;
        if (level == SOL_SOCKET && optname == SO_TYPE) v = sl->is_stream ? SOCK_STREAM : SOCK_DGRAM;
        if (optval && optlen && *optlen >= (int)sizeof(v)) { memcpy(optval, &v, sizeof v); *optlen = sizeof v; }
        return 0;
    }
    return getsockopt(s, level, optname, optval, optlen);
}

int ml_shim_ioctlsocket(SOCKET s, long cmd, u_long *argp)
{
    ml_slot *sl = ml_resolve(s);
    if (sl) {
        if (cmd == FIONBIO && argp) sl->nonblocking = (*argp != 0);
        return 0;
    }
    return ioctlsocket(s, cmd, argp);
}

int ml_shim_getsockname(SOCKET s, struct sockaddr *name, int *namelen)
{
    ml_slot *sl = ml_resolve(s);
    if (sl) {
        ml_fill_in4(name, namelen, ML_SYNTH_PORT_BASE + ml_slot_index(sl));
        return 0;
    }
    return getsockname(s, name, namelen);
}

/* ---------------- connect (the conversion) ---------------- */

static unsigned short ml_port_of(const struct sockaddr *name)
{
    if (!name) return 0;
    if (name->sa_family == AF_INET) return ntohs(((const struct sockaddr_in *)name)->sin_port);
#ifdef AF_INET6
    if (name->sa_family == AF_INET6) return ntohs(((const struct sockaddr_in6 *)name)->sin6_port);
#endif
    return 0;
}

int ml_shim_connect(SOCKET s, const struct sockaddr *name, int namelen)
{
    if (ml_resolve(s)) {
        return 0;                           /* already fake: ENet's dgram connect or a repeat - succeed */
    }
    if (ml_port_of(name) == ML_RTSP_PORT) {
        int type = 0;
        int tlen = sizeof type;
        if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&type, &tlen) != 0 || type != SOCK_STREAM) {
            return connect(s, name, namelen);
        }
        /* The RTSP leg: give this exact handle value a fake stream-0 slot. common-c keeps calling
         * with the original handle, so the map keeps it resolvable. The real socket is RETAINED
         * (never closed while the slot lives) precisely so winsock cannot reuse its value for an
         * unrelated socket - ml_slot_free() closes it. It was never connected, so it holds nothing
         * but a descriptor. */
        if (ml_slot_alloc(1, s) == INVALID_SOCKET) {
            SetLastError(WSAENOBUFS);
            return SOCKET_ERROR;
        }
        return 0;                           /* "connected": the tunnel already carries stream 0 */
    }
    return connect(s, name, namelen);       /* TLS 47984 and friends: real winsock */
}

/* ---------------- datagram and stream I/O ---------------- */

int ml_shim_send(SOCKET s, const char *d, int len, int flags)
{
    ml_slot *sl = ml_resolve(s);
    (void)flags;
    if (sl) {
        if (!g_tunnel || mt_send(g_tunnel, ml_slot_stream(sl), d, len) != 0) {
            SetLastError(WSAECONNRESET);
            return SOCKET_ERROR;
        }
        return len;
    }
    return send(s, d, len, flags);
}

int ml_shim_sendto(SOCKET s, const char *d, int len, int flags, const struct sockaddr *to, int tolen)
{
    ml_slot *sl = ml_resolve(s);
    (void)flags;
    if (sl) {
        /* the relay re-homes every datagram; the destination names the stream and the reply's source */
        ml_note_dest(sl, to, tolen);
#ifdef ML_DEBUG
        fprintf(stderr, "[shim] sendto slot %d th %lu stream %d len %d\n",
                ml_slot_index(sl), GetCurrentThreadId(), ml_slot_stream(sl), len);
#endif
        if (!g_tunnel || mt_send(g_tunnel, ml_slot_stream(sl), d, len) != 0) {
            SetLastError(WSAECONNRESET);
            return SOCKET_ERROR;
        }
        return len;
    }
    return sendto(s, d, len, flags, to, tolen);
}

int ml_shim_recvfrom(SOCKET s, char *d, int len, int flags, struct sockaddr *from, int *fromlen)
{
    ml_slot *sl = ml_resolve(s);
    int n;
    (void)flags;
    if (sl) {
        if (!g_tunnel) { SetLastError(WSAENOTCONN); return SOCKET_ERROR; }
        ml_pump_status();                   /* map this slot first if a relay STATUS names its port */
        if (!sl->is_stream && !sl->wire_stream && !sl->guess_stream && ml_shim_thread_stream_get() == 0) {
            /* Nothing has named this socket's stream yet (a common-c thread that neither registered
             * nor sent first). Give the relay's STATUS frame a moment to arrive before falling
             * back, so a SETUP whose answer races our first recvfrom still maps correctly. */
            unsigned long long start = GetTickCount64();
            while (!sl->wire_stream && !sl->guess_stream &&
                   GetTickCount64() - start < ML_MAP_WAIT_MS && mt_alive(g_tunnel)) {
                Sleep(2);
                ml_pump_status();
            }
        }
#ifdef ML_DEBUG
        fprintf(stderr, "[shim] recvfrom slot %d th %lu stream %d wait %d\n",
                ml_slot_index(sl), GetCurrentThreadId(), ml_slot_stream(sl), ml_slot_wait_ms(sl));
#endif
        n = mt_recv(g_tunnel, ml_slot_stream(sl), d, len, ml_slot_wait_ms(sl));
#ifdef ML_DEBUG
        fprintf(stderr, "[shim] recvfrom slot %d -> n=%d\n", ml_slot_index(sl), n);
#endif
        if (n > 0) {
            InterlockedIncrement(&g_rx_count[ml_slot_stream(sl)]);
            if (from && fromlen) ml_fill_from(sl, from, fromlen);
            return n;
        }
        if (n == 0) { SetLastError(WSAETIMEDOUT); return 0; }   /* the LastSocketError() convention */
        SetLastError(WSAECONNRESET);
        return SOCKET_ERROR;
    }
    return recvfrom(s, d, len, flags, from, fromlen);
}

int ml_shim_recv(SOCKET s, char *d, int len, int flags)
{
    ml_slot *sl = ml_resolve(s);
    int n;
    (void)flags;
    if (sl) {
        if (!g_tunnel) { SetLastError(WSAENOTCONN); return SOCKET_ERROR; }
        ml_pump_status();                   /* a cheap non-blocking status drain */
        n = mt_recv(g_tunnel, ml_slot_stream(sl), d, len, ml_slot_wait_ms(sl));
        if (n > 0) {
            InterlockedIncrement(&g_rx_count[ml_slot_stream(sl)]);
            return n;
        }
        if (n == -2) return 0;                      /* carrier EOF: the relay's peer closed - real recv()
                                                     * says the same thing: 0. common-c's RTSP loop reads
                                                     * "until the server closes" and NEEDS to see this. */
        if (n == 0) { SetLastError(WSAETIMEDOUT); return 0; }
        SetLastError(WSAECONNRESET);
        return SOCKET_ERROR;
    }
    return recv(s, d, len, flags);
}

/* ---------------- select ---------------- */

typedef struct { SOCKET h; int r, w, e; } ml_selent;

static int ml_set_find(fd_set *set, SOCKET h)
{
    u_int i;
    if (!set) return -1;
    for (i = 0; i < set->fd_count; i++) if (set->fd_array[i] == h) return (int)i;
    return -1;
}

static void ml_set_remove_at(fd_set *set, int idx)
{
    if (set && idx >= 0 && idx < (int)set->fd_count) {
        set->fd_array[idx] = set->fd_array[set->fd_count - 1];
        set->fd_count--;
    }
}

static void ml_set_add(fd_set *set, SOCKET h)
{
    if (set && set->fd_count < FD_SETSIZE && ml_set_find(set, h) < 0) {
        set->fd_array[set->fd_count++] = h;
    }
}

int ml_shim_select(int nfds, fd_set *readSet, fd_set *writeSet, fd_set *exceptSet, const struct timeval *timeout)
{
    ml_selent fakes[3 * FD_SETSIZE];
    int nfakes = 0, i, real_count = 0;
    unsigned long long start, tmo_ms, remain;
    int have_tmo;

    (void)nfds;                              /* Windows ignores it; common-c passes 0 anyway */

    /* Pull fake handles out of the caller's sets; whatever remains goes to the real select. */
    {
        fd_set *sets[3] = { readSet, writeSet, exceptSet };
        for (i = 0; i < 3; i++) {
            fd_set *src = sets[i];
            int k;
            if (!src) continue;
            for (k = 0; k < (int)src->fd_count; ) {
                SOCKET h = src->fd_array[k];
                if (h != INVALID_SOCKET && (ML_IS_FAKE(h) || ml_resolve(h))) {
                    int j;
                    ml_selent *fe = NULL;
                    for (j = 0; j < nfakes; j++) if (fakes[j].h == h) { fe = &fakes[j]; break; }
                    if (!fe && nfakes < (int)(sizeof fakes / sizeof fakes[0])) {
                        fe = &fakes[nfakes++];
                        memset(fe, 0, sizeof *fe);
                        fe->h = h;
                    }
                    if (fe) { if (i == 0) fe->r = 1; if (i == 1) fe->w = 1; if (i == 2) fe->e = 1; }
                    ml_set_remove_at(src, k);
                } else {
                    k++;
                }
            }
        }
    }
    if (readSet) real_count += (int)readSet->fd_count;
    if (writeSet) real_count += (int)writeSet->fd_count;
    if (exceptSet) real_count += (int)exceptSet->fd_count;

    if (nfakes == 0) {                       /* nothing tunneled: pure passthrough */
        return select(0, readSet, writeSet, exceptSet, timeout);
    }

    have_tmo = timeout != NULL;
    tmo_ms = have_tmo ? (unsigned long long)timeout->tv_sec * 1000ull +
                        (unsigned long long)(timeout->tv_usec / 1000) : 0;
    start = GetTickCount64();

    for (;;) {
        int fake_ready = 0, total = 0;
        char rd[sizeof fakes / sizeof fakes[0]];

        ml_pump_status();                   /* cheap: keeps slot->stream mappings fresh while polling */

        /* Compute fake readiness first (readable when the stream has a frame queued; a fake is
         * always writable) WITHOUT touching the caller's sets - the real select must never see
         * a fake handle. Bits go in only on the way out. */
        for (i = 0; i < nfakes; i++) {
            ml_slot *sl = ml_resolve(fakes[i].h);
            rd[i] = (char)(fakes[i].r && sl && g_tunnel && mt_readable(g_tunnel, ml_slot_stream(sl)));
            if (rd[i]) fake_ready++;
            if (fakes[i].w && sl) fake_ready++;
            /* except: never for fakes */
        }

        if (fake_ready) {
#ifdef ML_DEBUG
            fprintf(stderr, "[shim] select: %d fake ready th %lu\n", fake_ready, GetCurrentThreadId());
#endif
            if (real_count) {                /* sweep the real side too so its bits are fresh */
                struct timeval zero = { 0, 0 };
                int rn = select(0, readSet, writeSet, exceptSet, &zero);
                if (rn > 0) total += rn;
            }
            for (i = 0; i < nfakes; i++) {
                if (rd[i]) { ml_set_add(readSet, fakes[i].h); total++; }
                if (fakes[i].w && ml_resolve(fakes[i].h)) { ml_set_add(writeSet, fakes[i].h); total++; }
            }
            return total;
        }

        remain = 0xFFFFFFFFull;
        if (have_tmo) {
            unsigned long long now = GetTickCount64();
            remain = (now - start < tmo_ms) ? tmo_ms - (now - start) : 0;
        }

        if (real_count) {
            unsigned long long slice = remain < ML_REAL_SLICE_MS ? remain : ML_REAL_SLICE_MS;
            struct timeval tv;
            int rn;
            tv.tv_sec = (long)(slice / 1000);
            tv.tv_usec = (long)((slice % 1000) * 1000);
            rn = select(0, readSet, writeSet, exceptSet, &tv);
            if (rn > 0) {
                for (i = 0; i < nfakes; i++) {
                    ml_slot *sl = ml_resolve(fakes[i].h);
                    if (!sl) continue;
                    if (fakes[i].w) { ml_set_add(writeSet, fakes[i].h); rn++; }
                    else if (fakes[i].r && g_tunnel && mt_readable(g_tunnel, ml_slot_stream(sl))) {
                        ml_set_add(readSet, fakes[i].h);
                        rn++;
                    }
                }
                return rn;
            }
            if (rn < 0) return SOCKET_ERROR;
            if (have_tmo && remain == 0) return 0;   /* a poll of zero found nothing */
        } else {
            if (have_tmo && remain == 0) return 0;
            Sleep(ML_SELECT_SLICE_MS);
        }
    }
}

/* ---------------- WSA* trio (ENet's datagram path) ---------------- */

int ml_shim_WSAIoctl(SOCKET s, unsigned long dwIoControlCode, const void *lpvInBuffer, unsigned long cbInBuffer,
                     void *lpvOutBuffer, unsigned long cbOutBuffer, unsigned long *lpcbBytesReturned,
                     LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
    if (ML_IS_FAKE(s) || ml_resolve(s)) {
        if (dwIoControlCode == SIO_GET_EXTENSION_FUNCTION_POINTER &&
                lpvInBuffer && cbInBuffer == sizeof(GUID) && lpvOutBuffer && cbOutBuffer >= sizeof(void *)) {
            const GUID wsaRecvMsgGuid = WSAID_WSARECVMSG;   /* mingw spells it as a brace macro */
            if (memcmp(lpvInBuffer, &wsaRecvMsgGuid, sizeof(GUID)) == 0) {
                void *fn = (void *)ml_shim_WSARecvMsg;
                memcpy(lpvOutBuffer, &fn, sizeof fn);
                if (lpcbBytesReturned) *lpcbBytesReturned = sizeof fn;
                return 0;
            }
        }
        if (lpcbBytesReturned) *lpcbBytesReturned = 0;
        return 0;                            /* SIO_UDP_CONNRESET et al.: nothing to configure on a fake */
    }
    if (g_real_wsaioctl) {
        return g_real_wsaioctl(s, dwIoControlCode, lpvInBuffer, cbInBuffer, lpvOutBuffer, cbOutBuffer,
                               lpcbBytesReturned, lpOverlapped, lpCompletionRoutine);
    }
    return WSAIoctl(s, dwIoControlCode, (void *)lpvInBuffer, cbInBuffer, lpvOutBuffer, cbOutBuffer,
                    lpcbBytesReturned, lpOverlapped, lpCompletionRoutine);
}

int ml_shim_WSASendMsg(SOCKET s, LPWSAMSG lpMsg, unsigned long dwFlags, LPDWORD lpNumberOfBytesSent,
                       LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
    ml_slot *sl = ml_resolve(s);
    (void)dwFlags; (void)lpOverlapped; (void)lpCompletionRoutine;
    if (sl) {
        char flat[2048];
        DWORD total = 0;
        DWORD i;
        if (!g_tunnel) { SetLastError(WSAENETDOWN); return SOCKET_ERROR; }
        /* ENet sends with the peer address in msg.name - same destination mapping as sendto() */
        if (lpMsg->name) ml_note_dest(sl, lpMsg->name, (int)lpMsg->namelen);
        for (i = 0; i < lpMsg->dwBufferCount && total < sizeof flat; i++) {
            DWORD n = lpMsg->lpBuffers[i].len;
            if (total + n > sizeof flat) n = (DWORD)sizeof flat - total;
            memcpy(flat + total, lpMsg->lpBuffers[i].buf, n);
            total += n;
        }
#ifdef ML_DEBUG
        fprintf(stderr, "[shim] WSASendMsg slot %d th %lu stream %d len %lu to port %d\n",
                ml_slot_index(sl), (unsigned long)GetCurrentThreadId(), ml_slot_stream(sl),
                (unsigned long)total, lpMsg->name ? (int)ml_port_of(lpMsg->name) : -1);
#endif
        if (mt_send(g_tunnel, ml_slot_stream(sl), flat, (int)total) != 0) {
            SetLastError(WSAENETDOWN);       /* ENet treats this as transient; its timeouts do the killing */
            return SOCKET_ERROR;
        }
        if (lpNumberOfBytesSent) *lpNumberOfBytesSent = total;
        return 0;
    }
    if (g_real_sendmsg) return g_real_sendmsg(s, lpMsg, dwFlags, lpNumberOfBytesSent, lpOverlapped, lpCompletionRoutine);
    SetLastError(WSAEOPNOTSUPP);
    return SOCKET_ERROR;
}

int ml_shim_WSARecvMsg(SOCKET s, LPWSAMSG lpMsg, LPDWORD lpNumberOfBytesRecvd,
                       LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
    ml_slot *sl = ml_resolve(s);
    (void)lpOverlapped; (void)lpCompletionRoutine;
    if (sl) {
        char flat[2048];
        int n, off = 0;
        DWORD i;
        if (!g_tunnel) { SetLastError(WSAECONNRESET); return SOCKET_ERROR; }
        ml_pump_status();
        n = mt_recv(g_tunnel, ml_slot_stream(sl), flat, sizeof flat, ml_slot_wait_ms(sl));
#ifdef ML_DEBUG
        if (n != 0)
            fprintf(stderr, "[shim] WSARecvMsg slot %d th %lu stream %d -> n=%d\n",
                    ml_slot_index(sl), GetCurrentThreadId(), ml_slot_stream(sl), n);
#endif
        if (n == 0) { SetLastError(sl->nonblocking ? WSAEWOULDBLOCK : WSAETIMEDOUT); return SOCKET_ERROR; }
        if (n < 0) { SetLastError(WSAECONNRESET); return SOCKET_ERROR; }
        InterlockedIncrement(&g_rx_count[ml_slot_stream(sl)]);
        for (i = 0; i < lpMsg->dwBufferCount && off < n; i++) {
            DWORD space = lpMsg->lpBuffers[i].len;
            DWORD take = ((DWORD)n - (DWORD)off) < space ? (DWORD)n - (DWORD)off : space;
            memcpy(lpMsg->lpBuffers[i].buf, flat + off, take);
            off += (int)take;
        }
        if (lpMsg->name) {
            int len = (int)lpMsg->namelen;
            if (len < (int)sizeof(struct sockaddr_in)) len = (int)sizeof(struct sockaddr_in);
            ml_fill_from(sl, lpMsg->name, &len);
            lpMsg->namelen = (DWORD)len;
        } else {
            lpMsg->namelen = 0;
        }
        lpMsg->Control.len = 0;              /* no PKTINFO story on the tunnel */
        lpMsg->dwFlags = 0;
        if (lpNumberOfBytesRecvd) *lpNumberOfBytesRecvd = (DWORD)off;
        return 0;
    }
    if (g_real_recvmsg) return g_real_recvmsg(s, lpMsg, lpNumberOfBytesRecvd, lpOverlapped, lpCompletionRoutine);
    SetLastError(WSAEOPNOTSUPP);
    return SOCKET_ERROR;
}
