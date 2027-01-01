/* qosmark.c - Windows QoS marking for the relay's Sunshine-facing UDP sockets.
 *
 * Empirics (tcp_dump_2/4/5/connect, Dozer container): the host's control server answers
 * Moonlight PC's DSCP-marked datagrams (tos 0xe1 up / 0xb9 down) and stays stone-silent to
 * byte-identical UNMARKED ones. Modern Windows ignores IP_TOS - marking needs qWAVE
 * (QOSAddSocketToFlow, the very API moonlight's ENet fork calls) or the legacy SIO_SET_QOS
 * with an explicit TOS byte. This DLL tries both; python drives it over socket handles.
 *
 *   zig cc -shared -O2 -o qosmark.dll qosmark.c -lws2_32
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <stddef.h>

/* ---- qWAVE (loaded dynamically, exactly like the ENet fork) ---- */
#ifndef QOS_NON_ADAPTIVE_FLOW
#define QOS_NON_ADAPTIVE_FLOW 0x00000002
#endif

typedef struct { WORD MajorVersion, MinorVersion; } QOS_VERSION_;

typedef BOOL(WINAPI *fn_create)(void *version, HANDLE *handle);
typedef BOOL(WINAPI *fn_addflow)(HANDLE, SOCKET, PSOCKADDR, DWORD, DWORD, UINT32 *);

static fn_create pCreate;
static fn_addflow pAdd;
static HANDLE qosHandle;

__declspec(dllexport) int qos_init(void)
{
    QOS_VERSION_ v;
    WSADATA wsa;
    HMODULE w = LoadLibraryW(L"qwave.dll");     /* where QOSCreateHandle lives (moonlight agrees) */
    WSAStartup(MAKEWORD(2, 2), &wsa);         /* QOSCreateHandle needs winsock up in THIS process */
    if (!w) return 0;
    pCreate = (fn_create)(void *)GetProcAddress(w, "QOSCreateHandle");
    pAdd = (fn_addflow)(void *)GetProcAddress(w, "QOSAddSocketToFlow");
    if (!pCreate || !pAdd) { pCreate = 0; pAdd = 0; return -1000 - (int)GetLastError(); }
    v.MajorVersion = 1; v.MinorVersion = 0;
    if (!pCreate(&v, &qosHandle)) { pCreate = 0; pAdd = 0; return -2000 - (int)WSAGetLastError(); }
    return 1;
}

/* qWAVE traffic types (qos2.h): plain enum 0..5 - Control is what moonlight's ENet fork marks
 * the control socket with (enet/win32.c, first WSASendMsg). Guessing a <<16 value here is how
 * QOSAddSocketToFlow starts answering WSAEINVAL. */
#define QOS_TT_CONTROL      5
#define QOS_TT_AUDIO_VIDEO  3   /* driver maps to its own DSCP table; media may want ExcellentEffort=2 */

__declspec(dllexport) int qos_mark_qwave(unsigned long long sock, unsigned long ip_be,
                                         unsigned short port, unsigned long traffic_type)
{
    struct sockaddr_in a;
    UINT32 flowId = 0;
    if (!pAdd) return -1;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = ip_be;
    a.sin_port = htons(port);
    return pAdd(qosHandle, (SOCKET)sock, (PSOCKADDR)&a, traffic_type,
                QOS_NON_ADAPTIVE_FLOW, &flowId) ? (int)flowId : -(int)WSAGetLastError();
}

/* The fork's exact dance (enet/win32.c): flow added with NULL destination on a socket it
 * temporarily connect()ed itself. Whether that flavor also sets ECN/ECT (Moonlight PC's wire
 * byte is 0xE1, our destination-argument marking emits 0xE0) is what qosctl2 measures. */
__declspec(dllexport) int qos_mark_qwave_null(unsigned long long sock, unsigned long traffic_type)
{
    UINT32 flowId = 0;
    if (!pAdd) return -1;
    return pAdd(qosHandle, (SOCKET)sock, NULL, traffic_type,
                QOS_NON_ADAPTIVE_FLOW, &flowId) ? (int)flowId : -(int)WSAGetLastError();
}

__declspec(dllexport) int qos_connect_v4_mapped(unsigned long long sock, unsigned long ip_be,
                                                unsigned short port)
{
    struct sockaddr_in6 a;                      /* ::ffff:a.b.c.d - the fork's dual-stack target */
    unsigned char *b = (unsigned char *)&a.sin6_addr;
    memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6;
    b[10] = 0xff; b[11] = 0xff;
    memcpy(b + 12, &ip_be, 4);
    a.sin6_port = htons(port);
    return connect((SOCKET)sock, (SOCKADDR *)&a, sizeof a) == 0 ? 1 : -(int)WSAGetLastError();
}

__declspec(dllexport) int qos_disconnect(unsigned long long sock, int family)
{
    struct sockaddr_in6 empty;                  /* exactly the fork's disconnect: family only */
    struct sockaddr_in empty4;
    memset(&empty, 0, sizeof empty);
    memset(&empty4, 0, sizeof empty4);
    if (family == AF_INET) {
        empty4.sin_family = AF_INET;
        return connect((SOCKET)sock, (SOCKADDR *)&empty4, sizeof empty4) == 0 ? 1 : -(int)WSAGetLastError();
    }
    empty.sin6_family = AF_INET6;
    return connect((SOCKET)sock, (SOCKADDR *)&empty, sizeof empty) == 0 ? 1 : -(int)WSAGetLastError();
}

/* Moonlight PC's exact send: the vendored fork appends a per-datagram IP_ECN cmsg
 * (enet/win32.c, "*ECT(1) (L4S)" value 0x01) on top of the qWAVE TT=Control flow.
 * qWAVE alone emits 0xE0; WITH this cmsg Windows stamps 0xE1 - the byte on Moonlight's
 * wire. Combine with qos_mark_qwave(...) on the same socket for the full recipe. */
__declspec(dllexport) int qos_send_ecn(unsigned long long sock, const char *data, int len,
                                       unsigned long ip_be, unsigned short port)
{
    struct sockaddr_in dst;
    WSABUF buf;
    /* WSACMSGHDR is {ULONG len; INT level; INT type;} + 4-byte-aligned data, so one
     * INT payload == exactly 16 bytes. zig's mingw headers carry no WSA_CMSG_* macros -
     * layout hand-packed, byte-identical to what the macros would emit. */
    unsigned char ctrl[16];
    WSAMSG msg;
    DWORD sent = 0;

    memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = ip_be;
    dst.sin_port = htons(port);

    memset(ctrl, 0, sizeof ctrl);
    *(ULONG *)(ctrl + 0) = 16;                          /* cmsg_len */
    *(INT *)(ctrl + 4) = IPPROTO_IP;                    /* cmsg_level */
    *(INT *)(ctrl + 8) = IP_ECN;                        /* cmsg_type (ws2ipdef.h: 50) */
    *(INT *)(ctrl + 12) = 0x01;                         /* ECT(1) (L4S) - fork's exact value */

    buf.buf = (CHAR *)data;
    buf.len = (ULONG)len;
    memset(&msg, 0, sizeof msg);
    msg.name = (SOCKADDR *)&dst;
    msg.namelen = sizeof dst;
    msg.lpBuffers = &buf;
    msg.dwBufferCount = 1;
    msg.Control.buf = (CHAR *)ctrl;
    msg.Control.len = sizeof ctrl;

    if (WSASendMsg((SOCKET)sock, &msg, 0, &sent, NULL, NULL) == SOCKET_ERROR)
        return -(int)WSAGetLastError();
    return (int)sent;
}

/* Same cmsg over the fork's ACTUAL socket flavor: AF_INET6 dual-stack, v4-mapped destination,
 * cmsg level IPPROTO_IPV6 / type IPV6_ECN. (Measured: the AF_INET flavor above answers
 * WSAEINVAL -10022; Moonlight PC's sockets are the dual-stack kind - enet/win32.c builds
 * ::ffff:a.b.c.d targets and its comment ties the connect-dance to exactly that.) */
__declspec(dllexport) int qos_send_ecn6(unsigned long long sock, const char *data, int len,
                                        unsigned long ip_be, unsigned short port)
{
    struct sockaddr_in6 dst;
    unsigned char *b = (unsigned char *)&dst.sin6_addr;
    WSABUF buf;
    unsigned char ctrl[16];
    WSAMSG msg;
    DWORD sent = 0;

    memset(&dst, 0, sizeof dst);
    dst.sin6_family = AF_INET6;
    b[10] = 0xff; b[11] = 0xff;
    memcpy(b + 12, &ip_be, 4);
    dst.sin6_port = htons(port);

    memset(ctrl, 0, sizeof ctrl);
    *(ULONG *)(ctrl + 0) = 16;
    *(INT *)(ctrl + 4) = IPPROTO_IPV6;                  /* level 41 */
    *(INT *)(ctrl + 8) = IPV6_ECN;                      /* type 50 (ws2ipdef.h) */
    *(INT *)(ctrl + 12) = 0x01;                         /* ECT(1) (L4S) */

    buf.buf = (CHAR *)data;
    buf.len = (ULONG)len;
    memset(&msg, 0, sizeof msg);
    msg.name = (SOCKADDR *)&dst;
    msg.namelen = sizeof dst;
    msg.lpBuffers = &buf;
    msg.dwBufferCount = 1;
    msg.Control.buf = (CHAR *)ctrl;
    msg.Control.len = sizeof ctrl;

    if (WSASendMsg((SOCKET)sock, &msg, 0, &sent, NULL, NULL) == SOCKET_ERROR)
        return -(int)WSAGetLastError();
    return (int)sent;
}

/* ---- legacy WSAQOS: writes the exact TOS byte we saw on Moonlight's wire (0xE1) ---- */
/* Exact winsock2.h QOS layout, packed(1) as the SDK declares it - one stray field and
 * WSAIoctl answers WSAEFAULT (learned the hard way). */
#pragma pack(push, 1)
typedef struct { ULONG Rate; UCHAR Priority; } SERVICES_FLOW_SPEC_;
typedef struct { ULONG AppReserved; SERVICES_FLOW_SPEC_ RateInfo; UCHAR TOS;
                 USHORT TrafficType; USHORT ReserveDescriptor; } TOKEN_DESCRIPTOR_;
typedef struct { ULONG Length; SOCKADDR *lpSockaddr; } SOCKET_ADDRESS_;
typedef struct { TOKEN_DESCRIPTOR_ Token; SOCKET_ADDRESS_ Destination; SOCKET_ADDRESS_ Source;
                 USHORT Protocol; } FLOW_DESCRIPTOR_;
typedef struct { ULONG Version; ULONG Length; FLOW_DESCRIPTOR_ *SendingFlows; ULONG SendingFlowsCount;
                 FLOW_DESCRIPTOR_ *ReceivingFlows; ULONG ReceivingFlowsCount;
                 WSABUF ProviderVendorBuffer; } QOS_;
#pragma pack(pop)

#ifndef SIO_SET_QOS
#define SIO_SET_QOS _WSAIOW(WSIOC_SOCKET, 0x03)     /* 0x48000203 */
#endif

__declspec(dllexport) int qos_mark_tos(unsigned long long sock, unsigned long ip_be,
                                       unsigned short port, unsigned char tos)
{
    struct sockaddr_in dst;
    SOCKET_ADDRESS_ daddr;
    FLOW_DESCRIPTOR_ flow;
    QOS_ q;
    DWORD returned = 0;

    memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = ip_be;
    dst.sin_port = htons(port);

    memset(&flow, 0, sizeof flow);
    flow.Token.TOS = tos;                           /* 0xE1 = DSCP 56 << 2 | ECT(1) */
    daddr.Length = sizeof dst; daddr.lpSockaddr = (SOCKADDR *)&dst;
    flow.Destination = daddr;
    flow.Protocol = IPPROTO_UDP;

    memset(&q, 0, sizeof q);
    q.Version = 0;
    q.Length = sizeof q;
    q.SendingFlows = &flow; q.SendingFlowsCount = 1;

    return WSAIoctl((SOCKET)sock, SIO_SET_QOS, &q, sizeof q, NULL, 0, &returned,
                    NULL, NULL) == 0 ? 1 : -(int)WSAGetLastError();
}
