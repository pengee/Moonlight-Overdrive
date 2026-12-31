/* qosctl2.c - which marking recipe makes Windows emit Moonlight PC's EXACT byte 0xE1
 * (DSCP 56 + ECT(1))? Every variant sends an ASCII-tagged marker datagram to the same
 * dst, so ONE tcpdump window reads the tos byte per recipe:
 *   MOOLTOSA  v4 unconnected + destination-argument mark   (today's relay -> seen: 0xE0)
 *   MOOLTOSB  v4 temp connect -> NULL-dest mark -> disconnect
 *   MOOLTOSC  v6 dual-stack + v4-mapped temp connect -> NULL-dest mark -> disconnect
 *             (the literal dance in enet/win32.c that Moonlight PC runs)
 *   MOOLTOSD  v6 dual-stack left connected, send()
 *
 *   zig cc -shared -O2 -o qosmark.dll qosmark.c -lws2_32
 *   zig cc -O2 -o qosctl2.exe qosctl2.c -lws2_32
 *   qosctl2.exe [ip] [port]
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "qosmark.c"

static unsigned long ip_be;
static unsigned short port;

static void fire(SOCKET s, char tag, int via_send, int fam)
{
    char buf[24];
    struct sockaddr_in6 d6;
    struct sockaddr_in d4;
    int i;
    for (i = 0; i < 3; i++) {
        sprintf(buf, "MOOLTOS%c-%d", tag, i);
        if (via_send) {
            if (send(s, buf, (int)strlen(buf) + 1, 0) < 0)
                printf("%c: send failed %d\n", tag, WSAGetLastError());
        } else if (fam == AF_INET6) {
            memset(&d6, 0, sizeof d6);
            d6.sin6_family = AF_INET6;
            ((unsigned char *)&d6.sin6_addr)[10] = 0xff;
            ((unsigned char *)&d6.sin6_addr)[11] = 0xff;
            memcpy((unsigned char *)&d6.sin6_addr + 12, &ip_be, 4);
            d6.sin6_port = htons(port);
            if (sendto(s, buf, (int)strlen(buf) + 1, 0, (SOCKADDR *)&d6, sizeof d6) < 0)
                printf("%c: sendto6 failed %d\n", tag, WSAGetLastError());
        } else {
            memset(&d4, 0, sizeof d4);
            d4.sin_family = AF_INET;
            d4.sin_addr.s_addr = ip_be;
            d4.sin_port = htons(port);
            if (sendto(s, buf, (int)strlen(buf) + 1, 0, (SOCKADDR *)&d4, sizeof d4) < 0)
                printf("%c: sendto failed %d\n", tag, WSAGetLastError());
        }
        Sleep(300);
    }
}

static SOCKET v4_sock(void)
{
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in b;
    memset(&b, 0, sizeof b);
    b.sin_family = AF_INET;
    bind(s, (SOCKADDR *)&b, sizeof b);
    return s;
}

static SOCKET v6_dual_sock(void)
{
    SOCKET s = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 b;
    DWORD off = 0;
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&off, sizeof off);
    memset(&b, 0, sizeof b);
    b.sin6_family = AF_INET6;
    bind(s, (SOCKADDR *)&b, sizeof b);
    return s;
}

int main(int argc, char **argv)
{
    SOCKET s;

    WSAStartup(MAKEWORD(2, 2), &(WSADATA){0});
    ip_be = inet_addr(argc > 1 ? argv[1] : "10.10.10.21");
    port = (unsigned short)(argc > 2 ? atoi(argv[2]) : 47999);
    printf("init -> %d\n", qos_init());

    s = v4_sock();
    printf("A mark(dest)   -> %d\n", qos_mark_qwave((unsigned long long)s, ip_be, port, QOS_TT_CONTROL));
    fire(s, 'A', 0, AF_INET); closesocket(s);

    s = v4_sock();
    { struct sockaddr_in d; memset(&d, 0, sizeof d);
      d.sin_family = AF_INET; d.sin_addr.s_addr = ip_be; d.sin_port = htons(port);
      printf("B connect      -> %d\n", connect(s, (SOCKADDR *)&d, sizeof d) == 0 ? 1 : -WSAGetLastError()); }
    printf("B mark(NULL)   -> %d\n", qos_mark_qwave_null((unsigned long long)s, QOS_TT_CONTROL));
    printf("B disconnect   -> %d\n", qos_disconnect((unsigned long long)s, AF_INET));
    fire(s, 'B', 0, AF_INET); closesocket(s);

    s = v6_dual_sock();
    printf("C mapconnect   -> %d\n", qos_connect_v4_mapped((unsigned long long)s, ip_be, port));
    printf("C mark(NULL)   -> %d\n", qos_mark_qwave_null((unsigned long long)s, QOS_TT_CONTROL));
    printf("C disconnect   -> %d\n", qos_disconnect((unsigned long long)s, AF_INET6));
    fire(s, 'C', 0, AF_INET6); closesocket(s);

    s = v6_dual_sock();
    printf("D mapconnect   -> %d\n", qos_connect_v4_mapped((unsigned long long)s, ip_be, port));
    printf("D mark(NULL)   -> %d\n", qos_mark_qwave_null((unsigned long long)s, QOS_TT_CONTROL));
    fire(s, 'D', 1, AF_INET6); closesocket(s);

    WSACleanup();
    return 0;
}
