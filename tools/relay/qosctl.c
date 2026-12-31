/* qosctl.c - drive qosmark's two marking paths against one real UDP socket, then fire visible
 * marker datagrams so a tcpdump on the Sunshine host can confirm the TOS byte on the wire.
 * Compiles qosmark.c straight in (same code the DLL exports).
 *
 *   zig cc -shared -O2 -o qosmark.dll qosmark.c -lws2_32
 *   zig cc -O2 -o qosctl.exe qosctl.c -lws2_32
 *   qosctl.exe 10.10.10.21 47999 e1 3
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "qosmark.c"

int main(int argc, char **argv)
{
    const char *ip = argc > 1 ? argv[1] : "10.10.10.21";
    unsigned short port = (unsigned short)(argc > 2 ? atoi(argv[2]) : 47999);
    unsigned char tos = (unsigned char)(argc > 3 ? strtoul(argv[3], NULL, 16) : 0xE1);
    int count = argc > 4 ? atoi(argv[4]) : 3;
    unsigned long ip_be;
    SOCKET s;
    struct sockaddr_in dst;
    int i;

    WSAStartup(MAKEWORD(2, 2), &(WSADATA){0});
    ip_be = inet_addr(ip);

    s = socket(AF_INET, SOCK_DGRAM, 0);
    memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = ip_be;
    dst.sin_port = htons(port);
    /* Deliberately UNCONNECTED: qWAVE on pure v4 accepts the destination as its own argument
       and rejects it after connect() (measured with qostest.py). Moonlight's fork sends the
       same way - unconnected WSASendMsg. */

    printf("init -> %d\n", qos_init());
    printf("qwave(TT=Control=5) -> %d\n", qos_mark_qwave((unsigned long long)s, ip_be, port, QOS_TT_CONTROL));
    printf("legacy(SIO_SET_QOS tos=0x%02x) -> %d\n", tos, qos_mark_tos((unsigned long long)s, ip_be, port, tos));

    for (i = 0; i < count; i++) {
        char probe[16];
        sprintf(probe, "MOOLTOSPROBE%d", i);
        if (sendto(s, probe, (int)strlen(probe) + 1, 0, (SOCKADDR *)&dst, sizeof dst) < 0)
            printf("send #%d failed %d\n", i, WSAGetLastError());
        Sleep(400);
    }
    {
        struct sockaddr_in me;
        int n = sizeof me;
        getsockname(s, (SOCKADDR *)&me, &n);
        printf("sent %d marker datagrams from port %d\n", count, ntohs(me.sin_port));
    }
    closesocket(s);
    WSACleanup();
    return 0;
}
