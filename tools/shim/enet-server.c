/* enet-server.c - a REAL ENet server on raw winsock (NO shim, NO tunnel): the other half of the
 * control-loop proof. Run:  enet-server.exe [port]        (default 47999, use 127.0.0.1 semantics)
 * Then point enet-probe at relay --sunshine 127.0.0.1 and connect to 127.0.0.1:port.
 * On CONNECT it says so and echoes one datagram back, then waits for the next client.
 */
#include <enet/enet.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    int port = argc > 1 ? atoi(argv[1]) : 47999;
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    if (enet_initialize() != 0) { printf("server: enet_initialize failed\n"); return 1; }

    ENetAddress addr;
    struct sockaddr_in in;
    memset(&in, 0, sizeof in);
    in.sin_family = AF_INET;
    in.sin_addr.s_addr = inet_addr("127.0.0.1");
    in.sin_port = htons((unsigned short)port);
    enet_address_set_address(&addr, (struct sockaddr *)&in, sizeof in);

    ENetHost *server = enet_host_create(AF_INET, &addr, 4, 4, 0, 0);
    if (!server) { printf("server: enet_host_create on 127.0.0.1:%d FAILED\n", port); return 1; }
    printf("server: listening 127.0.0.1:%d\n", port);
    fflush(stdout);

    for (;;) {
        ENetEvent ev;
        int r = enet_host_service(server, &ev, 1000);
        if (r <= 0) continue;
        if (ev.type == ENET_EVENT_TYPE_CONNECT) {
            printf("server: CONNECT from port %u (connectData %08X)\n",
                   ntohs(((struct sockaddr_in *)&ev.peer->address.address)->sin_port), ev.data);
            fflush(stdout);
            ENetPacket *p = enet_packet_create("HELLO-ENET", 11, ENET_PACKET_FLAG_RELIABLE);
            enet_peer_send(ev.peer, 0, p);
        } else if (ev.type == ENET_EVENT_TYPE_RECEIVE) {
            printf("server: %lu bytes: %.*s\n", (unsigned long)ev.packet->dataLength,
                   (int)ev.packet->dataLength, ev.packet->data);
            fflush(stdout);
            enet_packet_destroy(ev.packet);
        } else if (ev.type == ENET_EVENT_TYPE_DISCONNECT) {
            printf("server: disconnect\n"); fflush(stdout);
        }
    }
}
