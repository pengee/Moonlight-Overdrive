/* enet-probe.c - does a real vendored-ENet CONNECT ride the carrier?
 *
 *   enet-probe.exe <relay-ip> <relay-port> <enet-host> <enet-port> [seconds]
 *
 * No pairing, no session: this only proves the ENet <-> shim <-> tunnel plumbing.
 * The relay's [control] lines are the pass signal even if Sunshine (rightly) has no
 * session to attach the CONNECT to. Run beside relay.py; watch both logs.
 */
#include "mltunnel.h"
#include "winshim.h"

#include <enet/enet.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    const char *relay = argc > 1 ? argv[1] : "127.0.0.1";
    int rport = argc > 2 ? atoi(argv[2]) : 47991;
    const char *host = argc > 3 ? argv[3] : "10.10.10.21";
    int hport = argc > 4 ? atoi(argv[4]) : 47999;
    int secs = argc > 5 ? atoi(argv[5]) : 4;
    int i, rc = 1;

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    if (ml_shim_init(relay, rport) != 0) { printf("probe: no tunnel at %s:%d\n", relay, rport); return 1; }
    printf("probe: tunnel up\n");

    if (enet_initialize() != 0) { printf("probe: enet_initialize failed\n"); return 1; }

    /* moonlight's ENet fork: sockaddr-native addresses and a family-first host_create -
     * same call shape as ControlStream.c::startControlStream. */
    ENetAddress raddr;
    struct sockaddr_in in;
    memset(&in, 0, sizeof in);
    in.sin_family = AF_INET;
    in.sin_addr.s_addr = inet_addr(host);
    enet_address_set_address(&raddr, (struct sockaddr *)&in, sizeof in);
    enet_address_set_port(&raddr, hport);

    ENetHost *client = enet_host_create(AF_INET, NULL, 1, 4, 0, 0);
    if (!client) { printf("probe: enet_host_create FAILED (shim socket/bind path?)\n"); return 1; }
    printf("probe: host created, connecting to %s:%d\n", host, hport);

    ENetPeer *peer = enet_host_connect(client, &raddr, 4, 0x11223344);
    if (!peer) { printf("probe: enet_host_connect returned NULL\n"); return 1; }

    for (i = 0; i < secs; i++) {
        ENetEvent ev;
        int err = enet_host_service(client, &ev, 1000);
        printf("probe: service %d -> err=%d type=%d sockerr=%d\n", i, err, (int)ev.type, WSAGetLastError());
        if (err > 0 && ev.type == ENET_EVENT_TYPE_CONNECT) { printf("probe: CONNECTED\n"); rc = 0; break; }
        if (err > 0 && ev.type == ENET_EVENT_TYPE_DISCONNECT) { printf("probe: DISCONNECTed\n"); break; }
        if (err < 0) { printf("probe: service error\n"); break; }
    }
    enet_host_destroy(client);
    enet_deinitialize();
    printf("probe: done (%s)\n", rc == 0 ? "GREEN" : "no connect - read the [control]/[shim] lines");
    return rc;
}
