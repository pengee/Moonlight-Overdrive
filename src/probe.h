/* probe.h - what the probe's files share: the small types, the Winsock surface reached through ws2.dll
 * while running, and the way the window asks for work and reads what came out of it.
 *
 * The point of the whole app (PoC-0 of moonlight-ihu-feasibility.md): does a datagram that the unit
 * asked for come back, and can an app-opened leave make unsolicited traffic arrive. Moonlight's video,
 * audio and control streams are all UDP, so the answers decide the project. */
#pragma once
#include <ihu/ihu.h>

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

#define PROBE_ECHO_PORT   54123        /* the test server: echoes UDP and TCP */
#define PROBE_SILENT_PORT 54124        /* nothing is ever opened for this: the sanity check */

#ifdef __cplusplus
extern "C" {
#endif

/* probe.c - the suite. The window calls these; the work happens on a thread of its own. */
void probe_start(int all);                                   /* 1: the whole suite */
int probe_busy(void);
int probe_status(char *out, int cap);                        /* the line under the button; 1 when new */
int probe_log_text(char *out, int cap);                      /* everything the suite said; 1 when new */
unsigned probe_status_seq(void);
unsigned probe_log_seq(void);

/* firewall.c - the leaves through fwpuclnt.dll, with the GUIDs of this unit's Windows CE 7
 * (public\COMMON\sdk\inc\fwpmu.h; the permit action of CE7 is 0x1002, not the desktop 0x1001). */
int firewall_permit_tcp_out(int port);                       /* as Android Auto+ ships it */
int firewall_permit_udp_in(int port, int scoped);            /* recv-accept + datagram, protocol 17; scoped: our port only */
const char *firewall_last(void);                             /* what the last call said, for the log */
#ifdef __cplusplus
}
#endif
