/* mltunnel-test.c - drives the real relay.py with the real module: video SETUP -> catch -> frame,
 * control round trip through 47999, audio likewise. Needs relay.py and fake-sunshine.py running. */
#include "mltunnel.h"

#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#endif

#define CHECK(cond, what)                                              \
  do {                                                                 \
    if (!(cond)) {                                                     \
      printf("FAIL: %s\n", what);                                      \
      return 1;                                                        \
    } else {                                                           \
      printf("ok: %s\n", what);                                        \
    }                                                                  \
  } while (0)

int main(void)
{
#ifdef _WIN32
  WSADATA wsa;
  WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  char err[160];
  mtunnel *t = mt_open("127.0.0.1", 47990, err, sizeof err);
  CHECK(t != 0, err[0] ? err : "handshake with the relay");

  char buf[2048];
  int n;

  /* video SETUP: the relay must catch the client_port and say so, then the 200 comes back */
  const char *setup_v =
      "SETUP rtsp://127.0.0.1:47998/streamid=0 RTP/AVP/RMPT\r\nCSeq: 2\r\n"
      "Transport: RTP/AVP/RMPT;unicast;client_port=5000-5001\r\n\r\n";
  CHECK(mt_send(t, 0, setup_v, (int)strlen(setup_v)) == 0, "video SETUP out");
  n = mt_recv(t, 4, buf, sizeof buf, 2000);
  CHECK(n > 0 && strstr(buf, "video") != 0, "status names the video port");
  n = mt_recv(t, 0, buf, sizeof buf, 2000);
  CHECK(n > 0 && strstr(buf, "200 OK") != 0, "RTSP answer rides back on stream 0");

  /* a video datagram aimed at the caught port must arrive framed */
  {
    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(5000);
    a.sin_addr.s_addr = htonl(0x7F000001);
    sendto(u, "VIDFRAME-1", 10, 0, (struct sockaddr *)&a, sizeof a);
    closesocket(u);
  }
  n = mt_recv(t, 2, buf, sizeof buf, 2000);
  CHECK(n == 10 && memcmp(buf, "VIDFRAME-1", 10) == 0, "video datagram through the tunnel");

  /* control: ENet packets as opaque datagrams */
  CHECK(mt_send(t, 1, "ENET-PING", 9) == 0, "control packet out");
  n = mt_recv(t, 1, buf, sizeof buf, 2000);
  CHECK(n == 11 && memcmp(buf, "E:ENET-PING", 11) == 0, "control round trip");

  /* audio SETUP and one audio frame */
  const char *setup_a =
      "SETUP rtsp://127.0.0.1:47998/streamid=1 RTP/AVP/RMPT\r\nCSeq: 3\r\n"
      "Transport: RTP/AVP/RMPT;unicast;client_port=5002-5003\r\n\r\n";
  CHECK(mt_send(t, 0, setup_a, (int)strlen(setup_a)) == 0, "audio SETUP out");
  n = mt_recv(t, 4, buf, sizeof buf, 2000);
  CHECK(n > 0 && strstr(buf, "audio") != 0, "status names the audio port");
  {
    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(5002);
    a.sin_addr.s_addr = htonl(0x7F000001);
    sendto(u, "AUDIOFRAME", 10, 0, (struct sockaddr *)&a, sizeof a);
    closesocket(u);
  }
  n = mt_recv(t, 3, buf, sizeof buf, 2000);
  CHECK(n == 10 && memcmp(buf, "AUDIOFRAME", 10) == 0, "audio datagram through the tunnel");

  CHECK(mt_alive(t), "tunnel still alive at the end");
  mt_close(t);
  printf("mltunnel: every leg through the real relay - green\n");
  return 0;
}
