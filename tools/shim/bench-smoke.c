/* bench-smoke.c - the transport shim against the real relay.py + fake-sunshine.py, in the shape
 * the bench harness will use: ml_shim_init, per-thread stream registration, fake sockets built
 * through the winshim.h MACROS, and one ok-line per leg (style of tools/mltunnel/mltunnel-test.c).
 *
 * Legs:
 *   1. tunnel up (ml_shim_init -> MOOLT1 handshake)
 *   2. rtsp     : fake stream-0 TCP (connect to :47989 via the shim) carrying video SETUP first
 *                 (client_port 5000-5001, so the relay catches the ports - like mltunnel-test.c)
 *                 and an RTSP OPTIONS; both 200s come back through shim recv()
 *   3. video    : thread registered as stream 2; fake UDP socket recvfrom()s a frame that main
 *                 injects as raw UDP to 127.0.0.1:5000; second frame arrives via shim select()
 *   4. control  : thread registered as stream 1; sendto/recvfrom round trip vs the fake echo
 *
 * Run: relay.py and tools/mltunnel/fake-sunshine.py must be up on 127.0.0.1. */
#include "winshim.h"

#include <stdio.h>
#include <string.h>

#define CHECK(cond, what)                                              \
  do {                                                                 \
    if (!(cond)) {                                                     \
      printf("FAIL: %s\n", what);                                      \
      return 1;                                                        \
    } else {                                                           \
      printf("ok: %s\n", what);                                        \
    }                                                                  \
  } while (0)

static volatile int g_video_got1;           /* 1 = VIDFRAME-1 received */
static volatile int g_video_res;            /* 1 both frames ok, -1 fail */
static volatile int g_ctl_res;              /* 1 round trip ok, -1 fail */

static void in4(struct sockaddr_in *a, int port)
{
    memset(a, 0, sizeof *a);
    a->sin_family = AF_INET;
    a->sin_port = htons((unsigned short)port);
    a->sin_addr.s_addr = htonl(0x7F000001);
}

static DWORD WINAPI video_thread(void *arg)
{
    SOCKET s;
    struct sockaddr_in me, from;
    char buf[512];
    int n, fromlen;

    (void)arg;
    ml_shim_thread_stream(2);

    s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) { g_video_res = -1; return 0; }
    in4(&me, 0);
    if (bind(s, (struct sockaddr *)&me, sizeof me) != 0) { g_video_res = -1; return 0; }

    fromlen = sizeof from;
    n = recvfrom(s, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen);
    if (n != 12 || memcmp(buf, "VIDFRAME-1-!", 12) != 0) { g_video_res = -1; return 0; }
    if (from.sin_family != AF_INET || from.sin_addr.s_addr != htonl(0x7F000001)) { g_video_res = -1; return 0; }
    g_video_got1 = 1;

    /* second frame must arrive through the shim's select() */
    for (;;) {
        fd_set rs;
        struct timeval tv;
        FD_ZERO(&rs);
        FD_SET(s, &rs);
        tv.tv_sec = 2;
        tv.tv_usec = 0;
        n = select(0, &rs, NULL, NULL, &tv);
        if (n <= 0) { g_video_res = -1; return 0; }
        fromlen = sizeof from;
        n = recvfrom(s, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen);
        if (n == 12 && memcmp(buf, "VIDFRAME-2-!", 12) == 0) break;
        if (n <= 0) { g_video_res = -1; return 0; }
    }
    closesocket(s);
    g_video_res = 1;
    return 0;
}

static DWORD WINAPI control_thread(void *arg)
{
    SOCKET s;
    struct sockaddr_in dst, from;
    char buf[512];
    int n, fromlen;

    (void)arg;
    ml_shim_thread_stream(1);

    s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) { g_ctl_res = -1; return 0; }
    in4(&dst, 47999);
    if (sendto(s, "CTL-SHIM-PING", 13, 0, (struct sockaddr *)&dst, sizeof dst) != 13) { g_ctl_res = -1; return 0; }
    fromlen = sizeof from;
    n = recvfrom(s, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen);
    if (n != 15 || memcmp(buf, "E:CTL-SHIM-PING", 15) != 0) { g_ctl_res = -1; return 0; }
    closesocket(s);
    g_ctl_res = 1;
    return 0;
}

int main(void)
{
    WSADATA wsa;
    char buf[2048];
    int n;
    SOCKET rtsp, raw;
    struct sockaddr_in a;
    HANDLE hvideo, hctl;
    DWORD wr;

    WSAStartup(MAKEWORD(2, 2), &wsa);

    CHECK(ml_shim_init("127.0.0.1", 47990) == 0, "tunnel up (ml_shim_init handshakes the relay)");
    CHECK(ml_shim_tunnel() != 0 && mt_alive(ml_shim_tunnel()), "tunnel alive");

    /* ---- rtsp leg: stream-0 fake TCP. video SETUP first so the relay catches client_port ---- */
    rtsp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(rtsp != INVALID_SOCKET, "rtsp socket (real handle, converted on connect)");
    in4(&a, 47989);
    CHECK(connect(rtsp, (struct sockaddr *)&a, sizeof a) == 0, "connect to :47989 became fake stream 0");

    {
        const char *setup_v =
            "SETUP rtsp://127.0.0.1:47998/streamid=0 RTP/AVP/RMPT\r\nCSeq: 2\r\n"
            "Transport: RTP/AVP/RMPT;unicast;client_port=5100-5101\r\n\r\n";
        CHECK(send(rtsp, setup_v, (int)strlen(setup_v), 0) == (int)strlen(setup_v), "video SETUP out via shim send");
        n = mt_recv(ml_shim_tunnel(), 4, buf, sizeof buf, 2000);
        CHECK(n > 0 && strstr(buf, "video") != 0, "status names the video port (relay caught it)");
    }

    {
        const char *options = "OPTIONS rtsp://127.0.0.1 RTSP/1.0\r\nCSeq: 1\r\n\r\n";
        CHECK(send(rtsp, options, (int)strlen(options), 0) == (int)strlen(options), "OPTIONS out via shim send");
        /* fake recv(): no SO_RCVTIMEO set -> blocks up to 5000 ms, returns 0 with WSAETIMEDOUT */
        n = recv(rtsp, buf, sizeof buf - 1, 0);
        CHECK(n > 0, "first 200 (for the SETUP) back via shim recv");
        buf[n > 0 ? n : 0] = 0;
        CHECK(n > 0 && strstr(buf, "200") != 0, "rtsp says 200");
        n = recv(rtsp, buf, sizeof buf - 1, 0);
        CHECK(n > 0 && (buf[n > 0 ? n : 0] = 0, strstr(buf, "200") != 0), "second 200 (for the OPTIONS)");
    }

    /* ---- video leg: stream-2 thread recvfrom()s a raw-injected frame ---- */
    g_video_res = 0;
    hvideo = CreateThread(0, 64 * 1024, video_thread, 0, 0, 0);
    CHECK(hvideo != 0, "video thread started (stream 2)");

    Sleep(100);
    raw = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, 0);   /* NOT the shim: a real socket */
    CHECK(raw != INVALID_SOCKET, "raw udp socket for injection");
    in4(&a, 5100);
    n = sendto(raw, "VIDFRAME-1-!", 12, 0, (struct sockaddr *)&a, sizeof a);
    CHECK(n == 12, "VIDFRAME-1 injected to 127.0.0.1:5100");
    for (n = 0; n < 50 && !g_video_got1; n++) Sleep(100);
    CHECK(g_video_got1 == 1, "video thread recvfrom() got VIDFRAME-1 on stream 2");

    n = sendto(raw, "VIDFRAME-2-!", 12, 0, (struct sockaddr *)&a, sizeof a);
    CHECK(n == 12, "VIDFRAME-2 injected");
#ifdef ML_DEBUG
    {
        int k;
        for (k = 0; k < 10; k++) {
            Sleep(200);
            fprintf(stderr, "[dbg] main: mt_readable(2)=%d\n", mt_readable(ml_shim_tunnel(), 2));
        }
    }
#endif
    wr = WaitForSingleObject(hvideo, 8000);
    CHECK(wr == WAIT_OBJECT_0 && g_video_res == 1, "VIDFRAME-2 arrived via shim select()");
    CloseHandle(hvideo);
    closesocket(raw);

    /* ---- control leg: stream-1 sendto/recvfrom round trip vs the echo ---- */
    g_ctl_res = 0;
    hctl = CreateThread(0, 64 * 1024, control_thread, 0, 0, 0);
    CHECK(hctl != 0, "control thread started (stream 1)");
    wr = WaitForSingleObject(hctl, 8000);
    CHECK(wr == WAIT_OBJECT_0 && g_ctl_res == 1, "control round trip on stream 1 (E: echoed)");
    CloseHandle(hctl);

    closesocket(rtsp);                       /* frees the fake slot; the tunnel stays open */
    CHECK(mt_alive(ml_shim_tunnel()), "tunnel still alive after rtsp close");
    ml_shim_shutdown();
    printf("bench-shim: rtsp + video + control through the real relay - green\n");
    return 0;
}
