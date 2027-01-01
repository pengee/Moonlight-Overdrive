/* mltunnel.c - see mltunnel.h. One TCP socket, one reader thread, one bounded queue per stream.
 * Windows first (that is the bench and the unit's shape); POSIX guarded for host CI.
 * Winsock is started by the caller (common-c does it in initializePlatformSockets). */
#include "mltunnel.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#ifdef _WIN32
#ifdef ML_ARM
#include "wsce.h"               /* head unit build: hand-written winsock subset (armbuild);
                                 * every macro below it is winsock1-compatible as spelled */
#else
#include <winsock2.h>
#include <ws2tcpip.h>
#endif
typedef HANDLE mt_thr;
typedef CRITICAL_SECTION mt_lock;
#define mt_lock_init(l) InitializeCriticalSection(l)
#define mt_lock_take(l) EnterCriticalSection(l)
#define mt_lock_give(l) LeaveCriticalSection(l)
#define mt_sleep_ms(ms) Sleep(ms)
#define mt_closesock(s) closesocket(s)
#define mt_lasterr() ((int)WSAGetLastError())
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <pthread.h>
#include <errno.h>
typedef pthread_t mt_thr;
typedef pthread_mutex_t mt_lock;
#define mt_lock_init(l) pthread_mutex_init(l, 0)
#define mt_lock_take(l) pthread_mutex_lock(l)
#define mt_lock_give(l) pthread_mutex_unlock(l)
#define mt_sleep_ms(ms) usleep((ms) * 1000)
#define mt_closesock(s) close(s)
#define mt_lasterr() (errno)
#define SOCKET int
#define INVALID_SOCKET (-1)
#endif

#define MT_STREAMS 5
#define MT_SLOTS   512
#define MT_MAXMSG  1600

typedef struct { int len; unsigned char data[MT_MAXMSG]; } mt_slot;
typedef struct {
  mt_slot s[MT_SLOTS];
  int head, tail, count;
  unsigned long drops;
} mt_queue;

struct mtunnel {
  SOCKET fd;
  volatile int alive;
  volatile unsigned char eof[MT_STREAMS];   /* relay sent a 0-length frame: this stream's peer closed */
  mt_lock lk;
  mt_thr th;
  mt_queue q[MT_STREAMS];
};

static int read_full(mtunnel *t, unsigned char *p, int n)
{
  while (n > 0) {
    int got = (int)recv(t->fd, (char *)p, n, 0);
    if (got == 0) return -1;
    if (got < 0) {
#ifdef _WIN32
      int e = mt_lasterr();
      if (e == WSAEINTR || e == WSAEWOULDBLOCK) { if (!t->alive) return -1; mt_sleep_ms(1); continue; }
#else
      if (errno == EINTR || errno == EAGAIN) { if (!t->alive) return -1; mt_sleep_ms(1); continue; }
#endif
      return -1;
    }
    p += got;
    n -= got;
  }
  return 0;
}

static void *reader_main(void *arg)
{
  mtunnel *t = (mtunnel *)arg;
  unsigned char head[3];
  while (t->alive) {
    if (read_full(t, head, 3)) break;
    int stream = head[0];
    int len = (head[1] << 8) | head[2];
    if (stream >= MT_STREAMS || len < 0 || len > MT_MAXMSG) break;       /* protocol: dead */
    if (len == 0) {                                                      /* EOF marker for one stream */
      mt_lock_take(&t->lk);
      t->eof[stream] = 1;
      mt_lock_give(&t->lk);
      continue;
    }
    unsigned char *buf = (unsigned char *)malloc(len);
    if (!buf) break;
    if (read_full(t, buf, len)) { free(buf); break; }
    if (stream < MT_STREAMS) {
      mt_queue *q = &t->q[stream];
      mt_lock_take(&t->lk);
      if (q->count == MT_SLOTS) {                                        /* datagram semantics */
        q->head = (q->head + 1) % MT_SLOTS;
        q->count--;
        q->drops++;
      }
      mt_slot *dst = &q->s[q->tail];
      dst->len = len;
      memcpy(dst->data, buf, len);
      q->tail = (q->tail + 1) % MT_SLOTS;
      q->count++;
      mt_lock_give(&t->lk);
    }
    free(buf);
  }
  t->alive = 0;
  return 0;
}

#ifdef _WIN32
static DWORD WINAPI reader_main_win(void *arg) { reader_main(arg); return 0; }
#endif

mtunnel *mt_open(const char *host, int port, char *err, int errlen)
{
  struct sockaddr_in a;
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_port = htons((unsigned short)port);
#ifdef ML_ARM
  /* the unit's ws2 predates inet_pton/InetPtonA; inet_addr covers the dotted IPv4 the config
   * file carries (a literal host name was never on the table) */
  {
    unsigned long ad = inet_addr(host);
    a.sin_addr.s_addr = ad;
    if (ad == (unsigned long)0xFFFFFFFFu) {
#else
#ifdef _WIN32
  if (InetPtonA(AF_INET, host, &a.sin_addr) != 1) {
#else
  if (inet_pton(AF_INET, host, &a.sin_addr) != 1) {
#endif
#endif
    snprintf(err, errlen, "host must be a dotted IPv4 address (got %s)", host);
    return 0;
  }
#ifdef ML_ARM
  }
#endif
  mtunnel *t = (mtunnel *)calloc(1, sizeof *t);
  if (!t) { snprintf(err, errlen, "out of memory"); return 0; }
  t->fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (t->fd == INVALID_SOCKET) {
    snprintf(err, errlen, "socket() failed (%d)", mt_lasterr());
    free(t);
    return 0;
  }
  if (connect(t->fd, (struct sockaddr *)&a, sizeof a) != 0) {
    snprintf(err, errlen, "connect(%s:%d) failed (%d)", host, port, mt_lasterr());
    mt_closesock(t->fd);
    free(t);
    return 0;
  }
  char hello[64];
  int hl = snprintf(hello, sizeof hello, "MOOLT1 overdrive\n");
  if (send(t->fd, hello, hl, 0) != hl) {
    snprintf(err, errlen, "handshake send failed (%d)", mt_lasterr());
    mt_closesock(t->fd);
    free(t);
    return 0;
  }
  char reply[16];
  int got = 0;
  while (got < (int)sizeof reply - 1) {
    int n = (int)recv(t->fd, reply + got, 1, 0);
    if (n <= 0) break;
    if (reply[got] == '\n') break;
    got++;
  }
  reply[got] = 0;
  if (strncmp(reply, "MOOLT1 OK", 9) != 0) {
    snprintf(err, errlen, "relay did not answer the handshake (%s)", reply);
    mt_closesock(t->fd);
    free(t);
    return 0;
  }
  mt_lock_init(&t->lk);
  t->alive = 1;
#ifdef _WIN32
  t->th = CreateThread(0, 64 * 1024, reader_main_win, t, 0, 0);
#else
  pthread_create(&t->th, 0, reader_main, t);
#endif
  return t;
}

int mt_send(mtunnel *t, int stream, const void *data, int len)
{
  if (!t || !t->alive || stream < 0 || stream >= MT_STREAMS || len < 0 || len > 0xFFFF) return -1;
  unsigned char head[3] = { (unsigned char)stream, (unsigned char)(len >> 8), (unsigned char)len };
  int ok = 0;
  mt_lock_take(&t->lk);                                                  /* one sender at a time on the wire */
  {
    const unsigned char *p = head;
    int n = 3;
    ok = 1;
    while (n > 0) {
      int sent = (int)send(t->fd, (const char *)p, n, 0);
      if (sent <= 0) { ok = 0; break; }
      p += sent;
      n -= sent;
    }
    p = (const unsigned char *)data;
    n = len;
    while (ok && n > 0) {
      int sent = (int)send(t->fd, (const char *)p, n, 0);
      if (sent <= 0) { ok = 0; break; }
      p += sent;
      n -= sent;
    }
  }
  if (ok) t->eof[stream] = 0;
  /* Clearing EOF on send is what makes the carrier survive RTSP's one-connection-per-request
   * style: the relay's EOF ends the CURRENT leg, our next send opens the next one - and
   * ordering on the wire guarantees the new leg's EOF can only arrive after this send. */
  mt_lock_give(&t->lk);
  if (!ok) t->alive = 0;
  return ok ? 0 : -1;
}

int mt_recv(mtunnel *t, int stream, void *buf, int cap, int timeout_ms)
{
  if (!t || stream < 0 || stream >= MT_STREAMS) return -1;
  unsigned long long waited = 0;
  for (;;) {
    int out = -1;
    mt_lock_take(&t->lk);
    mt_queue *q = &t->q[stream];
    if (q->count > 0) {
      mt_slot *src = &q->s[q->head];
      q->head = (q->head + 1) % MT_SLOTS;
      q->count--;
      out = src->len > cap ? cap : src->len;                             /* truncating like a small recvfrom */
      memcpy(buf, src->data, out);
    } else if (!t->alive) {
      out = -1;
      mt_lock_give(&t->lk);
      return -1;
    }
    mt_lock_give(&t->lk);
    if (out >= 0) return out;
    if (t->eof[stream]) return -2;                                      /* drained + peer closed = EOF */
    if (waited >= (unsigned long long)timeout_ms) return 0;
    mt_sleep_ms(2);
    waited += 2;
  }
}

int mt_readable(mtunnel *t, int stream)
{
  if (!t || stream < 0 || stream >= MT_STREAMS) return 0;
  if (t->eof[stream]) return 1;   /* readable so select() wakes; mt_recv then returns -2 */
  mt_lock_take(&t->lk);
  int r = t->q[stream].count > 0;
  mt_lock_give(&t->lk);
  return r;
}

int mt_alive(mtunnel *t) { return t && t->alive; }

void mt_close(mtunnel *t)
{
  if (!t) return;
  t->alive = 0;
  mt_closesock(t->fd);
#ifdef _WIN32
  WaitForSingleObject(t->th, 1000);
  CloseHandle(t->th);
#else
  pthread_join(t->th, 0);
#endif
  free(t);
}
