/* probe.c - the measurements themselves: can the unit's firewall carry what a game stream needs.
 *
 * The unit joins the Wi-Fi (Settings, as ever) and the PC on that network runs tools\server.py.
 * For every address that looks like a way out (from data\server.txt or a stick, plus the gateways),
 * the suite answers, in order:
 *   1  TCP reaches the server at all           - the control: Android Auto+ proved this works
 *   2  a UDP answer comes back, ephemeral port - does the firewall know an answered question?
 *   3  same, from our own fixed port           - is the port number what matters?
 *   4  same, after an opened leave             - can an app open the door itself (the Moonlight question)
 *   5  a flood comes down through the leave    - can it carry the video bitrate, with a loss count
 *   6  a stranger writes unprompted, no leave  - the sanity check: it must NOT arrive while 4 does
 * Everything goes to the shared log, to a ring the window shows, and to the status line. */
#include "probe.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

typedef unsigned long long u64;
extern wchar_t g_base[260];

#define FIONBIO 0x8004667Eu
#define NONE 0xFFFFFFFFu
typedef struct { u32 count, s[64]; } fdset;
typedef struct { u16 fam, port; u32 ip; u32 zero[2]; } inaddr;  /* sockaddr_in, 16 bytes */

static struct {
  int tried, ok;
  int (*startup)(WORD, void *), (*error)(void);
  u32 (*socket)(int, int, int);
  int (*bind)(u32, const void *, int), (*connect)(u32, const void *, int);
  int (*send)(u32, const void *, int, int), (*recv)(u32, void *, int, int);
  int (*sendto)(u32, const void *, int, int, const void *, int), (*recvfrom)(u32, void *, int, int, void *, int *);
  int (*closesock)(u32);
  int (*select)(int, fdset *, fdset *, fdset *, const long *), (*ioctl)(u32, long, u32 *);
  int (*option)(u32, int, int, const void *, int);
  DWORD (*adapters)(void *, DWORD *);
} n;

/* what the window reads */
static char status_txt[200], ring[72][220];
static int ring_n;
static volatile unsigned status_seq, log_seq;
static volatile int busy;
static long lock_mem[24];                                  /* a CRITICAL_SECTION: coredll keeps its own counsel */
#define lock lock_mem
static int lock_made;

static void say(const char *fmt, ...)                        /* one line: log + ring + counter */
{
  char line[200];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(line, sizeof line, fmt, ap);
  va_end(ap);
  {
    wchar_t w[220];
    int i;
    for (i = 0; line[i] && i < 218; i++) w[i] = (wchar_t)(unsigned char)line[i];
    w[i] = 0;
    ihu_log(L"[probe] %s", w);
  }
  if (!lock_made) { InitializeCriticalSection(lock); lock_made = 1; }
  EnterCriticalSection(lock);
  snprintf(ring[ring_n % 72], 220, "%s", line);
  ring_n++;
  LeaveCriticalSection(lock);
  log_seq++;
}

static void tell(const char *text)
{
  if (!lock_made) { InitializeCriticalSection(lock); lock_made = 1; }
  EnterCriticalSection(lock);
  snprintf(status_txt, sizeof status_txt, "%s", text);
  LeaveCriticalSection(lock);
  status_seq++;
}

static int parse(const char *t, u32 *ip)                     /* "1.2.3.4" as the network wants it */
{
  u32 out = 0;
  for (int i = 0; i < 4; i++) {
    u32 v = 0; int d = 0;
    while (*t == ' ') t++;
    for (; *t >= '0' && *t <= '9'; t++, d++) v = v * 10 + (u32)(*t - '0');
    if (!d || d > 3 || v > 255) return 0;
    if (i < 3) { if (*t != '.') return 0; t++; }
    out |= v << 8 * i;
  }
  *ip = out;
  return out != 0;
}

static void load(void)
{
  static u8 wsa_data[512];
  if (n.tried) return;
  n.tried = 1;
  HANDLE w = LoadLibraryW(L"ws2.dll"), i = LoadLibraryW(L"iphlpapi.dll");
  if (!w) { say("ws2.dll cannot be loaded (%u)", (unsigned)GetLastError()); return; }
  n.startup = (void *)GetProcAddressW(w, L"WSAStartup");   n.error = (void *)GetProcAddressW(w, L"WSAGetLastError");
  n.socket = (void *)GetProcAddressW(w, L"socket");        n.bind = (void *)GetProcAddressW(w, L"bind");
  n.connect = (void *)GetProcAddressW(w, L"connect");      n.send = (void *)GetProcAddressW(w, L"send");
  n.recv = (void *)GetProcAddressW(w, L"recv");            n.sendto = (void *)GetProcAddressW(w, L"sendto");
  n.recvfrom = (void *)GetProcAddressW(w, L"recvfrom");    n.closesock = (void *)GetProcAddressW(w, L"closesocket");
  n.select = (void *)GetProcAddressW(w, L"select");        n.ioctl = (void *)GetProcAddressW(w, L"ioctlsocket");
  n.option = (void *)GetProcAddressW(w, L"setsockopt");
  n.adapters = i ? (void *)GetProcAddressW(i, L"GetAdaptersInfo") : 0;
  if (!n.startup || !n.socket || !n.sendto || !n.recvfrom || !n.select) { say("ws2.dll lacks the datagram calls"); return; }
  int e = n.startup(0x0202, wsa_data);
  n.ok = !e;
  say("the network is up: %d (0 is good)", e);
}

static int why(int e) { return n.error ? n.error() : e; }

static const char *meaning(int e)
{
  return e == 10013 ? "the firewall stops it" : e == 10060 ? "no answer" : e == 10061 ? "nothing listens there"
       : e == 10050 || e == 10051 || e == 10065 ? "no way there" : "error";
}

static int wait_for(u32 s, int writing, u32 ms)              /* 1 ready, 0 not yet, -1 gone */
{
  fdset a = { 1, { s } }, bad = { 1, { s } };
  long t[2] = { (long)(ms / 1000), (long)(ms % 1000 * 1000) };
  int r = n.select(0, writing ? 0 : &a, writing ? &a : 0, &bad, t);
  return r < 0 ? -1 : (r > 0 && a.count);
}

static void addr_text(char *out, int cap, u32 ip, u16 port);   /* defined with the tests */

/* one "1.2.3.4" (or "server=1.2.3.4") on the file's first line, added if not already in the list */
static int read_server_file(const wchar_t *path, const char *from, u32 *ip, int count, int most)
{
  HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  if (f == INVALID_HANDLE_VALUE) return count;
  char t[64];
  DWORD got;
  if (ReadFile(f, t, sizeof t - 1, &got, 0) && got) {
    t[got] = 0;
    char *p = t, *eq = 0;
    while (*p && *p != '\r' && *p != '\n') { if (*p == '=') eq = p; p++; }
    *p = 0;
    u32 v;
    if (parse(eq ? eq + 1 : t, &v) && v) {
      int known = 0;
      for (int i = 0; i < count; i++) if (ip[i] == v) known = 1;
      if (!known && count < most) {
        char where[40];
        addr_text(where, sizeof where, v, 0);
        ip[count++] = v;
        say("%s names the server %s", from, where);
      }
    }
  }
  CloseHandle(f);
  return count;
}

/* where to knock: a stick's MoonProbe-server.txt, the app's own data\server.txt, then the gateways.
 * The stick channel exists because the test PC is not always the network's gateway - e.g. two routed
 * subnets - and nobody should rebuild a VBF to name an IP. */
static int targets(u32 *ip, int most)
{
  int count = 0;
  wchar_t path[340];
  WIN32_FIND_DATAW fd;
  HANDLE h = FindFirstFileW(L"\\UH*", &fd);
  if (h != INVALID_HANDLE_VALUE) {
    do {
      wchar_t stick[340];
      wsprintfW(stick, L"\\%s\\MoonProbe-server.txt", fd.cFileName);
      count = read_server_file(stick, "the stick", ip, count, most);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
  }
  wsprintfW(path, L"%sdata\\server.txt", g_base);
  count = read_server_file(path, "the app", ip, count, most);
  if (n.adapters) {
    static u8 b[16384];
    DWORD size = sizeof b;
    if (!n.adapters(b, &size)) {
      int left = 24;
      for (const u8 *a = b; a && left--; a = *(u8 *const *)(const void *)a) {  /* IP_ADAPTER_INFO */
        const char *own = (const char *)a + 0x1B0, *gate = (const char *)a + 0x1D8;
        u32 g = 0, o = 0, name = *(const u32 *)(const void *)(a + 0x1A0);
        parse(own, &o); parse(gate, &g);
        if (g && o && count < most) {
          int known = 0;
          for (int i = 0; i < count; i++) if (ip[i] == g) known = 1;
          if (!known) {
            ip[count++] = g;
            say("network %u has the address %s and reaches %s", name, own, gate);
          }
        }
      }
    }
  }
  return count;
}

static void addr_text(char *out, int cap, u32 ip, u16 port)
{
  const u8 *p = (const u8 *)&ip;
  snprintf(out, cap, "%u.%u.%u.%u:%u", p[0], p[1], p[2], p[3], (unsigned)((port >> 8) | (port & 255) << 8));
}

/* ---- the tests ---- */

static void tcp_echo(u32 ip)                                 /* the control: this is the way AA+ already goes */
{
  if (firewall_permit_tcp_out(PROBE_ECHO_PORT) && firewall_last()[0]) say("tcp leave: %s", firewall_last());
  inaddr a = { 2, 0, ip, { 0, 0 } };
  a.port = (u16)((PROBE_ECHO_PORT >> 8) | (PROBE_ECHO_PORT & 255) << 8);
  u32 on = 1;
  u32 s = n.socket(2, 1, 6);
  if (s == NONE) { say("tcp: no socket (%d)", why(0)); return; }
  n.ioctl(s, (long)FIONBIO, &on);
  if (n.connect(s, &a, 16)) {
    int e = why(0);
    if (e != 10035 || wait_for(s, 1, 2500) != 1) {
      say("tcp %u ms: %s (%d)", 0, meaning(e), e);
      n.closesock(s);
      return;
    }
  }
  int good = 0, best = 0, total = 0;
  for (int i = 1; i <= 4; i++) {
    char q[24], a2[24];
    int ql = snprintf(q, sizeof q, "MTCP %d", i);
    u32 t0 = GetTickCount();
    if (n.send(s, q, ql, 0) != ql) break;
    if (wait_for(s, 0, 1500) != 1) break;
    int got = n.recv(s, a2, (int)sizeof a2 - 1, 0);
    if (got <= 0) break;
    a2[got] = 0;
    int ms = (int)(GetTickCount() - t0);
    if (a2[0] == 'O' && a2[1] == 'K') { good++; total += ms; if (!best || ms < best) best = ms; }
  }
  say("tcp echo: %d/4, rtt %d/%d ms", good, best, good ? total / good : 0);
  n.closesock(s);
}

/* 12 questions, 150 ms of grace for each answer; `lport` 0 lets the stack choose the port */
static void udp_echo(u32 ip, int lport, const char *label)
{
  char where[40];
  addr_text(where, sizeof where, ip, PROBE_ECHO_PORT);
  u32 s = n.socket(2, 2, 17);
  if (s == NONE) { say("%s: no socket (%d)", label, why(0)); return; }
  if (lport) {
    inaddr mine = { 2, 0, 0, { 0, 0 } };
    mine.port = (u16)((lport >> 8) | (lport & 255) << 8);
    if (n.bind(s, &mine, 16)) say("%s: cannot take port %d (%d)", label, lport, why(0));
  }
  int sent = 0, got = 0, best = 0, total = 0, laste = 0;
  u32 t_send[12];
  char expect[12];
  for (int i = 0; i < 12; i++) {
    char q[24];
    inaddr to = { 2, 0, ip, { 0, 0 } };
    to.port = (u16)((PROBE_ECHO_PORT >> 8) | (PROBE_ECHO_PORT & 255) << 8);
    int ql = snprintf(q, sizeof q, "MPING %d", i);
    t_send[i] = GetTickCount();
    expect[i] = (char)i;
    if (n.sendto(s, q, ql, 0, &to, 16) != ql) { laste = why(0); break; }
    sent++;
    Sleep(100);
    char a2[48];
    for (;;) {                                              /* any answer that came in the meantime */
      if (wait_for(s, 0, 30) != 1) break;
      inaddr from;
      int len = 16;
      int g = n.recvfrom(s, a2, (int)sizeof a2 - 1, 0, &from, &len);
      if (g <= 0) break;
      a2[g] = 0;
      if (g >= 7 && !memcmp(a2, "MPONG ", 6)) {
        int which = a2[6] - '0';
        if (which >= 0 && which < 12) {
          int ms = (int)(GetTickCount() - t_send[which]);
          got++;
          total += ms;
          if (!best || ms < best) best = ms;
        }
      }
    }
  }
  Sleep(400);                                               /* late answers still count once */
  char a2[48];
  inaddr from;
  while (wait_for(s, 0, 120) == 1) {
    int len = 16;
    int g = n.recvfrom(s, a2, (int)sizeof a2 - 1, 0, &from, &len);
    if (g < 7 || memcmp(a2, "MPONG ", 6)) continue;
    int which = a2[6] - '0';
    if (which >= 0 && which < 12) {
      int ms = (int)(GetTickCount() - t_send[which]);
      got++;
      total += ms;
      if (!best || ms < best) best = ms;
    }
  }
  char src[40];
  if (got) addr_text(src, sizeof src, from.ip, from.port); else src[0] = 0;
  say("%s: answers %d of %d sent, rtt %d/%d ms%s%s%s", label, got, sent, best, got ? total / got : 0,
      laste ? ", sending failed: " : "", laste ? meaning(laste) : "", src[0] ? " came as a reply" : "");
  n.closesock(s);
}

/* the server pours 256 kB of numbered datagrams at our bound port: the video bitrate test */
static void flood_down(u32 ip)
{
  u32 s = n.socket(2, 2, 17);
  if (s == NONE) return;
  inaddr mine = { 2, 0, 0, { 0, 0 } };
  mine.port = (u16)((PROBE_ECHO_PORT >> 8) | (PROBE_ECHO_PORT & 255) << 8);
  if (n.bind(s, &mine, 16)) { say("flood: port taken (%d)", why(0)); n.closesock(s); return; }
  inaddr to = { 2, 0, ip, { 0, 0 } };
  to.port = mine.port;
  char q[32];
  int ql = snprintf(q, sizeof q, "FLOOD 262144 1400");
  if (n.sendto(s, q, ql, 0, &to, 16) != ql) { say("flood: the request could not be sent (%d)", why(0)); n.closesock(s); return; }
  u8 buf[1600];
  u32 seen = 0, bytes = 0, high = 0, u0 = GetTickCount(), lastt = 0;
  while (GetTickCount() - u0 < 5000) {
    if (wait_for(s, 0, 250) != 1) {
      if (seen) break;                                      /* it started and stopped: over */
      continue;
    }
    inaddr from;
    int len = 16;
    int g = n.recvfrom(s, buf, sizeof buf, 0, &from, &len);
    if (g < 4) continue;
    u32 seq = buf[0] | buf[1] << 8 | buf[2] << 16 | buf[3] << 24;
    if (seq > high) high = seq;
    seen++;
    bytes += (u32)g;
    lastt = GetTickCount();
  }
  u32 ms = lastt ? lastt - u0 : GetTickCount() - u0;         /* wire time: the last packet, not the tail wait */
  if (!seen) { say("flood: nothing came in 5 s"); n.closesock(s); return; }
  say("flood down: %u datagrams, %u kB in %u ms = %u kbit/s, loss %u%%",
      seen, bytes / 1024, ms, ms ? bytes * 8 / ms : 0,                /* kB/ms kept in 32 bits: 8 bytes < 2^32 up to 512 MB */
      high + 1 ? (unsigned)((high + 1 - seen) * 100 / (high + 1)) : 0);
  n.closesock(s);
}

/* a stranger writes to a port that was never opened: while the test for the leave passed, this must not */
static void stranger(u32 ip)
{
  u32 s = n.socket(2, 2, 17);
  if (s == NONE) return;
  inaddr mine = { 2, 0, 0, { 0, 0 } };
  mine.port = (u16)((PROBE_SILENT_PORT >> 8) | (PROBE_SILENT_PORT & 255) << 8);
  if (n.bind(s, &mine, 16)) { say("sanity: port taken (%d)", why(0)); n.closesock(s); return; }
  inaddr to = { 2, 0, ip, { 0, 0 } };
  to.port = (u16)((PROBE_ECHO_PORT >> 8) | (PROBE_ECHO_PORT & 255) << 8);
  char q[24];
  int ql = snprintf(q, sizeof q, "SILENT %d", PROBE_SILENT_PORT);
  n.sendto(s, q, ql, 0, &to, 16);
  int arrived = 0;
  u32 t0 = GetTickCount();
  char buf[64];
  while (GetTickCount() - t0 < 2000) {
    if (wait_for(s, 0, 200) != 1) continue;
    inaddr from;
    int len = 16;
    if (n.recvfrom(s, buf, sizeof buf, 0, &from, &len) > 0) arrived++;
  }
  say("unasked traffic: %d datagrams on a port with no leave%s", arrived,
      arrived ? " - the unit does not drop inbound datagrams at all" : " (dropped, as the sweep of 2026-12 said)");
  n.closesock(s);
}

/* ---- the suite ---- */

static DWORD probe_thread(void *arg)
{
  u32 ip[4];
  (void)arg;
  load();
  if (!n.ok) { tell("the network cannot be started - see the log"); busy = 0; return 0; }
  int count = targets(ip, 4);
  if (!count) { tell("no way out: join the Wi-Fi that the PC is in, or name it in data\\server.txt"); busy = 0; return 0; }
  say("=== the suite over %d network%s ===", count, count > 1 ? "s" : "");
  for (int t = 0; t < count; t++) {
    char who[40];
    addr_text(who, sizeof who, ip[t], 0);
    say("--- to %s ---", who);
    char label[64];
    tell(who);
    tcp_echo(ip[t]);
    snprintf(label, sizeof label, "udp, port by the stack, no leave");
    udp_echo(ip[t], 0, label);
    snprintf(label, sizeof label, "udp, port %d, no leave", PROBE_ECHO_PORT);
    udp_echo(ip[t], PROBE_ECHO_PORT, label);
    tell("opening a leave");
    int e = firewall_permit_udp_in(PROBE_ECHO_PORT, 1);
    say("the leave for udp port %d: %s", PROBE_ECHO_PORT, firewall_last());
    snprintf(label, sizeof label, "udp, port %d, with the leave", PROBE_ECHO_PORT);
    udp_echo(ip[t], PROBE_ECHO_PORT, label);
    if (!e) flood_down(ip[t]);
    stranger(ip[t]);
  }
  say("=== done: put a USB stick in for the log, it also stays under the shared homebrew logs ===");
  tell("the suite is over - the lines below are the answers");
  busy = 0;
  return 0;
}

void probe_start(int all)
{
  (void)all;
  if (busy) return;
  busy = 1;
  ring_n = 0;
  DWORD id;
  HANDLE th = CreateThread(0, 128 * 1024, probe_thread, 0, 0x10000, &id);   /* STACK_SIZE_PARAM_IS_A_RESERVATION */
  if (th) CloseHandle(th);
  else { busy = 0; tell("the probe thread cannot start"); }
}

int probe_busy(void) { return busy; }

unsigned probe_status_seq(void) { return status_seq; }
unsigned probe_log_seq(void) { return log_seq; }

int probe_status(char *out, int cap)
{
  if (!lock_made) return 0;
  EnterCriticalSection(lock);
  snprintf(out, cap, "%s", status_txt);
  LeaveCriticalSection(lock);
  return 1;
}

int probe_log_text(char *out, int cap)
{
  if (!lock_made) return 0;
  EnterCriticalSection(lock);
  int start = ring_n > 72 ? ring_n - 72 : 0;
  out[0] = 0;
  int used = 0;
  for (int i = start; i < ring_n; i++) {
    int l = snprintf(out + used, (size_t)(cap - used), "%s\r\n", ring[i % 72]);
    if (l <= 0 || used + l >= cap - 2) break;
    used += l;
  }
  LeaveCriticalSection(lock);
  return 1;
}
