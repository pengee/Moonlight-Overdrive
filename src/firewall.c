/* firewall.c - leaves through the unit's own filter platform (Windows Filtering Platform of CE 7),
 * for the measurements of probe.c.
 *
 * The shapes of the structures and the hard-permit flag follow SensusAndroidAutoPlus's firewall.c,
 * which runs on a car: flag 8 (FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT), weight all ones, action 0x1002
 * (FWP_ACTION_PERMIT as defined by CE 7 in fwptypes.h - the desktop value 0x1001 is BLOCK here).
 * The layer and condition GUIDs come from this platform's own headers, C:\WINCE700\public\COMMON\sdk\inc\fwpmu.h;
 * two of them (protocol, remote port) are byte-identical to the ones Android Auto+ uses, which is how
 * the set was recognised. Everything is looked up in fwpuclnt.dll while running; nothing stays behind
 * when the program ends: every rule rides on a dynamic session. */
#include "probe.h"
#include <stdio.h>
#include <string.h>

#define PERMIT 0x1002u                                       /* FWP_ACTION_PERMIT, CE 7 */
#define HARD 8u                                              /* FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT */

typedef struct { u32 a; u16 b, c; u8 d[8]; } fw_guid;
typedef struct { u32 type; union { u32 u; const void *p; } v; } fw_value;          /* 1 u8, 2 u16, 3 u32, 4 ptr u64 */
typedef struct { fw_guid field; u32 match; fw_value value; } fw_cond;              /* match 0: equal */
typedef struct {
  fw_guid key; const wchar_t *name, *text; u32 flags; const void *provider; u32 blob[2];
  fw_guid layer, sublayer; fw_value weight; u32 nconds; fw_cond *conds; u32 action; fw_guid callout;
  u32 pad; u32 context[4]; void *reserved; u32 pad2; u32 id[2]; fw_value effective;
} fw_filter;
typedef struct { fw_guid key; const wchar_t *name, *text; u32 flags; const void *provider; u32 blob[2]; u16 weight, pad; } fw_sublayer;
typedef struct { fw_guid key; const wchar_t *name, *text; u32 flags, wait, pid; const void *sid; const wchar_t *user; BOOL kernel; } fw_session;
typedef char fw_check[sizeof(fw_cond) == 28 && sizeof(fw_filter) == 152 && sizeof(fw_sublayer) == 44 && sizeof(fw_session) == 48 &&
                      offsetof(fw_filter, weight) == 72 && offsetof(fw_filter, action) == 88 && offsetof(fw_filter, id) == 136 ? 1 : -1];

/* the layers and conditions of CE 7 (fwpmu.h). RECV_ACCEPT answers the question "may a stranger start
 * talking to me"; DATAGRAM_DATA inspects the datagrams themselves in both directions. */
static const fw_guid LAYER_CONNECT_V4      = { 0xc38d57d1, 0x05a7, 0x4c33, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 } };
static const fw_guid LAYER_RECV_ACCEPT_V4  = { 0xe1cd9fe7, 0xf4b5, 0x4273, { 0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50 } };
static const fw_guid LAYER_DATAGRAM_DATA_V4 = { 0x3d08bf4e, 0x45f6, 0x4930, { 0xa9, 0x22, 0x41, 0x70, 0x98, 0xe2, 0x00, 0x27 } };
static const fw_guid COND_PROTOCOL         = { 0x3971ef2b, 0x623e, 0x4f9a, { 0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7 } };
static const fw_guid COND_REMOTE_PORT      = { 0xc35a604d, 0xd22b, 0x4e1a, { 0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b } };
static const fw_guid COND_LOCAL_PORT       = { 0x0c1ba1af, 0x5765, 0x453f, { 0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b } };
static const fw_guid OUR_SUBLAYER          = { 0x5d0b7c46, 0x93e1, 0x4a58, { 0xb7, 0x21, 'M', 'O', 'O', 'N', 'P', 'R' } };

typedef DWORD (*open_fn)(const wchar_t *, u32, void *, const void *, HANDLE *);
typedef DWORD (*layer_fn)(HANDLE, const fw_sublayer *, void *);
typedef DWORD (*filter_fn)(HANDLE, const fw_filter *, void *, void *);
static open_fn engine_open_it;
static layer_fn layer_add_it;
static filter_fn filter_add_it;

static HANDLE engine;                                        /* open: our rules are in force */
static u32 filter_no;
static char last_said[120];

static const wchar_t NAME[] = L"MoonProbe";
static const u32 high[2] = { 0xffffffffu, 0xffffffffu };

static void say(DWORD e)
{
  snprintf(last_said, sizeof last_said, "fwpm returns 0x%08x", (unsigned)e);
}

static int start(void)
{
  if (engine) return 0;
  HANDLE d = LoadLibraryW(L"fwpuclnt.dll");
  wchar_t w[64];
  int i;
  if (!d) { snprintf(last_said, sizeof last_said, "fwpuclnt.dll cannot be loaded (%u)", (unsigned)GetLastError()); return -1; }
#define GET(to, name) for (i = 0; (w[i] = (wchar_t)(unsigned char)name[i]); i++); to = (void *)GetProcAddressW(d, w);
  GET(engine_open_it, "FwpmEngineOpen0")
  GET(layer_add_it, "FwpmSubLayerAdd0")
  GET(filter_add_it, "FwpmFilterAdd0")
#undef GET
  if (!engine_open_it || !layer_add_it || !filter_add_it) { snprintf(last_said, sizeof last_said, "fwpuclnt has no engine/sublayer/filter calls"); return -1; }
  static fw_session session;
  memset(&session, 0, sizeof session);
  session.name = session.text = NAME;
  session.flags = 1;                                         /* dynamic */
  DWORD e = engine_open_it(0, 10, 0, &session, &engine);     /* RPC_C_AUTHN_WINNT, impersonation level 10? as AA+ */
  if (e) { engine = 0; say(e); return -1; }
  static fw_sublayer layer;
  memset(&layer, 0, sizeof layer);
  layer.key = OUR_SUBLAYER;
  layer.name = layer.text = NAME;
  layer.weight = 0xffff;
  e = layer_add_it(engine, &layer, 0);
  if (e == 0x80320009u) e = 0;                               /* the sublayer is already there */
  if (e) { say(e); CloseHandle(engine); engine = 0; return -1; }
  return 0;
}

/* one permit filter: layer + protocol (+ optionally the port on one side) */
static int add(const fw_guid *layerkey, int proto, int local_port, int remote_port)
{
  static fw_cond when[3];
  static fw_filter rule;
  fw_cond *w = when;
  u32 id[2] = { 0, 0 };
  memset(when, 0, sizeof when);
  memset(&rule, 0, sizeof rule);
  filter_no++;
  rule.key.a = 0xd10c0000u + filter_no;                      /* a fresh key, ours by pattern */
  rule.key.b = 0x0001; rule.key.c = 0x4d01;
  rule.name = rule.text = NAME;
  rule.flags = HARD;
  rule.layer = *layerkey;
  rule.sublayer = OUR_SUBLAYER;
  rule.weight.type = 4; rule.weight.v.p = high;
  w->field = COND_PROTOCOL; w->value.type = 1; w->value.v.u = (u32)proto; w++;
  if (local_port) { w->field = COND_LOCAL_PORT; w->value.type = 2; w->value.v.u = (u32)local_port; w++; }
  if (remote_port) { w->field = COND_REMOTE_PORT; w->value.type = 2; w->value.v.u = (u32)remote_port; w++; }
  rule.nconds = (u32)(w - when);
  rule.conds = when;
  rule.action = PERMIT;
  DWORD e = filter_add_it(engine, &rule, 0, id);
  say(e);
  return (int)e;
}

int firewall_permit_tcp_out(int port)                        /* the rule Android Auto+ ships, for the control test */
{
  if (start()) return -1;
  return add(&LAYER_CONNECT_V4, 6, 0, port);
}

int firewall_permit_udp_in(int port, int scoped)             /* the one the project hangs and falls on */
{
  if (start()) return -1;
  int a = add(&LAYER_RECV_ACCEPT_V4, 17, scoped ? port : 0, 0);
  int b = add(&LAYER_DATAGRAM_DATA_V4, 17, port, 0);         /* both directions of the datagram path, our bound port */
  return a | b;
}

const char *firewall_last(void) { return last_said; }
