/* arm_main.c - the head-unit entry (PoC-2').
 *
 * M1 scope: find the carrier relay and bring the tunnel up - no pairing, no streaming yet.
 * The relay address is NEVER baked in (house rule, MoonProbe pattern): Moonshine-server.txt in
 * the root of an inserted USB stick, first non-comment line = host (a bare IPv4 for now). It is
 * retried every few seconds so the app may be started before the stick is in.
 *
 * ce-world TU (ihu/ihu.h): the carrier entry points are declared by hand; their definitions
 * live in the mingw-world side (winshim/mltunnel, linked against the armbuild thunks).
 * WSAStartup comes from the generated imports (imports_ws2.h: the ihu_x_ thunk + its rebind) -
 * a hand-typed plain extern would bind to lld's movw/movt IAT thunk the loader cannot apply. */
#include <ihu/ihu.h>
#include "imports_ws2.h"

extern int ml_shim_init(const char *relay_host, int relay_port);
extern void ml_shim_shutdown(void);

/* firewall.c (PoC-0 lineage, src/): the unit's own filter platform speaks - the third car run
 * refused the connect LOCALLY with 10013 while MoonProbe proved on that very car that the
 * engine takes an unsigned caller (its fwpm line returned 0). Open the pass at the relay's
 * remote port before dialling: LAYER_CONNECT_V4 + TCP + remote-port PERMIT, clear-action-right
 * and maximum weight - exactly the rule SensusAndroidAutoPlus ships; dynamic session, so
 * nothing outlives the app. */
int firewall_permit_tcp_out(int port);
const char *firewall_last(void);

#define STICK_FILE L"Moonshine-server.txt"
#define RELAY_PORT 47991

wchar_t g_base[260];          /* the package folder "\HDD3\Qt\0x...\\" - libc.c resolves bare
                                 file names against it; derivation copied from the template */
volatile int game_halted;     /* plat.h's parking flag; plat_failed() sets it - the UI milestone
                                 will be the one to read it */

static wchar_t g_logpath[320];

static void init_base(void)
{
    wchar_t dir[260], path[320];
    int n = (int)GetModuleFileNameW(0, dir, 260);
    int b, i;
    while (n > 0 && dir[n - 1] != L'\\') n--;
    dir[n] = 0;
    b = n - 1;
    while (b > 0 && dir[b - 1] != L'\\') b--;
    for (i = 0; i < b; i++) g_base[i] = dir[i];
    g_base[b] = 0;
    wsprintfW(path, L"%sdata", g_base);
    CreateDirectoryW(path, 0);
    wsprintfW(path, L"%sdata\\moonshine.log", g_base);
    for (i = 0; i < 319 && path[i]; i++) g_logpath[i] = path[i];
    g_logpath[i] = 0;
    ihu_log_to_file(path);                      /* the log survives on the unit - read it back
                                                   from the package's data folder */
}

/* MoonProbe pattern: copy the log onto every stick as Moonshine-view.log, so reading the stick
 * on a PC is the authoritative record of the run - a car visit is worth a trip sheet only if
 * the run reports itself. Sharing mode asks for tolerance of the logger appending underneath. */
static void log_to_sticks(void)
{
    static char buf[65536];
    WIN32_FIND_DATAW fd;
    HANDLE f, h;
    DWORD got = 0;
    f = CreateFileW(g_logpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0,
                    OPEN_EXISTING, 0, 0);
    if (f == INVALID_HANDLE_VALUE) return;
    ReadFile(f, buf, sizeof buf - 1, &got, 0);
    CloseHandle(f);
    if (!got) return;
    h = FindFirstFileW(L"\\UH*", &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        wchar_t stick[340];
        HANDLE o;
        DWORD wrote = 0;
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        wsprintfW(stick, L"\\%s\\Moonshine-view.log", fd.cFileName);
        o = CreateFileW(stick, GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
        if (o == INVALID_HANDLE_VALUE) continue;
        WriteFile(o, buf, got, &wrote, 0);
        CloseHandle(o);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

/* read a whole (small) file; returns bytes copied (NUL-terminated), 0 on any failure */
static unsigned read_small(const wchar_t *path, char *buf, unsigned cap)
{
    DWORD sz = 0;
    void *p = ihu_read_file(path, &sz);
    unsigned n;
    if (!p || !sz) { if (p) LocalFree(p); return 0; }
    n = sz < cap - 1 ? sz : cap - 1;
    memcpy(buf, p, n);
    buf[n] = 0;
    LocalFree(p);
    return n;
}

/* first non-comment token of the file into ip; 1 when found */
static int parse_ip(const char *text, char *ip, unsigned cap)
{
    const char *p = text;
    unsigned n = 0;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p == '#') { while (*p && *p != '\n') p++; continue; }
        break;
    }
    while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && n < cap - 1) ip[n++] = *p++;
    ip[n] = 0;
    return n > 0;
}

/* the unit's own network situation, read exactly the way probe.c read it on a live car: WEC7
 * IP_ADAPTER_INFO offsets proven there - Next @0x00, Index @0x1A0, IpAddress.String @0x1B0,
 * GatewayList.String @0x1D8 (iphlpapi via LoadLibraryW/GetProcAddressW - both on the unit,
 * both already thunked by the house spec). The adapter line separates the two worlds a
 * WSAEACCES (10013) cannot tell apart on its own: "no route / no Wi-Fi" versus
 * "address and gateway present, so the local firewall itself refused the connect". */
static void log_adapters(void)
{
    static unsigned char buf[16384];
    unsigned long size = sizeof buf;
    DWORD (*get_adapters)(void *, unsigned long *);
    const unsigned char *a;
    HANDLE i = LoadLibraryW(L"iphlpapi.dll");
    int left = 24;
    get_adapters = i ? (DWORD (*)(void *, unsigned long *))GetProcAddressW(i, L"GetAdaptersInfo") : 0;
    if (!get_adapters || get_adapters(buf, &size)) {
        ihu_log(L"  iphlpapi: no adapter list");
        return;
    }
    for (a = buf; a && left--; a = *(const unsigned char *const *)(const void *)a) {
        wchar_t w[64];
        int n;
        const char *own = (const char *)a + 0x1B0, *gate = (const char *)a + 0x1D8;
        if (!own[0] && !gate[0]) continue;
        for (n = 0; n < 63 && own[n]; n++) w[n] = (wchar_t)(unsigned char)own[n];
        w[n] = 0;
        ihu_log(L"  iface %d addr %s", (int)*(const unsigned long *)(const void *)(a + 0x1A0), w);
        for (n = 0; n < 63 && gate[n]; n++) w[n] = (wchar_t)(unsigned char)gate[n];
        w[n] = 0;
        ihu_log(L"         gw  %s", w);
    }
}

static int stick_ip(char *ip, unsigned cap)
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(L"\\UH*", &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        {
            wchar_t path[260];
            char text[256];
            wsprintfW(path, L"\\%s\\%s", fd.cFileName, STICK_FILE);
            if (read_small(path, text, sizeof text) && parse_ip(text, ip, cap)) {
                FindClose(h);
                return 1;
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return 0;
}

int ihu_main(void)
{
    static char wsadata[600];                       /* WSADATA is caller-sized memory to WSAStartup */
    char ip[64];
    int attempt = 0;

    init_base();
    ihu_log(L"Moonshine: starting (PoC-2' M1 - carrier bring-up)");
    log_adapters();
    ip[0] = 0;
    for (;;) {
        if (!ip[0] && stick_ip(ip, sizeof ip)) {
            wchar_t w[80];
            int i;
            for (i = 0; i < 79 && ip[i]; i++) w[i] = (wchar_t)(unsigned char)ip[i];
            w[i] = 0;
            ihu_log(L"Moonshine: relay from stick, opening tunnel");
            ihu_log(L"  host %s, port %d", w, RELAY_PORT);
            ihu_log(L"  WSAStartup -> %d", WSAStartup(0x0202, wsadata));
            if (!firewall_permit_tcp_out(RELAY_PORT))
                ihu_log(L"  leave opened for tcp %d", RELAY_PORT);
            else {
                wchar_t e[100];
                const char *s = firewall_last();
                int j;
                for (j = 0; j < 99 && s[j]; j++) e[j] = (wchar_t)(unsigned char)s[j];
                e[j] = 0;
                ihu_log(L"  leave refused: %s", e);
            }
        }
        if (ip[0]) {
            DWORD t0 = GetTickCount();
            if (ml_shim_init(ip, RELAY_PORT) == 0) break;
            if ((attempt & 3) == 0) {
                /* err 10061 refused = it REACHED the PC and something rejected - a whole other
                 * story; 10060 timeout = silence on the path; 10013 WSAEACCES = the unit's own
                 * stack refused (route or firewall) - the iface lines below say which */
                ihu_log(L"Moonshine: carrier failed, err %d after %d ms - retrying",
                        WSAGetLastError(), (int)(GetTickCount() - t0));
                log_adapters();
            }
        } else if ((attempt & 7) == 0) {
            ihu_log(L"Moonshine: waiting for " STICK_FILE L" on a USB stick");
        }
        attempt++;
        if ((attempt & 3) == 0) log_to_sticks();  /* ~12 s: even a failed run reports itself */
        Sleep(3000);
    }
    ihu_log(L"Moonshine: carrier UP - M1 hold (tunnel open IS the result)");
    for (;;) {
        Sleep(5000);
        log_to_sticks();
        if (0) { ml_shim_shutdown(); break; }      /* keep the shutdown path referenced, unreachable */
    }
    return 0;
}
