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
        }
        if (ip[0]) {
            DWORD t0 = GetTickCount();
            if (ml_shim_init(ip, RELAY_PORT) == 0) break;
            if ((attempt & 3) == 0) {
                /* err 10061 refused = it REACHED the PC and something rejected - a whole other
                 * story; 10060 timeout = silence on the path; instant failure with a small err
                 * = the winsock stack itself (init/socket), never on the wire */
                ihu_log(L"Moonshine: carrier failed, err %d after %d ms - retrying",
                        WSAGetLastError(), (int)(GetTickCount() - t0));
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
