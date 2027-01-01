/* armglue.c - the few imports the mingw-world side needs that the unit does NOT export.
 *
 * The IHU's coredll has no TLS allocator and no dynamic-import surface (verified 2027-01-01
 * against the RAMIMAGE capture: TlsAlloc/GetModuleHandleA/GetProcAddress absent; TlsGetValue/
 * TlsSetValue ARE exported - those come from the real spec). winshim uses exactly one TLS slot
 * for its per-thread stream registration, tolerates TlsAlloc failure by design ("everyone is
 * stream 0"), and on ML_ARM never probes ws2 at all - so handing out slot 0 permanently is
 * enough, and honest: the shim's wire-derived mapping is the authority anyway. */

typedef unsigned int DWORD;
typedef void *HANDLE;

DWORD TlsAlloc(void)
{
    return 0;                                      /* the single slot the carrier wants */
}

/* nothing on the ML_ARM path calls these (the ws2 probe is #ifdef'd out); defined anyway so a
 * future accidental reference fails at run with a clean 0 instead of a missing import at link */
HANDLE GetModuleHandleA(const char *name) { (void)name; return 0; }
void *GetProcAddress(HANDLE module, const char *name) { (void)module; (void)name; return 0; }

/* GetTickCount64 is Vista+; WEC7 only has the wrapping 32-bit counter. Extended across wraps
 * (single reader is not required: the worst a wrap racing a read can do is repeat/skip a tick,
 * and winshim only uses it for 5-second-scale recv timeouts).
 * The call goes to the ihu_x_ thunk by name: this file includes no headers, and a hand-declared
 * plain GetTickCount would resolve to lld's movw/movt IAT thunk (reloc 7) - the house trap. */
unsigned long ihu_x_GetTickCount(void);
unsigned long long moon_tick64(void)
{
    static unsigned long last;
    static unsigned long long epoch;
    unsigned long now = ihu_x_GetTickCount();
    if (now < last) epoch += 0x100000000ull;
    last = now;
    return epoch | now;
}
