# coredll functions on top of ihu/openihu/spec/coredll.spec. Homebrew uses this one on a car.
@dll COREDLL.dll
BOOL MoveFileW(LPCWSTR from, LPCWSTR to);
void GetSystemTime(void *st);
int FlushInstructionCache(void *hProcess, const void *base, unsigned size);
long InterlockedExchange(long *target, long value);
void *VirtualAlloc(void *address, unsigned size, unsigned allocation_type, unsigned protect);
int VirtualFree(void *address, unsigned size, unsigned free_type);
int VirtualProtect(void *address, unsigned size, unsigned protect, unsigned *old_protect);
# the sync surface src/pthread_win32.c builds libc++'s thread layer on (SeN64sus, STL spike)
void InitializeCriticalSection(void *cs);
void EnterCriticalSection(void *cs);
void LeaveCriticalSection(void *cs);
int TryEnterCriticalSection(void *cs);
void DeleteCriticalSection(void *cs);
# NB: no SetEvent here - coredll does NOT export it (ce.h: "it is EventModify(h, EVENT_SET)"
# and provides the inline wrapper over EventModify, which the openihu base spec carries).
# Declaring it here generated an ihu_x_SetEvent extern that collided with that inline.
long InterlockedCompareExchange(long *target, long exchange, long comparand);
long InterlockedIncrement(long *x);
# TlsGetValue/TlsSetValue ARE exported (the tombstone above: only the ALLOCATOR is missing) - the
# carrier's winshim uses slot 0, which tools/armbuild/armglue.c hands out for TlsAlloc.
void *TlsGetValue(unsigned index);
int TlsSetValue(unsigned index, void *value);
# NB: NO TlsAlloc/TlsFree/GetCurrentThread here - verified 2026-12-31 against the device's own
# ihu-dump-analysis/out/RAMIMAGE/modules/coredll.dll export table: the TLS/thread-id surface is
# only TlsCall/TlsGetValue/TlsSetValue/GetThreadId - there is no slot allocator and no current-
# thread pseudo-handle, so pthread_key_* cannot be built on kernel TLS here (and nothing in the
# link set references it). src/pthread_win32.c keeps a tombstone for whoever needs it next.
