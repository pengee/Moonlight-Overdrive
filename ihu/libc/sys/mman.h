#pragma once
/* house sys/mman: mupen64plus' POSIX arena/protect idioms, mapped onto our model.
 * With NEW_DYNAREC_ARM the engine only ever calls mprotect (the code arena is
 * g_dev.r4300.extra_memory - see new_dynarec.c's NEW_DYNAREC_ARM branch); mmap/munmap
 * exist as VirtualAlloc-based helpers for anything else that reaches for them.
 * Implementations: src/libc.c. */
#ifdef __cplusplus
extern "C" {
#endif
#define PROT_NONE       0
#define PROT_READ       1
#define PROT_WRITE      2
#define PROT_EXEC       4
#define MAP_SHARED      1
#define MAP_PRIVATE     2
#define MAP_FIXED       0x10
#define MAP_ANONYMOUS   0x20
#define MAP_ANON        MAP_ANONYMOUS
void *mmap(void *addr, unsigned len, int prot, int flags, int fd, long off);
int munmap(void *addr, unsigned len);
int mprotect(void *addr, unsigned len, int prot);
#ifdef __cplusplus
}
#endif
