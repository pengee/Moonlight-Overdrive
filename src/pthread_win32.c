/* pthread_win32.c - the pthread surface libc++ asks for (thread API: pthread), on WinCE 7.
 *
 * Types are one-pointer structs with {0} static initializers; the kernel object is created
 * lazily on first use under an Interlocked publish (a losing allocator frees its spare).
 * Mutexes are CE critical sections (recursive by nature - std::mutex and std::recursive_mutex
 * share them; see ihu/libc/pthread.h). Condition variables are the classic waiter-list of
 * events: a waiter links a stack node, releases the caller's mutex, waits its own event; a
 * signaler unlinks, marks the node and sets the event - so a timed-out waiter can unlink
 * itself and still see a lost race as success. Threads carry their real handle in pthread_t. */
#include <ihu/ihu.h>

void *malloc(unsigned n);
void free(void *p);
void *memset(void *d, int c, unsigned n);                  /* crt0's, shared app-wide */
struct timespec { long tv_sec; long tv_nsec; };            /* mirrors ihu/libc/time.h; libc.c provides the call */
int clock_gettime(int clock_id, struct timespec *tv);

extern int errno;
#define ENOMEM 12
#define EBUSY  16
#define EINVAL 22
#define EAGAIN_ 11
#define ETIMEDOUT 110
#define WAIT_TIMEOUT 258                                    /* WaitForSingleObject's own code */

/* ---- mutexes: CE critical sections behind an Interlocked-published pointer ---- */

struct pthread_mutex_t_ { void *cs; };
typedef struct pthread_mutex_t_ pthread_mutex_t;

#define CS_BYTES 32                     /* CE's CRITICAL_SECTION: six dwords; spare for good measure */

static void *cs_new(void)
{
  void *p = malloc(CS_BYTES);
  if (!p) return 0;
  memset(p, 0, CS_BYTES);
  InitializeCriticalSection(p);
  return p;
}
static void *cs_get(void **slot)
{
  if (!*slot) {
    void *p = cs_new();
    if (!p) return 0;
    if (InterlockedCompareExchange((long *)slot, (long)p, 0)) { DeleteCriticalSection(p); free(p); }
  }
  return *slot;
}

int pthread_mutexattr_init(void *a) { ((int *)a)[0] = 0; return 0; }
int pthread_mutexattr_settype(void *a, int t) { ((int *)a)[0] = t; return 0; }   /* both flavors ride the recursive CS */
int pthread_mutexattr_destroy(void *a) { (void)a; return 0; }

int pthread_mutex_init(pthread_mutex_t *m, const void *a) { (void)a; return cs_get(&m->cs) ? 0 : ENOMEM; }
int pthread_mutex_lock(pthread_mutex_t *m)
{
  if (!cs_get(&m->cs)) return ENOMEM;
  EnterCriticalSection(m->cs);
  return 0;
}
int pthread_mutex_trylock(pthread_mutex_t *m)
{
  if (!cs_get(&m->cs)) return ENOMEM;
  return TryEnterCriticalSection(m->cs) ? 0 : EBUSY;
}
int pthread_mutex_unlock(pthread_mutex_t *m)
{
  if (!m->cs) return EINVAL;
  LeaveCriticalSection(m->cs);
  return 0;
}
int pthread_mutex_destroy(pthread_mutex_t *m)
{
  if (m->cs) { DeleteCriticalSection(m->cs); free(m->cs); m->cs = 0; }
  return 0;
}

/* ---- condition variables: waiter list of events ---- */

struct waiter { struct waiter *next; void *ev; volatile long signaled; };
struct cond_impl { void *cs; struct waiter *head; };
struct pthread_cond_t_ { void *impl; };
typedef struct pthread_cond_t_ pthread_cond_t;

static struct cond_impl *cond_get(void **slot)
{
  if (!*slot) {
    struct cond_impl *p = malloc(sizeof *p);
    if (!p) return 0;
    p->head = 0;
    p->cs = cs_new();
    if (!p->cs) { free(p); return 0; }
    if (InterlockedCompareExchange((long *)slot, (long)p, 0)) { DeleteCriticalSection(p->cs); free(p); }
  }
  return *slot;
}

static long ts_to_ms(const struct timespec *abst)    /* absolute CLOCK_REALTIME -> relative ms cap */
{
  struct timespec now;
  long long ms;
  clock_gettime(0, &now);
  ms = ((long long)abst->tv_sec - (long long)now.tv_sec) * 1000   /* promote before subtracting:
        both sides are epoch seconds since libc++ passes an absolute CLOCK_REALTIME deadline
        and libc.c's REALTIME is the unit clock - a 32-bit subtraction would overflow first */
     + (abst->tv_nsec - now.tv_nsec) / 1000000;
  if (ms < 0) ms = 0;
  if (ms > 0x7FFFFFFFLL) ms = 0x7FFFFFFFLL;
  return (long)ms;
}

static int cond_wait_ms(pthread_cond_t *cv, pthread_mutex_t *m, long ms, int timed)
{
  struct cond_impl *im = cond_get(&cv->impl);
  struct waiter w;
  long got;
  if (!im) return ENOMEM;
  w.ev = CreateEventW(0, 0, 0, 0);
  if (!w.ev) return ENOMEM;
  w.signaled = 0;
  EnterCriticalSection(im->cs);
  w.next = im->head;
  im->head = &w;
  LeaveCriticalSection(im->cs);

  pthread_mutex_unlock(m);
  got = WaitForSingleObject(w.ev, timed ? (unsigned long)ms : 0xFFFFFFFFu);

  EnterCriticalSection(im->cs);
  if (w.signaled) {                       /* a signaler already claimed (and unlinked) us: success even on timeout */
    LeaveCriticalSection(im->cs);
    got = 0;
  } else {                                /* unlink ourselves */
    struct waiter **pp = &im->head;
    while (*pp && *pp != &w) pp = &(*pp)->next;
    if (*pp) *pp = w.next;
    LeaveCriticalSection(im->cs);
    got = got == WAIT_TIMEOUT ? ETIMEDOUT : got;
  }
  CloseHandle(w.ev);
  pthread_mutex_lock(m);
  return (int)got;
}

int pthread_cond_init(pthread_cond_t *cv, const void *a) { (void)a; return cond_get(&cv->impl) ? 0 : ENOMEM; }
int pthread_cond_signal(pthread_cond_t *cv)
{
  struct cond_impl *im = cond_get(&cv->impl);
  struct waiter *w;
  if (!im) return EINVAL;
  EnterCriticalSection(im->cs);
  w = im->head;
  if (w) im->head = w->next;
  if (w) { w->signaled = 1; SetEvent(w->ev); }   /* claim+mark+signal under the CS: a timing-out
     waiter inspects w.signaled under that same CS, so seeing 1 now proves the SetEvent already
     completed - closing its event afterwards can never hit a handle the signaler still holds.
     EventModify never blocks, so there is no wait under the lock. */
  LeaveCriticalSection(im->cs);
  return 0;
}
int pthread_cond_broadcast(pthread_cond_t *cv)
{
  struct cond_impl *im = cond_get(&cv->impl);
  struct waiter *w, *n;
  if (!im) return EINVAL;
  EnterCriticalSection(im->cs);
  w = im->head; im->head = 0;
  for (; w; w = n) { n = w->next; w->signaled = 1; SetEvent(w->ev); }   /* under the CS - see signal() */
  LeaveCriticalSection(im->cs);
  return 0;
}
int pthread_cond_wait(pthread_cond_t *cv, pthread_mutex_t *m) { return cond_wait_ms(cv, m, -1, 0); }
int pthread_cond_timedwait(pthread_cond_t *cv, pthread_mutex_t *m, const struct timespec *abst)
{ return cond_wait_ms(cv, m, ts_to_ms(abst), 1); }
int pthread_cond_destroy(pthread_cond_t *cv)      /* no-op: waiters own their nodes; the impl block lives on */
{ (void)cv; return 0; }

/* ---- once ---- */

int pthread_once(int *once, void (*routine)(void))
{
  long s = InterlockedCompareExchange((long *)once, 1, 0);
  if (s == 0) { routine(); InterlockedExchange((long *)once, 2); return 0; }
  while (*(volatile int *)once != 2) Sleep(1);
  return 0;
}

/* ---- threads: the real CE handle is the pthread_t ---- */

struct trampoline { void *(*fn)(void *); void *arg; };
static unsigned long thread_boot(void *p)
{
  struct trampoline t = *(struct trampoline *)p;
  free(p);
  return (unsigned long)(size_t)t.fn(t.arg);
}

int pthread_create(void **t, const void *a, void *(*fn)(void *), void *arg)
{
  struct trampoline *tr = malloc(sizeof *tr);
  void *h;
  (void)a;
  if (!tr) return ENOMEM;
  tr->fn = fn; tr->arg = arg;
  h = CreateThread(0, 0, (unsigned long (*)(void *))thread_boot, tr, 0, 0);
  if (!h) { free(tr); return EAGAIN_; }
  *t = h;
  return 0;
}
#define EAGAIN_ 11
int pthread_join(void *t, void **retval)
{
  (void)retval;                                        /* the boot return value is left at the graveyard */
  if (!t) return EINVAL;
  WaitForSingleObject(t, 0xFFFFFFFFu);
  CloseHandle(t);
  return 0;
}
int pthread_detach(void *t)
{
  if (t) CloseHandle(t);
  return 0;
}
/* ---- pthread_self / thread-local storage: degenerate but honest. ----
 * This device cannot give us a real thread identity: its coredll export table (verified
 * 2026-12-31 against ihu-dump-analysis/out/RAMIMAGE/modules/coredll.dll) has no TlsAlloc/
 * TlsFree and no GetCurrentThread (TLS surface is only TlsCall/TlsGetValue/TlsSetValue/
 * GetThreadId - an accessor without an allocator), and zig clang's ARM32 backend cannot
 * emit PE native TLS either ("Cannot select: ARMISD::Wrapper _tls_index" crash - an LLVM
 * ARM-COFF gap, probed 2026-12-31 in spike/asm/tls_probe.c). libc++'s linked TUs reference
 * exactly two consumers: recursive_timed_mutex::try_lock (mutex.cpp, owner == pthread_self()
 * comparison) and notify_all_at_thread_exit (its thread_data list key). Neither is used by
 * the emulator or (P3 gate: grep to confirm) GLideN64.
 *   - pthread_self returns one distinct NONZERO constant: 0 would make an unlocked
 *     recursive_timed_mutex's owner check fire spuriously, so even single-threaded (rig)
 *     correctness demands a nonzero token; multi-thread use of recursive_timed_mutex would
 *     wrongly see reentrancy - do not use it with more than one thread.
 *   - pthread_key_create fails ENOMEM, so libc++'s thread_data init fails closed and
 *     notify_all_at_thread_exit stays effectively unreachable - the honest outcome when
 *     there is no TLS to back per-thread state.
 * A real implementation, when a consumer actually arrives: thread registry keyed by the
 * CreateThread handles we already own (thread_boot can carry a slot index through the
 * trampoline), not kernel TLS. */

void *pthread_self(void) { return (void *)0x5EB1E700u; }
int pthread_key_create(unsigned long *k, void (*destructor)(void *)) { (void)k; (void)destructor; return 12 /*ENOMEM*/; }
void *pthread_getspecific(unsigned long k) { (void)k; return 0; }
int pthread_setspecific(unsigned long k, void *p) { (void)k; (void)p; return EINVAL; }

/* ---- sched_yield (ihu/libc/sched.h; libc++'s this_thread::yield) ---- */

int sched_yield(void) { Sleep(0); return 0; }
