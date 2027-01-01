#pragma once
/* The pthread surface libc++ (thread API: pthread) expects, implemented over WinCE 7
 * primitives in src/pthread_win32.c. Types are small structs of one pointer/int so the
 * static initializers are {0}; implementations lazy-create the kernel object on first use.
 * (The old int-spin pair from PSXensus served lightning's single uncontended mutex; this
 * engine threads for real: GLideN64 decodes textures off-thread behind mutexes and one
 * condition variable.) */
#include <time.h>

typedef void *pthread_t;                    /* the thread's real handle; NULL means "no thread" */
typedef struct { void *cs; } pthread_mutex_t;
typedef struct { int type; } pthread_mutexattr_t;
typedef struct { void *impl; } pthread_cond_t;
typedef int pthread_once_t;
typedef unsigned long pthread_key_t;

#define PTHREAD_MUTEX_INITIALIZER { 0 }
#define PTHREAD_COND_INITIALIZER  { 0 }
#define PTHREAD_ONCE_INIT         0

#define PTHREAD_MUTEX_NORMAL     0
#define PTHREAD_MUTEX_RECURSIVE  1
/* the CE CRITICAL_SECTION is recursive by nature: normal and recursive share it (looser than
 * the spec's error case, tighter than deadlock; std::mutex misuse would have to be re-entered
 * on purpose to notice) */

#ifdef __cplusplus
extern "C" {                     /* libc++'s thread layer calls these as C; without this it mangles them */
#endif
int pthread_mutexattr_init(pthread_mutexattr_t *a);
int pthread_mutexattr_settype(pthread_mutexattr_t *a, int type);
int pthread_mutexattr_destroy(pthread_mutexattr_t *a);
int pthread_mutex_init(pthread_mutex_t *m, const pthread_mutexattr_t *a);
int pthread_mutex_lock(pthread_mutex_t *m);
int pthread_mutex_trylock(pthread_mutex_t *m);
int pthread_mutex_unlock(pthread_mutex_t *m);
int pthread_mutex_destroy(pthread_mutex_t *m);

int pthread_cond_init(pthread_cond_t *cv, const void *attr);
int pthread_cond_signal(pthread_cond_t *cv);
int pthread_cond_broadcast(pthread_cond_t *cv);
int pthread_cond_wait(pthread_cond_t *cv, pthread_mutex_t *m);
int pthread_cond_timedwait(pthread_cond_t *cv, pthread_mutex_t *m, const struct timespec *abstime);
int pthread_cond_destroy(pthread_cond_t *cv);

int pthread_once(pthread_once_t *once, void (*routine)(void));

int pthread_create(pthread_t *t, const void *attr, void *(*start)(void *), void *arg);
int pthread_join(pthread_t t, void **retval);
int pthread_detach(pthread_t t);
pthread_t pthread_self(void);

int pthread_key_create(pthread_key_t *k, void (*destructor)(void *));  /* destructor kept, never run (fixed-lifetime threads) */
void *pthread_getspecific(pthread_key_t k);
int pthread_setspecific(pthread_key_t k, void *p);
#ifdef __cplusplus
}
#endif
