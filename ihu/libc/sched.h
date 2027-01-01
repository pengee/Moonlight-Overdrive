#pragma once
/* freestanding stand-in: libc++'s pthread thread support includes <sched.h> for sched_yield;
 * src/pthread_win32.c implements it as Sleep(0). extern "C" so libc++'s C++ TU links the C name. */
#ifdef __cplusplus
extern "C" {
#endif
int sched_yield(void);
#ifdef __cplusplus
}
#endif
