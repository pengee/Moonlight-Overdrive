#pragma once                                          /* the engine includes it for memalign: libc.c has it */
#include <stdlib.h>
#ifdef __cplusplus
extern "C" {
#endif
void *memalign(size_t alignment, size_t size);
#ifdef __cplusplus
}
#endif
