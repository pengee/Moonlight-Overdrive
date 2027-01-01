#pragma once
#ifdef __cplusplus
extern "C" {
#endif
/* WEC7 has no setjmp; minizip's zip writer (skipset.h) uses it for its error lane. The Thumb-2
 * pair in src/setjmp.s saves r4-r11, sp, lr (10 words) and the AAPCS callee-saved VFP range
 * d8-d15 (32 words); the buffer has room to spare. */
typedef unsigned int jmp_buf[64];
int setjmp(jmp_buf buf);
void longjmp(jmp_buf buf, int val) __attribute__((noreturn));
#define sigjmp_buf jmp_buf
#define sigsetjmp(buf, savesigs) setjmp(buf)
#define siglongjmp longjmp
#ifdef __cplusplus
}
#endif
