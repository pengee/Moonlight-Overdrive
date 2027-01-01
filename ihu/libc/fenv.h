#pragma once
/* house fenv: mupen64plus' interpreter-side FPU flags (device/r4300/fpu.h).
 * The FE_* exception values are ARM FPSCR cumulative-flag bits themselves, so
 * fetestexcept/feclearexcept are direct masks (libc.c reads/writes FPSCR).
 * The rounding modes are FPSCR[14:13] encodings (RN/RP/RM/RZ). */
#ifdef __cplusplus
extern "C" {
#endif
#define FE_INVALID    0x10000000u
#define FE_DIVBYZERO  0x08000000u
#define FE_OVERFLOW   0x04000000u
#define FE_UNDERFLOW  0x02000000u
#define FE_INEXACT    0x01000000u
#define FE_ALL_EXCEPT (FE_INVALID | FE_DIVBYZERO | FE_OVERFLOW | FE_UNDERFLOW | FE_INEXACT)
#define FE_TONEAREST  0
#define FE_UPWARD     1
#define FE_DOWNWARD   2
#define FE_TOWARDZERO 3
int fesetround(int round);
int feclearexcept(int excepts);
int fetestexcept(int excepts);
#ifdef __cplusplus
}
#endif
