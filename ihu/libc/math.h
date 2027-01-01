#pragma once
#ifdef __cplusplus
extern "C" {
#endif
#define HUGE_VAL (1.0 / 0.0)
#define HUGE_VALF (1.0f / 0.0f)
#define INFINITY HUGE_VALF
#define NAN (0.0f / 0.0f)
#define FP_NAN 0                                              /* clang's builtin_fpclassify order (AAPCS) */
#define FP_INFINITE 1
#define FP_ZERO 2
#define FP_SUBNORMAL 3
#define FP_NORMAL 4
double fabs(double v);
double sqrt(double v);
double floor(double v);
double ceil(double v);
double sin(double v);
double cos(double v);
double atan(double v);
double atan2(double y, double x);
float atan2f(float y, float x);
double exp(double v);
double log(double v);
double pow(double base, double e);
float fabsf(float v);
float sqrtf(float v);
float sinf(float v);
float cosf(float v);
double round(double v);
float roundf(float v);
double floor(double v);
float floorf(float v);
double ceil(double v);
float ceilf(float v);
double trunc(double v);
float truncf(float v);

/* classification via compiler builtins (C99 names, no libc support needed) - the first C++
 * user (GLideN64) reaches for fpclassify/isnan/isinf/isfinite; FP_* are defined above. */
#define fpclassify(x) __builtin_fpclassify(FP_NAN, FP_INFINITE, FP_ZERO, FP_SUBNORMAL, FP_NORMAL, (x))
#define isnan(x)      __builtin_isnan(x)
#define isinf(x)      __builtin_isinf(x)
#define isfinite(x)   __builtin_isfinite(x)

#ifdef __cplusplus
}
#endif
