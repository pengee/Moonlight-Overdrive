#pragma once
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
#define RAND_MAX 32767                                          /* the rand() below yields this range, as POSIX says */
void *malloc(size_t n);
void *calloc(size_t n, size_t size);
void *realloc(void *p, size_t n);
void free(void *p);
int posix_memalign(void **p, size_t align, size_t n);            /* free() knows these blocks too */
int abs(int v);
int atoi(const char *s);
double atof(const char *s);
void exit(int code) __attribute__((noreturn));
void abort(void) __attribute__((noreturn));
size_t mbstowcs(wchar_t *dst, const char *src, size_t n); /* UTF-8 <-> UTF-16 (encoding_utf.c's path lane) */
size_t wcstombs(char *dst, const wchar_t *src, size_t n);
char *getenv(const char *name);
int system(const char *cmd);
long strtol(const char *s, char **end, int base);
unsigned long strtoul(const char *s, char **end, int base);
long long strtoll(const char *s, char **end, int base);           /* libc++'s string conversions (stoi/stof) want the full set */
unsigned long long strtoull(const char *s, char **end, int base);
double strtod(const char *s, char **end);
float strtof(const char *s, char **end);
long double strtold(const char *s, char **end);                   /* long double == double on this target */
long atol(const char *s);
typedef struct { int quot, rem; } div_t;                        /* the div trio: declared for <cstdlib>; nothing calls them */
typedef struct { long quot, rem; } ldiv_t;
typedef struct { long long quot, rem; } lldiv_t;
div_t div(int numer, int denom);
ldiv_t ldiv(long numer, long denom);
lldiv_t lldiv(long long numer, long long denom);
void qsort(void *base, size_t n, size_t size, int (*cmp)(const void *, const void *));
int rand(void);
void srand(unsigned seed);
char *realpath(const char *path, char *out);

#ifdef __cplusplus
}
#endif
