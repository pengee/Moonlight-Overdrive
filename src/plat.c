/* plat.c - what libc.c asks for when a thread goes wrong: a log line, a sleep, and a way to stop.
 * The names follow SensusDoom's plat.h, which libc.c is shared from. */
#include <ihu/ihu.h>
#include "plat.h"

volatile int plat_has_failed;
volatile int game_halted;                                    /* nothing halts here; plat.h knows the name */
char plat_last_error[256];

unsigned plat_ms(void) { return GetTickCount(); }
void plat_sleep(unsigned ms) { Sleep(ms); }

void plat_log(const char *text)
{
  wchar_t w[256];
  int i;
  for (i = 0; text[i] && i < 254; i++) w[i] = (wchar_t)(unsigned char)text[i];
  w[i] = 0;
  ihu_log(L"[libc] %s", w);
}

void plat_failed(void)
{
  if (!plat_last_error[0]) {
    int i;
    const char *why = "the probe stopped";
    for (i = 0; why[i]; i++) plat_last_error[i] = why[i];
    plat_last_error[i] = 0;
  }
  game_halted = 1;
  plat_has_failed = 1;
  for (;;) Sleep(1000);                                      /* the watchdog would reset the unit: sit still instead */
}
