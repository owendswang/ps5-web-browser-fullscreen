// SPDX-License-Identifier: GPL-3.0-or-later
// When to patch. No PS5 calls, so it can be tested on a PC.
#include <stdint.h>
#define SETTLE_S 30   // a new or just-woken ShellUI must stay up this long
#define RETRY_S 30
#define TRIES 3
#define GAP_S 5       // clock jump that means the console slept

struct schedule { int ui, tries; int64_t due, mono, real; };

static void sched_start(struct schedule* s, int ui, int64_t mono, int64_t real) {
  *s = (struct schedule){ui, TRIES, mono, mono, real};
}
// Call after anything slow, so its duration is not mistaken for sleep.
static void sched_clock(struct schedule* s, int64_t mono, int64_t real) {
  s->mono = mono;
  s->real = real;
}
// ui: ShellUI's PID now, 0 if none. Returns 1 when a patch is due.
static int sched_tick(struct schedule* s, int ui, int64_t mono, int64_t real, int* slept) {
  int64_t dm = mono - s->mono, dr = real - s->real;
  *slept = dm > GAP_S || dr > dm + GAP_S;
  sched_clock(s, mono, real);
  if (*slept || (ui && ui != s->ui)) {
    if (ui) s->ui = ui;
    s->tries = TRIES;
    s->due = mono + SETTLE_S;
  }
  return ui && s->tries > 0 && mono >= s->due;
}
// rc is BrowserPatch's result: 1 failed, 0 or 2 patched.
static void sched_result(struct schedule* s, int rc, int64_t mono) {
  s->tries = rc == 1 ? s->tries - 1 : 0;
  s->due = mono + RETRY_S;
}
