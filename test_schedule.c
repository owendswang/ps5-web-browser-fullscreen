#include <assert.h>
#include <stdio.h>
#include "schedule.h"
static struct schedule s;
static int64_t m = 100, r = 1000;
static int slept;
static int tick(int ui, int dm, int dr) { m += dm; r += dr; return sched_tick(&s, ui, m, r, &slept); }
static int wait_due(int ui) { int n = 0; while (!tick(ui, 1, 1)) assert(++n < 100); return n; }
int main(void) {
  sched_start(&s, 10, m, r);
  assert(tick(10, 0, 0));                       // patches at once on start
  sched_result(&s, 0, m);
  for (int i = 0; i < 200; i++) assert(!tick(10, 1, 1));  // then stays idle
  assert(!tick(0, 1, 1));                       // ShellUI gone
  assert(!tick(11, 1, 1));                      // new one: settle first
  assert(wait_due(11) == SETTLE_S - 1);
  sched_result(&s, 2, m);
  assert(!tick(11, 1, 3600) && slept);          // wake, monotonic clock stopped
  assert(!tick(12, 10, 10));                    // another jump restarts settling
  assert(wait_due(12) == SETTLE_S - 1);
  for (int i = 0; i < TRIES; i++) { if (i) wait_due(12); sched_result(&s, 1, m); }
  for (int i = 0; i < 200; i++) assert(!tick(12, 1, 1));  // gives up
  assert(!tick(13, 1, 1));
  assert(wait_due(13) == SETTLE_S - 1);         // new ShellUI gets new tries
  m += 60; r += 60; sched_clock(&s, m, r);      // slow patch is not sleep
  tick(13, 1, 1); assert(!slept);
  puts("schedule tests passed");
}
