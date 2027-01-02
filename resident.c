// SPDX-License-Identifier: GPL-3.0-or-later
// Keeps the PS5 browser full screen: applies the patch at start and after each wake.
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/user.h>
#include <time.h>
#include <unistd.h>
#include <ps5/kernel.h>
#include "browser_patch.h"
#include "schedule.h"

#define PORT 8839            // loopback only: single instance and stop signal
#define STOP_WORD "STOP-FULLSCREEN\n"
#define MARKER "/data/fullscreen-resident.patching"  // exists only during a patch
#define LOG "/data/fullscreen-resident.log"

static void note_log(const char* what, int value) {
  struct stat st;
  int flags = O_WRONLY | O_CREAT | O_APPEND;
  if (!stat(LOG, &st) && st.st_size > 32 * 1024) flags |= O_TRUNC;
  int fd = open(LOG, flags, 0644);
  if (fd < 0) return;
  char line[96];
  int n = snprintf(line, sizeof line, "%lld %s %d\n", (long long)time(NULL), what, value);
  if (n > 0) write(fd, line, (size_t)n);
  close(fd);
}

// A crash or power loss during a patch leaves the marker behind.
static int patch(int restore) {
  int fd = open(MARKER, O_WRONLY | O_CREAT, 0644);
  if (fd < 0 || fsync(fd)) {  // without the safety lock, do not patch
    if (fd >= 0) close(fd);
    note_log("cannot write safety lock", errno);
    return 1;
  }
  close(fd);
  note_log(restore ? "restoring" : "patching", 0);
  // The patcher may open the browser once to initialize, so it needs an address.
  int rc = BrowserPatch(restore, "http://127.0.0.1:8888/");  // upstream default
  note_log("result", rc);
  unlink(MARKER);
  return rc;
}

typedef struct { char pad[45]; char message[3075]; } note_t;
int sceKernelSendNotificationRequest(int, note_t*, size_t, int);

static void notify(const char* text) {
  note_t n; memset(&n, 0, sizeof n);
  strncpy(n.message, text, sizeof n.message - 1);
  sceKernelSendNotificationRequest(0, &n, sizeof n, 0);
}

static struct sockaddr_in loopback(void) {
  struct sockaddr_in a; memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_port = htons(PORT);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  return a;
}

// Returns 1 if a resident copy answered and was told to stop.
static int ask_stop(void) {
  struct sockaddr_in a = loopback();
  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) return 0;
  int ok = connect(s, (struct sockaddr*)&a, sizeof a) == 0 && write(s, STOP_WORD, sizeof STOP_WORD - 1) == sizeof STOP_WORD - 1;
  close(s);
  return ok;
}

static int open_listener(void) {
  struct sockaddr_in a = loopback();
  int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
  if (s < 0) return -1;
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  if (bind(s, (struct sockaddr*)&a, sizeof a) || listen(s, 2) || fcntl(s, F_SETFL, O_NONBLOCK)) {
    close(s);
    return -1;
  }
  return s;
}

// PID of SceShellUI, or 0. Rest mode and UI restarts give it a new one.
static int shellui_pid(void) {
  int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
  size_t len = 0;
  if (sysctl(mib, 4, NULL, &len, NULL, 0)) return 0;
  char* buf = malloc(len);
  if (!buf) return 0;
  int pid = 0;
  if (!sysctl(mib, 4, buf, &len, NULL, 0)) {
    for (char* at = buf; at < buf + len;) {
      struct kinfo_proc* p = (void*)at;
      if (p->ki_structsize <= 0 || p->ki_structsize > buf + len - at) break;
      at += p->ki_structsize;
      if (!strcmp(p->ki_comm, "SceShellUI")) { pid = p->ki_pid; break; }
    }
  }
  free(buf);
  return pid;
}

// Only the exact stop word counts: a web page or port scan must not stop us.
static int is_stop(int c) {
  char buf[sizeof STOP_WORD - 1];
  struct timeval limit = {1, 0};
  fcntl(c, F_SETFL, 0);
  setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
  return recv(c, buf, sizeof buf, MSG_WAITALL) == (ssize_t)sizeof buf &&
         !memcmp(buf, STOP_WORD, sizeof buf);
}

static int64_t seconds(clockid_t id) {
  struct timespec t = {0};
  clock_gettime(id, &t);
  return t.tv_sec;
}

static void* run(void* arg) {
  int fd = *(int*)arg;
  int ui = shellui_pid(), slept = 0;
  int patched_ui = 0;  // the ShellUI we patched, 0 if none
  struct schedule plan;
  sched_start(&plan, ui, seconds(CLOCK_MONOTONIC), seconds(CLOCK_REALTIME));
  note_log("started", ui);
  for (;;) {
    // Walk the process list only when the known ShellUI is gone.
    if (!ui || (kill(ui, 0) && errno == ESRCH)) ui = shellui_pid();
    int due = sched_tick(&plan, ui, seconds(CLOCK_MONOTONIC), seconds(CLOCK_REALTIME), &slept);
    if (slept) {
      note_log("woke", ui);
      if (fd >= 0) close(fd);  // rest mode leaves the socket dead
      fd = -1;
      ui = shellui_pid();      // the old PID may belong to another process now
    }
    if (fd < 0) fd = open_listener();
    int c = fd < 0 ? -1 : accept(fd, NULL, NULL);
    if (c >= 0) {
      int stop = is_stop(c);
      close(c);
      if (stop) {
        // Restore only what we patched: a restarted ShellUI is already clean.
        if (patched_ui && patched_ui == shellui_pid())
          notify(patch(1) == 1 ? "Fullscreen stopped; restore failed, reboot to restore"
                               : "Fullscreen stopped, browser restored");
        else
          notify("Fullscreen stopped, nothing to restore");
        close(fd);
        return NULL;
      }
    }
    // A wake may have just replaced ui, so tick once more before patching.
    if (due && !slept) {
      int rc = patch(0);
      sched_result(&plan, rc, seconds(CLOCK_MONOTONIC));
      if (rc != 1) {  // the patcher itself is silent on success
        patched_ui = shellui_pid();
        notify("Fullscreen applied. Reopen the browser");
      }
      if (rc == 1 && !plan.tries)
        notify("Fullscreen failed 3 times. See /data/web-browser-fullscreen.ini");
      sched_clock(&plan, seconds(CLOCK_MONOTONIC), seconds(CLOCK_REALTIME));
    }
    sleep(1);
  }
}

int main(void) {
#ifdef STOP
  // A running resident may be mid-patch: leave its safety lock alone.
  if (!ask_stop())
    notify(unlink(MARKER) == 0 ? "Fullscreen safety lock cleared"
                               : "Fullscreen resident is not running");
  return 0;
#else
  (void)ask_stop;
  if (!BrowserPatchSupports(kernel_get_fw_version())) {
    notify("Fullscreen: this firmware is not supported");
    return 1;
  }
  static int listener;
  listener = open_listener();
  if (listener < 0) {
    notify("Fullscreen resident: already running or port busy");
    return 1;
  }
  if (!access(MARKER, F_OK)) {
    notify("Fullscreen not started: last patch did not finish. Send resident-stop to unlock");
    return 1;
  }
  // Let the sender (nc) finish: the resident never exits on its own.
  int null = open("/dev/null", O_RDWR);
  if (null >= 0) { dup2(null, 0); dup2(null, 1); dup2(null, 2); if (null > 2) close(null); }
  signal(SIGCHLD, SIG_DFL);  // the patch uses ptrace and waitpid
  signal(SIGPIPE, SIG_IGN);
  pthread_attr_t attr;
  pthread_t t;
  // The patcher keeps large tables on the stack.
  if (pthread_attr_init(&attr) || pthread_attr_setstacksize(&attr, 2 * 1024 * 1024) ||
      pthread_create(&t, &attr, run, &listener)) {
    notify("Fullscreen resident: could not start");
    return 1;
  }
  pthread_join(t, NULL);
  return 0;
#endif
}
