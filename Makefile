# SPDX-License-Identifier: GPL-3.0-or-later
PS5_PAYLOAD_SDK ?= /opt/ps5-payload-sdk
SDK_GOALS := $(if $(MAKECMDGOALS),$(filter-out clean profile-tool opcodes jsc-hook schedule-test,$(MAKECMDGOALS)),all)
ifneq ($(strip $(SDK_GOALS)),)
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
endif

FULLSCREEN_DEBUG ?= 1
DEEP_DIAGNOSTICS ?= 1
CFLAGS := -Wall -Wextra -O2 -DEXPORT_FIXED_PROFILE=0
ifeq ($(FULLSCREEN_DEBUG),1)
CFLAGS += -g
endif
DIAG_FLAGS := -DDIAG_DEEP=$(DEEP_DIAGNOSTICS)
RELEASE_FLAGS := -DFULLSCREEN_LIVE_PLAN=0 -DFULLSCREEN_SAFE_SCAN=0
TEST_FLAGS := -DFULLSCREEN_LIVE_PLAN=1 -DFULLSCREEN_SAFE_SCAN=1
HOST_CC ?= cc
HEADERS := $(wildcard src/*.h)
SOURCES := src/main.c src/hbc_patch.c
LIBS := -lSceUserService -lSceSystemService
TEST_ELFS := web-browser-fullscreen-test.elf web-browser-restore-test.elf
NO_REFERENCE_ELFS := web-browser-fullscreen-no-reference.elf web-browser-restore-no-reference.elf
RESIDENT_SOURCES := resident.c browser_patch.c src/hbc_patch.c
RESIDENT_HEADERS := browser_patch.h schedule.h $(HEADERS)

.PHONY: all test no-reference resident schedule-test profile-tool opcodes jsc-hook clean
all: web-browser-fullscreen.elf web-browser-restore.elf

resident: resident-fullscreen.elf resident-stop.elf

resident-fullscreen.elf: $(RESIDENT_SOURCES) $(RESIDENT_HEADERS) Makefile
	$(CC) -O2 -w -Isrc -I. $(RESIDENT_SOURCES) -lkernel_sys -lSceSystemService -lSceUserService -o $@

resident-stop.elf: $(RESIDENT_SOURCES) $(RESIDENT_HEADERS) Makefile
	$(CC) -O2 -w -DSTOP -Isrc -I. $(RESIDENT_SOURCES) -lkernel_sys -lSceSystemService -lSceUserService -o $@

web-browser-fullscreen.elf: $(SOURCES) $(HEADERS) Makefile
	$(CC) $(CFLAGS) $(DIAG_FLAGS) $(RELEASE_FLAGS) -o $@ $(SOURCES) $(LIBS)

web-browser-restore.elf: $(SOURCES) $(HEADERS) Makefile
	$(CC) $(CFLAGS) $(DIAG_FLAGS) $(RELEASE_FLAGS) -DRESTORE=1 -o $@ $(SOURCES) $(LIBS)

test: $(TEST_ELFS) schedule-test

schedule-test: test_schedule.c schedule.h
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror test_schedule.c -o test_schedule
	./test_schedule

web-browser-fullscreen-test.elf: $(SOURCES) $(HEADERS) Makefile
	$(CC) $(CFLAGS) $(DIAG_FLAGS) $(TEST_FLAGS) -o $@ $(SOURCES) $(LIBS)

web-browser-restore-test.elf: $(SOURCES) $(HEADERS) Makefile
	$(CC) $(CFLAGS) $(DIAG_FLAGS) $(TEST_FLAGS) -DRESTORE=1 -o $@ $(SOURCES) $(LIBS)

no-reference: $(NO_REFERENCE_ELFS)

web-browser-fullscreen-no-reference.elf: $(SOURCES) $(HEADERS) Makefile
	$(CC) $(CFLAGS) $(DIAG_FLAGS) $(RELEASE_FLAGS) -DFULLSCREEN_NO_REFERENCE=1 -o $@ $(SOURCES) $(LIBS)

web-browser-restore-no-reference.elf: $(SOURCES) $(HEADERS) Makefile
	$(CC) $(CFLAGS) $(DIAG_FLAGS) $(RELEASE_FLAGS) -DFULLSCREEN_NO_REFERENCE=1 -DRESTORE=1 -o $@ $(SOURCES) $(LIBS)

profile-tool: src/profile_tool.c $(HEADERS)
	$(HOST_CC) -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -O2 -Isrc src/profile_tool.c -o profile-tool

opcodes:
	HOST_CC='$(HOST_CC)' python3 src/generate_opcodes.py

jsc-hook:
	python3 src/generate_jsc_hook.py

clean:
	$(RM) web-browser-fullscreen.elf web-browser-restore.elf web-browser-inspect.elf web-browser-inspect-test.elf $(TEST_ELFS) $(NO_REFERENCE_ELFS) resident-fullscreen.elf resident-stop.elf test_schedule profile-tool
