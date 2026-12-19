# Minimal Makefile so `make install` works for the AppArmor profile (M4).
# M6 owns the final Makefile; merge or replace this one as needed.
CC      = gcc
CFLAGS  = -Wall -Wextra -Werror
LDLIBS  = -lseccomp
PREFIX  = /usr/local
PROFILE = usr.local.bin.confined_d

# M5's extra probes; picked up automatically once that branch is merged.
EXTRA = $(wildcard tests/additional_tests.c)

SRC  = confined_d.c confine.c probes.c $(EXTRA)
HDRS = confine.h common.h probes.h $(wildcard tests/additional_tests.h)

all: confined_d run_tests

confined_d: $(SRC) $(HDRS)
	$(CC) $(CFLAGS) -o $@ $(SRC) $(LDLIBS)

# Exactly the build line at the top of harness/run_tests.c (the harness is
# not ours, and the grader may drop in their own probes.c).
run_tests: harness/run_tests.c probes.c probes.h
	$(CC) -Wall -Wextra -o $@ harness/run_tests.c probes.c

# The profile only attaches to this exact path, so the binary must live here.
# apparmor_parser -r loads (or reloads) it in enforce mode.
install: confined_d
	install -m 0755 confined_d $(PREFIX)/bin/confined_d
	install -m 0644 policy/$(PROFILE) /etc/apparmor.d/$(PROFILE)
	apparmor_parser -r /etc/apparmor.d/$(PROFILE)

uninstall:
	-apparmor_parser -R /etc/apparmor.d/$(PROFILE)
	rm -f /etc/apparmor.d/$(PROFILE) $(PREFIX)/bin/confined_d

# Load (or reload) the profile straight from the repo. ./confined_d switches
# into it at startup step 8, and aborts if it is not loaded, so `sudo make
# test` must never run without it. Installing the binary is not needed.
load-profile:
	apparmor_parser -r policy/$(PROFILE)

test: all load-profile
	./run_tests

clean:
	rm -f confined_d run_tests

.PHONY: all install uninstall load-profile test clean
