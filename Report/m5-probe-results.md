# Probe results (Member 5)

## What we tested

Every probe runs inside the confined daemon (`--probe NAME`) after the full startup order: 0 = blocked, 1 = allowed, 2 = error. Before trusting the supplied probes we fixed three things. Only `EPERM`/`EACCES` now count as blocked. `raw_socket` asked for protocol 0, which the kernel refuses even for root, so it "passed" with no protection at all. And `mount_tmpfs` now unmounts if it ever succeeds. Fatal setup errors exit with 2, so a broken setup can never look ALLOWED.

We added five probes in `tests/additional_tests.c`, each a typical first move after taking over a service: `read_proc1_environ` (secrets in init's environment), `write_tmp` (staging tools), `read_hostname` (recon), `set_hostname` (a CAP_SYS_ADMIN action) and `escape_mac` (asking the kernel to drop our AppArmor profile). They live outside `probes.c`, so the build still works if the grader supplies their own probes.

**Results** (Kali, kernel 7.1.5, AppArmor 5.0.2). `tests/probe_table.sh` ran all 15 probes under 10 layer setups, and all 150 runs matched our predictions, errno included. With all three layers on, every probe is killed by `SIGSYS`. With any one layer removed, the other two still block everything except `fork_child` and `ptrace_self`. AppArmor has no rule for `fork`, and it cannot stop `PTRACE_TRACEME` because the tracer, our parent, is unconfined. A "no layers" control proves each probe really works. The course harness passes all 20 checks.

Testing also caught two flaky tests. The daemon wrote each reply in two pieces, so `echo_works` failed about two runs in three, and M1's protocol test expected two lines from one `recv()`. Both are fixed.

## One attack that still works: tying up the daemon

The daemon serves one client at a time and `read()` has no timeout. A client that connects and sends nothing holds it forever. This is the idea behind Slowloris (2009), which let one ordinary machine knock Apache servers offline. None of our layers can stop it, because nothing forbidden happens: `accept4` and `read` are exactly what we allow. In the VM, against the fully confined daemon:

```
$ sleep 6 | nc -q0 127.0.0.1 9000 &                # client 1: connects, sends nothing
$ printf 'hi\n' | timeout 3 nc -q1 127.0.0.1 9000  # client 2: no answer for 3 s
$ printf 'hi\n' | nc -q1 127.0.0.1 9000            # after client 1 leaves
HI
```

Confinement limits what an attacker can do *to the machine*, not whether the service stays up. Likewise, code running inside the daemon still owns the service itself: it can read other clients' data, answer anything, and write fake log lines to stderr.

**Fix idea (not done):** set `SO_RCVTIMEO` on the listening socket before confinement. We checked in the VM that accepted sockets inherit it, so no new syscall is needed after the filter: a silent client's `read()` fails after a few seconds and the daemon moves on.
