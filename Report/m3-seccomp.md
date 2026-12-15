# Seccomp filter (Member 3)

## Design

The filter is built with libseccomp in `install_seccomp()` (`confine.c`) and loaded at startup step 7, after the privilege drop is verified and `NO_NEW_PRIVS` is set, and before the first `accept()`. It uses `seccomp_init`, `seccomp_rule_add`, `seccomp_load`, then `seccomp_release`.

**Default action: `SCMP_ACT_KILL_PROCESS`.** A syscall outside the allowlist means the process is no longer running the code we wrote. Returning `EPERM` would let injected code ignore the error and try another route; killing it with `SIGSYS` ends the attack, and the harness reads that as BLOCKED. The cost is that a missing entry crashes the daemon, so the list was found by tracing real client sessions with `strace -f`, and the daemon is tested with the filter active.

**Allowlist (8 syscalls; full reasons in `syscalls.md`).** `accept4`, `read`, `write`, `close`, `exit_group`, plus `brk`, `mmap`, `munmap` as a memory margin. Nothing else is allowed: no `execve`/`execveat`, no `fork`/`clone`, no `socket`, no `open`/`openat`, no `ptrace`, no `mount`, no setuid family.

**Argument filtering (bonus).** `accept4` is pinned to `addr=NULL, addrlen=NULL, SOCK_CLOEXEC` (exactly what the daemon calls); `read` is limited to fd >= 3 and 512 bytes; `write` to fd >= 2; `close` to fd >= 3; `mmap` may not request `PROT_EXEC`, so new memory cannot become executable.

## Why `NO_NEW_PRIVS` is required before an unprivileged seccomp load

Loading a filter normally needs `CAP_SYS_ADMIN`. After the privilege drop the daemon has no capabilities, so `seccomp_load` would fail with `EACCES`. The kernel allows an unprivileged process to install a filter only if `NO_NEW_PRIVS` is already set, because that bit guarantees the process can never gain privilege through `execve`. Without that rule, an attacker could install a filter that makes a setuid-root program fail at a security-critical call (for example a failing `setuid`) and then run it, tricking it into continuing with root rights. (libseccomp also sets the bit by default when loading, but the daemon sets and verifies it explicitly in step 6.)

## Evidence

Test script: `tests/seccomp_check.sh` (log: `Report/m3-seccomp-test-log.txt`).

| Check | Result |
|---|---|
| `/proc/<pid>/status` | `Seccomp: 2`, `NoNewPrivs: 1`, non-root IDs, empty Groups |
| Echo round trip with the filter loaded | `hello`, `world` returned as `HELLO`, `WORLD`; daemon survives an overlong line and a second client |
| Seccomp as the only layer (`--no-privdrop --no-mac`) | all 10 forbidden probes killed by `SIGSYS` |
| Control (`--no-seccomp --no-mac`) | `exec_sh`, `fork_child`, `udp_socket`, `unix_socket` are allowed, so the filter is what blocks them |
