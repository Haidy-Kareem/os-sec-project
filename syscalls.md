# Seccomp allowlist (M3)

Filter: `install_seccomp()` in `confine.c`, loaded at startup step 7 (after the privilege drop and `NO_NEW_PRIVS`, before `accept()`).
Default action: `SCMP_ACT_KILL_PROCESS`. Any syscall not listed below kills the process with `SIGSYS`.

Why kill instead of `SCMP_ACT_ERRNO(EPERM)`: a denied call is a sign that the code is no longer the code we wrote, so it must not continue. With `EPERM`, injected code could ignore the error and try another route. The test harness reads death by `SIGSYS` as BLOCKED. The price is that a missing entry crashes the daemon, which is why every call below was found by tracing (`strace -f`) a real client session, and `tests/seccomp_check.sh` checks the daemon still serves clients.

## Allowed syscalls (8)

| Syscall | Argument restriction | Why the daemon needs it |
|---|---|---|
| `accept4` | `addr` = NULL, `addrlen` = NULL, `flags` = `SOCK_CLOEXEC` | Accept the next client on the listening socket (`serve()`). Pinned to exactly the call `confined_d.c` makes. |
| `read` | `fd` >= 3, `count` <= 512 | Read client bytes (`handle_client()` uses a 512-byte chunk). Never stdin. |
| `write` | `fd` >= 2 | Send the upper-cased reply to the client socket, and log lines to stderr (fd 2). Never stdin/stdout. |
| `close` | `fd` >= 3 | Close the client socket after EOF or an overlong line. |
| `exit_group` | none | Terminate: `exit()`, `_exit()` after a probe, and `die()` on errors. |
| `brk` | none | Safety margin: heap growth if libc allocates on an error path (`die()`, stdio). Not used in the traced session on glibc 2.39. |
| `mmap` | `prot` must not include `PROT_EXEC` | Safety margin for the allocator, as above. Mappings can never be made executable, so shellcode cannot be placed in new memory. |
| `munmap` | none | Pairs with `mmap`; frees a mapping. |

The last three were not needed in the traced run (the daemon works without them on glibc 2.39). They are kept only as a margin in case the VM's libc allocates memory somewhere we did not exercise. To remove them, delete the three `ALLOW` lines and run `tests/seccomp_check.sh`.

## Deliberately not allowed

| Syscall | Reason it is blocked |
|---|---|
| `execve`, `execveat` | The daemon never starts another program; blocks spawning a shell. |
| `fork`, `vfork`, `clone`, `clone3` | No new processes or threads after confinement. |
| `socket`, `connect`, `bind`, `listen` | The listening socket is created before confinement; no new sockets (raw, UDP, Unix). |
| `open`, `openat`, `creat` | No file access after confinement (`/etc/shadow`, `/etc/passwd`, log files). Files the daemon needs must be opened before step 7. |
| `setuid`, `setgid`, `setresuid`, `setgroups` (the setuid family) | The drop already happened and was verified before the filter; they must not work again. |
| `ptrace` | No tracing or inspecting of other processes. |
| `mount`, `umount2` | No filesystem changes. |
| `rt_sigaction`, `rt_sigreturn` | The daemon installs no signal handlers, so a handler can never run and never returns. Leaving `rt_sigreturn` out also removes the sigreturn-oriented-programming trick. |
| `poll`, `epoll_*` | Clients are served one at a time; no event loop is used. |
| `sendto`, `recvfrom` | `read` and `write` are enough on a connected stream socket. |
| `mprotect` | Not needed, and it could be used to make memory executable. |

Other architectures (32-bit or x32 syscall numbers) do not match the filter's architecture and fall to the default action, so they are killed too.

## Interface with the MAC layer (M4)

The filter does not allow `open`/`openat`. MAC entry (startup step 8) runs after the filter, so it cannot open `/proc/self/attr/...` itself. Options: rely on a profile attached to the binary at start (no syscall needed, check the label before step 7), or open the needed file descriptor before step 7 and use only `write` afterwards.
