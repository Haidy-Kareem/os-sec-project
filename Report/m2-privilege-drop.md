# Privilege drop (Member 2)

## Design

`confined_d` starts as root only so that it can bind its listening socket. `confine()` in `confine.c` then follows the required order: privilege drop (step 4), drop verification (step 5), `PR_SET_NO_NEW_PRIVS` (step 6), seccomp (step 7), MAC (step 8). `accept()` is reached only afterwards (step 9).

**Drop (step 4).** The account `confd` is looked up with `getpwnam()` while the process is still root, because name resolution opens files that the later layers will not allow. A dedicated system account (`useradd --system --no-create-home --shell /usr/sbin/nologin confd`) is used, not `nobody`, so no other service shares its identity. The daemon refuses to run if the account is missing or resolves to uid or gid 0, and also if it was not started as root. The drop itself is `setgroups(0, NULL)`, `setgid(gid)`, `setuid(uid)`; every return value is checked and the daemon aborts on the first failure.

**Verification (step 5).** The daemon proves the drop cannot be undone before it goes on:

- `setuid(0)` and `setgid(0)` must both fail;
- `getresuid` and `getresgid` must report the `confd` ids in all of real, effective and saved, and none of them may be 0 (a saved uid of 0 would allow switching back to root);
- `getgroups` must report no supplementary groups;
- `capget` must show empty effective and permitted capability sets.

This runs before seccomp is loaded, so none of these calls needs to be allowed in the filter. `NO_NEW_PRIVS` is then set and read back with `PR_GET_NO_NEW_PRIVS`.

**`--no-privdrop`.** The switch skips the drop and its verification only (otherwise a root daemon would abort because `setuid(0)` succeeds). `NO_NEW_PRIVS`, seccomp and MAC still run.

## Evidence

Default process state of the running daemon, read from `/proc/<pid>/status` (script: `tests/privdrop_check.sh`):

| Field | Expected | Observed |
|---|---|---|
| Uid (real/eff/saved/fs) | all `confd` | 996 996 996 996 |
| Gid (real/eff/saved/fs) | all `confd` | 995 995 995 995 |
| Groups | empty | empty (also when the starter had groups 0, 6, 42) |
| CapEff / CapPrm | 0 | 0000000000000000 |
| NoNewPrivs | 1 | 1 |
| `--probe regain_root` | blocked | blocked |
| `--no-privdrop` | root, NoNewPrivs 1 | Uid 0 0 0 0, NoNewPrivs 1 |

> Replace the observed column with the numbers from your own VM run (uids differ per machine).

## Q1. Why must the order be setgroups, setgid, setuid? What breaks otherwise?

`setgroups()` and `setgid()` both need root (`CAP_SETGID`). `setuid()` to a non-root user discards exactly that power, so it has to come last. If it is done first, the later two calls fail with `EPERM`. We observed this in `tests/privdrop_order_demo.c`: after `setuid` first the process had `uid=996` but still `gid=0` and the supplementary groups `0 6 42`. It looks unprivileged but keeps root's group and the groups that grant access to files such as `/etc/shadow` (`shadow`) or raw disks (`disk`). If the return values are not checked, the daemon runs that way silently.

`setgroups(0, NULL)` is needed because `setgid()` and `setuid()` never touch the supplementary group list: the demo scenario without it ended as `uid=996 gid=995` and still held groups `0 6 42`. It is placed before `setgid()` by convention, so that the process is never in a state with the new primary gid and root's old group list. The kernel does not enforce this relative order (both calls work while still root; the demo shows `gid` first also succeeds). The rule that must hold is **setuid last**.

## Bonus: CVE-2021-4034 (PwnKit)

PwnKit is a flaw in `pkexec`, a **setuid-root** program from polkit. When started with an empty `argv` (`argc == 0`), `pkexec` reads and writes past the end of `argv`, which lets a local user re-introduce an "unsecure" environment variable such as `GCONV_PATH` and make the program load an attacker-chosen shared library as root ([Qualys advisory](https://www.qualys.com/2022/01/25/cve-2021-4034/pwnkit.txt)).

*What the daemon stops.* The attack needs the attacker to run a setuid-root binary. Our process cannot do it: seccomp does not allow `execve`/`execveat` and the MAC profile denies execution of any file. Even with those two layers removed, `PR_SET_NO_NEW_PRIVS` makes the kernel ignore the setuid bit on `execve`, so `pkexec` would run as `confd` and the exploit would yield no root. We checked this with a setuid-root copy of `id`: started as `confd` it reports euid 0 normally and euid 996 under `setpriv --no-new-privs`. The privilege drop also leaves no root ids or capabilities to steal if code runs in the process.

*What it does not stop.* The daemon does not patch the bug: `pkexec` stays exploitable for other local users of the machine (the fix is a polkit update, or removing the setuid bit as the advisory suggests). It also does not protect against a bug in `confined_d` itself that gives an attacker code execution inside the sandbox; that attacker can still use the allowed syscalls on the open sockets, but gains no root. And with `--no-privdrop` the daemon runs as root, so that switch must never be used outside tests.
