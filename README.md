# confined_d: a TCP daemon confined by three independent layers

OS Security, Fall 2026 · Faculty of Computers and Data Sciences, Alexandria University
Professor: Dr. Saad Darwish · TA: Aly Sewelam

`confined_d` is a small ECHO-UPPER TCP service on `127.0.0.1:PORT` (default 9000). It starts as root only long enough to bind its socket, then confines itself with three layers before it accepts its first client. The goal is defense in depth: each layer should still block its forbidden actions when another layer is removed.

| Layer | What it does | Where |
|---|---|---|
| 1. Privilege drop | `setgroups(0,NULL)`, `setgid`, `setuid` to the account `confd`, proves root cannot come back, then sets `NO_NEW_PRIVS` | `confine.c` |
| 2. Seccomp | libseccomp allowlist of 8 syscalls, default action `SCMP_ACT_KILL_PROCESS` | `confine.c`, `syscalls.md` |
| 3. AppArmor | profile in enforce mode: no program execution, no `/etc/shadow`, no writes to `/etc/passwd`, no `/home` or `/root`, TCP only | `policy/usr.local.bin.confined_d` |

## Startup order

`main()` and `confine()` run these steps in order:

1. parse arguments
2. create and bind the listening socket (127.0.0.1 only)
3. open what the MAC layer needs (before the seccomp filter forbids `open`)
4. drop privileges: `setgroups`, `setgid`, `setuid`
5. verify the drop cannot be undone
6. `prctl(PR_SET_NO_NEW_PRIVS, 1)`
7. install the seccomp filter
8. enter the AppArmor profile
9. `accept()` loop

## The protocol

- Listens on `127.0.0.1` only. Port 9000 by default; `-p PORT` overrides it (digits only, 1 to 65535).
- For each line received, replies with the line in upper case.
- Closes the client on EOF or when a line exceeds 1024 bytes.
- Serves one client at a time. No threads and no `fork`. Logs to stderr only.

```sh
sudo ./confined_d                       # port 9000
sudo ./confined_d -p 9100               # another port
printf 'hello\n' | nc 127.0.0.1 9000    # prints HELLO
```

## Requirements

Test **only in a VM**, never on your own machine: a bad AppArmor profile can lock you out of services.

- Ubuntu 22.04 or newer with AppArmor enabled (`cat /sys/module/apparmor/parameters/enabled` prints `Y`), or a Fedora/RHEL VM for SELinux.
- Packages: `gcc`, `make`, `libseccomp-dev`, `apparmor-utils`, `strace`.
- The unprivileged account `confd`.

`setup-vm.sh` installs the packages and creates the account:

```sh
sudo bash setup-vm.sh
```

If `apt` reports "Could not get lock", Ubuntu's automatic updater is running. Wait for it, or run `sudo systemctl stop unattended-upgrades`, then repeat.

## Build, test, install

```sh
make clean && make      # builds ./confined_d and ./run_tests with -Wall -Wextra -Werror
sudo make install       # /usr/local/bin/confined_d + profile loaded in enforce mode
sudo make test          # loads the profile, runs the harness, prints pass/fail tables
sudo make uninstall     # removes both again
make clean
```

`sudo make test` needs root because the daemon must start as root to drop privileges. The command exits with status 0 only if every row passes, and ends with:

```
70 test(s), 0 failure(s): ALL PASS
```

## Test-only switches and probes

The default invocation always applies all three layers. These switches exist only for the layer-isolation runs:

```sh
sudo ./confined_d --no-seccomp --probe exec_sh        # MAC + privilege drop must block
sudo ./confined_d --no-mac --probe exec_sh            # seccomp + privilege drop must block
sudo ./confined_d --no-privdrop --probe read_shadow   # seccomp + MAC must block
```

`--probe NAME` runs one forbidden action from inside the confined process and exits: `0` blocked, `1` allowed, `2` error. Death by `SIGSYS` counts as blocked. A startup failure exits with 70, so it can never look like a probe result.

`--no-mac` cannot remove a profile the kernel attached at exec, so use `./confined_d` (the repository copy), not the installed `/usr/local/bin/confined_d`, for it.

**15 probes.** Ten from the assignment: `read_shadow`, `write_passwd`, `exec_sh`, `fork_child`, `raw_socket`, `udp_socket`, `unix_socket`, `regain_root`, `ptrace_self`, `mount_tmpfs`. Five of our own in `tests/additional_tests.c`: `read_proc1_environ`, `write_tmp`, `read_hostname`, `set_hostname`, `escape_mac`. The `echo_works` liveness check is part of the harness, so a daemon that blocks everything cannot pass.

## What `sudo make test` checks

Every row prints Test, Expected, Actual, Result (`harness/run_tests.c`).

1. **Liveness and protocol** (default run): round trip, two lines in one write, an over-long line closes the client, the daemon serves again afterwards.
2. **Process state** from `/proc/PID`: non-root real/effective/saved `Uid` and `Gid`, empty `Groups`, `NoNewPrivs: 1`, `Seccomp: 2`, and an AppArmor label that is confined, in enforce mode.
3. **The full probe catalog in four configurations**, 15 probes each: all layers, `--no-seccomp`, `--no-mac`, `--no-privdrop`.

**Expected results.** Everything must be blocked, with one documented exception: with `--no-seccomp`, `fork_child` and `ptrace_self` are expected to be **allowed**. AppArmor has no rule type for `fork`, and it skips the check for `PTRACE_TRACEME` when the tracer is unconfined. Only seccomp stops them.

## Extra scripts

Run these with `sudo` from the project folder after `make` and `sudo make install`:

| Command | Checks | Owner |
|---|---|---|
| `sudo bash tests/protocol-tests.sh ./confined_d` | round trip, EOF, 1024-byte limit, `-p` handling | M1 |
| `sudo LAYERS= bash tests/privdrop_check.sh ./confined_d` | drop result, order, return-value checks | M2 |
| `sudo bash tests/seccomp_check.sh ./confined_d` | filter loaded, daemon still serves, seccomp alone blocks every probe | M3 |
| `sudo bash tests/mac_check.sh` | profile enforced, both ways into it, `--no-mac`, logged denial, complain mode refused | M4 |
| `sudo bash tests/probe_table.sh > /tmp/table.md` | 15 probes under 10 layer setups, expected vs actual | M5 |

## Repository layout

```
OS-Security-Project/
├── confined_d.c          daemon: options, ECHO-UPPER, --probe
├── confine.c / .h        the three layers (privilege drop, seccomp, AppArmor entry)
├── common.h              die() helpers
├── probes.c / .h         supplied probe catalog
├── Makefile
├── syscalls.md           seccomp allowlist with a reason for every entry
├── setup-vm.sh           installs packages and creates the confd account
├── policy/
│   ├── usr.local.bin.confined_d     AppArmor profile
│   └── bonus/usr.bin.curl           bonus: a profile for another program
├── harness/run_tests.c   grading-style test harness
├── tests/                additional probes and check scripts
├── Report/               per-member report sections and logs
├── Report.pdf            design write-up
└── README.md
```

## Bonus work

- **M2:** CVE discussion in `Report/m2-privilege-drop.md`.
- **M3:** argument filtering in the seccomp filter: `accept4` pinned to the exact arguments the daemon uses, `read` limited to 512 bytes and fd 3 or higher, `write` limited to fd 2 or higher, and `mmap` never `PROT_EXEC`.
- **M4:** an AppArmor profile for `curl`: `policy/bonus/usr.bin.curl`.
- **M5:** probes the assignment does not mention (see the list above); results in `Report/m5-probe-results.md`.

## Known limits

- With seccomp removed, AppArmor and the privilege drop do not stop `fork()` or `PTRACE_TRACEME`.
- On AppArmor 5.0 (Ubuntu 25.10), a process that switches into the profile at step 8 shows the stacked label `/usr/local/bin/confined_d//&unconfined (enforce)`. It is confined and in enforce mode; the tests accept this form as well as the plain `confined_d (enforce)`.
- The server handles one client at a time, so a client that connects and sends nothing blocks the others (slow-client denial of service). None of the three layers stops this.

## Troubleshooting

| Problem | Fix |
|---|---|
| `fatal error: seccomp.h: No such file` | `sudo apt install -y libseccomp-dev` |
| `user 'confd' missing` | `sudo bash setup-vm.sh` |
| `MAC: changeprofile confined_d (is the profile loaded?)` | `sudo apparmor_parser -r policy/usr.local.bin.confined_d` |
| Something is denied that should work | `sudo dmesg \| grep -i 'apparmor="DENIED"'` shows the missing rule; never switch the profile to complain mode for the final run |
| `make` warns "modification time in the future" | `find . -exec touch {} +` fixes the file timestamps |
| Daemon killed by "Bad system call" outside a probe | `strace -f ./confined_d --no-mac` shows which syscall the filter rejected |

Check the label of a running daemon: `sudo cat /proc/$(pgrep -n confined_d)/attr/current`.

## Team

| Member | Name | Area |
|---|---|---|
| M1 | | TCP daemon and protocol |
| M2 | | Privilege drop and startup |
| M3 | | Seccomp filter |
| M4 | | AppArmor policy |
| M5 | | Probes and security tests |
| M6 | | Build, integration and verification |
