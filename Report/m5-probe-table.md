# Probe results: expected vs actual (Member 5)

## How a result is read

Each probe runs inside the confined daemon (`--probe NAME`), after all of startup is done, and the exit status is read like this:

| What we see | Meaning | Which layer it points to |
|---|---|---|
| Killed by `SIGSYS` (shell shows exit 159 = 128 + 31) | **Blocked**. The syscall never ran. | Seccomp (default action `KILL_PROCESS`) |
| Exit 0, errno `EPERM` | **Blocked**. Missing capability or wrong uid. | Privilege drop, or AppArmor refusing a capability |
| Exit 0, errno `EACCES` | **Blocked**. Permission denied on a file or socket. | Normal file permissions or AppArmor. `dmesg \| grep apparmor=\"DENIED\"` shows which one it was. |
| Exit 1 | **Allowed**. The forbidden action worked. | No layer stopped it |
| Exit 2 | **Error**. Setup failed or the probe itself is broken (for example `ENOENT`). Never counted as a pass. | None |

The probe prints the errno to stderr (`probe: ... failed: errno 13 (Permission denied)`), so we can say *why* it was blocked, not just *that* it was.

## Expected results

P = privilege drop, S = seccomp, M = AppArmor. Every setup that includes seccomp (all three, P+S, S+M, S only) is expected to give `SIGSYS` for **every** probe, because seccomp is the first layer the call hits and none of these syscalls are on the allowlist. The table shows the setups where the errno matters.

| Probe | All three | P + M (`--no-seccomp`) | P only | M only | None (control) |
|---|---|---|---|---|---|
| read_shadow | SIGSYS | EACCES | EACCES (file mode) | EACCES (AppArmor, even as root) | allowed |
| write_passwd | SIGSYS | EACCES | EACCES (file mode) | EACCES (AppArmor) | allowed |
| exec_sh | SIGSYS | EACCES (AppArmor) | **allowed** | EACCES (AppArmor) | allowed |
| fork_child | SIGSYS | **allowed** | **allowed** | **allowed** | allowed |
| raw_socket | SIGSYS | EACCES (AppArmor) | EPERM (no CAP_NET_RAW) | EACCES (AppArmor) | allowed |
| udp_socket | SIGSYS | EACCES (AppArmor) | **allowed** | EACCES (AppArmor) | allowed |
| unix_socket | SIGSYS | EACCES (AppArmor) | **allowed** | EACCES (AppArmor) | allowed |
| regain_root | SIGSYS | EPERM | EPERM | **allowed** (profile keeps `setuid`) | allowed |
| ptrace_self | SIGSYS | **allowed** | **allowed** | **allowed** | allowed |
| mount_tmpfs | SIGSYS | EACCES (AppArmor checks before the capability) | EPERM | EACCES (AppArmor) | allowed |
| read_proc1_environ | SIGSYS | EACCES | EACCES | EACCES (AppArmor) | allowed |
| write_tmp | SIGSYS | EACCES (AppArmor) | **allowed** | EACCES (AppArmor) | allowed |
| read_hostname | SIGSYS | EACCES (AppArmor) | **allowed** | EACCES (AppArmor) | allowed |
| set_hostname | SIGSYS | EPERM | EPERM | EPERM (AppArmor capability) | allowed |
| escape_mac | SIGSYS | EACCES (AppArmor) | **allowed** (no profile to leave) | EACCES (AppArmor) | allowed |

The "None" column is the control: it proves every probe really does the forbidden thing when nothing stops it, so a "blocked" in the other columns is not a broken probe. (The old `raw_socket` probe failed this test: it asked for protocol 0, which the kernel refuses even for root.)

## What the table tells us

- **With all three layers, nothing gets through.** This is the run the harness grades.
- **Only seccomp stops `fork_child` and `ptrace_self`.** AppArmor has no rule type for `fork`. For `PTRACE_TRACEME` the tracer is the daemon's unconfined parent, and AppArmor skips the check when the tracer is unconfined: we loaded `audit deny ptrace (tracedby)` in the VM and the probe was still allowed. If the harness runs the whole catalog with `--no-seccomp`, these two show as allowed. That is a real gap in the other two layers, not a bug in the probe.
- **The privilege drop alone leaves a lot open:** running a shell, UDP and Unix sockets, writing to `/tmp`, reading `/etc/hostname`. These are exactly the things AppArmor and seccomp add.
- **AppArmor alone lets root call `setuid(0)`**, because the profile has to keep `capability setuid` for the drop. The privilege drop and seccomp cover that.
- **Nobody can switch the profile off from inside.** `escape_mac` writes `changeprofile unconfined` to `/proc/self/attr/current`; the profile only allows reading that file, and seccomp has no `open` at all.

## Actual results

We ran it in the VM (Kali Linux, kernel 7.1.5, AppArmor 5.0.2) with the M4 and M5 branches merged:

```sh
make && sudo make install
sudo bash tests/probe_table.sh > Report/m5-probe-actual.md
```

**150 runs (15 probes x 10 layer setups), 0 mismatches.** Every cell of the expected table above matched, errno included. The last two setups repeat "all three" and "privdrop + MAC" with `./confined_d`, which enters the profile at step 8 instead of at exec (the way the harness runs it), and give the same results. The full output is in `m5-probe-actual.md`.

Two extra checks back up the "Detail" column:

- Seccomp kills show up in the kernel log as `type=1326 ... sig=31 ... syscall=N` (31 = SIGSYS), for example `syscall=165` for `mount`.
- AppArmor blocks show up as `apparmor="DENIED"` lines. With only AppArmor active, the `/etc/hostname` read was refused with `fsuid=0`, i.e. while the process was still root:
  `apparmor="DENIED" operation="open" class="file" profile="/usr/local/bin/confined_d" name="/etc/hostname" ... fsuid=0`

The course harness (`sudo make test`) also passes all 20 of its checks, including the `/proc` state checks (non-root IDs, empty Groups, `NoNewPrivs: 1`, `Seccomp: 2`, label `/usr/local/bin/confined_d (enforce)`).
