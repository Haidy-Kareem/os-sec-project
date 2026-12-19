# MAC policy (Member 4)

## Design

We use AppArmor (`policy/usr.local.bin.confined_d`, enforce mode). The profile is attached by path, so the kernel confines `/usr/local/bin/confined_d` from the moment it is executed. A copy run from elsewhere, like the harness's `./confined_d`, switches itself into the same profile at step 8 by writing `changeprofile` to `/proc/self/attr/current`, through a file opened before the seccomp filter. It first checks that the profile is loaded in enforce mode, and the installed binary aborts if its label is anything else.

The profile allows IPv4 TCP, reading the three files the `confd` lookup needs, and only `setuid` and `setgid`, because the installed daemon drops privileges while already confined. It denies running any program, `/etc/shadow`, writing `/etc/passwd`, `/home` and `/root`, and raw, UDP and Unix sockets. Everything else is denied by default. The deny rules are `audit deny`, so an intruder's first try at `/etc/shadow` lands in the kernel log.

## What each layer stops that the other two do not

| Layer | Only this layer covers |
|---|---|
| Privilege drop | Root's power itself. An attacker who got past both filters through a kernel bug would still be `confd`. |
| Seccomp | Syscalls AppArmor has no rule for: `fork` (and `ptrace(TRACEME)`, see Limits), plus rarely needed kernel interfaces such as `io_uring` and `bpf` that have had privilege-escalation bugs. |
| MAC | Rules the program cannot skip. The other two are things our code does to itself; the profile is applied by the kernel at exec, while the daemon is still root. |

## A case only MAC blocks

The startup window. From exec until step 7 the daemon is root and has no seccomp filter. A bug there (argument parsing, the user lookup) means root code with nothing in its way, except AppArmor. It is the same risk as nginx's master process, which stays root to bind port 80. We showed it in the VM with the other two layers off:

```
$ sudo /usr/local/bin/confined_d --no-privdrop --no-seccomp --probe read_shadow; echo $?
probe: /etc/shadow failed: errno 13 (Permission denied)
0                     <- blocked, even as root
$ sudo ./confined_d --no-privdrop --no-seccomp --no-mac --probe read_shadow; echo $?
1                     <- no layers: root reads it
```

The kernel log names the layer: `apparmor="DENIED" operation="open" profile="/usr/local/bin/confined_d" name="/etc/shadow"`. This only holds for the installed binary, because the step-8 switch comes after the window, so that is the one to deploy.

**Limits.** The profile keeps `setuid`/`setgid` and all IPv4 TCP. AppArmor cannot stop `fork`, or `ptrace(PTRACE_TRACEME)`: the tracer would be the unconfined parent, and the kernel skips the profile check for an unconfined tracer. Seccomp covers all of these. `tests/mac_check.sh` checks the label of both binaries, `--no-mac`, the logged denial and the refusal of complain mode. Tested on Kali (kernel 7.1.5, AppArmor 5.0.2); repeat the final run on Ubuntu 22.04+.

## Bonus: a profile for another program

`policy/bonus/usr.bin.curl` confines `curl`, the opposite case. `confined_d` is a server that opens no file after startup, so its profile denies nearly everything and has seccomp and the privilege drop behind it. curl is a client that needs outbound TCP, DNS (UDP and netlink), CA certificates and somewhere to write, and nothing stands behind its profile. So it writes only under `~/Downloads`, denies `~/.ssh` and `/etc/shadow`, and uses a literal `deny capability,`, since curl never drops privileges. A bare `deny network raw` would also have blocked the netlink socket DNS needs. *(Parsed only; run it in the VM before adding results.)*
