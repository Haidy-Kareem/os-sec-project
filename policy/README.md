# AppArmor profile (M4)

Run all of this **inside the VM only**, never on your own machine.
A bad profile can stop services from starting.

Tested on Kali Linux (kernel 7.1.5, AppArmor parser 5.0.2). The task sheet
asks for Ubuntu 22.04+, which uses the same AppArmor, so do one final run there.

## 1. Build, load and test

```sh
sudo ./setup-vm.sh          # packages + the confd account (once, Ubuntu)
make
sudo make test              # loads policy/ profile, then runs the harness
sudo make install           # optional: binary -> /usr/local/bin, profile -> /etc/apparmor.d
sudo bash tests/mac_check.sh
```

`sudo make test` runs `apparmor_parser -r policy/usr.local.bin.confined_d`
first (the `load-profile` target), so the harness never runs without the
profile. `make install` is only needed for the installed binary and for
`tests/mac_check.sh` / `tests/probe_table.sh`.

`sudo aa-status | grep confined_d` must list `/usr/local/bin/confined_d` under
**profiles are in enforce mode**. If it is under complain mode:
`sudo aa-enforce /etc/apparmor.d/usr.local.bin.confined_d`.

After editing the profile, reload it with `sudo make load-profile` (or
`sudo make install`).

## 2. How the daemon gets the profile

- `/usr/local/bin/confined_d` (installed): the kernel attaches the profile at
  exec, by path. `enter_mac()` checks the label at step 3.
- `./confined_d` (repo copy, what the harness runs): nothing attaches, so
  `enter_mac()` switches into the profile itself at step 8 by writing
  `changeprofile /usr/local/bin/confined_d` to `/proc/self/attr/current`
  (the file is opened before seccomp is loaded). The kernel only accepts that
  write if the profile is loaded, so a short or failed write aborts startup.

Either way the running daemon ends up with the same label.

## 3. Check the confined label

```sh
sudo /usr/local/bin/confined_d &
sleep 0.5
PID=$(pidof confined_d)
sudo cat /proc/$PID/attr/current
grep -E '^(Uid|Gid|Groups|NoNewPrivs|Seccomp|CapEff):' /proc/$PID/status
printf 'hello\n' | nc -q1 127.0.0.1 9000
sudo kill $PID
```

What we got in the VM:

```
/usr/local/bin/confined_d (enforce)
Uid:    998  998  998  998
Gid:    982  982  982  982
Groups:
CapEff: 0000000000000000
NoNewPrivs: 1
Seccomp:    2
HELLO
```

`tests/mac_check.sh` does all of this automatically, for both binaries.

## 4. Quick checks

| Command | Result in the VM |
|---|---|
| `sudo ./confined_d` (repo copy) | label `/usr/local/bin/confined_d (enforce)`, switched in at step 8 |
| `sudo ./confined_d --no-mac` | runs with label `unconfined`: the real "no MAC" run |
| `sudo /usr/local/bin/confined_d --no-privdrop --no-seccomp --probe read_shadow; echo $?` | `0`: AppArmor blocks it with EACCES even though the process is root |
| `sudo ./confined_d --no-privdrop --no-seccomp --no-mac --probe read_shadow; echo $?` | `1`: with no layers, root reads it |

Notes:
- `--no-mac` on the **installed** binary only skips the MAC step in our code.
  The kernel still attaches the profile at exec, so it stays confined.
- The profile has no `capability net_bind_service`, so the installed binary
  cannot listen on a port below 1024 (`-p 80` fails with "bind: Permission
  denied"). The daemon is meant for high ports like the default 9000.
  Kali is the exception: it sets `net.ipv4.ip_unprivileged_port_start=0`, so
  there anyone may bind low ports and `-p 80` works.

## 5. Logs and debugging

The important deny rules are `audit deny`, so every attempt is logged. Where
the lines end up depends on the system:

```sh
sudo dmesg | grep 'apparmor="DENIED"' | grep confined_d          # kernel ring buffer
sudo journalctl -k | grep 'apparmor="DENIED"'                    # systemd journal
sudo grep 'apparmor="DENIED"' /var/log/audit/audit.log           # if auditd is running
```

Example from the VM:

```
apparmor="DENIED" operation="open" class="file" profile="/usr/local/bin/confined_d" name="/etc/shadow"
apparmor="DENIED" operation="exec" class="file" profile="/usr/local/bin/confined_d" name="/usr/bin/dash"
```

If the daemon will not start under the profile, the same command shows which
rule is missing. Add only what the daemon really needs, reload, and keep the
profile in enforce mode for every test that goes into the report.

## 6. Bonus profile for another program: curl

`policy/bonus/usr.bin.curl` is a second profile, for `/usr/bin/curl`. It is
not installed or loaded by `make install` or `make test`, so it cannot affect
the daemon or the harness. It parses with `apparmor_parser -QT`; its
enforcement has **not** been run in the VM yet. Do that before the report
claims any result (the commands below show what to expect).

How it differs from the `confined_d` profile:

| | `confined_d` | `curl` |
|---|---|---|
| Role | Server: one listening TCP socket, never opens a file after startup | Client: resolves names, connects anywhere, reads certificates, writes downloads |
| Capabilities | Keeps `setuid` and `setgid`, because the installed binary drops privileges while already confined | A literal `deny capability,`. It never changes user or binds a low port, so no exception is needed |
| Network | IPv4 TCP only; `deny` UDP, raw and Unix | IPv4 and IPv6 TCP, plus the UDP and netlink that DNS needs (from `abstractions/nameservice`); `deny` raw and packet sockets for `inet`/`inet6` only |
| Files | Read three account files; everything else denied | Read CA certificates and `~/.curlrc`; write only under `~/Downloads`; `deny` `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.netrc`, `/etc/shadow` |
| How it gets the profile | Attached at exec, or `changeprofile` at step 8 | Attached at exec only. curl is started by the user's shell and never confines itself |
| Other layers | Privilege drop and seccomp stand behind it, so the profile can be tiny | Nothing stands behind it. The profile is the only control, so it must allow everything curl legitimately does and be written with more care |
| Built with | By hand, from the daemon's known behaviour | The usual workflow: load in complain mode, run curl on real URLs, read the log, add the missing rules, then enforce |

Two things only came out of writing it: a bare `deny network raw` would also
deny the netlink socket (type raw) that DNS lookups use, so the denies name
`inet` and `inet6`; and `abstractions/nameservice` pulls in `nis`, which allows
`net_bind_service`, so the literal `deny capability,` is what actually removes it.

Try it in the VM (all as root; use complain mode first):

```sh
sudo apparmor_parser -r policy/bonus/usr.bin.curl
sudo aa-complain /usr/bin/curl
mkdir -p ~/Downloads
curl -sS -o ~/Downloads/page.html https://example.com   # run a few real URLs, then:
sudo aa-logprof                                         # add anything legitimate that was missed
sudo aa-enforce /usr/bin/curl
```

Expected in enforce mode (confirm, then paste the real output into the report):

```sh
curl -sS -o ~/Downloads/page.html https://example.com   # works
curl -sS -o ~/.ssh/authorized_keys https://example.com  # fails: apparmor="DENIED" ... name=".../.ssh/authorized_keys"
sudo curl -sS file:///etc/shadow                        # fails even as root: apparmor="DENIED" name="/etc/shadow"
```
