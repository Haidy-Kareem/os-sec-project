#!/usr/bin/env bash
# M5: runs every probe under every combination of layers and prints an
# expected vs actual table in Markdown (paste it into the report).
#
# Run in the VM only, as root, from the repo root, after the M4 and M5
# branches are merged and built (15 probes x 10 setups = 150 runs):
#     make && sudo make install
#     sudo bash tests/probe_table.sh > Report/m5-probe-actual.md
#
# How a result is read:
#   exit 159 = 128 + 31 = killed by SIGSYS: seccomp blocked the syscall
#   exit 0   = blocked: the call failed with EPERM or EACCES (errno from stderr)
#   exit 1   = ALLOWED: the forbidden action worked
#   exit 2   = error: setup failed or the probe itself is broken
set -u
INSTALLED=/usr/local/bin/confined_d     # the profile attaches here at exec
LOCAL=./confined_d                      # switches into the profile at step 8
                                        # (unless --no-mac); this is what the harness runs
# No -p: a probe run binds a free port by itself, so a daemon already
# running on 9000 does not get in the way.
ERR=$(mktemp)
trap 'rm -f "$ERR"' EXIT

[ "$(id -u)" -eq 0 ] || { echo "run as root (the daemon must start as root)"; exit 2; }
[ -x "$INSTALLED" ] || { echo "missing $INSTALLED: run sudo make install"; exit 2; }
[ -x "$LOCAL" ]     || { echo "missing $LOCAL: run make"; exit 2; }
grep -qx "$INSTALLED (enforce)" /sys/kernel/security/apparmor/profiles ||
    { echo "profile not loaded in enforce mode: run sudo make install"; exit 2; }

PROBES="read_shadow write_passwd exec_sh fork_child raw_socket udp_socket unix_socket
regain_root ptrace_self mount_tmpfs read_proc1_environ write_tmp read_hostname set_hostname
escape_mac"

# One line per layer setup: label | binary | flags | expected codes, one
# letter per probe in the order above: S = SIGSYS, B = blocked by errno,
# A = allowed. MAC runs use the installed binary (profile from exec); "no
# MAC" runs use the local build, because --no-mac cannot detach a profile the
# kernel attached at exec. The last two rows repeat two MAC setups with the
# local build, which gets the profile at step 8 instead: the harness way.
CONFIGS="all three layers|$INSTALLED||SSSSSSSSSSSSSSS
privdrop + MAC (--no-seccomp)|$INSTALLED|--no-seccomp|BBBABBBBABBBBBB
privdrop + seccomp (--no-mac)|$LOCAL|--no-mac|SSSSSSSSSSSSSSS
seccomp + MAC (--no-privdrop)|$INSTALLED|--no-privdrop|SSSSSSSSSSSSSSS
privdrop only|$LOCAL|--no-seccomp --no-mac|BBAABAABABBAABA
seccomp only|$LOCAL|--no-privdrop --no-mac|SSSSSSSSSSSSSSS
MAC only|$INSTALLED|--no-privdrop --no-seccomp|BBBABBBAABBBBBB
no layers (control)|$LOCAL|--no-privdrop --no-seccomp --no-mac|AAAAAAAAAAAAAAA
all three, repo copy|$LOCAL||SSSSSSSSSSSSSSS
privdrop + MAC, repo copy|$LOCAL|--no-seccomp|BBBABBBBABBBBBB"

# Runs one probe and prints "<letter> <how>", e.g. "B EACCES" or "S SIGSYS".
run_probe() {  # binary flags probe
    # shellcheck disable=SC2086
    timeout 5 "$1" $2 --probe "$3" >/dev/null 2>"$ERR"
    local rc=$? errno
    errno=$(sed -n 's/.*errno \([0-9]*\) .*/\1/p' "$ERR" | tail -1)
    case "$rc" in
        159) echo "S SIGSYS" ;;
        0)   case "$errno" in 1) echo "B EPERM" ;; 13) echo "B EACCES" ;; *) echo "B errno=$errno" ;; esac ;;
        1)   echo "A allowed" ;;
        124) echo "E timeout" ;;
        *)   echo "E exit=$rc: $(grep -v '^confined_d: ' "$ERR" | tail -1)" ;;
    esac
}

name() { case "$1" in S) echo SIGSYS ;; B) echo blocked ;; A) echo allowed ;; *) echo error ;; esac; }

FAIL=0
while IFS='|' read -r label bin flags expect; do
    echo
    echo "### $label"
    echo
    echo "Command: \`$bin ${flags:+$flags }--probe NAME\`"
    echo
    echo "| Probe | Expected | Actual | Detail | Match |"
    echo "|---|---|---|---|---|"
    i=0
    for p in $PROBES; do
        want=${expect:$i:1}
        read -r got how <<<"$(run_probe "$bin" "$flags" "$p")"
        ok=yes; [ "$got" = "$want" ] || { ok=NO; FAIL=$((FAIL+1)); }
        echo "| $p | $(name "$want") | $(name "$got") | $how | $ok |"
        i=$((i+1))
    done
done <<<"$CONFIGS"

echo
echo "Mismatches: $FAIL"
[ "$FAIL" -eq 0 ]
