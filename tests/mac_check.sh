#!/usr/bin/env bash
# M4 AppArmor checks for confined_d.   Usage (as root, from the repo root,
# after `make` and `sudo make install`):
#   sudo bash tests/mac_check.sh
# 1. the profile is loaded in enforce mode
# 2. both ways into the profile work: the installed binary (attached at exec)
#    and the repo copy ./confined_d (switches itself in at step 8)
# 3. --no-mac really means no MAC for the repo copy
# 4. AppArmor alone blocks root, and the block is logged
# 5. the daemon refuses to run if the profile is in complain mode
set -u
INSTALLED=/usr/local/bin/confined_d
REPO=./confined_d
PROFILE=/etc/apparmor.d/usr.local.bin.confined_d
PORT="${TEST_PORT:-9500}"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf 'PASS  %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf 'FAIL  %s\n' "$1"; }
[ "$(id -u)" -eq 0 ] || { echo "run as root (the daemon must start as root)"; exit 2; }
[ -x "$INSTALLED" ] && [ -x "$REPO" ] && [ -f "$PROFILE" ] || { echo "run make && sudo make install first"; exit 2; }

# Starts the daemon on $PORT and prints "label|reply" for it.
label_and_echo() {
    "$@" -p "$PORT" 2>/dev/null &
    local pid=$!
    for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/"$PORT") 2>/dev/null && break; sleep 0.1; done
    local label reply
    label=$(tr -d '\0' < /proc/$pid/attr/current 2>/dev/null)
    reply=$(printf 'hi\n' | timeout 3 nc -q1 127.0.0.1 "$PORT")
    kill $pid 2>/dev/null; wait $pid 2>/dev/null
    echo "$label|$reply"
}

echo "== 1. profile loaded in enforce mode =="
grep -qx "$INSTALLED (enforce)" /sys/kernel/security/apparmor/profiles \
    && ok "$INSTALLED is loaded in enforce mode" || bad "profile not loaded in enforce mode"

echo
echo "== 2. both ways into the profile =="
r=$(label_and_echo "$INSTALLED")
[ "$r" = "$INSTALLED (enforce)|HI" ] && ok "installed binary: attached at exec, echo works" || bad "installed binary: got '$r'"
r=$(label_and_echo "$REPO")
case "$r" in
    "$INSTALLED (enforce)|HI"|"$INSTALLED//&unconfined (enforce)|HI")
        ok "repo copy: switched in at step 8, echo works" ;;
    *) bad "repo copy: got '$r'" ;;
esac
echo
echo "== 3. --no-mac =="
r=$(label_and_echo "$REPO" --no-mac)
[ "$r" = "unconfined|HI" ] && ok "repo copy --no-mac runs unconfined" || bad "repo copy --no-mac: got '$r'"
r=$(label_and_echo "$INSTALLED" --no-mac)
[ "$r" = "$INSTALLED (enforce)|HI" ] && ok "installed --no-mac is still confined (kernel attaches at exec)" || bad "installed --no-mac: got '$r'"

echo
echo "== 4. AppArmor alone blocks root, and logs it =="
# The kernel rate-limits audit lines in dmesg ("kauditd_printk_skb: N
# callbacks suppressed"), so right after a busy test run a line can be
# dropped. Try a few times, with a fresh 5 second window each time.
logged=no
for try in 1 2 3; do
    before=$(dmesg | grep -c 'apparmor="DENIED".*name="/etc/shadow"')
    "$INSTALLED" -p "$PORT" --no-privdrop --no-seccomp --probe read_shadow 2>/dev/null
    rc=$?
    sleep 0.5
    after=$(dmesg | grep -c 'apparmor="DENIED".*name="/etc/shadow"')
    [ "$after" -gt "$before" ] && { logged=yes; break; }
    sleep 5
done
[ $rc -eq 0 ] && ok "root, MAC only: read_shadow blocked (exit 0)" || bad "root, MAC only: read_shadow exit $rc"
[ $logged = yes ] && ok "the block shows up as apparmor=\"DENIED\" in the kernel log" || bad "no DENIED line for /etc/shadow"
"$REPO" -p "$PORT" --no-privdrop --no-seccomp --no-mac --probe read_shadow 2>/dev/null
rc=$?
[ $rc -eq 1 ] && ok "control, no layers: root reads /etc/shadow (exit 1)" || bad "control: read_shadow exit $rc (expected 1)"

echo
echo "== 5. complain mode is refused =="
trap 'apparmor_parser -r "$PROFILE"' EXIT          # always put enforce back
apparmor_parser -C -r "$PROFILE" >/dev/null
timeout 5 "$INSTALLED" -p "$PORT" 2>/dev/null
rc=$?
[ $rc -eq 2 ] && ok "installed binary refuses to start in complain mode (exit 2)" || bad "installed binary in complain mode: exit $rc"
timeout 5 "$REPO" -p "$PORT" 2>/dev/null
rc=$?
[ $rc -eq 2 ] && ok "repo copy refuses to switch into a complain-mode profile (exit 2)" || bad "repo copy in complain mode: exit $rc"
apparmor_parser -r "$PROFILE" >/dev/null
grep -qx "$INSTALLED (enforce)" /sys/kernel/security/apparmor/profiles \
    && ok "profile back in enforce mode" || bad "profile is NOT back in enforce mode"

echo
echo "RESULT: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
