#!/usr/bin/env bash
# M2 bonus evidence for the PwnKit (CVE-2021-4034) discussion: PR_SET_NO_NEW_PRIVS
# makes the kernel ignore the setuid bit on execve, so a setuid-root program
# started by the confined daemon would NOT run as root, even with seccomp and
# AppArmor removed. Uses a setuid-root COPY of `id` (pkexec itself is never run).
#   sudo bash tests/pwnkit_nnp_check.sh
set -u
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf 'PASS  %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf 'FAIL  %s\n' "$1"; }
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 2; }
command -v setpriv >/dev/null || { echo "setpriv missing (package util-linux)"; exit 2; }
getent passwd confd >/dev/null || { echo "missing account confd: run sudo ./setup-vm.sh"; exit 2; }

# A directory that is not mounted nosuid and that confd can enter.
DIR=$(mktemp -d /var/tmp/pwnkit.XXXXXX); chmod 755 "$DIR"
trap 'rm -rf "$DIR"' EXIT
cp /usr/bin/id "$DIR/id_suid"
chown root:root "$DIR/id_suid"; chmod 4755 "$DIR/id_suid"
ls -l "$DIR/id_suid"

as_confd() { setpriv --reuid=confd --regid=confd --clear-groups "$@"; }

echo
echo "== setuid-root copy of id, started as confd =="
plain=$(as_confd "$DIR/id_suid" -u 2>/dev/null)
nnp=$(as_confd setpriv --no-new-privs "$DIR/id_suid" -u 2>/dev/null)
echo "effective uid, normal start:            $plain"
echo "effective uid, with NO_NEW_PRIVS (confd): $nnp"
confd_uid=$(id -u confd)

if [ "$plain" = "0" ]; then ok "control: without NO_NEW_PRIVS the setuid bit works (euid 0)"
else bad "control failed (euid '$plain'): this filesystem may be mounted nosuid"; fi
if [ "$nnp" = "$confd_uid" ]; then ok "with NO_NEW_PRIVS the setuid bit is ignored (euid $confd_uid = confd)"
else bad "NO_NEW_PRIVS did not stop the escalation (euid '$nnp')"; fi

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
