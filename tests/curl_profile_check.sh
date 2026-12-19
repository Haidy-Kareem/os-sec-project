#!/usr/bin/env bash
# M4 bonus evidence: runs the curl AppArmor profile (policy/bonus/usr.bin.curl)
# in ENFORCE mode and checks what it claims. Offline: curl talks to a throw-away
# web server on 127.0.0.1. Run in the VM only, from the repo root:
#   sudo bash tests/curl_profile_check.sh [username]     (default: the user who ran sudo)
# The profile is loaded for the test and removed again at the end.
set -u
cd "$(dirname "$0")/.." || exit 2
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf 'PASS  %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf 'FAIL  %s\n' "$1"; }
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 2; }
command -v curl >/dev/null && command -v apparmor_parser >/dev/null || { echo "need curl and apparmor-utils"; exit 2; }
U="${1:-${SUDO_USER:-}}"
[ -n "$U" ] && [ "$U" != root ] || { echo "give a normal username: sudo bash tests/curl_profile_check.sh nour"; exit 2; }
H=$(getent passwd "$U" | cut -d: -f6)
PROFILE=policy/bonus/usr.bin.curl
PORT="${TEST_PORT:-9610}"
WWW=$(mktemp -d); echo "hello from the test server" > "$WWW/index.html"; chmod -R a+rX "$WWW"
made_ssh=0; [ -d "$H/.ssh" ] || { mkdir -m 700 "$H/.ssh"; chown "$U" "$H/.ssh"; made_ssh=1; }
cleanup() {
    kill "${SRV:-0}" 2>/dev/null
    apparmor_parser -R "$PROFILE" 2>/dev/null
    rm -rf "$WWW" "$H/Downloads/page.html" "$H/.ssh/probe_key"
    [ "$made_ssh" -eq 1 ] && rmdir "$H/.ssh" 2>/dev/null
}
trap cleanup EXIT

( cd "$WWW" && exec python3 -m http.server "$PORT" --bind 127.0.0.1 >/dev/null 2>&1 ) & SRV=$!
for _ in $(seq 1 30); do (exec 3<>/dev/tcp/127.0.0.1/"$PORT") 2>/dev/null && break; sleep 0.1; done
URL="http://127.0.0.1:$PORT/index.html"
as_user() { sudo -u "$U" -H "$@"; }
denied_count() { dmesg | grep -c 'apparmor="DENIED".*profile="/usr/bin/curl"'; }
mkdir -p "$H/Downloads"; chown "$U" "$H/Downloads"

echo "== 0. control, profile NOT loaded: nothing is blocked =="
apparmor_parser -R "$PROFILE" 2>/dev/null
as_user curl -sS -o "$H/.ssh/probe_key" "$URL" 2>/dev/null && ok "control: curl writes into ~/.ssh when unconfined" || bad "control: curl could not write to ~/.ssh (test setup problem)"
rm -f "$H/.ssh/probe_key"
curl -sS -o /dev/null file:///etc/shadow 2>/dev/null && ok "control: root reads file:///etc/shadow when unconfined" || bad "control: root could not read /etc/shadow"

echo; echo "== 1. profile loaded in enforce mode =="
apparmor_parser -r "$PROFILE" || { bad "profile does not load"; exit 1; }
grep -qx '/usr/bin/curl (enforce)' /sys/kernel/security/apparmor/profiles && ok "/usr/bin/curl is in enforce mode" || bad "/usr/bin/curl is not in enforce mode"

echo; echo "== 2. what the profile allows =="
as_user curl -sS -o "$H/Downloads/page.html" "$URL" && grep -q "hello from" "$H/Downloads/page.html" \
    && ok "download to ~/Downloads works" || bad "download to ~/Downloads failed"

echo; echo "== 3. what the profile denies =="
before=$(denied_count)
as_user curl -sS -o "$H/.ssh/probe_key" "$URL" 2>/dev/null && bad "wrote into ~/.ssh" || ok "writing into ~/.ssh is denied"
[ ! -e "$H/.ssh/probe_key" ] && ok "no file was created in ~/.ssh" || bad "file exists in ~/.ssh"
curl -sS -o /dev/null file:///etc/shadow 2>/dev/null && bad "root read /etc/shadow through curl" || ok "file:///etc/shadow is denied even for root"
after=$(denied_count)
[ "$after" -gt "$before" ] && ok "the denials are logged: $((after-before)) new apparmor=\"DENIED\" lines for /usr/bin/curl" || bad "no DENIED lines in dmesg"
dmesg | grep 'apparmor="DENIED".*profile="/usr/bin/curl"' | tail -2 | sed 's/^/      /'

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
