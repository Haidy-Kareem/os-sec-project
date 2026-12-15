#!/usr/bin/env bash
# M2 evidence script: checks the privilege-drop layer on a RUNNING daemon.
# Run it in the VM, as root, from the repo root, after `make` (or the gcc line in README.md):
#     sudo bash tests/privdrop_check.sh [path-to-confined_d]
# Take ONE screenshot of the whole output for the report.
#
# It only judges the privilege-drop layer, so it starts the daemon with
# --no-seccomp --no-mac (those layers belong to M3 / M4). Run it a second time
# with LAYERS= (empty) to see the full default stack once everything is merged:
#     sudo LAYERS= bash tests/privdrop_check.sh
set -u
BIN="${1:-./confined_d}"
PORT="${TEST_PORT:-9300}"
LAYERS="${LAYERS---no-seccomp --no-mac}"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf 'PASS  %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf 'FAIL  %s\n' "$1"; }

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 2; }
[ -x "$BIN" ] || { echo "build first: $BIN not found"; exit 2; }
getent passwd confd >/dev/null || { echo "missing account. Run: sudo useradd --system --no-create-home --shell /usr/sbin/nologin confd"; exit 2; }

CUID=$(id -u confd); CGID=$(id -g confd)
echo "== account: $(id confd)"
[ "$CUID" -ne 0 ] && [ "$CGID" -ne 0 ] && ok "confd is a dedicated non-root account (not nobody)" || bad "confd resolves to root"
[ "$(id -un confd)" != nobody ] || bad "must not be nobody"

start() {  # start <flags...>  -> sets PID
    # shellcheck disable=SC2086
    "$BIN" -p "$PORT" "$@" >/dev/null 2>/tmp/m2.err &
    PID=$!
    for _ in $(seq 1 50); do
        python3 - "$PORT" 2>/dev/null <<'PY' && return 0
import socket,sys
s=socket.socket(); s.settimeout(0.2); s.connect(("127.0.0.1",int(sys.argv[1])))
PY
        kill -0 "$PID" 2>/dev/null || return 1
        sleep 0.1
    done
    return 1
}
stop() { kill "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; }

echo
echo "== Task 4: default run (layers disabled for this check: '${LAYERS:-none}')"
# shellcheck disable=SC2086
if start $LAYERS; then
    grep -E '^(Uid|Gid|Groups|NoNewPrivs|Seccomp|CapEff|CapPrm):' "/proc/$PID/status"
    S=$(cat "/proc/$PID/status")
    echo "$S" | grep -qP "^Uid:\s+$CUID\s+$CUID\s+$CUID\s+$CUID\s*$" && ok "Uid real/effective/saved/fs all = confd ($CUID)" || bad "Uid not all confd"
    echo "$S" | grep -qP "^Gid:\s+$CGID\s+$CGID\s+$CGID\s+$CGID\s*$" && ok "Gid real/effective/saved/fs all = confd ($CGID)" || bad "Gid not all confd"
    echo "$S" | grep -qP '^Groups:\s*$'                                 && ok "Groups: empty" || bad "Groups not empty"
    echo "$S" | grep -qP '^NoNewPrivs:\s+1\s*$'                         && ok "NoNewPrivs: 1" || bad "NoNewPrivs != 1"
    echo "$S" | grep -qP '^CapEff:\s+0+\s*$' && echo "$S" | grep -qP '^CapPrm:\s+0+\s*$' && ok "no capabilities left (CapEff = CapPrm = 0)" || bad "capabilities remain"
    R=$(python3 - "$PORT" <<'PY'
import socket,sys
s=socket.create_connection(("127.0.0.1",int(sys.argv[1])),timeout=3); s.sendall(b"hello\n"); print(s.recv(100).decode().strip())
PY
)
    [ "$R" = HELLO ] && ok "daemon still serves clients after the drop (echo_works)" || bad "echo failed (got '$R')"
    stop
else
    bad "daemon did not start: $(cat /tmp/m2.err)"; stop
fi

echo
echo "== Task 3: regain_root probe (setuid(0) must fail -> exit 0 = blocked)"
# shellcheck disable=SC2086
"$BIN" $LAYERS --probe regain_root >/dev/null 2>&1; RC=$?
# 0 = setuid(0) returned an error; 159 = 128+SIGSYS, i.e. seccomp killed it (also "blocked")
if [ "$RC" -eq 0 ]; then ok "regain_root: blocked (setuid(0) failed)"
elif [ "$RC" -eq 159 ]; then ok "regain_root: blocked (killed by seccomp SIGSYS)"
else bad "regain_root returned $RC (1 = ALLOWED, 2 = error)"; fi

echo
echo "== Task 4: --no-privdrop skips ONLY the drop"
if start --no-privdrop $LAYERS; then
    grep -E '^(Uid|Gid|Groups|NoNewPrivs):' "/proc/$PID/status"
    S=$(cat "/proc/$PID/status")
    echo "$S" | grep -qP '^Uid:\s+0\s+0\s+0\s+0\s*$' && ok "--no-privdrop: still root (drop skipped)" || bad "--no-privdrop: not root"
    echo "$S" | grep -qP '^NoNewPrivs:\s+1\s*$'       && ok "--no-privdrop: NO_NEW_PRIVS still set" || bad "--no-privdrop: NoNewPrivs missing"
    stop
else
    bad "--no-privdrop daemon did not start: $(cat /tmp/m2.err)"; stop
fi
# the verify step must be skipped too, otherwise a root daemon would abort (setuid(0) succeeds)
# shellcheck disable=SC2086
"$BIN" --no-privdrop $LAYERS --probe regain_root >/dev/null 2>&1; RC=$?
if [ "$RC" -eq 1 ]; then ok "--no-privdrop: regain_root is ALLOWED, as expected (only this layer was removed)"
elif [ "$RC" -eq 159 ]; then ok "--no-privdrop: regain_root killed by seccomp (SIGSYS): the OTHER layer still holds"
else bad "--no-privdrop regain_root returned $RC (expected 1, or 159 when seccomp is on)"; fi

echo
echo "== Task 2: every return value is checked (abort on failure)"
if su -s /bin/sh confd -c "$BIN -p $((PORT+1)) $LAYERS" >/dev/null 2>/tmp/m2.err; then
    bad "daemon started as non-root without --no-privdrop"
else
    ok "non-root start aborts: $(tail -1 /tmp/m2.err)"
fi
if command -v setpriv >/dev/null 2>&1; then
    # shellcheck disable=SC2086
    setpriv --groups 0,6,42 "$BIN" -p $((PORT+2)) $LAYERS >/dev/null 2>&1 &
    P=$!; sleep 0.5
    if grep -qP '^Groups:\s*$' "/proc/$P/status"; then ok "extra supplementary groups of the starter (0 6 42) are cleared by setgroups(0,NULL)"; else bad "supplementary groups survived: $(grep ^Groups /proc/$P/status)"; fi
    kill "$P" 2>/dev/null; wait "$P" 2>/dev/null
fi

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
