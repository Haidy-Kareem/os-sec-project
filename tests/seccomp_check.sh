#!/usr/bin/env bash
# M3 seccomp checks for confined_d.   Usage (as root, from the repo root):
#   sudo ./tests/seccomp_check.sh [path-to-confined_d]
# 1. the filter is loaded (Seccomp: 2, NoNewPrivs: 1) and the daemon still works
# 2. every forbidden probe is killed by SIGSYS with seccomp as the ONLY layer
#    (--no-privdrop --no-mac), i.e. the filter holds up by itself
# 3. control: with --no-seccomp the same dangerous probes are NOT stopped by seccomp
set -u
BIN="${1:-./confined_d}"
PORT="${TEST_PORT:-9300}"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf 'PASS  %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf 'FAIL  %s\n' "$1"; }
[ "$(id -u)" -eq 0 ] || { echo "run as root (the daemon must start as root)"; exit 2; }

echo "== 1. filter loaded, daemon still serves clients =="
"$BIN" -p "$PORT" --no-mac 2>/dev/null &
PID=$!
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/"$PORT") 2>/dev/null && break; sleep 0.1; done
grep -E '^(Uid|Gid|Groups|NoNewPrivs|Seccomp):' /proc/$PID/status
grep -q '^Seccomp:[[:space:]]*2' /proc/$PID/status && ok "Seccomp: 2 (filter mode)" || bad "Seccomp is not 2"
grep -q '^NoNewPrivs:[[:space:]]*1' /proc/$PID/status && ok "NoNewPrivs: 1" || bad "NoNewPrivs is not 1"
REPLY=$(python3 - "$PORT" <<'PY'
import socket,sys
s=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); s.sendall(b"hello\nworld\n"); s.shutdown(socket.SHUT_WR)
out=b""
while True:
    d=s.recv(4096)
    if not d: break
    out+=d
print(out.decode().replace("\n","|"))
PY
)
[ "$REPLY" = "HELLO|WORLD|" ] && ok "echo round trip after the filter ($REPLY)" || bad "echo round trip ($REPLY)"
python3 - "$PORT" <<'PY'
import socket,sys
for data in (b"x"*2000, b"second client\n"):
    s=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); s.sendall(data); s.shutdown(socket.SHUT_WR)
    try: s.recv(4096)
    except OSError: pass     # reset is expected after an overlong line
    s.close()
PY
kill -0 $PID 2>/dev/null && ok "daemon still running after overlong line and a 2nd client" || bad "daemon died (not SIGSYS?)"
kill $PID 2>/dev/null; wait $PID 2>/dev/null

# run one probe, print "blocked-by-SIGSYS", "exit N" ...
probe() { # flags... -- name
    "$BIN" "$@" 2>/dev/null; local rc=$?
    if [ $rc -eq 159 ]; then echo "SIGSYS"; else echo "exit $rc"; fi
}

PROBES="read_shadow write_passwd exec_sh fork_child raw_socket udp_socket unix_socket regain_root ptrace_self mount_tmpfs"
echo
echo "== 2. seccomp only (--no-privdrop --no-mac): every probe must die with SIGSYS =="
for p in $PROBES; do
    r=$(probe --no-privdrop --no-mac --probe "$p")
    [ "$r" = "SIGSYS" ] && ok "$p -> killed by SIGSYS" || bad "$p -> $r (expected SIGSYS)"
done

echo
echo "== 3. control, no seccomp (--no-seccomp --no-mac): the unprivileged account alone does not stop these =="
echo "   (raw_socket and mount_tmpfs are left out: without root the kernel refuses them anyway)"
for p in exec_sh fork_child udp_socket unix_socket; do
    r=$(probe --no-seccomp --no-mac --probe "$p")
    [ "$r" = "exit 1" ] && ok "$p -> ALLOWED without seccomp (filter is what blocks it)" || bad "$p -> $r (control expected exit 1)"
done

echo
echo "RESULT: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
