#!/usr/bin/env bash
# M1 protocol tests for confined_d.
# Usage (from the repo root): bash tests/protocol-tests.sh [path-to-confined_d]   (default: ./confined_d)
# Needs: bash, python3. Runs on a port above 1024 so no root is required.
set -u
BIN="${1:-./confined_d}"
PORT="${TEST_PORT:-9100}"


# In the VM, as root, run them with no flags: DAEMON_FLAGS= bash tests/protocol-tests.sh
if [ "${DAEMON_FLAGS+set}" != "set" ]; then
    if [ "$(id -u)" -ne 0 ]; then
        DAEMON_FLAGS="--no-privdrop --no-seccomp --no-mac"
        echo "note: not root, starting the daemon with $DAEMON_FLAGS"
    else
        DAEMON_FLAGS=""
    fi
fi
PASS=0; FAIL=0

ok()   { PASS=$((PASS+1)); printf 'PASS  %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf 'FAIL  %s\n' "$1"; }

start_daemon() {
    # shellcheck disable=SC2086
    "$BIN" -p "$PORT" $DAEMON_FLAGS >/tmp/proto.out 2>/tmp/proto.err &
    DPID=$!
    for _ in $(seq 1 50); do
        if python3 - "$PORT" <<'PY' 2>/dev/null
import socket,sys
s=socket.socket(); s.settimeout(0.2)
try: s.connect(("127.0.0.1", int(sys.argv[1]))); print("up")
except Exception: sys.exit(1)
finally: s.close()
PY
        then return 0; fi
        sleep 0.1
    done
    return 1
}

stop_daemon() { kill "$DPID" 2>/dev/null; wait "$DPID" 2>/dev/null; }

client() {  # client <python-body>
    python3 - "$PORT" "$1" <<'PY'
import socket, sys
port=int(sys.argv[1]); mode=sys.argv[2]
s=socket.socket(); s.settimeout(3); s.connect(("127.0.0.1", port))
# TCP is a byte stream: one recv() may return only part of the reply, so
# keep reading until we have the number of lines we expect (or EOF).
def recv_lines(n):
    data=b""
    while data.count(b"\n") < n:
        d=s.recv(4096)
        if not d: break
        data+=d
    return data
if mode=="roundtrip":
    s.sendall(b"hello\n"); print(repr(recv_lines(1)))
elif mode=="multi":
    s.sendall(b"alpha\nbeta\n"); print(repr(recv_lines(2)))
elif mode=="exact1024":
    s.sendall(b"x"*1024+b"\n"); d=recv_lines(1); print(len(d), d.endswith(b"\n"))
elif mode=="overlong":
    s.sendall(b"y"*2000)
    try: print(repr(s.recv(4096)))
    except Exception: print("closed")
elif mode=="eof":
    s.sendall(b"bye\n"); s.recv(4096); s.close(); print("closed")
s.close()
PY
}

echo "== binary: $BIN on 127.0.0.1:$PORT =="
start_daemon || { echo "FAIL  daemon did not start"; exit 1; }

R=$(client roundtrip); case "$R" in *"'HELLO\\n'"*) ok "round trip hello -> HELLO";; *) bad "round trip (got $R)";; esac
R=$(client multi);     case "$R" in *"'ALPHA\\nBETA\\n'"*) ok "two lines in one write";; *) bad "two lines (got $R)";; esac
R=$(client exact1024); case "$R" in *"1025 True"*) ok "line of exactly 1024 bytes is served";; *) bad "1024-byte line (got $R)";; esac
R=$(client overlong);  case "$R" in *"closed"*|*"b''"*) ok "line over 1024 bytes closes the client";; *) bad "over-long line (got $R)";; esac
R=$(client eof);       case "$R" in *"closed"*) ok "EOF closes the client";; *) bad "EOF (got $R)";; esac

# the daemon must still be alive and serving after all of that
if kill -0 "$DPID" 2>/dev/null; then ok "daemon survives EOF and over-long clients"; else bad "daemon died"; fi
R=$(client roundtrip); case "$R" in *"'HELLO\\n'"*) ok "still serving a new client afterwards";; *) bad "not serving after clients (got $R)";; esac

# bind is 127.0.0.1 only
if command -v ss >/dev/null 2>&1; then
    if ss -ltn 2>/dev/null | grep -q "127.0.0.1:$PORT"; then ok "listens on 127.0.0.1:$PORT"; else bad "not listening on 127.0.0.1"; fi
    if ss -ltn 2>/dev/null | grep -qE "0\.0\.0\.0:$PORT|\*:$PORT"; then bad "also listening on a wildcard address"; else ok "not bound to 0.0.0.0"; fi
else
    echo "SKIP  ss not installed, cannot check the bound address"
fi
stop_daemon

# -p validation
for v in abc 0 99999 -1 " 9000" 9000x; do
    if "$BIN" -p "$v" >/dev/null 2>/tmp/port.err; then bad "-p '$v' was accepted"; else ok "-p '$v' rejected: $(head -1 /tmp/port.err)"; fi
done
# -p with a valid value really listens there
# shellcheck disable=SC2086
"$BIN" -p 9111 $DAEMON_FLAGS >/dev/null 2>/tmp/p9111.err & P9111=$!
sleep 0.4
# ss may be missing (minimal VM): fall back to a real connect().
if ss -ltn 2>/dev/null | grep -q "127.0.0.1:9111" || \
   python3 -c 'import socket; socket.create_connection(("127.0.0.1", 9111), 1).close()' 2>/dev/null
then ok "-p 9111 listens on 9111"; else bad "-p 9111 did not listen"; fi
kill "$P9111" 2>/dev/null; wait "$P9111" 2>/dev/null

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
