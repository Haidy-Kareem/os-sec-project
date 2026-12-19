#!/usr/bin/env bash
# M6: runs every check of the project in one go and prints a summary.
#   make && sudo make install && sudo bash tests/run_all.sh     (or: sudo make check)
# Log (paste into the report): Report/m6-check-log.txt
# Run it in the VM only, as root, from the repo root.
set -u
cd "$(dirname "$0")/.." || exit 2
[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo bash tests/run_all.sh"; exit 2; }
[ -x ./confined_d ] && [ -x ./run_tests ] || { echo "build first: make"; exit 2; }
[ -x /usr/local/bin/confined_d ] || { echo "install first: sudo make install"; exit 2; }

LOG=Report/m6-check-log.txt
mkdir -p Report
: > "$LOG"
{
  echo "confined_d check log"
  echo "date:   $(date -u '+%Y-%m-%d %H:%M UTC')"
  echo "kernel: $(uname -sr)"
  echo "distro: $(. /etc/os-release && echo "$PRETTY_NAME")"
  echo "gcc:    $(gcc --version | head -1)"
  echo "apparmor_parser: $(apparmor_parser --version 2>/dev/null | head -1)"
  echo "profile: $(grep 'confined_d' /sys/kernel/security/apparmor/profiles | head -1)"
} | tee -a "$LOG"

declare -a NAMES RESULTS
run() {  # run <title> <command...>
    local title="$1"; shift
    echo | tee -a "$LOG"
    echo "################ $title" | tee -a "$LOG"
    "$@" 2>&1 | tee -a "$LOG"
    local rc=${PIPESTATUS[0]}
    NAMES+=("$title"); RESULTS+=("$rc")
}

# DAEMON_FLAGS= (empty, but set) tells the protocol tests to run the full stack.
run "1. harness (sudo make test)"            ./run_tests
run "2. protocol tests, all layers"          env DAEMON_FLAGS= bash tests/protocol-tests.sh
run "3. privilege drop (M2)"                 bash tests/privdrop_check.sh
run "4. privilege drop, full stack"          env LAYERS= bash tests/privdrop_check.sh
run "5. seccomp (M3)"                        bash tests/seccomp_check.sh
run "6. AppArmor (M4)"                       bash tests/mac_check.sh
run "7. probe table, 15 probes x 10 setups"  bash tests/probe_table.sh
run "8. bonus: PwnKit / NO_NEW_PRIVS"        bash tests/pwnkit_nnp_check.sh
run "9. bonus: curl profile in enforce mode" bash tests/curl_profile_check.sh "${SUDO_USER:-}"

echo | tee -a "$LOG"
echo "================ SUMMARY" | tee -a "$LOG"
bad=0
for i in "${!NAMES[@]}"; do
    if [ "${RESULTS[$i]}" -eq 0 ]; then s=PASS; else s="FAIL (exit ${RESULTS[$i]})"; bad=$((bad+1)); fi
    printf '%-45s %s\n' "${NAMES[$i]}" "$s" | tee -a "$LOG"
done
echo | tee -a "$LOG"
if [ "$bad" -eq 0 ]; then echo "ALL CHECKS PASS" | tee -a "$LOG"; else echo "$bad CHECK(S) FAILED" | tee -a "$LOG"; fi
echo "log: $LOG"
[ "$bad" -eq 0 ]
