#!/usr/bin/env bash
# M1 support task: prepare the VM the project is built and tested in.
# Test ONLY in a VM, never on your own host: a bad MAC profile can lock you out.
# Usage: sudo ./setup-vm.sh
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "run me with sudo: sudo ./setup-vm.sh" >&2
    exit 1
fi

. /etc/os-release
echo "Detected: ${PRETTY_NAME:-unknown}"

case "${ID:-}" in
    ubuntu|debian)
        export DEBIAN_FRONTEND=noninteractive
        apt-get update
        # libseccomp-dev: libseccomp for the filter (M3)
        # apparmor-utils: aa-status, aa-enforce, apparmor_parser (M4)
        # gcc, make: build the daemon and run the harness (M6)
        # strace: find the syscalls the daemon really needs (M3)
        apt-get install -y --no-install-recommends \
            build-essential gcc make libseccomp-dev apparmor-utils strace
        ;;
    fedora|rhel|centos|rocky|almalinux)
        # libseccomp-devel: libseccomp for the filter (M3)
        # selinux-policy-devel: checkmodule, semodule_package, semodule (M4)
        # gcc, make: build the daemon and run the harness (M6)
        # strace: find the syscalls the daemon really needs (M3)
        dnf install -y gcc make libseccomp-devel selinux-policy-devel strace \
            policycoreutils policycoreutils-python-utils
        ;;
    *)
        echo "Unsupported distribution '${ID:-}'. Install by hand: gcc, make, libseccomp-dev (libseccomp-devel), apparmor-utils (selinux-policy-devel), strace." >&2
        exit 1
        ;;
esac

# The daemon drops to this account, so it must exist (M2 owns the drop itself).
if ! getent passwd confd >/dev/null; then
    useradd --system --no-create-home --shell /usr/sbin/nologin confd
    echo "created the unprivileged account 'confd'"
fi

echo
echo "Versions:"
gcc --version | head -1
make --version | head -1
strace -V | head -1
case "${ID:-}" in
    ubuntu|debian)
        if aa-status --enabled 2>/dev/null; then
            echo "AppArmor is enabled"
        else
            echo "WARNING: AppArmor is not enabled. Enable it in the VM before testing the MAC layer."
        fi
        ;;
esac
echo
echo "Done. Build with: make    Test with: sudo make test"
