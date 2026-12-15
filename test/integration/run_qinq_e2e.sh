#!/bin/bash
# Runner for the egress_qinq devmap-redirect data-plane test.
#
# Builds the harness and the test-only redirect object, then runs the binary
# as root.  The harness unshares its own network namespace, so every link, XDP
# attachment and BPF object it creates disappears when the process exits; no
# real NIC is touched and nothing is pinned under /sys/fs/bpf.  There is
# deliberately no "rm -f /sys/fs/bpf/*" here.
#
# Usage: test/integration/run_qinq_e2e.sh [extra harness args]
# Exit:   0 all assertions passed, 1 assertion failed, 2 environment blocked.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

EGRESS_OBJ="build/bpf/egress_qinq.bpf.o"
SHIM_OBJ="build/qinq_redirect_ingress.bpf.o"
HARNESS="build/test_qinq_egress_redirect"

make --no-print-directory "$EGRESS_OBJ" "$SHIM_OBJ" "$HARNESS"

CMD=("$ROOT/$HARNESS" "$ROOT/$EGRESS_OBJ" "$ROOT/$SHIM_OBJ" "$@")
if [ "$(id -u)" -eq 0 ]; then
    exec "${CMD[@]}"
fi
if [ -z "${SUDO_UID:-}" ] && [ -t 0 ] && ! sudo -n true 2>/dev/null; then
    echo "run_qinq_e2e.sh: this test needs root (sudo) to unshare a netns and attach XDP" >&2
fi
exec sudo "${CMD[@]}"
