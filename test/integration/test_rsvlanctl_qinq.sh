#!/bin/bash
# Smoke test for the QinQ commands of rsvlanctl (G3):
#
#   set-qinq <if> --s-vlan N --c-vlan-range A-B [--outer-tpid T]   (T kept when omitted)
#   show-qinq, set-qinq-map, del-qinq-map, show-qinq-map, del-qinq
#
# Isolation
# --------
# The script re-executes itself under `unshare -m -n`.  Inside that private
# mount + network namespace it stacks a fresh bpffs on /sys/fs/bpf and creates
# one veth pair, so nothing is written to the real /sys/fs/bpf and no real NIC
# is touched; everything disappears when the script exits.  There is
# deliberately no "rm -f /sys/fs/bpf/*" here.
#
# The maps are the module's own: build/bpf/qinq.bpf.o is loaded with bpftool
# and libbpf pins its maps by name under the private bpffs, so rsvlanctl sees
# the same types, key/value sizes and capacities the loader programs.  Map
# contents are verified through `bpftool -j map dump`, which prints the
# BTF-typed values (needs python3 for the JSON).
#
# Usage: test/integration/test_rsvlanctl_qinq.sh        (root, or sudo without a prompt)
#        make test-qinq-cli
# Exit:  0 all checks passed, 1 a check failed, 2 environment blocked
#        (bpftool / python3 / unshare / veth missing, objects not built).
#        Not in `make test`.

set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="$ROOT/test/integration/test_rsvlanctl_qinq.sh"

if [ "${1:-}" != "--inner" ]; then
    if [ "$(id -u)" -eq 0 ]; then
        exec unshare --mount --net "$SCRIPT" --inner
    fi
    exec sudo unshare --mount --net "$SCRIPT" --inner
fi

CTL="$ROOT/build/rsvlanctl"
OBJ="$ROOT/build/bpf/qinq.bpf.o"
IF="qs0"
PROG_PIN=/sys/fs/bpf/qinq_cli_smoke_prog
OUT=/tmp/qinq_cli_smoke.out
ERR=/tmp/qinq_cli_smoke.err
PASS=0
FAIL=0
RC=0

die_env() {
    echo "[BLOCKED] $*" >&2
    exit 2
}

check() {
    local ok="$1" what="$2" detail="${3:-}"
    if [ "$ok" = "1" ]; then
        PASS=$((PASS + 1))
        echo "[PASS] $what${detail:+ ($detail)}"
    else
        FAIL=$((FAIL + 1))
        echo "[FAIL] $what${detail:+ ($detail)}"
    fi
}

# matches REGEX FILE -> "1" when FILE matches
matches() {
    grep -qE -- "$1" "$2" 2>/dev/null && echo 1 || echo 0
}

# expect_ok WHAT args... / expect_fail WHAT args... : run rsvlanctl, keep RC/OUT/ERR
expect_ok() {
    local what="$1"; shift
    "$CTL" "$@" >"$OUT" 2>"$ERR"; RC=$?
    check "$([ "$RC" -eq 0 ] && echo 1 || echo 0)" "$what" "rc=$RC"
}
expect_fail() {
    local what="$1"; shift
    "$CTL" "$@" >"$OUT" 2>"$ERR"; RC=$?
    check "$([ "$RC" -ne 0 ] && echo 1 || echo 0)" "$what" "rc=$RC"
}
out_has()  { check "$(matches "$1" "$OUT")" "  stdout matches '$1'"; }
err_has()  { check "$(matches "$1" "$ERR")" "  stderr matches '$1'"; }

# Map contents.  Lookups go by pin path: kernel map names are cut at 15
# characters (rs_port_config_map -> rs_port_config_), so "map show name" would
# miss them.  `bpftool -j map dump` returns raw byte arrays plus the BTF-typed
# view under "formatted", which is what the checks compare against.
typed_entries() {   # typed_entries MAP -> [{"key":..., "value":...}, ...] as JSON
    bpftool -j map dump pinned "/sys/fs/bpf/$1" 2>/dev/null |
        python3 -c '
import json, sys
print(json.dumps([e.get("formatted", e) for e in json.load(sys.stdin)]))
' 2>/dev/null
}
map_count_is() {   # map_count_is MAP N WHAT
    local n
    n="$(typed_entries "$1" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))' 2>/dev/null)"
    check "$([ "${n:-x}" = "$2" ] && echo 1 || echo 0)" "$3" "elements=${n:-?} expected=$2"
}
map_entry_is() {   # map_entry_is MAP KEY_JSON VALUE_JSON WHAT
    local got
    got="$(typed_entries "$1" | python3 -c '
import json, sys
key, want = json.loads(sys.argv[1]), json.loads(sys.argv[2])
hits = [e["value"] for e in json.load(sys.stdin) if e["key"] == key]
print("1" if hits and hits[0] == want else "0")
' "$2" "$3" 2>/dev/null)"
    check "${got:-0}" "$4" "$2 -> $3"
}
map_port_field_is() {   # map_port_field_is FIELD VALUE WHAT (rs_port_config_map[IFIDX])
    local got
    got="$(typed_entries rs_port_config_map | python3 -c '
import json, sys
for e in json.load(sys.stdin):
    if e["key"] == int(sys.argv[1]):
        print(e["value"][sys.argv[2]])
' "$IFIDX" "$1" 2>/dev/null)"
    check "$([ "$got" = "$2" ] && echo 1 || echo 0)" "$3" "$1=$got expected=$2"
}

command -v bpftool >/dev/null 2>&1 || die_env "bpftool not found"
command -v python3 >/dev/null 2>&1 || die_env "python3 not found"
command -v unshare >/dev/null 2>&1 || die_env "unshare not found"
IP="$(command -v ip || true)"
[ -n "$IP" ] || die_env "iproute2 'ip' not found"
[ -x "$CTL" ] || die_env "$CTL not built (make rsvlanctl)"
[ -f "$OBJ" ] || die_env "$OBJ not built (make all)"
[ "$(id -u)" -eq 0 ] || die_env "must run as root"

cleanup() {
    "$IP" link del "$IF" 2>/dev/null
    # Inside the private namespace the mounts die with the process; drop the
    # pins explicitly anyway so nothing is left even if that changes.
    rm -f "$PROG_PIN" 2>/dev/null
    for m in $(bpftool -j map show 2>/dev/null |
               sed -n 's/.*"pinned": *"\([^"]*\)".*/\1/p' | grep '^/sys/fs/bpf/rs_' | sort -u); do
        rm -f "$m" 2>/dev/null
    done
    rm -f "$OUT" "$ERR"
}
trap cleanup EXIT

# util-linux defaults `unshare -m` to private propagation; be explicit, then
# stack a bpffs only this namespace can see.
mount --make-rprivate / 2>/dev/null
mount -t bpf bpf /sys/fs/bpf || die_env "cannot mount a private bpffs on /sys/fs/bpf"
echo "[INFO] private mount + network namespace; fresh bpffs on /sys/fs/bpf"

"$IP" link add "$IF" type veth peer name qs0peer || die_env "veth creation failed (veth module?)"
# /sys/class/net still shows the old namespace after unshare -n (sysfs is not
# remounted), so take the ifindex from iproute2.
IFIDX="$("$IP" -o link show dev "$IF" 2>/dev/null | sed -n 's/^\([0-9]*\): .*/\1/p')"
[ -n "$IFIDX" ] || die_env "cannot read the ifindex of $IF"
echo "[INFO] veth $IF ifindex=$IFIDX"

# libbpf pins every map of the object by name under /sys/fs/bpf (our private
# mount); bpftool pins the program itself.  Nothing is attached.
if ! bpftool prog load "$OBJ" "$PROG_PIN" type xdp >"$OUT" 2>"$ERR"; then
    die_env "bpftool could not load $OBJ: $(tr '\n' ' ' <"$ERR")"
fi
for m in rs_qinq_config_map rs_qinq_tpid_map rs_qinq_xlate_map rs_port_config_map; do
    [ -e "/sys/fs/bpf/$m" ] || die_env "map $m was not pinned by the load"
done
check 1 "qinq.bpf.o maps pinned into the private bpffs"

# set-qinq requires the port in rs_port_config_map: a minimal entry
# (ifindex, enabled=1, mgmt_type=1, vlan_mode=off) sized to the map's value.
VSZ="$(bpftool -j map show pinned /sys/fs/bpf/rs_port_config_map 2>/dev/null |
       sed -n 's/.*"\(bytes_value\|value_size\)": *\([0-9]*\).*/\2/p' | head -n 1)"
[ -n "$VSZ" ] || die_env "cannot read the value size of rs_port_config_map"
KEY="$(python3 -c "
import sys
v = int(sys.argv[1])
print(' '.join('%02x' % ((v >> (8 * i)) & 255) for i in range(4)))" "$IFIDX")"
VAL="$KEY 01 01 00"
if [ "$VSZ" -gt 7 ]; then
    VAL="$VAL $(yes 00 | head -n "$(( VSZ - 7 ))" | tr '\n' ' ')"
fi
bpftool map update pinned /sys/fs/bpf/rs_port_config_map key hex $KEY value hex $VAL \
    || die_env "cannot add $IF to rs_port_config_map"

XL_IN_100='{ "ifindex": '"$IFIDX"', "vid": 10, "dir": 0, "kind": 0 }'
XL_OUT_10='{ "ifindex": '"$IFIDX"', "vid": 100, "dir": 1, "kind": 0 }'

echo
echo "=== set-qinq: --outer-tpid ==="
expect_ok   "set-qinq with --outer-tpid 0x9100" \
            set-qinq "$IF" --s-vlan 300 --c-vlan-range 10-200 --outer-tpid 0x9100
out_has     "outer TPID=0x9100"
out_has     "S-VLAN=300"
out_has     "10-200"
map_entry_is rs_qinq_tpid_map "$IFIDX" '{ "outer_tpid": 37120, "reserved": 0 }' \
             "rs_qinq_tpid_map[$IF] = 0x9100"
map_entry_is rs_qinq_config_map "$IFIDX" \
             '{ "s_vlan": 300, "c_vlan_start": 10, "c_vlan_end": 200, "pad": 0 }' \
             "rs_qinq_config_map[$IF] = {s_vlan 300, c_vlan 10..200}"
map_port_field_is vlan_mode 4 "set-qinq switches the port to QinQ mode"

expect_ok   "set-qinq without --outer-tpid keeps the configured TPID" \
            set-qinq "$IF" --c-vlan-range 10-99 --s-vlan 300
out_has     "outer TPID=0x9100"
out_has     "10-99"
map_entry_is rs_qinq_config_map "$IFIDX" \
             '{ "s_vlan": 300, "c_vlan_start": 10, "c_vlan_end": 99, "pad": 0 }' \
             "rs_qinq_config_map[$IF] = {s_vlan 300, c_vlan 10..99}"
map_entry_is rs_qinq_tpid_map "$IFIDX" '{ "outer_tpid": 37120, "reserved": 0 }' \
             "rs_qinq_tpid_map[$IF] still 0x9100"

expect_ok   "flags in any order, --outer-tpid 0x9200" \
            set-qinq "$IF" --outer-tpid 0x9200 --s-vlan 300 --c-vlan-range 10-99
out_has     "outer TPID=0x9200"
map_entry_is rs_qinq_tpid_map "$IFIDX" '{ "outer_tpid": 37376, "reserved": 0 }' \
             "rs_qinq_tpid_map[$IF] = 0x9200"

expect_ok   "--outer-tpid accepts decimal 37376 (= 0x9200)" \
            set-qinq "$IF" --s-vlan 300 --c-vlan-range 10-99 --outer-tpid 37376
out_has     "outer TPID=0x9200"

expect_fail "--outer-tpid 0x8100 rejected" \
            set-qinq "$IF" --s-vlan 300 --c-vlan-range 10-99 --outer-tpid 0x8100
err_has     "0x8100"
expect_fail "--outer-tpid 0x1234 rejected" \
            set-qinq "$IF" --s-vlan 300 --c-vlan-range 10-99 --outer-tpid 0x1234
expect_fail "--outer-tpid garbage rejected" \
            set-qinq "$IF" --s-vlan 300 --c-vlan-range 10-99 --outer-tpid abc
expect_fail "--outer-tpid given twice rejected" \
            set-qinq "$IF" --s-vlan 300 --c-vlan-range 10-99 --outer-tpid 0x9100 --outer-tpid 0x9200
expect_fail "set-qinq without --s-vlan rejected" set-qinq "$IF" --c-vlan-range 10-99
expect_fail "set-qinq for an unknown interface rejected" \
            set-qinq nosuchif0 --s-vlan 300 --c-vlan-range 10-99
map_entry_is rs_qinq_tpid_map "$IFIDX" '{ "outer_tpid": 37376, "reserved": 0 }' \
             "rejected set-qinq calls leave the TPID untouched"

echo
echo "=== show-qinq ==="
expect_ok   "show-qinq" show-qinq
out_has     "$IF"
out_has     "0x9200"
out_has     "Total QinQ ports: 1"

echo
echo "=== set-qinq-map / show-qinq-map ==="
expect_ok   "set-qinq-map ingress 10 -> 100" set-qinq-map "$IF" ingress 10 100
out_has     "10 -> 100"
expect_ok   "set-qinq-map egress 100 -> 10" set-qinq-map "$IF" egress 100 10
map_count_is rs_qinq_xlate_map 2 "two translation entries"
map_entry_is rs_qinq_xlate_map "$XL_IN_100" '{ "new_vid": 100, "reserved": 0 }' \
             "{ifindex, vid 10, ingress, C} -> 100"
map_entry_is rs_qinq_xlate_map "$XL_OUT_10" '{ "new_vid": 10, "reserved": 0 }' \
             "{ifindex, vid 100, egress, C} -> 10"
expect_ok   "show-qinq-map" show-qinq-map
out_has     "ingress"
out_has     "egress"
out_has     "Total entries: 2"
expect_ok   "show-qinq-map $IF" show-qinq-map "$IF"
out_has     "Total entries: 2"
expect_fail "show-qinq-map for an unknown interface" show-qinq-map nosuchif0
expect_fail "set-qinq-map with from == to rejected" set-qinq-map "$IF" ingress 10 10
expect_fail "set-qinq-map with a bad direction rejected" set-qinq-map "$IF" sideways 1 2
expect_fail "set-qinq-map with VID 0 rejected" set-qinq-map "$IF" ingress 0 5
expect_fail "set-qinq-map with VID 4095 rejected" set-qinq-map "$IF" ingress 10 4095
expect_fail "set-qinq-map for an unknown interface rejected" set-qinq-map nosuchif0 ingress 1 2
map_count_is rs_qinq_xlate_map 2 "rejected set-qinq-map calls add nothing"

echo
echo "=== del-qinq-map ==="
expect_ok   "del-qinq-map ingress 10" del-qinq-map "$IF" ingress 10
out_has     "Deleted"
map_count_is rs_qinq_xlate_map 1 "one entry left"
map_entry_is rs_qinq_xlate_map "$XL_OUT_10" '{ "new_vid": 10, "reserved": 0 }' \
             "the egress entry survives"
expect_fail "del-qinq-map of a missing entry rejected" del-qinq-map "$IF" ingress 10
expect_ok   "set-qinq-map ingress 10 -> 100 (again, for del-qinq)" set-qinq-map "$IF" ingress 10 100

echo
echo "=== del-qinq ==="
expect_ok   "del-qinq" del-qinq "$IF"
out_has     "2 C-VLAN translation entries"
map_count_is rs_qinq_xlate_map 0 "the port's translation entries are removed"
map_count_is rs_qinq_tpid_map 0 "the port's TPID entry is removed"
map_count_is rs_qinq_config_map 0 "the port's QinQ config is removed"
map_port_field_is vlan_mode 0 "port vlan_mode reset to off"
expect_ok   "show-qinq after del-qinq" show-qinq
out_has     "No QinQ ports configured"
expect_ok   "show-qinq-map after del-qinq" show-qinq-map
out_has     "No QinQ C-VLAN translation entries"
expect_fail "del-qinq of a port without QinQ config rejected" del-qinq "$IF"

echo
echo "========================================="
echo "rsvlanctl QinQ smoke test: $PASS passed, $FAIL failed"
echo "========================================="
[ "$FAIL" -eq 0 ]
