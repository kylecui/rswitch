#!/bin/bash
# Setup veth pair for VOQd egress path
# Creates veth_voq_in <-> veth_voq_out pair with XDP-compatible settings

set -e

VETH_IN="${VETH_IN:-veth_voq_in}"
VETH_OUT="${VETH_OUT:-veth_voq_out}"
MTU="${MTU:-1500}"
TXQUEUELEN="${TXQUEUELEN:-10000}"
XDP_MODE="${XDP_MODE:-native}"
PROFILE_FILE="${RSWITCH_PROFILE:-}"
FORCE_CREATE=0
SKIP_REASON=""

usage() {
    echo "Usage: $0 [create|destroy|status] [OPTIONS]"
    echo ""
    echo "Options:"
    echo "  -p, --profile FILE   Profile YAML to gate creation on VOQ/veth-egress settings"
    echo "  -f, --force          Create veth pair unconditionally (skip profile check)"
    echo ""
    echo "Environment variables:"
    echo "  VETH_IN              - Inside veth name (default: veth_voq_in)"
    echo "  VETH_OUT             - Outside veth name (default: veth_voq_out)"
    echo "  MTU                  - MTU size (default: 1500)"
    echo "  TXQUEUELEN           - TX queue length (default: 10000)"
    echo "  XDP_MODE             - XDP mode: native or generic (default: native)"
    echo "  RSWITCH_PROFILE      - Profile YAML path (same as --profile)"
    echo "  RSWITCH_VETH_EGRESS  - Explicit override: 1/true/yes to create, 0/false/no to skip"
    echo "  VOQ_VETH_ENABLED     - Alias for RSWITCH_VETH_EGRESS"
    exit 1
}

is_truthy() {
    case "$1" in
        1|true|TRUE|yes|YES) return 0 ;;
        *) return 1 ;;
    esac
}

is_falsy() {
    case "$1" in
        0|false|FALSE|no|NO) return 0 ;;
        *) return 1 ;;
    esac
}

parse_profile_veth_fields() {
    local file="$1"
    awk '
function trim(s) { gsub(/^[ \t\r\n]+|[ \t\r\n]+$/, "", s); return s }
function unquote(s) {
    if ((substr(s, 1, 1) == "\"" && substr(s, length(s), 1) == "\"") ||
        (substr(s, 1, 1) == "\x27" && substr(s, length(s), 1) == "\x27")) {
        s = substr(s, 2, length(s) - 2)
    }
    return s
}
function strip_comment(s,    i, c, in_s, in_d) {
    in_s = 0; in_d = 0
    for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "\x27" && !in_d) in_s = !in_s
        else if (c == "\"" && !in_s) in_d = !in_d
        else if (c == "#" && !in_s && !in_d) return substr(s, 1, i - 1)
    }
    return s
}
function is_true(v) { return (v == "true" || v == "yes" || v == "1") ? 1 : 0 }
BEGIN {
    section = ""; sec_indent = -1
    extends = ""; voqd_enabled = ""; voqd_use_veth = ""
    in_count = 0; in_afxdp = 0; eg_count = 0; eg_afxdp = 0
}
{
    raw = $0; sub(/\r$/, "", raw)
    t = trim(strip_comment(raw))
    if (t == "") next
    match(raw, /^[ \t]*/); indent = RLENGTH
    if (indent == 0 && index(t, ":") > 0) {
        colon = index(t, ":")
        key = trim(substr(t, 1, colon - 1))
        val = unquote(trim(substr(t, colon + 1)))
        section = key; sec_indent = -1
        if (key == "extends" && val != "") extends = val
        next
    }
    if (section == "voqd_config") {
        if (sec_indent < 0) sec_indent = indent
        if (indent > sec_indent) next
        colon = index(t, ":")
        if (colon > 0) {
            key = trim(substr(t, 1, colon - 1))
            val = unquote(trim(substr(t, colon + 1)))
            if (key == "enabled" || key == "enable") voqd_enabled = is_true(val)
            else if (key == "use_veth_egress") voqd_use_veth = is_true(val)
        }
    } else if (section == "ingress" || section == "egress") {
        if (substr(t, 1, 1) == "-") {
            item = trim(substr(t, 2))
            if (item == "") next
            colon = index(item, ":")
            mod = ""
            if (colon > 0) {
                k = trim(substr(item, 1, colon - 1))
                v = unquote(trim(substr(item, colon + 1)))
                if (k == "name") mod = v
            } else {
                mod = unquote(item)
            }
            if (mod != "") {
                if (section == "ingress") {
                    in_count++
                    if (mod == "afxdp_redirect") in_afxdp = 1
                } else {
                    eg_count++
                    if (mod == "afxdp_redirect") eg_afxdp = 1
                }
            }
        }
    }
}
END {
    printf "%s|%s|%s|%d|%d|%d|%d\n", extends, voqd_enabled, voqd_use_veth, in_count, in_afxdp, eg_count, eg_afxdp
}
' "$file"
}

profile_enables_veth_egress() {
    local profile="$1"
    local -a chain=()
    local cur="$profile"
    local depth=0
    local ext=""

    while [ -n "$cur" ] && [ "$depth" -lt 8 ]; do
        if [ ! -f "$cur" ]; then
            SKIP_REASON="profile not found: $cur"
            return 1
        fi
        chain=("$cur" "${chain[@]}")
        IFS='|' read -r ext _ _ _ _ _ _ <<< "$(parse_profile_veth_fields "$cur")"
        if [ -z "$ext" ]; then
            break
        fi
        if [[ "$ext" = /* ]]; then
            cur="$ext"
        else
            cur="$(dirname "$cur")/$ext"
        fi
        depth=$((depth + 1))
    done

    local voqd_enabled=0
    local voqd_use_veth=1
    local has_afxdp_in=0
    local has_afxdp_eg=0
    local f f_ve f_uv f_ic f_ia f_ec f_ea

    for f in "${chain[@]}"; do
        IFS='|' read -r _ f_ve f_uv f_ic f_ia f_ec f_ea <<< "$(parse_profile_veth_fields "$f")"
        if [ -n "$f_ve" ]; then
            voqd_enabled="$f_ve"
        fi
        if [ -n "$f_uv" ]; then
            voqd_use_veth="$f_uv"
        fi
        if [ "${f_ic:-0}" -gt 0 ]; then
            has_afxdp_in="${f_ia:-0}"
        fi
        if [ "${f_ec:-0}" -gt 0 ]; then
            has_afxdp_eg="${f_ea:-0}"
        fi
    done

    if [ "$voqd_enabled" -ne 1 ]; then
        SKIP_REASON="VOQ/veth-egress disabled (voqd_config.enabled is false)"
        return 1
    fi
    if [ "$voqd_use_veth" -ne 1 ]; then
        SKIP_REASON="voqd_config.use_veth_egress is false"
        return 1
    fi
    if [ "$has_afxdp_in" -ne 1 ] && [ "$has_afxdp_eg" -ne 1 ]; then
        SKIP_REASON="afxdp_redirect module not in pipeline"
        return 1
    fi
    return 0
}

should_create_veth() {
    local override="${RSWITCH_VETH_EGRESS:-${VOQ_VETH_ENABLED:-}}"
    if [ -n "$override" ]; then
        if is_truthy "$override"; then
            return 0
        fi
        if is_falsy "$override"; then
            SKIP_REASON="disabled via RSWITCH_VETH_EGRESS/VOQ_VETH_ENABLED"
            return 1
        fi
    fi

    if [ "$FORCE_CREATE" -eq 1 ]; then
        return 0
    fi

    if [ -n "$PROFILE_FILE" ]; then
        if [ ! -f "$PROFILE_FILE" ] && [ -n "${RSWITCH_HOME:-}" ] && [ -f "${RSWITCH_HOME}/etc/profiles/${PROFILE_FILE}" ]; then
            PROFILE_FILE="${RSWITCH_HOME}/etc/profiles/${PROFILE_FILE}"
        fi
        profile_enables_veth_egress "$PROFILE_FILE"
        return $?
    fi

    SKIP_REASON="no VOQ-enabled profile specified (pass --profile <yaml>, RSWITCH_PROFILE=<yaml>, RSWITCH_VETH_EGRESS=1, or --force)"
    return 1
}

check_root() {
    if [ "$EUID" -ne 0 ]; then
        echo "Error: Must run as root"
        exit 1
    fi
}

veth_exists() {
    ip link show "$1" &>/dev/null
}

create_veth() {
    if ! should_create_veth; then
        echo "Skipping ${VETH_IN}/${VETH_OUT} creation (${SKIP_REASON})"
        return 0
    fi

    check_root
    
    if veth_exists "$VETH_IN"; then
        echo "Veth pair already exists, destroying first..."
        destroy_veth
    fi
    
    echo "Creating veth pair: $VETH_IN <-> $VETH_OUT"
    ip link add "$VETH_IN" type veth peer name "$VETH_OUT"
    
    ip link set "$VETH_IN" up
    ip link set "$VETH_OUT" up
    
    ethtool -K "$VETH_IN" gro off gso off tso off rx off tx off 2>/dev/null || true
    ethtool -K "$VETH_OUT" gro off gso off tso off rx off tx off 2>/dev/null || true
    
    ip link set "$VETH_IN" txqueuelen "$TXQUEUELEN"
    ip link set "$VETH_OUT" txqueuelen "$TXQUEUELEN"
    
    ip link set "$VETH_IN" mtu "$MTU"
    ip link set "$VETH_OUT" mtu "$MTU"
    
    VETH_IN_IDX=$(cat /sys/class/net/"$VETH_IN"/ifindex)
    VETH_OUT_IDX=$(cat /sys/class/net/"$VETH_OUT"/ifindex)
    
    echo "Veth pair created successfully:"
    echo "  $VETH_IN (ifindex: $VETH_IN_IDX) - VOQd TX target"
    echo "  $VETH_OUT (ifindex: $VETH_OUT_IDX) - XDP attach point"
    echo ""
    echo "XDP mode: $XDP_MODE"
    if [ "$XDP_MODE" = "generic" ]; then
        echo "WARNING: Generic XDP mode has worse performance than native."
        echo "         Use for testing only."
    fi
    echo ""
    echo "Next steps:"
    echo "  1. Attach veth_egress XDP to $VETH_OUT"
    echo "  2. Create AF_XDP socket on $VETH_IN for VOQd TX"
    echo "  3. Populate voq_egress_devmap with physical NIC entries"
}

destroy_veth() {
    check_root
    
    if ! veth_exists "$VETH_IN"; then
        echo "Veth pair does not exist"
        return 0
    fi
    
    if ip link show "$VETH_OUT" | grep -q "xdp"; then
        echo "Detaching XDP from $VETH_OUT..."
        ip link set "$VETH_OUT" xdp off 2>/dev/null || true
    fi
    
    echo "Destroying veth pair..."
    ip link delete "$VETH_IN" 2>/dev/null || true
    
    echo "Veth pair destroyed"
}

show_status() {
    echo "=== Veth Egress Status ==="
    echo ""
    
    if ! veth_exists "$VETH_IN"; then
        echo "Status: NOT CONFIGURED"
        echo ""
        echo "Run '$0 create' to create the veth pair"
        return 0
    fi
    
    echo "Status: CONFIGURED"
    echo ""
    
    echo "--- $VETH_IN ---"
    ip -d link show "$VETH_IN" 2>/dev/null | head -5
    echo ""
    
    echo "--- $VETH_OUT ---"
    ip -d link show "$VETH_OUT" 2>/dev/null | head -5
    
    if ip link show "$VETH_OUT" 2>/dev/null | grep -q "xdp"; then
        echo ""
        echo "XDP Program: ATTACHED"
        ip link show "$VETH_OUT" | grep xdp || true
    else
        echo ""
        echo "XDP Program: NOT ATTACHED"
    fi
    
    echo ""
    echo "--- Interface Statistics ---"
    echo "$VETH_IN:"
    xargs echo "  TX packets:" < /sys/class/net/"$VETH_IN"/statistics/tx_packets 2>/dev/null || true
    xargs echo "  TX bytes:" < /sys/class/net/"$VETH_IN"/statistics/tx_bytes 2>/dev/null || true
    echo "$VETH_OUT:"
    xargs echo "  RX packets:" < /sys/class/net/"$VETH_OUT"/statistics/rx_packets 2>/dev/null || true
    xargs echo "  RX bytes:" < /sys/class/net/"$VETH_OUT"/statistics/rx_bytes 2>/dev/null || true
}

ACTION=""
while [ $# -gt 0 ]; do
    case "$1" in
        create|destroy|status)
            ACTION="$1"
            shift
            ;;
        -p|--profile)
            [ $# -lt 2 ] && usage
            PROFILE_FILE="$2"
            shift 2
            ;;
        -f|--force)
            FORCE_CREATE=1
            shift
            ;;
        -h|--help)
            usage
            ;;
        *)
            usage
            ;;
    esac
done

case "$ACTION" in
    create)
        create_veth
        ;;
    destroy)
        destroy_veth
        ;;
    status)
        show_status
        ;;
    *)
        usage
        ;;
esac
