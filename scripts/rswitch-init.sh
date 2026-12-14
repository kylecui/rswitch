#!/bin/bash
# rSwitch Init Script for systemd service
#
# Handles NIC configuration, veth setup, and loader startup

set -e

RSWITCH_HOME="${RSWITCH_HOME:-/opt/rswitch}"
RSWITCH_PROFILE="${RSWITCH_PROFILE:-all-modules-test.yaml}"
RSWITCH_INTERFACES="${RSWITCH_INTERFACES:-ens34,ens35,ens36,ens37}"
LOG_DIR="/var/log/rswitch"
LOG_FILE="${LOG_DIR}/rswitch.log"
RUN_DIR="/run/rswitch"
PID_FILE="${RUN_DIR}/rswitch_loader.pid"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log() {
    echo -e "${GREEN}[$(date '+%Y-%m-%d %H:%M:%S')]${NC} $1" | tee -a "$LOG_FILE"
}

error() {
    echo -e "${RED}[$(date '+%Y-%m-%d %H:%M:%S')] ERROR:${NC} $1" | tee -a "$LOG_FILE"
}

warn() {
    echo -e "${YELLOW}[$(date '+%Y-%m-%d %H:%M:%S')] WARNING:${NC} $1" | tee -a "$LOG_FILE"
}

check_root() {
    if [ "$EUID" -ne 0 ]; then
        error "This script must be run as root"
        exit 1
    fi
}

setup_directories() {
    mkdir -p "$LOG_DIR"
    mkdir -p "$RUN_DIR"
    mkdir -p /sys/fs/bpf
    mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
}

setup_nic() {
    local iface="$1"
    local cpu_id="$2"
    
    log "Configuring NIC: $iface (CPU $cpu_id)"
    
    if ! ip link show "$iface" &>/dev/null; then
        warn "Interface $iface does not exist, skipping"
        return 0
    fi
    
    # Flush any IP addresses — switch ports must have NO IPs
    ip addr flush dev "$iface" 2>/dev/null || true
    
    # Force bring interface UP first
    ip link set "$iface" up 2>/dev/null || warn "Could not bring up $iface"
    
    # Set promiscuous mode
    ip link set "$iface" promisc on 2>/dev/null || warn "Could not set promisc on $iface"
    
    # Disable hardware offloads that interfere with XDP
    ethtool -K "$iface" rxvlan off txvlan off 2>/dev/null || warn "Could not disable VLAN offload on $iface"
    ethtool -K "$iface" gro off gso off tso off 2>/dev/null || warn "Could not disable offloads on $iface"
    ethtool -K "$iface" lro off 2>/dev/null || true  # LRO might not exist on all NICs
    ethtool -K "$iface" rx-vlan-filter off 2>/dev/null || true  # Disable VLAN filtering
    
    # Setup NIC queues for better XDP performance
    if [ -f "${RSWITCH_HOME}/scripts/setup_nic_queues.sh" ]; then
        "${RSWITCH_HOME}/scripts/setup_nic_queues.sh" "$iface" "$cpu_id" >> "$LOG_FILE" 2>&1 || warn "Queue setup failed for $iface"
    fi
    
    log "  NIC $iface configured (UP, promisc, offloads disabled)"
}

VETH_SKIP_REASON=""

resolve_profile_path() {
    if [ -n "$RSWITCH_PROFILE" ] && [ -f "$RSWITCH_PROFILE" ]; then
        printf '%s\n' "$RSWITCH_PROFILE"
    else
        printf '%s\n' "${RSWITCH_HOME}/etc/profiles/${RSWITCH_PROFILE}"
    fi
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

should_setup_veth() {
    local profile_path="$1"
    local override="${RSWITCH_VETH_EGRESS:-${VOQ_VETH_ENABLED:-}}"

    case "$override" in
        1|true|TRUE|yes|YES)
            return 0
            ;;
        0|false|FALSE|no|NO)
            VETH_SKIP_REASON="disabled via RSWITCH_VETH_EGRESS/VOQ_VETH_ENABLED"
            return 1
            ;;
    esac

    local -a chain=()
    local cur="$profile_path"
    local depth=0
    local ext=""

    while [ -n "$cur" ] && [ "$depth" -lt 8 ]; do
        if [ ! -f "$cur" ]; then
            VETH_SKIP_REASON="profile not found: $cur"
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
        VETH_SKIP_REASON="VOQ/veth-egress disabled (voqd_config.enabled is false)"
        return 1
    fi
    if [ "$voqd_use_veth" -ne 1 ]; then
        VETH_SKIP_REASON="voqd_config.use_veth_egress is false"
        return 1
    fi
    if [ "$has_afxdp_in" -ne 1 ] && [ "$has_afxdp_eg" -ne 1 ]; then
        VETH_SKIP_REASON="afxdp_redirect module not in pipeline"
        return 1
    fi
    return 0
}

setup_veth() {
    local profile_path
    profile_path="$(resolve_profile_path)"

    if ! should_setup_veth "$profile_path"; then
        log "Skipping veth_voq_in/veth_voq_out (${VETH_SKIP_REASON})"
        log "Virtual interfaces summary: veth_voq_in/veth_voq_out=skipped (${VETH_SKIP_REASON})"
        return 0
    fi

    log "Setting up veth pair for VOQd..."

    if [ -f "${RSWITCH_HOME}/scripts/setup_veth_egress.sh" ]; then
        local -a veth_args=(create)
        if [ -f "$profile_path" ]; then
            veth_args+=(--profile "$profile_path")
        else
            veth_args+=(--force)
        fi
        VETH_IN="veth_voq_in" VETH_OUT="veth_voq_out" "${RSWITCH_HOME}/scripts/setup_veth_egress.sh" "${veth_args[@]}" >> "$LOG_FILE" 2>&1 || warn "Veth setup failed"
    else
        ip link add veth_voq_in type veth peer name veth_voq_out 2>/dev/null || true
        ip link set veth_voq_in up 2>/dev/null || true
        ip link set veth_voq_out up 2>/dev/null || true
    fi

    log "  Veth pair ready"
    log "Virtual interfaces summary: veth_voq_in/veth_voq_out=created (VOQ/veth-egress enabled)"
}

cleanup_veth() {
    if ! ip link show veth_voq_in &>/dev/null; then
        return 0
    fi

    log "Cleaning up veth pair..."

    if [ -f "${RSWITCH_HOME}/scripts/setup_veth_egress.sh" ]; then
        VETH_IN="veth_voq_in" VETH_OUT="veth_voq_out" "${RSWITCH_HOME}/scripts/setup_veth_egress.sh" destroy >> "$LOG_FILE" 2>&1 || true
    else
        ip link delete veth_voq_in 2>/dev/null || true
    fi
}

do_prepare() {
    check_root
    setup_directories

    if [ -x "${RSWITCH_HOME}/scripts/rswitch-failsafe.sh" ]; then
        "${RSWITCH_HOME}/scripts/rswitch-failsafe.sh" teardown 2>/dev/null || true
    fi
    
    log "=========================================="
    log "rSwitch Preparation"
    log "=========================================="
    
    IFS=',' read -ra IFACES <<< "$RSWITCH_INTERFACES"
    local cpu_id=1
    
    for iface in "${IFACES[@]}"; do
        setup_nic "$iface" "$cpu_id"
        cpu_id=$((cpu_id + 1))
        if [ "$cpu_id" -ge "$(nproc)" ]; then
            cpu_id=1
        fi
    done
    
    setup_veth
    
    log "Preparation complete"
}

do_start() {
    check_root
    setup_directories
    
    log "=========================================="
    log "rSwitch Starting"
    log "=========================================="
    
    if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
        warn "rSwitch loader already running (PID: $(cat "$PID_FILE"))"
        return 0
    fi
    
    local profile_path
    profile_path="$(resolve_profile_path)"
    if [ ! -f "$profile_path" ]; then
        error "Profile not found: $profile_path"
        exit 1
    fi
    
    log "Starting rswitch_loader..."
    log "  Profile: $RSWITCH_PROFILE"
    log "  Interfaces: $RSWITCH_INTERFACES"

    "${RSWITCH_HOME}/build/rswitch_loader" \
        --profile "$profile_path" \
        --ifaces "$RSWITCH_INTERFACES" \
        >> "$LOG_FILE" 2>&1 &

    local loader_pid=$!
    echo "$loader_pid" > "$PID_FILE"

    sleep 2
    if kill -0 "$loader_pid" 2>/dev/null; then
        log "rswitch_loader started (PID: $loader_pid)"
    else
        error "rswitch_loader failed to start"
        rm -f "$PID_FILE"
        exit 1
    fi
}

do_stop() {
    check_root
    
    log "=========================================="
    log "rSwitch Stopping"
    log "=========================================="
    
    if [ -f "$PID_FILE" ]; then
        local pid
        pid=$(cat "$PID_FILE")
        if kill -0 "$pid" 2>/dev/null; then
            log "Stopping rswitch_loader (PID: $pid)..."
            kill -TERM "$pid" 2>/dev/null || true
            sleep 2
            kill -KILL "$pid" 2>/dev/null || true
        fi
        rm -f "$PID_FILE"
    fi
    
    pkill -x "rswitch-voqd" 2>/dev/null || true
    pkill -x "rswitch_loader" 2>/dev/null || true
    
    if [ -f "${RSWITCH_HOME}/scripts/unload.sh" ]; then
        log "Unloading BPF programs..."
        "${RSWITCH_HOME}/scripts/unload.sh" >> "$LOG_FILE" 2>&1 || true
    fi
    
    cleanup_veth
    
    log "rSwitch stopped"
}

do_reload() {
    check_root
    log "Reloading rSwitch..."
    
    if [ -f "${RSWITCH_HOME}/scripts/hot-reload.sh" ]; then
        "${RSWITCH_HOME}/scripts/hot-reload.sh" >> "$LOG_FILE" 2>&1 || error "Hot reload failed"
    else
        warn "Hot reload not available, doing full restart"
        do_stop
        do_start
    fi
}

do_status() {
    echo "=== rSwitch Status ==="
    echo ""
    
    if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
        echo "rswitch_loader: RUNNING (PID: $(cat "$PID_FILE"))"
    else
        echo "rswitch_loader: STOPPED"
    fi
    
    if pgrep -x "rswitch-voqd" > /dev/null; then
        echo "rswitch-voqd: RUNNING (PID: $(pgrep -x rswitch-voqd))"
    else
        echo "rswitch-voqd: STOPPED"
    fi
    
    echo ""
    echo "=== BPF Maps ==="
    find /sys/fs/bpf/ -maxdepth 1 -ls 2>/dev/null | head -20 || echo "  (none)"
    
    echo ""
    echo "=== Interfaces ==="
    IFS=',' read -ra IFACES <<< "$RSWITCH_INTERFACES"
    for iface in "${IFACES[@]}"; do
        if ip link show "$iface" &>/dev/null; then
            local xdp_status
            if ip link show "$iface" | grep -q "xdp"; then
                xdp_status="XDP attached"
            else
                xdp_status="no XDP"
            fi
            echo "  $iface: UP ($xdp_status)"
        else
            echo "  $iface: NOT FOUND"
        fi
    done
    
    echo ""
    echo "=== Veth Pair ==="
    if ip link show veth_voq_in &>/dev/null; then
        echo "  veth_voq_in: UP"
        echo "  veth_voq_out: UP"
    else
        echo "  (not configured)"
    fi
}

case "${1:-}" in
    prepare)
        do_prepare
        ;;
    start)
        do_start
        ;;
    stop)
        do_stop
        ;;
    reload)
        do_reload
        ;;
    status)
        do_status
        ;;
    restart)
        do_stop
        sleep 2
        do_prepare
        do_start
        ;;
    *)
        echo "Usage: $0 {prepare|start|stop|reload|restart|status}"
        exit 1
        ;;
esac
