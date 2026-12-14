#!/bin/bash
# rSwitch Management Daemon Startup Wrapper
#
# Waits briefly for the loader to create the management namespace,
# then launches mgmtd inside it.  Falls back to root-namespace
# execution if the namespace is not ready (mgmtd will create the
# namespace itself and setns() into it before binding the HTTP
# listener).

set -e

RSWITCH_HOME="${RSWITCH_HOME:-/opt/rswitch}"
RSWITCH_PROFILE="${RSWITCH_PROFILE:-all-modules-test.yaml}"
WAIT_TIMEOUT="${MGMT_NS_TIMEOUT:-10}"
MGMTD_BIN="${RSWITCH_HOME}/build/rswitch-mgmtd"
if [ -n "$RSWITCH_PROFILE" ] && [ -f "$RSWITCH_PROFILE" ]; then
    PROFILE_PATH="$RSWITCH_PROFILE"
else
    PROFILE_PATH="${RSWITCH_HOME}/etc/profiles/${RSWITCH_PROFILE}"
fi

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] MGMTD-START: $1"; }

parse_profile_mgmt_fields() {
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
    extends = ""; mgmt_enabled = ""; mgmt_use_ns = ""; mgmt_ns = ""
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
    if (section == "management") {
        if (sec_indent < 0) sec_indent = indent
        if (indent > sec_indent) next
        colon = index(t, ":")
        if (colon > 0) {
            key = trim(substr(t, 1, colon - 1))
            val = unquote(trim(substr(t, colon + 1)))
            if (key == "enabled") mgmt_enabled = is_true(val)
            else if (key == "use_namespace") mgmt_use_ns = is_true(val)
            else if (key == "namespace_name") mgmt_ns = val
        }
    }
}
END {
    printf "%s|%s|%s|%s\n", extends, mgmt_enabled, mgmt_use_ns, mgmt_ns
}
' "$file"
}

resolve_profile_mgmt() {
    local profile="$1"
    local -a chain=()
    local cur="$profile"
    local depth=0
    local ext=""

    while [ -n "$cur" ] && [ "$depth" -lt 8 ]; do
        if [ ! -f "$cur" ]; then
            break
        fi
        chain=("$cur" "${chain[@]}")
        IFS='|' read -r ext _ _ _ <<< "$(parse_profile_mgmt_fields "$cur")"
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

    MGMT_ENABLED=0
    MGMT_USE_NS=0
    MGMT_PROFILE_NS="rswitch-mgmt"
    local f f_en f_ns f_name
    for f in "${chain[@]}"; do
        IFS='|' read -r _ f_en f_ns f_name <<< "$(parse_profile_mgmt_fields "$f")"
        if [ -n "$f_en" ]; then
            MGMT_ENABLED="$f_en"
        fi
        if [ -n "$f_ns" ]; then
            MGMT_USE_NS="$f_ns"
        fi
        if [ -n "$f_name" ]; then
            MGMT_PROFILE_NS="$f_name"
        fi
    done
    return 0
}

if [ ! -x "$MGMTD_BIN" ]; then
    log "ERROR: mgmtd binary not found: $MGMTD_BIN"
    exit 1
fi

if [ ! -f "$PROFILE_PATH" ]; then
    log "ERROR: profile not found: $PROFILE_PATH"
    exit 1
fi

resolve_profile_mgmt "$PROFILE_PATH"
NS_NAME="${MGMT_NAMESPACE:-$MGMT_PROFILE_NS}"

if [ "$MGMT_ENABLED" -ne 1 ]; then
    log "Skipping mgmt-br/mgmt0 and mgmtd startup (management.enabled is false in profile: $PROFILE_PATH)"
    exit 0
fi

if [ "$MGMT_USE_NS" -ne 1 ]; then
    log "Skipping mgmt-br/mgmt0 namespace isolation (management.use_namespace is false in profile: $PROFILE_PATH)"
    log "Launching mgmtd in root namespace"
    exec "$MGMTD_BIN" -f "$PROFILE_PATH"
fi

# Wait briefly for the loader to create the management namespace.
log "Waiting up to ${WAIT_TIMEOUT}s for namespace '${NS_NAME}'..."
elapsed=0
while [ $elapsed -lt "$WAIT_TIMEOUT" ]; do
    if ip netns list 2>/dev/null | grep -qw "$NS_NAME"; then
        log "Namespace '${NS_NAME}' found after ${elapsed}s"
        for _ in $(seq 1 10); do
            if ip netns exec "$NS_NAME" ip link show mgmt0 2>/dev/null | grep -q 'state UP'; then
                log "Interface mgmt0 is UP in namespace"
                break
            fi
            sleep 1
        done
        log "Starting DHCP client on mgmt0"
        ip netns exec "$NS_NAME" dhcpcd -b --noipv4ll mgmt0 2>/dev/null \
            || ip netns exec "$NS_NAME" dhclient -nw mgmt0 2>/dev/null \
            || log "WARNING: no DHCP client available for mgmt0"
        log "Launching mgmtd inside namespace '${NS_NAME}'"
        exec nsenter --net=/run/netns/"$NS_NAME" "$MGMTD_BIN" -f "$PROFILE_PATH" -n
    fi
    sleep 1
    elapsed=$((elapsed + 1))
done

# Namespace not ready — launch mgmtd in root namespace.
# mgmtd will create the namespace and setns() into it before
# binding the HTTP listener.
log "Namespace '${NS_NAME}' not found after ${WAIT_TIMEOUT}s"
log "Launching mgmtd in root namespace (self-managed mode)"
exec "$MGMTD_BIN" -f "$PROFILE_PATH" -n
