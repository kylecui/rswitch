# 02. Data Plane and XDP Pipeline (`2.2.0`)

> **Authoritative baseline**: `VERSION = 2.2.0` (`607fb40`)
> **Source scope**: `bpf/core/dispatcher.bpf.c`, `bpf/core/egress.bpf.c`, `bpf/include/rswitch_parsing.h`, `bpf/include/parsing_helpers.h`, `sdk/include/rswitch_abi.h`, `sdk/include/rswitch_helpers.h`, `bpf/core/map_defs.h`, `bpf/core/uapi.h`, `bpf/modules/*.bpf.c`, `user/loader/rswitch_loader.c`
>
> **Single source of truth**: `sdk/include/rswitch_abi.h` (ABI 2.2 layouts), `bpf/core/dispatcher.bpf.c`, `bpf/core/egress.bpf.c`, and `user/loader/rswitch_loader.c` (pipeline assembly)

---

**Evidence convention**: cite source inline as `path/to/file.c:123` or `path/to/file.c:123-145`. Every behavior statement must trace to the current tree; if code and legacy docs disagree, source code and this spec win.

## 1. Overview

rSwitch processes packets through two tail-call pipelines on XDP: an ingress pipeline entered by `rswitch_dispatcher` and an egress pipeline entered by the devmap hook `rswitch_egress`. The loader discovers module metadata from ELF, sorts ingress modules by stage into consecutive `rs_progs` slots from 0 and egress modules into descending slots from 255 with a linked list in `rs_prog_chain`. All modules share a per-CPU `rs_ctx` (ABI 2.2, 144 bytes) carrying parsed offsets, VLAN/QoS metadata, forwarding decisions, and drop state. This document defines parsing, slot semantics, stage order, packet paths, context layout, drop recording, manifest output, failure handling, and tests.

## 2. Architecture

```mermaid
flowchart LR
    RX["NIC RX"] --> DISP["rswitch_dispatcher<br/>XDP ingress, stage id 10"]
    DISP --> S0["rs_progs[0]"]
    S0 --> SN["rs_progs[1..N]<br/>ingress stages ascending"]
    SN --> LAST["lastcall stage 90"]
    LAST --> DEVMAP["rs_xdp_devmap<br/>bpf_redirect_map"]
    DEVMAP --> EGR["rswitch_egress<br/>xdp/devmap hook"]
    EGR --> ENTRY["rs_prog_chain[0] = slot 255"]
    ENTRY --> ES["rs_progs[255..255-M]<br/>egress stages descending"]
    ES --> EF["egress_final stage 190"]
    EF --> TX["XDP_PASS to target port"]
```

### 2.1 Core Ingress Entry and Parsing

- The dispatcher bypasses the pipeline with `XDP_PASS` when the port has no config, `mgmt_type == 0`, or `enabled == 0` (`bpf/core/dispatcher.bpf.c:51-61`, `bpf/core/dispatcher.bpf.c:213-220`).
- `init_context` zeroes `rs_ctx`, sets `ifindex`, `egress_ifindex = 0`, `action = XDP_PASS`, `timestamp`, and `prio` from port config or `0xFF` (`bpf/core/dispatcher.bpf.c:71-81`).
- Ethernet and VLAN parsing calls `parse_ethhdr_vlan(&nh, data_end, &eth, &vlans)` (`bpf/core/dispatcher.bpf.c:86-91`). `proto_is_vlan()` recognizes `0x8100`, `0x88A8`, `0x9100`, and `0x9200` (`bpf/include/parsing_helpers.h:156-162`). The unrolled loop is bounded by `VLAN_MAX_DEPTH = 2` and records `h_vlan_TCI & 0x0FFF` outer to inner (`bpf/include/parsing_helpers.h:139-141`, `bpf/include/parsing_helpers.h:189-203`).
- The dispatcher stores `eth_proto` in host order, `l2_offset = 0`, copies collected VIDs into `layers.vlan_ids[0..1]`, increments `layers.vlan_depth` for each nonzero VID, and sets `layers.l3_offset` to the cursor after all parsed VLAN tags (`bpf/core/dispatcher.bpf.c:98-114`).
- IPv4 parsing stores `saddr`, `daddr`, `ip_proto`, derives `dscp` and `ecn` from `tos`, sets `l4_offset`, and parses TCP/UDP ports and `payload_offset`; other IP protocols keep `sport = dport = 0` with `payload_offset` at the L4 cursor (`bpf/core/dispatcher.bpf.c:116-163`). A malformed IPv4 header sets `parsed = 1` and returns success without L3/L4 fields (`bpf/core/dispatcher.bpf.c:121-125`).
- ARP sets `ip_proto = saddr = daddr = sport = dport = 0`; non-IP EtherTypes are left with zero L3/L4 metadata (`bpf/core/dispatcher.bpf.c:165-180`). Successful initialization ends with `rctx->parsed = 1` (`bpf/core/dispatcher.bpf.c:182`).
- Ethernet/VLAN parse failure sets `RS_ERROR_PARSE_FAILED` and `RS_DROP_PARSE_ETH`, and the dispatcher records the drop and returns `XDP_DROP` (`bpf/core/dispatcher.bpf.c:92-96`, `bpf/core/dispatcher.bpf.c:231-240`).
- `parse_packet_layers()` in `bpf/include/rswitch_parsing.h` is an alternate helper using the same `proto_is_vlan()` TPID set and two-tag cap; IPv6 is compiled out with `RS_DISABLE_IPV6` (`bpf/include/rswitch_parsing.h:17`, `bpf/include/rswitch_parsing.h:34-159`).

### 2.2 Pipeline Assembly and Slot Semantics

- Discovery scans `*.bpf.o`, skips `dispatcher.bpf.o` and `egress.bpf.o`, filters by profile membership while always keeping `egress_final`, validates stage ranges, and rejects duplicate stages per hook (`user/loader/rswitch_loader.c:560-599`, `user/loader/rswitch_loader.c:522-540`, `user/loader/rswitch_loader.c:629-636`). Optional entries are skipped when their condition evaluates false, and a profile entry may override the effective stage (`user/loader/rswitch_loader.c:604-621`).
- `build_prog_array()` sorts all discovered modules by `stage` with `compare_modules()` (`user/loader/rswitch_loader.c:823-831`, `user/loader/rswitch_loader.c:1516-1517`). Stage is only an ordering key; it is not a map index.
- Pass 1 inserts loaded ingress modules into `rs_progs` at consecutive slots starting at `0` (`ingress_idx`), assigns `prog_array_slot`, and also writes `rs_prog_chain[slot] = slot + 1` for the next ingress module, although `RS_TAIL_CALL_NEXT` never reads that chain (`user/loader/rswitch_loader.c:1541-1592`).
- Pass 2 inserts egress modules at descending slots starting at `255`, writing `rs_prog_chain[slot] = slot - 1` for the immediate next egress module and recording the first egress slot (`user/loader/rswitch_loader.c:1595-1656`). It then writes `rs_prog_chain[0] = first_egress_slot` as the devmap entry point (`user/loader/rswitch_loader.c:1658-1672`).
- Egress modules are inserted into the egress core object's own `rs_progs` instance (`BPF_XDP_DEVMAP` owner type) when available, otherwise the shared map (`user/loader/rswitch_loader.c:1605-1607`, `user/loader/rswitch_loader.c:942-952`, `user/loader/rswitch_loader.c:875-899`). Slot numbering and chain semantics are identical; only the backing map may differ.
- The devmap entry is populated with `bpf_devmap_val.bpf_prog.fd = ctx->egress_fd` for each active interface (`user/loader/rswitch_loader.c:2630-2705`). The dispatcher is attached to each interface with `bpf_xdp_attach` (`user/loader/rswitch_loader.c:3460-3493`).
- `rs_xdp_devmap` is owned by `lastcall` (`bpf/modules/lastcall.bpf.c:36-42`). `rswitch_egress_mirror` is a separate `xdp/devmap` program that updates TX counters and returns `XDP_PASS` (`bpf/core/egress.bpf.c:164-189`).

### 2.3 Ingress Stage Order and Module Roles

Flags are `RS_FLAG_*` names without the prefix. Core dispatcher is not in `rs_progs` and has observability stage id 10 (`bpf/core/dispatcher.bpf.c:24-27`).

| Stage | Module | Flags | Role | Evidence |
|---|---|---|---|---|
| 0 | `veth_egress` | MODIFIES_PACKET, MAY_REDIRECT | Standalone XDP on `veth_voq_out`; not part of the tail-call chain | `bpf/modules/veth_egress.bpf.c:12-18` |
| 10 | `killswitch` | NEED_L2L3_PARSE | Emergency STOP/REBOOT trigger via magic UDP payload; latches state for user space | `bpf/modules/killswitch.bpf.c:23-29` |
| 11 | `lacp` | NEED_L2L3_PARSE, MAY_DROP, CREATES_EVENTS | LACP link aggregation protocol handling | `bpf/modules/lacp.bpf.c:12-14` |
| 11 | `lldp` | NEED_L2L3_PARSE, CREATES_EVENTS | LLDP frame handling and events | `bpf/modules/lldp.bpf.c:13-15` |
| 12 | `stp` | NEED_L2L3_PARSE, MAY_DROP, CREATES_EVENTS | STP/RSTP port-state enforcement | `bpf/modules/stp.bpf.c:13-15` |
| 15 | `tunnel` | NEED_L2L3_PARSE, NEED_FLOW_INFO, MODIFIES_PACKET, MAY_DROP, CREATES_EVENTS | Tunnel metadata and packet processing | `bpf/modules/tunnel.bpf.c:12-16` |
| 18 | `source_guard` | NEED_L2L3_PARSE, MAY_DROP, CREATES_EVENTS | IP-MAC-port source validation; drops violations with ACL_BLOCK | `bpf/modules/source_guard.bpf.c:12-14` |
| 19 | `dhcp_snoop` | NEED_L2L3_PARSE, NEED_FLOW_INFO, MAY_DROP, CREATES_EVENTS | DHCP snooping and binding enforcement | `bpf/modules/dhcp_snoop.bpf.c:12-15` |
| 20 | `vlan` | NEED_L2L3_PARSE, MAY_DROP | ACCESS/TRUNK/HYBRID VLAN enforcement; skips QinQ ports; sets `ingress_vlan`, `prio`, `ecn` | `bpf/modules/vlan.bpf.c:27-33`, `bpf/modules/vlan.bpf.c:183-186` |
| 21 | `qinq` | NEED_L2L3_PARSE, NEED_VLAN_INFO, MODIFIES_PACKET, MAY_DROP | Optional QinQ ingress validation, C-VLAN translation, S-tag push | `bpf/modules/qinq.bpf.c:38-44` |
| 25 | `arp_learn` | NEED_L2L3_PARSE | Passive ARP learning for `route` | `bpf/modules/arp_learn.bpf.c:25-27` |
| 25 | `qos_classify` | NEED_L2L3_PARSE, NEED_FLOW_INFO | QoS classification into `traffic_class` | `bpf/modules/qos_classify.bpf.c:13-15` |
| 28 | `rate_limiter` | NEED_L2L3_PARSE, MAY_DROP, NEED_FLOW_INFO | Token-bucket rate limiting; drops `RS_DROP_RATE_LIMIT` | `bpf/modules/rate_limiter.bpf.c:13-15`, `bpf/modules/rate_limiter.bpf.c:220-223` |
| 30 | `acl` | NEED_L2L3_PARSE, MAY_DROP, CREATES_EVENTS | Multi-level indexed ACL filtering; drops `RS_DROP_ACL_BLOCK` | `bpf/modules/acl.bpf.c:42-48`, `bpf/modules/acl.bpf.c:279-288` |
| 32 | `conntrack` | NEED_L2L3_PARSE, NEED_FLOW_INFO, MAY_DROP | Stateful connection tracking | `bpf/modules/conntrack.bpf.c:12-14` |
| 45 | `mirror` | NEED_L2L3_PARSE, CREATES_EVENTS, MAY_REDIRECT | SPAN/RSPAN/ERSPAN/PCAP copy to tap devmap or ringbuf; original continues | `bpf/modules/mirror.bpf.c:19-25`, `bpf/modules/mirror.bpf.c:426-462` |
| 50 | `route` | NEED_L2L3_PARSE, MODIFIES_PACKET, MAY_REDIRECT | IPv4 LPM routing, TTL decrement, L2 rewrite; sets `egress_ifindex`, `modified = 1` | `bpf/modules/route.bpf.c:39-41`, `bpf/modules/route.bpf.c:413-425`, `bpf/modules/route.bpf.c:559-576` |
| 55 | `nat` | NEED_L2L3_PARSE, NEED_FLOW_INFO, MODIFIES_PACKET, MAY_DROP | DNAT/SNAT address and port translation with checksum updates; depends on `conntrack` | `bpf/modules/nat.bpf.c:12-17`, `bpf/modules/nat.bpf.c:208-412` |
| 60 | `flow_table` | NEED_L2L3_PARSE, NEED_FLOW_INFO, MODIFIES_PACKET, MAY_DROP, CREATES_EVENTS, MAY_REDIRECT | Per-flow actions: forward, drop, set VLAN/DSCP, mirror, controller | `bpf/modules/flow_table.bpf.c:13-17`, `bpf/modules/flow_table.bpf.c:229-255` |
| 80 | `l2learn` | NEED_L2L3_PARSE, CREATES_EVENTS | MAC learning; destination lookup only when `egress_ifindex == 0` | `bpf/modules/l2learn.bpf.c:28-34`, `bpf/modules/l2learn.bpf.c:225-240` |
| 85 | `afxdp_redirect` | CREATES_EVENTS, MAY_REDIRECT | VOQd AF_XDP path: SHADOW metadata, ACTIVE `xsks_map` redirect, BYPASS fallback | `bpf/modules/afxdp_redirect.bpf.c:27-33`, `bpf/modules/afxdp_redirect.bpf.c:306-387` |
| 85 | `core_stats` (`core_example`) | none | CO-RE packet statistics reference module | `bpf/modules/core_example.bpf.c:31-32` |
| 85 | `sflow` | NEED_L2L3_PARSE, NEED_FLOW_INFO, CREATES_EVENTS | sFlow/NetFlow packet sampling | `bpf/modules/sflow.bpf.c:13-16` |
| 90 | `lastcall` | MAY_REDIRECT | Final forwarding: unicast `bpf_redirect_map` or broadcast flood; owns `rs_xdp_devmap` | `bpf/modules/lastcall.bpf.c:45-51`, `bpf/modules/lastcall.bpf.c:96-171` |

### 2.4 Egress Stage Order and Module Roles

The devmap hook `rswitch_egress` is not a module and not in `rs_progs`; it updates TX statistics, reads `rs_prog_chain[0]`, and tail-calls the first egress slot (`bpf/core/egress.bpf.c:55-161`). Egress modules use `SEC("xdp/devmap")` and `RS_TAIL_CALL_EGRESS`.

| Stage | Module | Flags | Role | Evidence |
|---|---|---|---|---|
| 170 | `egress_qos` | NEED_L2L3_PARSE, MODIFIES_PACKET, CREATES_EVENTS | Egress priority classification, DSCP marking, rate limit and congestion drops | `bpf/modules/egress_qos.bpf.c:42-48`, `bpf/modules/egress_qos.bpf.c:413-574` |
| 180 | `egress_vlan` | MODIFIES_PACKET | VLAN isolation for non-routed packets and tag add/remove by port mode; skips QinQ ports | `bpf/modules/egress_vlan.bpf.c:40-46`, `bpf/modules/egress_vlan.bpf.c:215-318` |
| 185 | `egress_qinq` | MODIFIES_PACKET, MAY_DROP | QinQ egress: snapshot tags, translate C-VLAN, pop up to two tags, push C+S stack | `bpf/modules/egress_qinq.bpf.c:13-19`, `bpf/modules/egress_qinq.bpf.c:184-290` |
| 190 | `egress_final` | none | Verify/fix IPv4 checksum, clear `parsed = 0`, set `action = XDP_PASS`, return `XDP_PASS` | `bpf/modules/egress_final.bpf.c:33-39`, `bpf/modules/egress_final.bpf.c:247-331` |

### 2.5 Packet Paths

```mermaid
flowchart TD
    A["dispatcher: parse + rs_ctx"] --> B["vlan 20 / qinq 21"]
    B --> C["acl 30"]
    C -->|"deny"| D["RS_RECORD_DROP ACL_BLOCK -> XDP_DROP"]
    C -->|"permit"| E["mirror 45: copy to tap, original continues"]
    E --> F["route 50: L3 decision, modified=1"]
    F --> G["nat 55: DNAT/SNAT rewrite"]
    G --> H["l2learn 80: learn src; lookup dst only if egress_ifindex=0"]
    H --> I["afxdp_redirect 85"]
    I -->|"ACTIVE + socket"| J["bpf_redirect_map xsks_map"]
    I -->|"BYPASS / SHADOW / no socket"| K["lastcall 90"]
    K --> L["rs_xdp_devmap -> rswitch_egress"]
    L --> M["egress_qos 170 -> egress_vlan 180 -> egress_qinq 185 -> egress_final 190"]
    M --> N["XDP_PASS"]
```

- **L2 bridge:** `vlan` enforces policy and sets `ingress_vlan`; `l2learn` learns the source MAC, looks up the destination MAC, and sets `egress_ifindex` to a port or `0` for flood (`bpf/modules/l2learn.bpf.c:276-284`, `bpf/modules/l2learn.bpf.c:162-203`). `lastcall` redirects unicast or broadcasts with `BPF_F_BROADCAST | BPF_F_EXCLUDE_INGRESS` through `rs_xdp_devmap` (`bpf/modules/lastcall.bpf.c:130-171`). The egress hook applies VLAN isolation and tag manipulation, then `egress_final` returns `XDP_PASS` (`bpf/modules/egress_vlan.bpf.c:215-318`, `bpf/modules/egress_final.bpf.c:247-331`).
- **L3 route/NAT:** `route` handles IPv4 packets addressed to the router, decrements TTL, performs LPM lookup, rewrites MACs from ARP or broadcast on direct-route ARP miss, sets `egress_ifindex`, and sets `modified = 1` (`bpf/modules/route.bpf.c:339-577`, `bpf/modules/route.bpf.c:413-425`). `nat` then applies DNAT/SNAT and checksum updates and sets `modified` (`bpf/modules/nat.bpf.c:208-412`). `l2learn` skips destination lookup because `egress_ifindex != 0` (`bpf/modules/l2learn.bpf.c:234-240`). `egress_vlan` skips VLAN isolation when `modified == 1` (`bpf/modules/egress_vlan.bpf.c:215-238`).
- **ACL deny:** `acl` applies matched or default drop with `RS_RECORD_DROP(..., RS_DROP_ACL_BLOCK)` and returns `XDP_DROP` (`bpf/modules/acl.bpf.c:271-288`, `bpf/modules/acl.bpf.c:476-488`).
- **Mirror:** `mirror` copies matching sessions via `bpf_redirect_map(&tx_port, span_port, 0)` or sends PCAP/ERSPAN/RSPAN data to a ring buffer, then continues the original packet with `RS_TAIL_CALL_NEXT` (`bpf/modules/mirror.bpf.c:426-520`). A separate `mirror_egress` devmap program handles egress mirroring and returns `XDP_PASS` (`bpf/modules/mirror.bpf.c:523-548`).
- **AF_XDP:** `afxdp_redirect` propagates prior `XDP_DROP`, checks VOQd state, and handles modes: BYPASS or missing state/running/socket continues to the next module; SHADOW submits `voq_meta` and continues; ACTIVE submits metadata and redirects to `xsks_map` when a socket exists (`bpf/modules/afxdp_redirect.bpf.c:203-227`, `bpf/modules/afxdp_redirect.bpf.c:262-272`, `bpf/modules/afxdp_redirect.bpf.c:306-387`). Ring-buffer overload may force BYPASS when `VOQD_FLAG_DEGRADE_ON_OVERLOAD` is set (`bpf/modules/afxdp_redirect.bpf.c:323-331`, `bpf/modules/afxdp_redirect.bpf.c:360-369`).
- **QinQ:** the core parser recognizes all four TPIDs and records up to two VIDs (`bpf/include/parsing_helpers.h:156-162`, `bpf/include/parsing_helpers.h:189-203`). On a `vlan_mode == qinq` port, `qinq` stage 21 validates Case A double-tagged frames (outer TPID, `s_vlan`, wire C-VLAN range, internal C-VLAN membership, optional translation), drops Case C inputs with `RS_DROP_VLAN_FILTER`, and on Case B pushes an S-tag with `bpf_xdp_adjust_head(-4)`, updating `ingress_vlan`, `vlan_ids[0..1]`, `vlan_depth = 2`, `prio`, and offsets (`bpf/modules/qinq.bpf.c:236-338`, `bpf/modules/qinq.bpf.c:155-233`). On egress, `egress_vlan` skips QinQ ports (`bpf/modules/egress_vlan.bpf.c:247-249`); `egress_qinq` stage 185 pops up to two existing tags, translates and range-checks the wire C-VLAN, pushes C-tag `0x8100` and S-tag with the port TPID, updates `vlan_ids`/`vlan_depth`, and adjusts L3/L4 offsets by `(2 - old_depth) * 4` (`bpf/modules/egress_qinq.bpf.c:190-231`, `bpf/modules/egress_qinq.bpf.c:234-290`).

## 3. Interfaces

| Interface | Direction | Contract | Evidence |
|---|---|---|---|
| `rswitch_dispatcher` | XDP ingress entry | Bypass unmanaged ports; parse and initialize `rs_ctx`; tail-call slot 0; drop on parse or initial tail-call failure | `bpf/core/dispatcher.bpf.c:206-286` |
| `rswitch_egress` | `xdp/devmap` hook | Update TX stats; tail-call `rs_prog_chain[0]`; pass through if context, chain, or tail-call is unavailable | `bpf/core/egress.bpf.c:55-161` |
| `rswitch_egress_mirror` | `xdp/devmap` hook | Update TX stats for mirrored copies and return `XDP_PASS` | `bpf/core/egress.bpf.c:164-189` |
| `RS_GET_CTX` | Module | Lookup `rs_ctx_map[0]` per CPU; callers check NULL per module policy | `sdk/include/rswitch_helpers.h:338-342` |
| `RS_IS_PIPELINE_ACTIVE` | Module | Boolean zero-key lookup of `rs_ctx_map` for standalone detection | `sdk/include/rswitch_helpers.h:350-353` |
| `RS_TAIL_CALL_NEXT` | Ingress module | Guard `call_depth < 32`, increment depth and `next_prog_id`, tail-call `rs_progs[next_prog_id]` | `sdk/include/rswitch_helpers.h:359-365` |
| `RS_TAIL_CALL_EGRESS` | Egress module | Guard depth, read `rs_prog_chain[next_prog_id]`; tail-call when nonzero | `sdk/include/rswitch_helpers.h:372-382` |
| `RS_TAIL_CALL_NEXT_OR_DROP` / `RS_TAIL_CALL_EGRESS_OR_DROP` | Ingress / egress | Run base macro, then record `RS_DROP_TAILCALL_FAIL` and return `XDP_DROP` if execution falls through | `sdk/include/rswitch_helpers.h:543-558` |
| `RS_RECORD_DROP` | Any module | Set `drop_reason`, set `action = XDP_DROP`, update drop and obs stats | `sdk/include/rswitch_helpers.h:486-536` |
| `RS_OBS_STAGE_HIT` / `RS_OBS_FINAL_ACTION` | Any module | Update stage-hit counters, packet-length histogram, and action observation stats | `sdk/include/rswitch_helpers.h:455-484`, `sdk/include/rswitch_helpers.h:560-594` |

### 3.1 Tail-Call Contract

- Ingress tail calls use consecutive ascending slots and `next_prog_id + 1`; egress tail calls use descending slots and a read-only `rs_prog_chain` lookup. Mixing the two macros on the wrong hook follows an unbuilt chain (`sdk/include/rswitch_helpers.h:355-382`, `docs/development/Module_Developer_Guide.md:493-500`).
- Both plain macros check `call_depth < 32`; if the limit is reached or the target slot is missing, `bpf_tail_call` returns and execution continues after the macro, so the module's following return statement decides pass or drop (`sdk/include/rswitch_helpers.h:359-382`, `sdk/include/rswitch_helpers.h:538-558`).
- Fail-closed modules use `_OR_DROP`: because a successful tail call never returns, reaching the next line means failure, so the wrapper records `RS_DROP_TAILCALL_FAIL` (97) and returns `XDP_DROP` (`sdk/include/rswitch_helpers.h:543-558`).
- The dispatcher is fail-closed for its initial tail call: on failure it sets `RS_ERROR_INTERNAL`, records `RS_DROP_TAILCALL_FAIL`, updates drop stats, and returns `XDP_DROP` (`bpf/core/dispatcher.bpf.c:275-286`). The egress devmap hook is fail-open: missing context, zero `rs_prog_chain[0]`, depth limit, or failed egress tail call all result in `XDP_PASS` (`bpf/core/egress.bpf.c:62-69`, `bpf/core/egress.bpf.c:136-161`).
- `rs_prog_chain` is an `ARRAY` of `u32` with `RS_MAX_PROGS = 256` entries; `rs_progs` is a pinned `PROG_ARRAY` of the same capacity (`bpf/core/uapi.h:177-209`, `sdk/include/rswitch_abi.h:227-228`).

## 4. Data Structures

### 4.1 `rs_ctx` and `rs_layers` Layout (ABI 2.2)

ABI version is `2.2` (`RS_ABI_VERSION_MAJOR = 2`, `RS_ABI_VERSION_MINOR = 2`) (`sdk/include/rswitch_abi.h:56-61`). Offsets below are bytes from the start of each struct; `rs_ctx` is 144 bytes and `rs_layers` is 36 bytes (`sdk/include/rswitch_abi.h:270-339`).

| Structure / field | Type / size | Offset | Meaning | Evidence |
|---|---|---|---|---|
| `rs_ctx.ifindex` | `__u32` | 0 | Ingress interface index | `sdk/include/rswitch_abi.h:296-298` |
| `rs_ctx.timestamp` | `__u32` | 4 | Arrival timestamp (ns truncated to `u32`) | `sdk/include/rswitch_abi.h:298-299` |
| `rs_ctx.parsed` / `modified` | `__u8` each | 8 / 9 | Parse-valid flag and packet-modified flag | `sdk/include/rswitch_abi.h:301-304` |
| `rs_ctx.layers` | `struct rs_layers` (36 B) | 12 | Parsed layer metadata and offsets | `sdk/include/rswitch_abi.h:305` |
| `rs_ctx.ingress_vlan` | `__u16` | 48 | Ingress classified VLAN | `sdk/include/rswitch_abi.h:307-308` |
| `rs_ctx.egress_vlan` | `__u16` | 50 | Egress VLAN override, 0 means use ingress VLAN | `sdk/include/rswitch_abi.h:309` |
| `rs_ctx.prio` | `__u8` | 52 | Priority 0-7; 0xFF means unclassified default | `sdk/include/rswitch_abi.h:311-312`, `bpf/core/dispatcher.bpf.c:80-81` |
| `rs_ctx.dscp` / `ecn` | `__u8` each | 53 / 54 | IPv4 DSCP and ECN fields | `sdk/include/rswitch_abi.h:313-314`, `bpf/core/dispatcher.bpf.c:132-134` |
| `rs_ctx.traffic_class` | `__u8` | 55 | User-defined QoS class | `sdk/include/rswitch_abi.h:315` |
| `rs_ctx.egress_ifindex` | `__u32` | 56 | Forwarding decision, 0 means flood | `sdk/include/rswitch_abi.h:318`, `bpf/modules/l2learn.bpf.c:162-203` |
| `rs_ctx.action` | `__u8` | 60 | XDP action hint / decision | `sdk/include/rswitch_abi.h:319` |
| `rs_ctx.mirror` / `mirror_port` | `__u8` / `__u16` | 61 / 62 | Mirror flag and destination port | `sdk/include/rswitch_abi.h:320-321` |
| `rs_ctx.error` / `drop_reason` | `__u32` each | 64 / 68 | Error code and drop reason enum value | `sdk/include/rswitch_abi.h:323-325` |
| `rs_ctx.next_prog_id` / `call_depth` | `__u32` each | 72 / 76 | Tail-call slot cursor and depth guard | `sdk/include/rswitch_abi.h:327-329` |
| `rs_ctx.reserved[16]` | `__u32[16]` (64 B) | 80 | USER scratch `[0..11]` bytes 80-127; CORE reserved `[12..15]` bytes 128-143 | `sdk/include/rswitch_abi.h:331-339`, `sdk/include/rswitch_abi.h:449-465` |
| `rs_layers.eth_proto` | `__u16` | 0 | Host-order EtherType | `sdk/include/rswitch_abi.h:270-271` |
| `rs_layers.vlan_ids[2]` | `__u16[2]` | 2 | Outer to inner VLAN IDs | `sdk/include/rswitch_abi.h:272` |
| `rs_layers.vlan_depth` / `ip_proto` | `__u8` each | 6 / 7 | VLAN tag count and IP protocol | `sdk/include/rswitch_abi.h:274-275` |
| `rs_layers.saddr` / `daddr` | `__be32` each | 12 / 16 | IPv4 addresses | `sdk/include/rswitch_abi.h:278-280` |
| `rs_layers.sport` / `dport` | `__be16` each | 20 / 22 | L4 ports | `sdk/include/rswitch_abi.h:282-284` |
| `rs_layers.l2_offset` / `l3_offset` | `__u16` each | 24 / 26 | Ethernet and L3 header offsets | `sdk/include/rswitch_abi.h:286-288` |
| `rs_layers.l4_offset` / `payload_offset` | `__u16` each | 28 / 30 | L4 and payload offsets; 0 means unparsed | `sdk/include/rswitch_abi.h:289-290` |
| `rs_layers.payload_len` | `__u32` | 32 | Payload length (set by dispatcher for IPv4) | `sdk/include/rswitch_abi.h:291`, `bpf/core/dispatcher.bpf.c:160-163` |

- Reserved partition accessors map `reserved[12]` to pipeline id, `[13]` to profile id, `[14]` to obs burst, and `[15]` to obs flow hash; `reserved[0..11]` is available for user modules (`sdk/include/rswitch_abi.h:447-465`). Static asserts freeze the last 64 bytes and core slot position (`sdk/include/rswitch_abi.h:336-339`).
- Verifier-safe offset masks are `RS_L2_OFFSET_MASK = 0x00`, `RS_L3_OFFSET_MASK = 0x3F`, `RS_L4_OFFSET_MASK = 0x7F`, `RS_PAYLOAD_MASK = 0xFF` (`sdk/include/rswitch_abi.h:260-265`).

### 4.2 Offset Maintenance

| Operation | Offset update | Evidence |
|---|---|---|
| Dispatcher initialization | `l2_offset = 0`; `l3_offset`, `l4_offset`, `payload_offset` computed from parser cursor; `payload_len` from `data_end` | `bpf/core/dispatcher.bpf.c:99-164` |
| QinQ ingress S-tag push | If nonzero: `l3_offset += 4`, `l4_offset += 4`, `payload_offset += 4` | `bpf/modules/qinq.bpf.c:220-227` |
| `egress_vlan` tag add / remove | If nonzero or `>= 4`: `l3_offset ± 4`, `l4_offset ± 4`; `payload_offset` is not updated | `bpf/modules/egress_vlan.bpf.c:287-293`, `bpf/modules/egress_vlan.bpf.c:307-313` |
| `egress_qinq` normalize stack | `delta = (2 - old_depth) * 4`; if delta nonzero and offsets nonzero: `l3_offset += delta`, `l4_offset += delta`; `payload_offset` is not updated | `bpf/modules/egress_qinq.bpf.c:272-287` |
| `tunnel` parse | Recomputes `l3_offset`, `l4_offset`, `payload_offset`, and `payload_len` from cursor | `bpf/modules/tunnel.bpf.c:130-162` |
| Verifier access | Modules mask offsets before pointer arithmetic, for example `data + (l3_offset & RS_L3_OFFSET_MASK)` | `bpf/modules/route.bpf.c:401`, `bpf/modules/nat.bpf.c:239-250` |

### 4.3 Drop Reasons and Recording

The drop enum groups values by category (`sdk/include/rswitch_abi.h:384-443`).

| Category | Key values | Emitted by current code | Evidence |
|---|---|---|---|
| No drop | `RS_DROP_NONE = 0` | Sentinel | `sdk/include/rswitch_abi.h:385-386` |
| Parse (1-15) | `RS_DROP_PARSE_ETH = 1`, `RS_DROP_PARSE_VLAN_TAG = 2`, `RS_DROP_PARSE_IP = 3` | Dispatcher, VLAN, QinQ, route, l2learn, egress_final | `sdk/include/rswitch_abi.h:388-395`, `bpf/core/dispatcher.bpf.c:231-240`, `bpf/modules/route.bpf.c:404-408` |
| VLAN (16-31) | `RS_DROP_VLAN_FILTER = 16` | VLAN and QinQ validation, membership, range, mode failures | `sdk/include/rswitch_abi.h:397-401`, `bpf/modules/vlan.bpf.c:175-180`, `bpf/modules/qinq.bpf.c:101-123` |
| ACL / security (32-47) | `RS_DROP_ACL_DENY = 32`, `RS_DROP_ACL_BLOCK = 36` | ACL, source_guard, dhcp_snoop use `ACL_BLOCK`; `ACL_DENY` is defined but not emitted by the ACL module | `sdk/include/rswitch_abi.h:403-408`, `bpf/modules/acl.bpf.c:279-288`, `bpf/modules/source_guard.bpf.c:161-166` |
| Routing (48-63) | `RS_DROP_NO_FWD_ENTRY = 51`, `RS_DROP_TTL_EXCEEDED = 49` | Route, lastcall, flow_table; route also uses `NO_FWD_ENTRY` for missing route | `sdk/include/rswitch_abi.h:410-415`, `bpf/modules/route.bpf.c:435-446`, `bpf/modules/lastcall.bpf.c:112-117` |
| QoS (64-79) | `RS_DROP_RATE_LIMIT = 65` (alias `RS_DROP_RATE_EXCEEDED`), `RS_DROP_CONGESTION = 66` | `rate_limiter`, `egress_qos` | `sdk/include/rswitch_abi.h:417-422`, `bpf/modules/rate_limiter.bpf.c:220-223`, `bpf/modules/egress_qos.bpf.c:468-481` |
| Internal (96-111) | `RS_DROP_TAILCALL_FAIL = 97`, `RS_DROP_INTERNAL = 99`, `RS_DROP_PROG_NOT_FOUND = 100`, `RS_DROP_UNHANDLED = 101` | Dispatcher, fail-closed wrappers, lastcall use `TAILCALL_FAIL` / `INTERNAL`; `PROG_NOT_FOUND` and `UNHANDLED` are defined but not emitted by current modules | `sdk/include/rswitch_abi.h:430-436`, `bpf/core/dispatcher.bpf.c:278-285`, `bpf/modules/lastcall.bpf.c:97-101` |
| User (128-255) | `RS_DROP_USER_BASE = 128`, `RS_DROP_USER_MAX = 255` | Reserved for external modules | `sdk/include/rswitch_abi.h:438-445` |

- `rs_record_drop()` sets `rctx->drop_reason = reason` and `rctx->action = XDP_DROP`, then increments `rs_drop_stats_map` keyed by ifindex, rxq, pipeline id, profile id, stage id, module id, and reason; it also increments `rs_obs_stats_map` with action `XDP_DROP` (`sdk/include/rswitch_helpers.h:486-533`). The drop map is a per-CPU hash (`bpf/core/map_defs.h:274-281`).
- The dispatcher additionally increments per-interface `rx_drops` via `rs_stats_update_drop()` on parse and initial tail-call failure (`bpf/core/dispatcher.bpf.c:239`, `bpf/core/dispatcher.bpf.c:283`, `bpf/core/map_defs.h:311-317`). `egress_vlan` isolation drops increment `tx_drops` but do not call `RS_RECORD_DROP` (`bpf/modules/egress_vlan.bpf.c:221-232`).

## 5. Configuration

| Key / field | Default | Values / constraints | Evidence |
|---|---|---|---|
| `ingress:` list | none | Membership only; loader ignores list order and sorts by stage | `user/loader/profile_parser.c:503-545`, `user/loader/rswitch_loader.c:1516-1517` |
| `egress:` list | none | Membership only; egress modules sorted by stage descending-slot assignment | `user/loader/profile_parser.c:503-545`, `user/loader/rswitch_loader.c:1595-1656` |
| `name:` entry | required | Module name matched against `RS_DECLARE_MODULE` name | `user/loader/profile_parser.c:550-555` |
| `stage:` entry key | compiled stage | Loader `stage_override`; valid ingress 10-99 or 200-299, egress 100-199 or 400-499 | `user/loader/profile_parser.c:594-595`, `user/loader/rswitch_loader.c:619-627`, `user/loader/rswitch_loader.c:522-540` |
| `optional:` / `condition:` | `optional = 0` | Optional module skipped if condition (`debug_mode`, `stats_enabled`, `ringbuf_enabled`, `mac_learning`, `vlan_enforcement`) is false | `user/loader/profile_parser.c:596-599`, `user/loader/rswitch_loader.c:604-617`, `user/loader/rswitch_loader.c:491-520` |
| Duplicate stage per hook | rejected | Loader aborts discovery on two modules sharing the same hook and effective stage | `user/loader/rswitch_loader.c:629-636` |
| `egress_final` membership | always loaded | Infrastructure exception even when omitted from an egress profile list | `user/loader/rswitch_loader.c:589-599` |
| `vlan_mode: qinq`, `s_vlan`, `c_vlan_range` | port default | Engages `qinq`/`egress_qinq`; requires QinQ config maps pinned by `qinq` | `user/loader/profile_parser.c:806-899`, `user/loader/rswitch_loader.c:1982-2039` |
| `outer_tpid` | `0x88A8` | Accepted `0x88A8`, `0x9100`, `0x9200`; `0x8100` rejected | `user/loader/profile_parser.c:806-829`, `user/loader/profile_parser.c:876-899` |
| `c_vlan_translate_in` / `c_vlan_translate_out` | identity | Per-port `"from:to,..."` entries, capped by `RS_MAX_QINQ_XLATES`; requires `rs_qinq_xlate_map` | `user/loader/profile_parser.c:931-938`, `user/loader/rswitch_loader.c:2000-2045` |

## 6. Lifecycle and Failure Handling

1. **Discovery and ABI check:** `discover_modules()` reads ELF metadata and records stage conflicts, missing dependencies later fail `validate_dependencies()`; ABI-incompatible modules referenced by the profile (or `egress_final`, or any module without a profile) abort the load (`user/loader/rswitch_loader.c:680-696`, `user/loader/rswitch_loader.c:707-790`).
2. **Core load and metadata:** `load_core_programs()` loads dispatcher and egress core objects, with egress using its own `BPF_XDP_DEVMAP` `rs_progs` instance; `publish_abi_meta()` writes `rs_meta` (`user/loader/rswitch_loader.c:834-970`, `user/loader/rswitch_loader.c:982-1008`).
3. **Module load:** `load_modules()` sorts by stage so `qinq` (21) pins maps before `egress_qinq` (185) binds them; open, load, or missing-XDP-program failures log an error and skip that module (`user/loader/rswitch_loader.c:1375-1495`). A failed QinQ map bind returns `-1` and aborts the loader (`user/loader/rswitch_loader.c:1423-1429`, `user/loader/rswitch_loader.c:1249-1254`).
4. **Pipeline build:** `build_prog_array()` skips modules whose object or FD is missing, so ingress slots remain consecutive across successfully loaded modules; slot assignment and chain writes can fail the loader on map update error (`user/loader/rswitch_loader.c:1546-1677`).
5. **Interface setup:** QinQ profile configuration requires pinned QinQ maps and fails the load if absent (`user/loader/rswitch_loader.c:2023-2038`, `user/loader/rswitch_loader.c:4213-4216`); devmaps are populated before `attach_xdp()` attaches the dispatcher (`user/loader/rswitch_loader.c:4231-4249`).
6. **Manifest:** written after attach, and removed on clean shutdown after detaching XDP and tearing down aux hooks (`user/loader/rswitch_loader.c:4251-4253`, `user/loader/rswitch_loader.c:3861-3865`).

Failure and degradation behavior:

- **Tail-call depth:** each module checks `call_depth < 32` before incrementing; reaching depth 32 falls through to the module's return path (`sdk/include/rswitch_helpers.h:359-382`, `bpf/core/egress.bpf.c:148-153`). `_OR_DROP` converts any fallthrough into `RS_DROP_TAILCALL_FAIL` plus `XDP_DROP` (`sdk/include/rswitch_helpers.h:543-558`).
- **Missing optional modules:** `qinq` and `egress_qinq` are optional profile modules; `egress_qinq` without `qinq` fails bind with an explicit error because its maps are not pinned (`user/loader/rswitch_loader.c:1249-1254`). Profiles with `vlan_mode: qinq` fail if `qinq` maps are not pinned (`user/loader/rswitch_loader.c:2023-2038`).
- **Module load failure:** non-QinQ open/load/program failures are logged and the module is left out of the pipeline; stage range/conflict/ABI errors abort discovery, and missing `RS_DEPENDS_ON` targets or cycles abort `validate_dependencies()` (`user/loader/rswitch_loader.c:743-745`, `user/loader/rswitch_loader.c:629-636`, `user/loader/rswitch_loader.c:1394-1490`).
- **Killswitch:** the stage 10 module inspects UDP packets for a configured port and 32-byte STOP/REBOOT key, latches the requested action into `rs_killswitch_map` for user space, and always continues the pipeline; it does not drop the trigger packet (`bpf/modules/killswitch.bpf.c:78-117`, `bpf/modules/killswitch.bpf.c:6-10`).
- **Graceful degradation guidance:** `DEGRADATION.md` specifies pass-through on missing `rs_ctx_map` by default, explicit drop for security modules, `RS_IS_PIPELINE_ACTIVE()` detection, pass-through when `rs_prog_chain` or config maps are empty, always handling tail-call fallthrough, and never dereferencing NULL (`docs/development/DEGRADATION.md:12-19`, `docs/development/DEGRADATION.md:21-95`, `docs/development/DEGRADATION.md:107-120`). Current modules implement mixed policies: `conntrack` and `afxdp_redirect` return `XDP_PASS` on missing ctx, while `killswitch`, `mirror`, and `egress_qos` return `XDP_DROP` (`bpf/modules/conntrack.bpf.c:200-201`, `bpf/modules/afxdp_redirect.bpf.c:204-206`, `bpf/modules/killswitch.bpf.c:74-76`, `bpf/modules/mirror.bpf.c:468-471`, `bpf/modules/egress_qos.bpf.c:416-419`).

## 7. Observability

- Every stage calls `RS_OBS_STAGE_HIT`, which records per-stage hits keyed by pipeline/profile/stage/module and a packet-length histogram (`sdk/include/rswitch_helpers.h:455-484`). Final actions use `RS_OBS_FINAL_ACTION` (`sdk/include/rswitch_helpers.h:560-594`).
- Interface counters live in `rs_stats_map` (RX/TX packets, bytes, drops) and are updated by dispatcher, egress hook, and modules (`bpf/core/map_defs.h:205-224`, `bpf/core/map_defs.h:301-317`, `bpf/core/egress.bpf.c:71-83`).
- Drop telemetry is written to `rs_drop_stats_map` and `rs_obs_stats_map` by `rs_record_drop()`; runtime drop reason strings are mapped by tools such as `rsdiag` and telemetry readers (`sdk/include/rswitch_helpers.h:486-533`, `user/tools/rsdiag.c:201-208`).
- Runtime ABI discovery uses pinned `rs_meta[0]` containing `abi_major`, `abi_minor`, capability bits, reserved word, and version string, published by the loader after dispatcher load (`bpf/core/dispatcher.bpf.c:39-45`, `user/loader/rswitch_loader.c:982-1008`, `sdk/include/rswitch_abi.h:76-117`).
- Pipeline manifest `/run/rswitch/pipeline_manifest.json` is written atomically (temp file plus rename) after `attach_xdp()` and removed on clean cleanup (`user/loader/rswitch_loader.c:3333-3445`, `user/loader/rswitch_loader.c:4251-4253`, `user/loader/rswitch_loader.c:3865`).

| Manifest field | Type | Meaning | Evidence |
|---|---|---|---|
| `schema_version` | number | Manifest schema, currently `1` | `user/loader/rswitch_loader.c:3353-3354` |
| `generated_at` | string | Loader wall-clock seconds as decimal string | `user/loader/rswitch_loader.c:3355` |
| `ingress[]` | array | Loaded ingress modules: `slot`, `name`, `stage`, `prog_id`, `xdp_mode` | `user/loader/rswitch_loader.c:3357-3378` |
| `egress[]` | array | Loaded egress modules: `slot`, `name`, `stage`, `prog_id` | `user/loader/rswitch_loader.c:3380-3399` |
| `interfaces[]` | array | Attached interfaces: `ifindex`, `name`, `xdp_mode` | `user/loader/rswitch_loader.c:3401-3419` |
| `xdp_mode` values | string | `native`, `generic`, or `unknown` from `bpf_xdp_query`; ingress entry uses `generic` if any interface is generic, else `native` if any is native | `user/loader/rswitch_loader.c:3281-3290`, `user/loader/rswitch_loader.c:3321-3331` |

Example shape:

```json
{
  "schema_version": 1,
  "generated_at": "1780000000",
  "ingress": [
    { "slot": 0, "name": "vlan", "stage": 20, "prog_id": 101, "xdp_mode": "native" }
  ],
  "egress": [
    { "slot": 255, "name": "egress_vlan", "stage": 180, "prog_id": 102 }
  ],
  "interfaces": [
    { "ifindex": 4, "name": "eth0", "xdp_mode": "native" }
  ]
}
```

## 8. Tests

| Test | Scope | Command / location | Expected result |
|---|---|---|---|
| Dispatcher BPF tests | Unit (`BPF_PROG_TEST_RUN`) | `test/ci/test_dispatcher_bpf.c`, `make test-bpf` | Bypass returns `XDP_PASS`; managed parse fills `rs_ctx`; IPv4 and ARP metadata match; see `Makefile:631-636` |
| Module BPF unit tests | Unit (`BPF_PROG_TEST_RUN` or load) | `test/unit/test_*.c`, `make test` | VLAN/ACL/route/QinQ/mirror/l2learn behaviors; `run_tests.sh` invokes dispatcher, VLAN, ACL BPF, QinQ, egress_qinq (`test/unit/run_tests.sh:57-99`) |
| QinQ ingress tests | Unit (`BPF_PROG_TEST_RUN`) | `test/unit/test_qinq.c`, `sudo ./build/test_qinq build/bpf/qinq.bpf.o` | Case A/I1-I9, Case B/P1-P1b, rejections P2-P4/P7-P8, pass-through P6, with `data_out` tag assertions (`docs/development/QinQ_Module.md:78-89`) |
| egress_qinq unit load test | Unit (object load only) | `test/unit/test_egress_qinq.c` | Loads with expected maps; `BPF_PROG_TEST_RUN` is unsupported for `xdp/devmap` on the dev kernel (`test/unit/test_egress_qinq.c:10-14`) |
| egress_qinq devmap E2E | Integration (real devmap redirect) | `make test-qinq-e2e` or `test/integration/run_qinq_e2e.sh` | Unshared netns, veth pairs, real `bpf_redirect_map` into `egress_qinq_xdp`; validates tag rewrite and drop case (`test/integration/run_qinq_e2e.sh:1-25`, `test/integration/test_qinq_egress_redirect.c:1-51`) |
| Pipeline integration | Integration (XDP attach) | `test/integration/test_pipeline.sh` | Loads dispatcher, verifies core maps, attaches XDP to veth, probes traffic (`test/integration/test_pipeline.sh:30-98`) |

See [09-TESTING-AND-VERIFICATION.md](09-TESTING-AND-VERIFICATION.md) for the full matrix and CI thresholds.

## 9. Known Limitations

- IPv6 is compiled out with `RS_DISABLE_IPV6`; the dispatcher only fully parses IPv4 and ARP, and other EtherTypes keep zero L3/L4 fields (`bpf/include/rswitch_parsing.h:13-17`, `bpf/core/dispatcher.bpf.c:165-180`).
- The core parser captures at most `VLAN_MAX_DEPTH = 2` tags; frames with deeper tag stacks are not fully parsed and may expose a VLAN header as L3 (`bpf/include/parsing_helpers.h:139-141`, `bpf/include/parsing_helpers.h:189-203`). `vlan_depth` counts only VIDs greater than zero (`bpf/core/dispatcher.bpf.c:103-111`).
- `egress_vlan` and `egress_qinq` adjust `l3_offset` and `l4_offset` after tag add/remove but do not update `payload_offset`; only `qinq` adjusts all three (`bpf/modules/egress_vlan.bpf.c:287-313`, `bpf/modules/egress_qinq.bpf.c:281-287`, `bpf/modules/qinq.bpf.c:220-227`).
- Stage macros in `sdk/include/rswitch_abi.h` drift from current module descriptors: `RS_STAGE_ROUTE = 40` vs route stage 50, `RS_STAGE_QOS = 50` vs `qos_classify` 25, `RS_STAGE_MIRROR = 70` vs `mirror` 45 (`sdk/include/rswitch_abi.h:208-217`, `bpf/modules/route.bpf.c:39`, `bpf/modules/qos_classify.bpf.c:13`, `bpf/modules/mirror.bpf.c:19`). Module descriptor `stage` is authoritative for ordering.
- Several modules share a stage: `lacp` and `lldp` at 11, `arp_learn` and `qos_classify` at 25, `afxdp_redirect`, `core_stats`, and `sflow` at 85. The loader rejects duplicate same-hook stages when both are present in a profile (`bpf/modules/lacp.bpf.c:12`, `bpf/modules/lldp.bpf.c:13`, `bpf/modules/arp_learn.bpf.c:25`, `bpf/modules/qos_classify.bpf.c:13`, `bpf/modules/afxdp_redirect.bpf.c:27`, `bpf/modules/core_example.bpf.c:31`, `bpf/modules/sflow.bpf.c:13`, `user/loader/rswitch_loader.c:629-636`).
- Egress modules use `SEC("xdp/devmap")` with expected attach type `BPF_XDP_DEVMAP`; `BPF_PROG_TEST_RUN` is unavailable for this type on the development kernel, so `test_egress_qinq.c` is load-only and real devmap integration is required (`test/unit/test_egress_qinq.c:10-14`, `user/loader/rswitch_loader.c:893-899`).
- Plain tail-call macros are fail-open at the module level: reaching the statement after the macro returns the module's own return value; only `_OR_DROP` wrappers force `XDP_DROP` (`sdk/include/rswitch_helpers.h:359-382`, `sdk/include/rswitch_helpers.h:543-558`). The egress devmap hook itself returns `XDP_PASS` when context, chain entry, or tail call is unavailable (`bpf/core/egress.bpf.c:62-69`, `bpf/core/egress.bpf.c:136-161`).
- `egress_vlan` isolation drops update `tx_drops` only and do not set `rs_ctx.drop_reason` or emit `rs_drop_stats_map` entries (`bpf/modules/egress_vlan.bpf.c:221-232`).
- Egress programs may be inserted into the egress core object's separate `rs_progs` map rather than the dispatcher-pinned instance; tooling must read slot assignments from the manifest or the correct map (`user/loader/rswitch_loader.c:875-899`, `user/loader/rswitch_loader.c:942-952`, `user/loader/rswitch_loader.c:1605-1607`).
- QinQ does not auto-provision untagged customer frames and has no S-VLAN mapping table; see `docs/development/QinQ_Module.md:173-182`.

## 10. References

- Legacy architecture and module docs superseded by this spec: `docs/development/Platform_Architecture.md`, `docs/development/Architecture.md`, `docs/development/Module_Developer_Guide.md` (see `SUPERSEDED_MAP.md`)
- Legacy QinQ and degradation docs: `docs/development/QinQ_Module.md`, `docs/development/DEGRADATION.md`
- ABI and helper sources: `sdk/include/rswitch_abi.h`, `sdk/include/rswitch_helpers.h`, `bpf/core/uapi.h`, `bpf/core/map_defs.h`
- Pipeline and assembly sources: `bpf/core/dispatcher.bpf.c`, `bpf/core/egress.bpf.c`, `bpf/include/rswitch_parsing.h`, `bpf/include/parsing_helpers.h`, `bpf/modules/*.bpf.c`, `user/loader/rswitch_loader.c`, `user/loader/profile_parser.c`
- Related spec docs: [03-ABI-AND-MODULE-INTERFACE.md](03-ABI-AND-MODULE-INTERFACE.md), [05-MODULE-CATALOG-AND-STAGES.md](05-MODULE-CATALOG-AND-STAGES.md), [09-TESTING-AND-VERIFICATION.md](09-TESTING-AND-VERIFICATION.md), [11-QINQ-MODULE.md](11-QINQ-MODULE.md)
- Backlog tracking: `docs/backlog/product-backlog.md`, `docs/backlog/platform-backlog.md`
