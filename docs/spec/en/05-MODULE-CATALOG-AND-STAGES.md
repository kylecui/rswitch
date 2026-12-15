# 05. Module Catalog and Stages (`2.2.0`)

> **Authoritative baseline**: `VERSION = 2.2.0` (`607fb40`)
> **Source scope**: `bpf/modules/*.bpf.c`, `bpf/core/dispatcher.bpf.c`, `bpf/core/egress.bpf.c`, `bpf/core/map_defs.h`, `bpf/core/uapi.h`, `sdk/include/rswitch_abi.h`, `sdk/include/rswitch_helpers.h`, `user/loader/rswitch_loader.c`, `user/loader/profile_parser.c`, `user/loader/profile_parser.h`, `etc/profiles/*.yaml`, `test/unit/test_*.c`, `Makefile`
>
> **Single source of truth**: `sdk/include/rswitch_abi.h` for hooks, stage ranges, flags, and drop reasons; module declarations in `bpf/modules/*.bpf.c`; loader selection and ordering in `user/loader/rswitch_loader.c`

---

**Evidence convention**: cite source inline as `path/to/file.c:123` or `path/to/file.c:123-145`. Every behavior statement must trace to the current tree; if code and legacy docs disagree, source code and this spec win.

## 1. Overview

The current tree contains 28 BPF module sources under `bpf/modules/`, each declaring one `RS_DECLARE_MODULE` descriptor in `.rodata.mod` (`sdk/include/rswitch_abi.h:161-170`). Of these, 23 are chainable ingress modules (`RS_HOOK_XDP_INGRESS`), one is the standalone `veth_egress` XDP program at stage 0 (`bpf/modules/veth_egress.bpf.c:12-18`), and four are egress modules (`RS_HOOK_XDP_EGRESS`) at stages 170, 180, 185, and 190. `rswitch_dispatcher` in `bpf/core/dispatcher.bpf.c` and `rswitch_egress` in `bpf/core/egress.bpf.c` are core entry programs, not profile modules. The loader discovers module metadata, filters by the active profile, applies optional conditions and stage overrides, rejects invalid or duplicate stages, validates declared dependencies, sorts by effective stage, and builds the tail-call pipeline; `egress_final` is always loaded as infrastructure. The six active profiles reference only 15 of the 28 modules; 13 modules are absent from every active profile.

## 2. Architecture

The loader flow is: discover `*.bpf.o` (skipping `dispatcher.bpf.o` and `egress.bpf.o`), read `.rodata.mod` and `.rodata.moddep`, negotiate ABI, filter by profile membership while exempting `egress_final`, evaluate optional conditions, apply a profile stage override, validate stage ranges, reject duplicate stages per hook, validate declared dependencies and cycles, then sort by effective stage (`user/loader/rswitch_loader.c:546-705`, `user/loader/rswitch_loader.c:707-821`, `user/loader/rswitch_loader.c:823-831`). `load_modules()` sorts again before loading so ingress owners such as `qinq` at stage 21 pin shared maps before `egress_qinq` at stage 185 binds them (`user/loader/rswitch_loader.c:1375-1382`). `build_prog_array()` sorts again and inserts ingress modules into ascending slots from 0 and egress modules into descending slots from 255 with `rs_prog_chain` links (`user/loader/rswitch_loader.c:1516-1677`).

```mermaid
flowchart LR
    A["bpf/modules/*.bpf.c (28 descriptors)"] --> B["discover_modules: .rodata.mod / .rodata.moddep"]
    B --> C["profile membership + optional/condition + stage override"]
    C --> D["stage range + duplicate stage + dependency validation"]
    D --> E["qsort by effective stage"]
    E --> F["ingress slots 0..N ascending"]
    E --> G["egress slots 255.. descending"]
    DI["rswitch_dispatcher: XDP ingress, stage id 10"] --> F
    F --> LC["lastcall stage 90: rs_xdp_devmap"]
    LC --> EG["rswitch_egress: xdp/devmap hook"]
    EG --> G
    G --> EF["egress_final stage 190: XDP_PASS"]
    VE["veth_egress stage 0: standalone XDP on veth_voq_out"] --> VD["voq_egress_devmap to physical NIC"]
```

Core objects and shared foundations (not profile modules):

| Object / header | Hook / type | Stage id / ownership | Role | Evidence |
|---|---|---|---|---|
| `rswitch_dispatcher` (`bpf/core/dispatcher.bpf.c`) | `SEC("xdp")` core entry | Stage id 10 (`RS_STAGE_PREPROCESS`), module id `RS_MOD_DISPATCHER` | Initializes and parses `rs_ctx`, bypasses unmanaged ports, tail-calls ingress slot 0, records `RS_DROP_PARSE_ETH` and `RS_DROP_TAILCALL_FAIL` on failure | `bpf/core/dispatcher.bpf.c:24-27`, `bpf/core/dispatcher.bpf.c:206-286`, `sdk/include/rswitch_abi.h:209-210` |
| `rswitch_bypass` (`bpf/core/dispatcher.bpf.c`) | `SEC("xdp")` alternative | Same file, not in `rs_progs` | Minimal context initialization and `XDP_PASS` for debugging | `bpf/core/dispatcher.bpf.c:288-313` |
| `rswitch_egress` (`bpf/core/egress.bpf.c`) | `SEC("xdp/devmap")` hook | Stage id 100, module id `RS_MOD_EGRESS`; not in `rs_progs` | Updates TX stats, reads `rs_prog_chain[0]`, tail-calls the first egress slot, returns `XDP_PASS` on missing context, chain, depth limit, or failed tail call | `bpf/core/egress.bpf.c:27-30`, `bpf/core/egress.bpf.c:55-161` |
| `rswitch_egress_mirror` (`bpf/core/egress.bpf.c`) | `SEC("xdp/devmap")` hook | Same file, separate devmap program | TX stats only for mirrored copies, returns `XDP_PASS` | `bpf/core/egress.bpf.c:164-189` |
| `bpf/core/map_defs.h`, `bpf/core/uapi.h`, `bpf/core/module_abi.h` | Shared header layer | Included by `bpf/include/rswitch_common.h` | Legacy shared map/API/registration headers; `uapi.h` and `module_abi.h` emit deprecation warnings pointing to `rswitch_module.h` | `bpf/include/rswitch_common.h:17-21`, `bpf/core/uapi.h:11`, `bpf/core/module_abi.h:14`, `sdk/include/rswitch_module.h:5-18` |

Stage ranges and ordering rules:

| Rule / range | Accepted by loader | Notes | Evidence |
|---|---|---|---|
| Core ingress stages `10-99` | Yes | Header comment reserves ingress `10-99`; constants include `RS_STAGE_KILLSWITCH`/`PREPROCESS` 10, `VLAN` 20, `ACL` 30, `ROUTE` 40, `QOS` 50, `MIRROR` 70, `LEARN` 80, `LASTCALL` 90 | `sdk/include/rswitch_abi.h:208-217`, `user/loader/rswitch_loader.c:522-531` |
| Core egress stages `100-199` | Yes | Current egress descriptors use 170, 180, 185, 190; header defines only the range comment, not individual core egress constants | `sdk/include/rswitch_abi.h:208`, `user/loader/rswitch_loader.c:532-540` |
| User ingress stages `200-299` | Yes | External modules may use this range; no current in-tree module does | `sdk/include/rswitch_abi.h:219-221`, `user/loader/rswitch_loader.c:524-531` |
| User egress stages `400-499` | Yes | External modules may use this range; no current in-tree module does | `sdk/include/rswitch_abi.h:222-223`, `user/loader/rswitch_loader.c:532-540` |
| Stages `300-399` and all other values | No | No loader acceptance branch covers this gap; `veth_egress` stage 0 is outside all accepted ranges and relies on never being referenced by a profile | `user/loader/rswitch_loader.c:522-540`, `bpf/modules/veth_egress.bpf.c:12-18` |
| Ordering | Ascending effective stage per hook | `compare_modules()` sorts by `stage` only; module list order in YAML has no effect | `user/loader/rswitch_loader.c:823-831`, `user/loader/rswitch_loader.c:1516-1517` |
| Duplicate stage | Hard error | Discovery rejects two loaded modules with the same hook and effective stage | `user/loader/rswitch_loader.c:629-637` |
| Stage override | Supported | Profile entry `stage:` overrides the compiled stage before validation and conflict checks | `user/loader/profile_parser.c:594-595`, `user/loader/rswitch_loader.c:619-627` |

Stage constant drift from actual descriptors:

| Constant or legacy doc | Value | Actual module stage | Evidence |
|---|---|---|---|
| `RS_STAGE_ROUTE` | 40 | `route` descriptor stage 50; `route` observability stage id remains 40 | `sdk/include/rswitch_abi.h:213`, `bpf/modules/route.bpf.c:32-33`, `bpf/modules/route.bpf.c:39-41` |
| `RS_STAGE_MIRROR` | 70 | `mirror` descriptor stage 45; `mirror` observability stage id remains 70; `docs/development/API_Reference.md:392` and `docs/development/Module_Developer_Guide.md:170` still claim stage 40 | `sdk/include/rswitch_abi.h:215`, `bpf/modules/mirror.bpf.c:12-13`, `bpf/modules/mirror.bpf.c:19-25` |
| `RS_STAGE_QOS` | 50 | No module declares stage 50; `qos_classify` uses 25; `route` occupies 50 | `sdk/include/rswitch_abi.h:214`, `bpf/modules/qos_classify.bpf.c:13-15`, `bpf/modules/route.bpf.c:39-41` |

Tail-call semantics per hook:

| Hook | Macro | Slot and chain behavior | Fallthrough and fail-closed policy | Evidence |
|---|---|---|---|---|
| Ingress | `RS_TAIL_CALL_NEXT` | Slots are consecutive ascending from 0; macro guards `call_depth < 32`, increments depth and `next_prog_id`, tail-calls `rs_progs[next_prog_id]`; it never reads `rs_prog_chain` | Plain macro falls through to the module return (commonly `XDP_PASS` or `XDP_DROP`); `RS_TAIL_CALL_NEXT_OR_DROP` records `RS_DROP_TAILCALL_FAIL` and returns `XDP_DROP` for fail-closed modules | `sdk/include/rswitch_helpers.h:359-365`, `sdk/include/rswitch_helpers.h:543-547`, `user/loader/rswitch_loader.c:1546-1593` |
| Egress | `RS_TAIL_CALL_EGRESS` | Slots are descending from 255; macro reads `rs_prog_chain[next_prog_id]` and tail-calls when nonzero; `rs_prog_chain[0]` is the devmap entry slot | Plain macro falls through to module return; `RS_TAIL_CALL_EGRESS_OR_DROP` records `RS_DROP_TAILCALL_FAIL` and returns `XDP_DROP` | `sdk/include/rswitch_helpers.h:372-382`, `sdk/include/rswitch_helpers.h:554-558`, `user/loader/rswitch_loader.c:1595-1673` |
| Devmap hook | Direct `bpf_tail_call` | Hook tail-calls `rs_progs[rs_prog_chain[0]]` after incrementing depth | Fail-open: missing context, empty chain, depth limit, or failed tail call returns `XDP_PASS` | `bpf/core/egress.bpf.c:135-161` |

Fail-closed recommendation: new ingress and egress modules should prefer `RS_TAIL_CALL_NEXT_OR_DROP` or `RS_TAIL_CALL_EGRESS_OR_DROP` unless intentional host-stack pass-through on chain failure is required; most current in-tree modules use the plain macros with explicit return statements (`sdk/include/rswitch_helpers.h:543-558`, `bpf/modules/vlan.bpf.c:350-354`, `bpf/modules/egress_final.bpf.c:329-331`). The devmap hook remains fail-open by design (`bpf/core/egress.bpf.c:155-161`).

Flag reference (`RS_FLAG_*`, all `RS_API_STABLE`, bits 0 to 6):

| Bit | Mask | Flag | Meaning | Evidence |
|---|---|---|---|---|
| 0 | `0x01` | `RS_FLAG_NEED_L2L3_PARSE` | Requires parsed L2/L3 headers | `sdk/include/rswitch_abi.h:131` |
| 1 | `0x02` | `RS_FLAG_NEED_VLAN_INFO` | Requires VLAN information | `sdk/include/rswitch_abi.h:132` |
| 2 | `0x04` | `RS_FLAG_NEED_FLOW_INFO` | Requires 5-tuple flow information | `sdk/include/rswitch_abi.h:133` |
| 3 | `0x08` | `RS_FLAG_MODIFIES_PACKET` | May modify packet data | `sdk/include/rswitch_abi.h:134` |
| 4 | `0x10` | `RS_FLAG_MAY_DROP` | May drop packets | `sdk/include/rswitch_abi.h:135` |
| 5 | `0x20` | `RS_FLAG_CREATES_EVENTS` | Generates ring-buffer events | `sdk/include/rswitch_abi.h:136` |
| 6 | `0x40` | `RS_FLAG_MAY_REDIRECT` | May redirect packets | `sdk/include/rswitch_abi.h:137` |

Flags are declarative descriptor metadata; discovery logs them in verbose mode and does not reject modules for missing or extra flags (`user/loader/rswitch_loader.c:647-668`).

## 3. Interfaces

Catalog profile legend for the `Active profiles` column: `A` = `all.yaml`, `D` = `dumb.yaml`, `U` = `l2-unmanaged.yaml`, `S` = `l2-simple-managed.yaml`, `F` = `l3-full.yaml`, `Q` = `l2-qinq.yaml`; `none` means the module is not listed in any of the six active profiles. `egress_final` is always loaded even when omitted from a profile (`user/loader/rswitch_loader.c:589-599`).

Ingress module catalog (all `RS_HOOK_XDP_INGRESS`, sorted by actual compiled stage):

| Stage | Module | Source and declaration | Flags | Deps | Active profiles | Role and key drops or redirects |
|---|---|---|---|---|---|---|
| 10 | `killswitch` | `bpf/modules/killswitch.bpf.c:23-29` | `RS_FLAG_NEED_L2L3_PARSE` | none | A | Magic UDP payload latches STOP/REBOOT in `rs_killswitch_map`; always continues and never drops (`bpf/modules/killswitch.bpf.c:71-118`) |
| 11 | `lacp` | `bpf/modules/lacp.bpf.c:12-14` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_MAY_DROP`, `RS_FLAG_CREATES_EVENTS` | none | none | Emits LACPDU events; detached state drops with no drop reason, collecting passes, distributing tail-calls (`bpf/modules/lacp.bpf.c:103-149`) |
| 11 | `lldp` | `bpf/modules/lldp.bpf.c:13-15` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_CREATES_EVENTS` | none | none | Copies LLDP frames to `rs_event_bus` and returns `XDP_DROP`; other frames tail-call (`bpf/modules/lldp.bpf.c:55-99`) |
| 12 | `stp` | `bpf/modules/stp.bpf.c:13-15` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_MAY_DROP`, `RS_FLAG_CREATES_EVENTS` | none | none | BPDUs emit event and `XDP_PASS`; discarding drops `RS_DROP_NO_FWD_ENTRY`; learning passes; forwarding tail-calls (`bpf/modules/stp.bpf.c:112-165`) |
| 15 | `tunnel` | `bpf/modules/tunnel.bpf.c:12-16` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_NEED_FLOW_INFO`, `RS_FLAG_MODIFIES_PACKET`, `RS_FLAG_MAY_DROP`, `RS_FLAG_CREATES_EVENTS` | none | none | VXLAN/GRE decapsulation only (encapsulation is user space or TC); re-parses inner headers, always continues (`bpf/modules/tunnel.bpf.c:15`, `bpf/modules/tunnel.bpf.c:340-389`) |
| 18 | `source_guard` | `bpf/modules/source_guard.bpf.c:12-14` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_MAY_DROP`, `RS_FLAG_CREATES_EVENTS` | none | none | Validates source IP/MAC/port bindings; strict violations drop `RS_DROP_ACL_BLOCK`, malformed Ethernet drops `RS_DROP_PARSE_ETH`, emits violation events (`bpf/modules/source_guard.bpf.c:117-208`) |
| 19 | `dhcp_snoop` | `bpf/modules/dhcp_snoop.bpf.c:12-15` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_NEED_FLOW_INFO`, `RS_FLAG_MAY_DROP`, `RS_FLAG_CREATES_EVENTS` | none | A, S, F | Inspects DHCP; rogue server replies drop `RS_DROP_ACL_BLOCK`; DHCP ACK installs source-guard bindings and emits snoop events (`bpf/modules/dhcp_snoop.bpf.c:190-277`) |
| 20 | `vlan` | `bpf/modules/vlan.bpf.c:27-33` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_MAY_DROP` | none | A, S, F, Q | ACCESS/TRUNK/HYBRID enforcement; policy failures drop `RS_DROP_VLAN_FILTER`, parse failure drops `RS_DROP_PARSE_ETH`; skips QinQ ports (`bpf/modules/vlan.bpf.c:151-354`) |
| 21 | `qinq` | `bpf/modules/qinq.bpf.c:38-44` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_NEED_VLAN_INFO`, `RS_FLAG_MODIFIES_PACKET`, `RS_FLAG_MAY_DROP` | none | Q (optional) | Optional QinQ ingress; validates double tags, translates C-VLAN, pushes S-tag; failures drop `RS_DROP_VLAN_FILTER` or `RS_DROP_PARSE_ETH`; non-QinQ ports pass (`bpf/modules/qinq.bpf.c:236-338`, `bpf/modules/qinq.bpf.c:340-368`) |
| 25 | `arp_learn` | `bpf/modules/arp_learn.bpf.c:25-27` | `RS_FLAG_NEED_L2L3_PARSE` | none | A | Passively learns sender IP/MAC from ARP requests and replies; no drop path (`bpf/modules/arp_learn.bpf.c:150-224`) |
| 25 | `qos_classify` | `bpf/modules/qos_classify.bpf.c:13-15` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_NEED_FLOW_INFO` | none | none | Classifies IPv4 into `traffic_class` via DSCP, port, VLAN, or subnet maps; no drop path (`bpf/modules/qos_classify.bpf.c:108-210`) |
| 28 | `rate_limiter` | `bpf/modules/rate_limiter.bpf.c:13-15` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_MAY_DROP`, `RS_FLAG_NEED_FLOW_INFO` | none | none | Token bucket; exceed action drop records `RS_DROP_RATE_LIMIT`, remark and pass modes continue (`bpf/modules/rate_limiter.bpf.c:176-235`) |
| 30 | `acl` | `bpf/modules/acl.bpf.c:42-48` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_MAY_DROP`, `RS_FLAG_CREATES_EVENTS` | none | A, F, Q | Two-phase priority lookup; deny drops `RS_DROP_ACL_BLOCK` with sampled drop event; redirect sets `egress_ifindex` or mirror flag and continues (`bpf/modules/acl.bpf.c:279-316`, `bpf/modules/acl.bpf.c:469-494`) |
| 32 | `conntrack` | `bpf/modules/conntrack.bpf.c:12-14` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_NEED_FLOW_INFO`, `RS_FLAG_MAY_DROP` | none | none | 5-tuple state tracking; new, timed-out, or RST entries drop when `default_action` is set, without `RS_RECORD_DROP` (`bpf/modules/conntrack.bpf.c:184-334`) |
| 45 | `mirror` | `bpf/modules/mirror.bpf.c:19-25` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_CREATES_EVENTS`, `RS_FLAG_MAY_REDIRECT` | none | A, F | SPAN redirect via `tx_port`, PCAP/RSPAN/ERSPAN copy via ring buffer, original continues; redirect failure increments `mirror_drops`, no packet drop (`bpf/modules/mirror.bpf.c:426-462`, `bpf/modules/mirror.bpf.c:465-520`) |
| 50 | `route` | `bpf/modules/route.bpf.c:39-41` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_MODIFIES_PACKET`, `RS_FLAG_MAY_REDIRECT` | none | A, F | IPv4 LPM lookup, TTL decrement, MAC rewrite; drops `RS_DROP_PARSE_IP`, `RS_DROP_TTL_EXCEEDED`, `RS_DROP_NO_FWD_ENTRY`; sets `egress_ifindex` and `modified = 1` (`bpf/modules/route.bpf.c:339-577`) |
| 55 | `nat` | `bpf/modules/nat.bpf.c:12-15` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_NEED_FLOW_INFO`, `RS_FLAG_MODIFIES_PACKET`, `RS_FLAG_MAY_DROP` | `conntrack` (`bpf/modules/nat.bpf.c:17`) | none | DNAT/SNAT/MASQ rewrite with checksum updates; parse or bounds failures return `XDP_DROP` without `RS_RECORD_DROP` (`bpf/modules/nat.bpf.c:208-412`) |
| 60 | `flow_table` | `bpf/modules/flow_table.bpf.c:13-17` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_NEED_FLOW_INFO`, `RS_FLAG_MODIFIES_PACKET`, `RS_FLAG_MAY_DROP`, `RS_FLAG_CREATES_EVENTS`, `RS_FLAG_MAY_REDIRECT` | none | none | Per-flow forward, drop `RS_DROP_NO_FWD_ENTRY`, set VLAN/DSCP, mirror, or controller event; sets `action = XDP_REDIRECT` on forward (`bpf/modules/flow_table.bpf.c:130-272`) |
| 80 | `l2learn` | `bpf/modules/l2learn.bpf.c:28-34` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_CREATES_EVENTS` | none | A, U, S, F, Q | Learns source MAC and emits MAC events; looks up destination only when `egress_ifindex == 0`; short frame drops `RS_DROP_PARSE_ETH` (`bpf/modules/l2learn.bpf.c:206-304`) |
| 85 | `afxdp_redirect` | `bpf/modules/afxdp_redirect.bpf.c:27-33` | `RS_FLAG_CREATES_EVENTS`, `RS_FLAG_MAY_REDIRECT` | none | A | VOQd modes: ACTIVE redirects to `xsks_map`, SHADOW submits metadata, BYPASS continues; preserves prior `XDP_DROP` (`bpf/modules/afxdp_redirect.bpf.c:203-227`, `bpf/modules/afxdp_redirect.bpf.c:306-387`) |
| 85 | `core_stats` | `bpf/modules/core_example.bpf.c:31-32` | none | none | none | CO-RE statistics reference module; updates per-CPU stats and tail-calls (`bpf/modules/core_example.bpf.c:148-176`) |
| 85 | `sflow` | `bpf/modules/sflow.bpf.c:13-16` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_NEED_FLOW_INFO`, `RS_FLAG_CREATES_EVENTS` | none | none | Samples packets and emits sFlow events; ring-buffer failures increment statistic counters, pipeline continues (`bpf/modules/sflow.bpf.c:110-189`) |
| 90 | `lastcall` | `bpf/modules/lastcall.bpf.c:45-51` | `RS_FLAG_MAY_REDIRECT` | none | A, D, U, S, F, Q | Final forwarding; drops `RS_DROP_INTERNAL` on suppressed packets and `RS_DROP_NO_FWD_ENTRY` when egress equals ingress; unicast redirect or broadcast flood via `rs_xdp_devmap` (`bpf/modules/lastcall.bpf.c:79-171`) |

Egress module catalog (all `RS_HOOK_XDP_EGRESS`, attached through the `rswitch_egress` devmap hook and dispatched with descending slots):

| Stage | Module | Source and declaration | Flags | Deps / load notes | Active profiles | Role and key drops or redirects |
|---|---|---|---|---|---|---|
| 170 | `egress_qos` | `bpf/modules/egress_qos.bpf.c:42-48` | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_MODIFIES_PACKET`, `RS_FLAG_CREATES_EVENTS` | none | A, F | Priority classification, DSCP rewrite, ECN marking, rate limit and congestion control; drops `RS_DROP_RATE_LIMIT` or `RS_DROP_CONGESTION` with sampled events (`bpf/modules/egress_qos.bpf.c:413-574`) |
| 180 | `egress_vlan` | `bpf/modules/egress_vlan.bpf.c:40-46` | `RS_FLAG_MODIFIES_PACKET` | none | A, S, F, Q | VLAN isolation for non-routed packets and tag add/remove by port mode; skips QinQ ports; isolation drop increments `tx_drops` and returns `XDP_DROP` without `RS_RECORD_DROP` (`bpf/modules/egress_vlan.bpf.c:169-321`) |
| 185 | `egress_qinq` | `bpf/modules/egress_qinq.bpf.c:13-19` | `RS_FLAG_MODIFIES_PACKET`, `RS_FLAG_MAY_DROP` | Implicit `qinq` map owner; loader binds three pinned QinQ maps and fails if owner absent (`user/loader/rswitch_loader.c:1216-1267`, `user/loader/rswitch_loader.c:1423-1429`) | Q (optional) | Optional QinQ egress; pops existing tags, translates C-VLAN, pushes C-tag then S-tag; returns `XDP_DROP` on processing failure without `RS_RECORD_DROP`; non-QinQ ports pass (`bpf/modules/egress_qinq.bpf.c:234-290`) |
| 190 | `egress_final` | `bpf/modules/egress_final.bpf.c:33-39` | none | Always loaded by loader even if absent from profile (`user/loader/rswitch_loader.c:589-599`) | A, D, U, S, F, Q | Verifies or fixes IPv4 checksum; invalid IP header drops `RS_DROP_PARSE_IP`; clears `parsed = 0`, sets `action = XDP_PASS`, returns `XDP_PASS` (`bpf/modules/egress_final.bpf.c:247-331`) |

Standalone module:

| Module | Source and declaration | Hook / stage | Loader handling | Role | Evidence |
|---|---|---|---|---|---|
| `veth_egress` | `bpf/modules/veth_egress.bpf.c:12-18` | `RS_HOOK_XDP_INGRESS`, stage 0, XDP programs `veth_egress_redirect` and `veth_egress_passthrough` | Not in any active profile; discovery skips it by profile filter; loader opens `veth_egress.bpf.o` separately and attaches it to `veth_voq_out` only when a profile enables `voqd_config.enabled`, `use_veth_egress`, and `afxdp_redirect` | Strips `voq_tx_meta`, populates `rs_ctx`, redirects to physical ports through `voq_egress_devmap`; returns `XDP_DROP` on config, meta, or bounds failures without `RS_RECORD_DROP` | `bpf/modules/veth_egress.bpf.c:58-139`, `user/loader/rswitch_loader.c:2739-2763`, `user/loader/rswitch_loader.c:2814-2861`, `user/loader/rswitch_loader.c:2905-2913` |

## 4. Data Structures

`struct rs_module_desc` (`.rodata.mod`, 128 bytes, aligned 8):

| Field | Offset | Size | Meaning | Evidence |
|---|---|---|---|---|
| `abi_version` | 0 | 4 | Compiled ABI version, must equal `RS_ABI_VERSION` | `sdk/include/rswitch_abi.h:142` |
| `hook` | 4 | 4 | `enum rs_hook_point` | `sdk/include/rswitch_abi.h:143` |
| `stage` | 8 | 4 | Pipeline stage, lower runs earlier | `sdk/include/rswitch_abi.h:144` |
| `flags` | 12 | 4 | Bitwise OR of `RS_FLAG_*` | `sdk/include/rswitch_abi.h:145` |
| `name` | 16 | 32 | NUL-terminated module name | `sdk/include/rswitch_abi.h:146` |
| `description` | 48 | 64 | Human-readable description | `sdk/include/rswitch_abi.h:147` |
| `reserved` | 112 | 16 | Reserved for minor-version extension | `sdk/include/rswitch_abi.h:148` |

`struct rs_module_deps` (`.rodata.moddep`, 136 bytes, aligned 8) and dependency macro limits:

| Structure / field | Size / limit | Meaning | Evidence |
|---|---|---|---|
| `dep_count` | 4 bytes | Number of dependencies | `sdk/include/rswitch_abi.h:155` |
| `deps[RS_MAX_DEPS][RS_DEP_NAME_LEN]` | `4 x 32` bytes | Up to 4 dependency names; loader clamps `dep_count` to `RS_MAX_DEPS` and forces NUL terminators | `sdk/include/rswitch_abi.h:151-157`, `user/loader/rswitch_loader.c:436-441` |
| `RS_DECLARE_MODULE` / `RS_DEPENDS_ON_1..4` | 1 to 4 names | Emit `.rodata.mod` and `.rodata.moddep` sections; only `nat` currently uses `RS_DEPENDS_ON` | `sdk/include/rswitch_abi.h:161-204`, `bpf/modules/nat.bpf.c:17` |

Shared map and pipeline object ownership:

| Shared object | Definition / owner | Consumers and contract | Evidence |
|---|---|---|---|
| `rs_ctx_map`, `rs_progs`, `rs_prog_chain`, `rs_event_bus` | Core pipeline maps; `extern` declarations in helpers | Shared by dispatcher, core egress, and all pipeline modules; `rs_progs` is separate for egress when egress core owns an `XDP_DEVMAP` compatible instance | `sdk/include/rswitch_helpers.h:264-293`, `user/loader/rswitch_loader.c:1605-1607` |
| `rs_meta` | Dispatcher core only | Runtime ABI and capability record read by user space | `bpf/core/dispatcher.bpf.c:39-45`, `user/loader/rswitch_loader.c:982-1010` |
| `rs_xdp_devmap` / `rs_devmap` | Owned by `lastcall` | Forwarding devmap populated by loader; `rswitch_egress` attached as devmap egress program | `bpf/modules/lastcall.bpf.c:36-42`, `user/loader/rswitch_loader.c:2630-2705` |
| `rs_mac_table` | Owned by `l2learn` (`RS_MAC_TABLE_OWNER`) | Other modules use extern or pinned instance | `bpf/modules/l2learn.bpf.c:21-27`, `sdk/include/rswitch_maps.h:216-231` |
| `rs_qinq_config_map`, `rs_qinq_tpid_map`, `rs_qinq_xlate_map` | Owned by `qinq` | `egress_qinq` binds the pinned instances before load; loader programs them from profile | `bpf/modules/qinq_map.h:11-38`, `user/loader/rswitch_loader.c:1216-1267`, `user/loader/rswitch_loader.c:1975-2051` |
| `rs_module_config_map` | Shared core map | Loader writes per-entry `config:` key/value pairs for loaded modules | `user/loader/rswitch_loader.c:2132-2182`, `user/loader/profile_parser.h:12`, `user/loader/profile_parser.h:139-146` |

## 5. Configuration

Module selection and loading controls:

| Key / field | Default | Values and constraints | Evidence |
|---|---|---|---|
| `ingress:` / `egress:` list item | none | Module name matched against descriptor `name`; loader ignores YAML order and sorts by effective stage | `user/loader/profile_parser.c:503-555`, `user/loader/rswitch_loader.c:477-489`, `user/loader/rswitch_loader.c:1516-1517` |
| `name:` child key | list item value | Alternative key inside a list item block; enables child fields | `user/loader/profile_parser.c:550-555`, `user/loader/profile_parser.c:600-601` |
| `stage:` child key | compiled descriptor stage | Integer stage override; validated against hook range and conflict checks | `user/loader/profile_parser.c:594-595`, `user/loader/rswitch_loader.c:619-627`, `user/loader/rswitch_loader.c:522-540` |
| `optional:` child key | `0` | Boolean; when true and `condition` is false, module is skipped | `user/loader/profile_parser.c:596-597`, `user/loader/rswitch_loader.c:604-617` |
| `condition:` child key | empty (load if optional) | Recognized values: `debug_mode` or `debug`, `stats_enabled`, `ringbuf_enabled`, `mac_learning`, `vlan_enforcement`; unknown values warn and load anyway | `user/loader/profile_parser.c:598-599`, `user/loader/rswitch_loader.c:491-520` |
| `config:` child block | none | Up to 16 key/value params per module entry (`RS_MAX_MODULE_CONFIG_PARAMS`); loader writes typed entries to `rs_module_config_map` | `user/loader/profile_parser.c:602-655`, `user/loader/profile_parser.h:12`, `user/loader/rswitch_loader.c:2132-2182` |
| `egress_final` membership | always loaded | Profile filter exempts `egress_final`; omission still loads it | `user/loader/rswitch_loader.c:589-599` |
| `voqd_config.use_veth_egress` | profile value | `veth_egress` attaches only when profile is used, VOQd enabled, `use_veth_egress` true, and `afxdp_redirect` loaded | `user/loader/rswitch_loader.c:2739-2763` |
| `RS_DEPENDS_ON` | none | At most `RS_MAX_DEPS` (4) names; missing dependency, self-dependency, or cycle aborts load; dependency stage not lower only warns | `sdk/include/rswitch_abi.h:151-204`, `user/loader/rswitch_loader.c:707-821` |
| Duplicate stage | rejected | Same hook and effective stage across loaded modules aborts discovery | `user/loader/rswitch_loader.c:629-637` |
| Profile-less mode | load all discovered modules | Legacy fallback when profile file is absent; with current tree it also discovers `veth_egress` stage 0 and duplicate-stage modules, so it is not a safe way to load every module | `user/loader/rswitch_loader.c:4078-4090`, `bpf/modules/veth_egress.bpf.c:12-18`, `user/loader/rswitch_loader.c:629-637` |

Active profile mapping (6 profiles in `etc/profiles/`; ingress and egress lists shown in effective stage-sorted order):

| Profile | Ingress modules (effective order) | Egress modules (effective order) | Count | Evidence |
|---|---|---|---|---|
| `all.yaml` | `killswitch` 10, `dhcp_snoop` 19, `vlan` 20, `arp_learn` 25, `acl` 30, `mirror` 45, `route` 50, `l2learn` 80, `afxdp_redirect` 85, `lastcall` 90 | `egress_qos` 170, `egress_vlan` 180, `egress_final` 190 | 13 | `etc/profiles/all.yaml:17-32`; YAML order differs: `vlan` precedes `dhcp_snoop`, and `qinq`/`egress_qinq` appear only in comments |
| `dumb.yaml` | `lastcall` 90 | `egress_final` 190 | 2 | `etc/profiles/dumb.yaml:16-20` |
| `l2-unmanaged.yaml` | `l2learn` 80, `lastcall` 90 | `egress_final` 190 | 3 | `etc/profiles/l2-unmanaged.yaml:16-21` |
| `l2-simple-managed.yaml` | `dhcp_snoop` 19, `vlan` 20, `l2learn` 80, `lastcall` 90 | `egress_vlan` 180, `egress_final` 190 | 6 | `etc/profiles/l2-simple-managed.yaml:19-27`; YAML lists `vlan` before `dhcp_snoop` |
| `l3-full.yaml` | `dhcp_snoop` 19, `vlan` 20, `acl` 30, `mirror` 45, `route` 50, `l2learn` 80, `lastcall` 90 | `egress_qos` 170, `egress_vlan` 180, `egress_final` 190 | 10 | `etc/profiles/l3-full.yaml:23-35`; YAML lists `vlan` before `dhcp_snoop` |
| `l2-qinq.yaml` | `vlan` 20, `qinq` 21, `acl` 30, `l2learn` 80, `lastcall` 90 | `egress_vlan` 180, `egress_qinq` 185, `egress_final` 190 | 8 | `etc/profiles/l2-qinq.yaml:32-42` |

`all.yaml` does not contain all 28 modules: it includes 10 ingress and 3 egress modules, omitting 15 modules that exist in `bpf/modules/` (`etc/profiles/all.yaml:17-32`). The 13 modules absent from every active profile are `lacp`, `lldp`, `stp`, `tunnel`, `source_guard`, `qos_classify`, `rate_limiter`, `conntrack`, `nat`, `flow_table`, `core_stats`, `sflow`, and `veth_egress`; `veth_egress` is instead loaded through the separate VOQd veth path. `etc/profiles/archive/` contains 21 legacy profiles that are not part of the active set; `docs/spec/SUPERSEDED_MAP.md:29` and `README.md:333-340` still describe 5 active profiles and omit `l2-qinq`.

## 6. Lifecycle and Failure Handling

1. `discover_modules()` scans `*.bpf.o` excluding `dispatcher.bpf.o` and `egress.bpf.o`, reads `.rodata.mod` and `.rodata.moddep`, and negotiates ABI (`user/loader/rswitch_loader.c:370-402`, `user/loader/rswitch_loader.c:546-577`).
2. Profile filtering skips modules absent from `ingress:` or `egress:` unless the module is `egress_final`; optional entries evaluate `condition` and may be skipped; a profile entry with `stage:` replaces the effective stage (`user/loader/rswitch_loader.c:589-622`).
3. The effective stage is validated for the hook, then checked for duplicate hook and stage conflicts (`user/loader/rswitch_loader.c:522-543`, `user/loader/rswitch_loader.c:624-637`).
4. `validate_dependencies()` checks `dep_count <= RS_MAX_DEPS`, rejects empty, missing, or self dependencies, warns when a dependency stage is not earlier, and rejects cycles with Kahn topological ordering (`user/loader/rswitch_loader.c:707-821`).
5. Modules are sorted by effective stage before load, loaded with shared-map reuse or egress-specific map reuse, and failed module loads are skipped from the pipeline (`user/loader/rswitch_loader.c:1375-1503`).
6. `build_prog_array()` sorts by stage, inserts ingress slots ascending, egress slots descending, writes `rs_prog_chain`, and sets `rs_prog_chain[0]` to the first egress slot (`user/loader/rswitch_loader.c:1506-1677`).
7. After the pipeline is built, `write_module_configs()` writes per-entry `config:` values to `rs_module_config_map` (`user/loader/rswitch_loader.c:4208-4209`, `user/loader/rswitch_loader.c:2132-2182`).
8. On clean shutdown, loader cleanup closes module objects and removes pins; egress module pin lifetime follows the egress core object (`user/loader/rswitch_loader.c:3774-3780`, `user/loader/rswitch_loader.c:3861-3865`).

Failure behavior matrix:

| Condition | Behavior | Evidence |
|---|---|---|
| Wanted module fails ABI negotiation | Discovery aborts; unreferenced stale object is ignored with warning | `user/loader/rswitch_loader.c:680-697` |
| Optional condition false | Module is skipped with info log | `user/loader/rswitch_loader.c:604-617` |
| Stage outside hook range | Discovery aborts with invalid-stage error | `user/loader/rswitch_loader.c:522-540`, `user/loader/rswitch_loader.c:624-627` |
| Duplicate hook and stage | Discovery aborts with stage conflict error | `user/loader/rswitch_loader.c:629-637` |
| Missing or self dependency | `validate_dependencies()` aborts | `user/loader/rswitch_loader.c:743-751` |
| Dependency cycle | `validate_dependencies()` aborts | `user/loader/rswitch_loader.c:786-789` |
| Dependency declared after dependent stage | Warning only; load continues | `user/loader/rswitch_loader.c:759-764` |
| `egress_qinq` without `qinq` | Load fails with map-specific error because QinQ maps are not pinned | `user/loader/rswitch_loader.c:1248-1254` |
| Module object load failure | Logged and module left out of the pipeline; build skips missing FDs | `user/loader/rswitch_loader.c:1394-1490`, `user/loader/rswitch_loader.c:1546-1554` |
| Tail-call failure in module using plain macro | Module fallthrough return decides drop or pass; `_OR_DROP` variants record `RS_DROP_TAILCALL_FAIL` and return `XDP_DROP` | `sdk/include/rswitch_helpers.h:359-382`, `sdk/include/rswitch_helpers.h:543-558` |
| Egress devmap hook failure | Fail-open `XDP_PASS` | `bpf/core/egress.bpf.c:135-161` |

## 7. Observability

All modules except `killswitch` call `RS_OBS_STAGE_HIT` (`sdk/include/rswitch_helpers.h:455-484`); `killswitch` has no stage-hit call (`bpf/modules/killswitch.bpf.c:71-118`). `RS_RECORD_DROP` writes `rs_drop_stats_map` and `rs_obs_stats_map` (`sdk/include/rswitch_helpers.h:486-536`); `RS_OBS_FINAL_ACTION` records action counters and packet-length histogram (`sdk/include/rswitch_helpers.h:560-594`); sampled events use `rs_event_bus` with gate and burst control (`sdk/include/rswitch_helpers.h:598-731`). Pipeline manifest and runtime inventory are in document 02 and 04; management readers are in document 07.

| Module | `RS_RECORD_DROP` reasons | Stats, events, and diagnostics |
|---|---|---|
| `acl` | `RS_DROP_ACL_BLOCK` (`bpf/modules/acl.bpf.c:279-288`, `bpf/modules/acl.bpf.c:476-488`) | Sampled drop events on deny and default drop; ACL stat counters (`bpf/modules/acl.bpf.c:288`, `bpf/modules/acl.bpf.c:486`) |
| `dhcp_snoop` | `RS_DROP_ACL_BLOCK` on rogue server (`bpf/modules/dhcp_snoop.bpf.c:251`) | Snoop events for rogue drop and binding creation (`bpf/modules/dhcp_snoop.bpf.c:116-130`, `bpf/modules/dhcp_snoop.bpf.c:250-271`) |
| `vlan` | `RS_DROP_VLAN_FILTER`, `RS_DROP_PARSE_ETH` (`bpf/modules/vlan.bpf.c:170-179`, `bpf/modules/vlan.bpf.c:269-342`) | Stage hit only; no module event emission |
| `qinq` | `RS_DROP_VLAN_FILTER`, `RS_DROP_PARSE_ETH` (`bpf/modules/qinq.bpf.c:104-121`, `bpf/modules/qinq.bpf.c:363`) | Stage hit only; no module event emission |
| `route` | `RS_DROP_PARSE_IP`, `RS_DROP_TTL_EXCEEDED`, `RS_DROP_NO_FWD_ENTRY` (`bpf/modules/route.bpf.c:407-417`, `bpf/modules/route.bpf.c:439-528`) | ARP-stale and ICMP-redirect events via `RS_EMIT_EVENT`, sampled drop event, route stat counters (`bpf/modules/route.bpf.c:276`, `bpf/modules/route.bpf.c:444`) |
| `rate_limiter` | `RS_DROP_RATE_LIMIT` on drop exceed action (`bpf/modules/rate_limiter.bpf.c:222`) | Conform and exceed stat counters |
| `source_guard` | `RS_DROP_PARSE_ETH`, `RS_DROP_ACL_BLOCK` (`bpf/modules/source_guard.bpf.c:150-196`) | Violation events and source-guard stat counters (`bpf/modules/source_guard.bpf.c:114`) |
| `stp` | `RS_DROP_PARSE_ETH`, `RS_DROP_NO_FWD_ENTRY` (`bpf/modules/stp.bpf.c:131-151`) | BPDU events and STP stat counters (`bpf/modules/stp.bpf.c:104`) |
| `flow_table` | `RS_DROP_NO_FWD_ENTRY` on drop action (`bpf/modules/flow_table.bpf.c:237`) | Controller events and flow stat counters (`bpf/modules/flow_table.bpf.c:127`, `bpf/modules/flow_table.bpf.c:256`) |
| `l2learn` | `RS_DROP_PARSE_ETH` (`bpf/modules/l2learn.bpf.c:271`) | MAC learned/moved events and MAC table updates (`bpf/modules/l2learn.bpf.c:96`) |
| `lastcall` | `RS_DROP_INTERNAL`, `RS_DROP_NO_FWD_ENTRY` (`bpf/modules/lastcall.bpf.c:99-117`) | `RS_OBS_FINAL_ACTION` on drop and redirect paths (`bpf/modules/lastcall.bpf.c:100`, `bpf/modules/lastcall.bpf.c:134`, `bpf/modules/lastcall.bpf.c:170`) |
| `egress_qos` | `RS_DROP_RATE_LIMIT`, `RS_DROP_CONGESTION` (`bpf/modules/egress_qos.bpf.c:473`, `bpf/modules/egress_qos.bpf.c:529`) | Sampled drop and sample events, QoS stat counters (`bpf/modules/egress_qos.bpf.c:479`, `bpf/modules/egress_qos.bpf.c:535`, `bpf/modules/egress_qos.bpf.c:569`) |
| `egress_final` | `RS_DROP_PARSE_IP` on invalid IP header (`bpf/modules/egress_final.bpf.c:286`) | `RS_OBS_FINAL_ACTION` and egress-final stat counters (`bpf/modules/egress_final.bpf.c:287`, `bpf/modules/egress_final.bpf.c:330`) |
| `lacp` | none; detached state drops silently (`bpf/modules/lacp.bpf.c:138-139`) | LACPDU events (`bpf/modules/lacp.bpf.c:100`) |
| `lldp` | none; returns `XDP_DROP` after event copy (`bpf/modules/lldp.bpf.c:98`) | Ring-buffer LLDP frame events (`bpf/modules/lldp.bpf.c:84-96`) |
| `mirror` | none; redirect failure increments `mirror_drops` (`bpf/modules/mirror.bpf.c:456-459`) | Sampled events, PCAP ring buffer, per-session stats (`bpf/modules/mirror.bpf.c:386`, `bpf/modules/mirror.bpf.c:515`) |
| `sflow` | none; ring-buffer failure increments counter (`bpf/modules/sflow.bpf.c:182-185`) | sFlow sample events and sampling counters |
| `arp_learn` | none (`bpf/modules/arp_learn.bpf.c:150-224`) | Stage hit and ARP learn stats counters |
| `tunnel` | none in current paths (`bpf/modules/tunnel.bpf.c:340-389`) | Tunnel decap stat counters; flag declares `CREATES_EVENTS` but no event is emitted |
| `afxdp_redirect` | none; preserves prior `XDP_DROP` (`bpf/modules/afxdp_redirect.bpf.c:214-215`) | VOQ metadata ring buffer and VOQd state counters (`bpf/modules/afxdp_redirect.bpf.c:321`, `bpf/modules/afxdp_redirect.bpf.c:359`) |
| `conntrack` | none; drops return `XDP_DROP` without `RS_RECORD_DROP` (`bpf/modules/conntrack.bpf.c:239-242`) | Connection-tracker stat counters (`bpf/modules/conntrack.bpf.c:107-111`) |
| `nat` | none; parse and bounds drops return `XDP_DROP` without `RS_RECORD_DROP` (`bpf/modules/nat.bpf.c:241-247`) | NAT stat counters |
| `qos_classify` | none (`bpf/modules/qos_classify.bpf.c:108-210`) | Classification stat counters; sets `traffic_class` (`bpf/modules/qos_classify.bpf.c:203-204`) |
| `egress_vlan` | none; isolation drop increments `tx_drops` (`bpf/modules/egress_vlan.bpf.c:226-232`) | Stage hit and per-port TX drop counter only |
| `egress_qinq` | none; failure returns `XDP_DROP` (`bpf/modules/egress_qinq.bpf.c:276-278`) | Stage hit only |
| `veth_egress` | none; errors increment `veth_egress_stats.rx_errors` (`bpf/modules/veth_egress.bpf.c:44-56`) | `veth_egress_stats` and stage hit when `rs_ctx` exists (`bpf/modules/veth_egress.bpf.c:67-69`) |
| `core_stats` | none | Per-CPU `core_stats_map` counters (`bpf/modules/core_example.bpf.c:165-170`) |
| `killswitch` | none; always passes after latching (`bpf/modules/killswitch.bpf.c:98-117`) | `rs_killswitch_map` state and trigger counters; no `RS_OBS_STAGE_HIT` |

Observability identity drift: `killswitch` declares `RS_THIS_MODULE_ID = 10` instead of `RS_MOD_KILLSWITCH = 5` (`bpf/modules/killswitch.bpf.c:17-18`, `sdk/include/rswitch_abi.h:480`); `qinq` uses `RS_MOD_VLAN` (`bpf/modules/qinq.bpf.c:8`); `egress_qinq` uses `RS_MOD_EGRESS_VLAN` (`bpf/modules/egress_qinq.bpf.c:8`); `route` and `mirror` use `RS_THIS_STAGE_ID` 40 and 70 while their descriptor stages are 50 and 45 (`bpf/modules/route.bpf.c:32-33`, `bpf/modules/mirror.bpf.c:12-13`). Generic observability maps and event reads are defined in `sdk/include/rswitch_helpers.h` and documented in documents 02, 03, 04, and 07.

## 8. Tests

| Test | Scope | Command or location | Expected result |
|---|---|---|---|
| `test_dispatcher` | Core `rswitch_dispatcher` | `test/unit/run_tests.sh:57` | Unmanaged pass, managed parse/tail-call failure paths pass |
| `test_acl` and `test_acl_bpf` | `acl` | `test/unit/run_tests.sh:60`, `test/unit/run_tests.sh:66-68` | ACL disable, default pass/drop, 5-tuple drop, subnet BPF test pass |
| `test_vlan` | `vlan` | `test/unit/run_tests.sh:63` | VLAN mode and filtering tests pass |
| `test_stp` | `stp` | `test/unit/run_tests.sh:71` | STP BPDU and port-state tests pass |
| `test_rate_limiter` | `rate_limiter` | `test/unit/run_tests.sh:74` | Disabled, no-bucket, conform, exceed-drop, non-IPv4 paths pass |
| `test_source_guard` | `source_guard` | `test/unit/run_tests.sh:77` | Binding and violation tests pass |
| `test_conntrack` | `conntrack` | `test/unit/run_tests.sh:80` | Disabled bypass, new, established, RST tests pass |
| `test_arp_learn` | `arp_learn` | `test/unit/run_tests.sh:83` | Non-ARP pass, ARP request and reply learning pass |
| `test_l2learn` | `l2learn` | `test/unit/run_tests.sh:86` | Learning disabled, learn, known destination, broadcast tests pass |
| `test_route` | `route` | `test/unit/run_tests.sh:89` | Disabled bypass, TTL exceed, route/ARP forwarding tests pass |
| `test_mirror` | `mirror` | `test/unit/run_tests.sh:92` | No-config pass, PCAP session, filter mismatch tests pass |
| `test_qinq` | `qinq` | `test/unit/run_tests.sh:95` | Ingress double-tag, C-tag push, TPID, translation, metadata tests pass |
| `test_egress_qinq` | `egress_qinq` | `test/unit/run_tests.sh:98-99` | Load, program type, map-shape, and TPID/xlate round-trip tests pass; data-plane rewrite is not run because `BPF_PROG_TEST_RUN` is unavailable for devmap (`test/unit/test_egress_qinq.c:18-19`) |
| `test_profile_parser` | Profile parser and six profiles | Built by `make test` (`Makefile:633`), not invoked by `run_tests.sh`; manual `./build/test_profile_parser` | Profile loading, QinQ config, TPID, and translation parser tests pass (`test/unit/test_profile_parser.c:941-967`) |
| `test_qinq_e2e` | `egress_qinq` devmap redirect | `make test-qinq-e2e` (`Makefile:616-618`), not part of `make test` | Isolated netns and veth rewrite test; case 3 expectation is stale for ABI 2.2 inner PCP/DEI carry-through (`docs/development/QinQ_Module.md:91`) |

Unit-test coverage gaps: 16 of the 28 modules have no dedicated unit test: `killswitch`, `lacp`, `lldp`, `tunnel`, `dhcp_snoop`, `qos_classify`, `nat`, `flow_table`, `afxdp_redirect`, `core_stats`, `sflow`, `lastcall`, `egress_qos`, `egress_vlan`, `egress_final`, and `veth_egress`. `test/unit/run_tests.sh` covers 12 module binaries plus the dispatcher; `test_profile_parser` is excluded from the runner. Integration tests in `test/integration/` are scenario-level, not per-module, and the full test matrix is in document 09.

## 9. Known Limitations

- Stage constants drift from descriptors: `RS_STAGE_ROUTE` is 40 while `route` declares 50; `RS_STAGE_MIRROR` is 70 while `mirror` declares 45; `RS_STAGE_QOS` is 50 but no module uses it; legacy docs still list `mirror` at 40 (`sdk/include/rswitch_abi.h:213-215`, `bpf/modules/route.bpf.c:39-41`, `bpf/modules/mirror.bpf.c:19-25`, `docs/development/API_Reference.md:392`).
- Duplicate stages are a hard loader error: `lacp` and `lldp` both use 11, `arp_learn` and `qos_classify` both use 25, and `afxdp_redirect`, `core_stats`, and `sflow` all use 85 (`user/loader/rswitch_loader.c:629-637`, module declarations as cited in section 3). Active profiles avoid these pairs, but selecting both in a custom profile fails discovery.
- `veth_egress` declares stage 0 outside accepted ranges. It is not in any active profile and is skipped by profile filtering; the loader attaches it separately only when VOQd and `afxdp_redirect` conditions hold (`bpf/modules/veth_egress.bpf.c:12-18`, `user/loader/rswitch_loader.c:592-598`, `user/loader/rswitch_loader.c:2739-2763`). Profile-less mode would reject it as an invalid ingress stage and would also hit duplicate-stage conflicts.
- 13 of 28 modules are absent from all six active profiles: `lacp`, `lldp`, `stp`, `tunnel`, `source_guard`, `qos_classify`, `rate_limiter`, `conntrack`, `nat`, `flow_table`, `core_stats`, `sflow`, and `veth_egress`. The `stp`, `lacp`, and `lldp` modules exist alongside `user/stpd`, `user/lacpd`, and `user/lldpd` directories, but no active profile wires them into a pipeline.
- `all.yaml` is not all modules: its YAML lists 13 modules and its header comment mentions `qinq` and `egress_qinq` that are not in the lists (`etc/profiles/all.yaml:7-9`, `etc/profiles/all.yaml:17-32`). README and `SUPERSEDED_MAP.md` still say 5 active profiles and omit `l2-qinq` (`README.md:333-340`, `docs/spec/SUPERSEDED_MAP.md:29`).
- 16 of 28 modules lack unit tests, `test_profile_parser` is omitted from `run_tests.sh`, and full data-plane rewrite coverage for egress devmap modules is unavailable under `BPF_PROG_TEST_RUN` (`test/unit/run_tests.sh:57-101`, `test/unit/test_egress_qinq.c:18-19`).
- Legacy documentation is stale relative to code: README says stateful ACL/connection tracking and ingress QoS classification are planned (`README.md:28-29`, `README.md:491-495`), but `conntrack.bpf.c` at stage 32 and `qos_classify.bpf.c` at stage 25 exist; README says module `config:` and conditional loading are unimplemented (`README.md:346-364`), but entry-level `config:`, `optional:`, `condition:`, and `stage:` are parsed and applied (`user/loader/profile_parser.c:594-655`, `user/loader/rswitch_loader.c:604-621`, `user/loader/rswitch_loader.c:2132-2182`). Those README examples use unsupported top-level `modules:` and `optional_modules:` keys, so the schema claim is only partially stale.
- `docs/development/Module_Developer_Guide.md:108` says YAML stage overrides are unsupported, but the loader applies `stage:` overrides (`user/loader/rswitch_loader.c:619-621`); its stage guide lists `mirror` at 40 while the descriptor is 45 (`docs/development/Module_Developer_Guide.md:170`).
- `docs/development/API_Reference.md` omits `RS_FLAG_MAY_REDIRECT` (`docs/development/API_Reference.md:101-106`), lists only a subset of modules, and reports ABI version 1 only (`docs/development/API_Reference.md:564-570`); `sdk/include/rswitch_abi.h:131-137` defines seven flags and ABI 2.2.
- `docs/backlog/product-backlog.md` stale claims: it says STP has no loop prevention and lists `stp.bpf.c` as new (`docs/backlog/product-backlog.md:48-69`), says LACP is unimplemented and lists `lacp.bpf.c` (`docs/backlog/product-backlog.md:77-88`), says no ingress classification module exists and lists `qos_classify.bpf.c` (`docs/backlog/product-backlog.md:189-215`), says `rs_conntrack_map` is new while `conntrack.bpf.c` uses `ct_table` (`docs/backlog/product-backlog.md:152`, `bpf/modules/conntrack.bpf.c:81-87`), lists `nat.bpf.c`, `rate_limiter.bpf.c`, `source_guard.bpf.c`, and `flow_table.bpf.c` as new although they exist at stages 55, 28, 18, and 60 (`docs/backlog/product-backlog.md:156-179`, `docs/backlog/product-backlog.md:219-238`, `docs/backlog/product-backlog.md:259-271`, `docs/backlog/product-backlog.md:290-306`), says `mirror` is at stage 40 while the descriptor is 45 and already supports filters/sessions/PCAP (`docs/backlog/product-backlog.md:333`, `bpf/modules/mirror.bpf.c:19-25`), says QinQ per-port TPID and inner PCP/DEI are remaining gaps although ABI 2.2 implements both (`docs/backlog/product-backlog.md:19-21`, `sdk/include/rswitch_abi.h:82-84`, `bpf/modules/qinq.bpf.c:46-54`, `bpf/modules/egress_qinq.bpf.c:21-38`), and calls `tunnel` full encapsulation/decapsulation while the module only decapsulates in XDP (`docs/backlog/product-backlog.md:311-323`, `bpf/modules/tunnel.bpf.c:15`).
- QoS/ACL backlog wording also overstates stateful ACL integration: `conntrack.bpf.c` tracks 5-tuple state and exposes `rsaclctl` connection commands (`user/tools/rsaclctl.c:1917-1922`), while `acl.bpf.c` itself remains stateless and has no state-aware rule match (`bpf/modules/acl.bpf.c:329-494`).
- Some flag declarations are not reflected by current behavior: `tunnel` declares `RS_FLAG_CREATES_EVENTS` but emits no event; several modules return `XDP_DROP` without `RS_RECORD_DROP` (`conntrack`, `nat`, `egress_vlan`, `egress_qinq`, `lacp`, `lldp`, `veth_egress`), so drop-reason statistics are incomplete for those paths.
- Observability identity collisions: `qinq` and `vlan` share `RS_MOD_VLAN`; `egress_qinq` and `egress_vlan` share `RS_MOD_EGRESS_VLAN`; `killswitch` uses module id 10 instead of `RS_MOD_KILLSWITCH`; `route` and `mirror` stage ids differ from descriptor stages (`bpf/modules/qinq.bpf.c:7-8`, `bpf/modules/egress_qinq.bpf.c:7-8`, `bpf/modules/killswitch.bpf.c:17-18`, `sdk/include/rswitch_abi.h:477-496`).

## 10. References

- Related specification documents: [01. Overall Architecture](01-OVERALL-ARCHITECTURE.md), [02. Data Plane and XDP Pipeline](02-DATA-PLANE-XDP-PIPELINE.md), [03. ABI and Module Interface](03-ABI-AND-MODULE-INTERFACE.md), [04. Control Plane Maps and Lifecycle](04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md), [06. Configuration and Profile Schema](06-CONFIGURATION-AND-PROFILE-SCHEMA.md), [07. Management, Observability, and Tools](07-MANAGEMENT-OBSERVABILITY-TOOLS.md), [09. Testing and Verification](09-TESTING-AND-VERIFICATION.md), [11. QinQ Module](11-QINQ-MODULE.md), [12. Aux XDP Hooks and Extensions](12-AUX-XDP-HOOKS-AND-EXTENSIONS.md).
- Legacy documents (see `docs/spec/SUPERSEDED_MAP.md`): `docs/development/Module_Developer_Guide.md`, `docs/development/QinQ_Module.md`, `docs/development/API_Reference.md`, `docs/development/Architecture.md`, `docs/backlog/product-backlog.md`, `README.md`.
- Source tree: `bpf/modules/*.bpf.c`, `bpf/core/dispatcher.bpf.c`, `bpf/core/egress.bpf.c`, `bpf/core/map_defs.h`, `bpf/core/uapi.h`, `sdk/include/rswitch_abi.h`, `sdk/include/rswitch_helpers.h`, `sdk/include/rswitch_maps.h`, `user/loader/rswitch_loader.c`, `user/loader/profile_parser.c`, `user/loader/profile_parser.h`, `etc/profiles/*.yaml`, `test/unit/test_*.c`, `test/unit/run_tests.sh`, `Makefile`.
