# 03. ABI and Module Interface (`2.2.0`)

> **Authoritative baseline**: `VERSION = 2.2.0` (`f25a15d`)
> **Source scope**: `sdk/include/rswitch_abi.h`, `sdk/include/rswitch_qinq_uapi.h`, `sdk/include/rswitch_module.h`, `sdk/include/rswitch_helpers.h`, `sdk/include/rswitch_maps.h`, `sdk/include/map_defs.h`, `sdk/include/rswitch_obs.h`, `bpf/core/dispatcher.bpf.c`, `bpf/modules/qinq.bpf.c`, `bpf/modules/egress_qinq.bpf.c`, `bpf/modules/qinq_map.h`, `user/loader/rswitch_loader.c`, `user/reload/hot_reload.c`, `sdk/Makefile.module`, `Makefile`
>
> **Single source of truth**: `sdk/include/rswitch_abi.h` for ABI 2.3 types and constants; `sdk/include/rswitch_qinq_uapi.h` for QinQ UAPI types; `/sys/fs/bpf/rs_meta` for runtime ABI and capability discovery

---

**Evidence convention**: cite source inline as `path/to/file.c:123` or `path/to/file.c:123-145`. Every behavior statement must trace to the current tree; if code and legacy docs disagree, source code and this spec win.

## 1. Overview

rSwitch modules are compiled eBPF objects that declare themselves in `.rodata.mod` with `RS_DECLARE_MODULE`, share one per-CPU `struct rs_ctx` through `rs_ctx_map`, and hand packets to the next stage through BPF tail calls. This document defines the ABI 2.3 version contract, the load-time negotiation rules, the `rs_ctx` and `rs_layers` layouts, module metadata, hook and stage ranges, capability flags, shared versus module-owned maps, QinQ UAPI types, SDK packaging, and upgrade rules. ABI 2.3 is an additive minor bump over 2.2: struct sizes and offsets are unchanged, `rs_ctx.reserved[16]` keeps its 2.1 partition, and capability bits 9-11 plus the `rs_qinq_untag_map` and `kind=S` QinQ UAPI additions are introduced; ABI 2.2 (over 2.1) added bits 6-8 and `rswitch_qinq_uapi.h`.

## 2. Architecture

Compile-time headers define types and descriptors. At runtime the loader discovers module objects, reads `.rodata.mod` and `.rodata.moddep`, negotiates the compiled ABI version, loads the dispatcher core that owns the pinned `rs_meta` map, publishes platform ABI metadata, then loads modules in stage order while binding shared pinned map instances.

```mermaid
flowchart LR
    A["Module source + sdk/include headers"] --> B[".rodata.mod / .rodata.moddep ELF sections"]
    B --> C["rswitch_loader discovery + ABI negotiation"]
    C --> D["Core dispatcher load + rs_meta publish"]
    D --> E["Module load + shared map binding"]
    E --> F["rs_ctx_map tail-call pipeline"]
    F --> G["Drop / redirect / next-stage result"]
```

## 3. Interfaces
### 3.1 ABI versioning and load-time negotiation

| Interface / rule | Direction | Contract | Evidence |
|---|---|---|---|
| `RS_ABI_VERSION` encoding | Compile | `((MAJOR << 16) \| MINOR)`; MAJOR 2, MINOR 3 gives `0x00020003` | `sdk/include/rswitch_abi.h:56-64` |
| Semantic versioning | Contract | MAJOR breaks structure layout, offsets, or stable type semantics; MINOR adds fields through `reserved[]`, new flags, capability bits, error/drop values, or new types and maps; there is no encoded PATCH component | `sdk/include/rswitch_abi.h:56-64`, `docs/development/ABI_POLICY.md:10-17`, `sdk/include/rswitch_abi.h:73-74` |
| Loader major rule | Load | `mod_major != plat_major` is rejected | `user/loader/rswitch_loader.c:383-388` |
| Loader minor rule | Load | `mod_minor > plat_minor` is rejected; `mod_minor < plat_minor` is accepted with a DEBUG note | `user/loader/rswitch_loader.c:390-399` |
| Legacy v1 decode | Load | Bare descriptor value `1` is decoded as ABI 1.0 and then rejected on 2.x platforms | `user/loader/rswitch_loader.c:377-381` |
| Rejection handling | Load | A rejected module referenced by the profile, or `egress_final`, or any module in profile-less mode aborts discovery; unreferenced stale objects are ignored with a WARN | `user/loader/rswitch_loader.c:680-697` |
| Hot-reload check | Reload | Duplicate major and minor rules are enforced before swapping a module | `user/reload/hot_reload.c:199-224` |

ABI 2.3 negotiation matrix (qualitative, derived from `user/loader/rswitch_loader.c:370-401`):

| Module ABI | Platform ABI | Result |
|---|---|---|
| 1.0 | 2.3 | REJECT (major mismatch) |
| 2.0 | 2.3 | ACCEPT (older minor, DEBUG note) |
| 2.1 | 2.3 | ACCEPT (older minor, DEBUG note) |
| 2.2 | 2.3 | ACCEPT (older minor, DEBUG note) |
| 2.3 | 2.3 | ACCEPT |
| 2.3 | 2.2 | REJECT (module requires newer minor) |
| 3.0 | 2.3 | REJECT (major mismatch) |

Stability annotations and contract tiers:

| Tier | Guarantee | Key ABI coverage | Evidence |
|---|---|---|---|
| `RS_API_STABLE` | No breaking change within a major version | `rs_ctx`, `rs_layers`, `rs_module_desc`, `rs_abi_meta`, `RS_CAP_*`, `RS_DECLARE_MODULE`, `RS_DEPENDS_ON`, pipeline macros, `RS_FLAG_*`, `RS_HOOK_*`, `RS_ERROR_*`, `RS_DROP_*` | `sdk/include/rswitch_abi.h:38-40`, `sdk/include/rswitch_abi.h:141-170`, `docs/development/ABI_POLICY.md:93-113` |
| `RS_API_EXPERIMENTAL` | May change between minor versions | `struct rs_module_deps`, module configuration map interface | `sdk/include/rswitch_abi.h:42-44`, `sdk/include/rswitch_abi.h:154-157`, `docs/development/ABI_POLICY.md:115-123` |
| `RS_API_INTERNAL` | May change any commit, not for modules | Internal map and loader internals | `sdk/include/rswitch_abi.h:46-48`, `docs/development/ABI_POLICY.md:125-132` |

Compile-time layout guards:

| Guard | Checked invariant | Evidence |
|---|---|---|
| `rs_abi_meta` size | `sizeof(struct rs_abi_meta) == 48` | `sdk/include/rswitch_abi.h:119` |
| `rs_ctx` reserved tail | `sizeof(rs_ctx) == offsetof(rs_ctx, reserved) + 64` | `sdk/include/rswitch_abi.h:336-337` |
| Core reserved tail | `offsetof(rs_ctx, reserved[12]) + 16 == sizeof(rs_ctx)` | `sdk/include/rswitch_abi.h:338-339` |

### 3.2 Module declaration, hooks, stages, and flags

| Interface | Direction | Contract | Evidence |
|---|---|---|---|
| `RS_DECLARE_MODULE(name, hook, stage, flags, desc)` | Compile | Emits const `struct rs_module_desc __rs_module` in section `.rodata.mod` with `abi_version = RS_ABI_VERSION` | `sdk/include/rswitch_abi.h:161-170` |
| `RS_DEPENDS_ON(...)` | Compile | Emits `struct rs_module_deps` in `.rodata.moddep`; up to 4 dependencies, each 31 chars plus NUL | `sdk/include/rswitch_abi.h:151-204` |
| `enum rs_hook_point` | Declaration | `RS_HOOK_XDP_INGRESS = 0` for `SEC("xdp")`; `RS_HOOK_XDP_EGRESS = 1` for `SEC("xdp/devmap")`; `RS_HOOK_MAX` | `sdk/include/rswitch_abi.h:123-127`, `sdk/templates/simple_module.bpf.c:36`, `sdk/templates/egress_module.bpf.c:17` |
| Core stage constants | Declaration | Ingress constants: 10 killswitch/preprocess, 20 vlan, 30 acl, 40 route, 50 qos, 70 mirror, 80 learn, 90 lastcall; header comment reserves ingress 10-99 and egress 100-199 | `sdk/include/rswitch_abi.h:208-217` |
| User stage ranges | Declaration | External modules must use ingress 200-299 and egress 400-499; 300-399 reserved; current QinQ modules use 21 and 185 | `sdk/include/rswitch_abi.h:219-223`, `bpf/modules/qinq.bpf.c:38-44`, `bpf/modules/egress_qinq.bpf.c:13-19`, `docs/development/ABI_POLICY.md:220-228` |
| Entry contract | Runtime | Ingress entry in `SEC("xdp")`, egress entry in `SEC("xdp/devmap")`; fetch context with `RS_GET_CTX()`, check NULL, process, tail-call using the macro matching the hook, return a fallback XDP action | `sdk/templates/simple_module.bpf.c:36-75`, `sdk/templates/egress_module.bpf.c:17-39` |
| `RS_GET_CTX()` | Call | Per-CPU lookup in `rs_ctx_map` at key `RS_ONLYKEY` (0); returns `struct rs_ctx *` or NULL | `sdk/include/rswitch_helpers.h:339-342`, `sdk/include/rswitch_abi.h:227` |
| `RS_IS_PIPELINE_ACTIVE()` | Call | Returns true only when `rs_ctx_map` lookup succeeds, for standalone graceful degradation | `sdk/include/rswitch_helpers.h:350-353` |
| `RS_TAIL_CALL_NEXT` | Ingress call | Guards `call_depth < 32`, increments `call_depth` and `next_prog_id`, then calls `bpf_tail_call` on `rs_progs` | `sdk/include/rswitch_helpers.h:359-365` |
| `RS_TAIL_CALL_EGRESS` | Egress call | Guards `call_depth < 32`, increments depth, looks up next slot in `rs_prog_chain`, writes `next_prog_id`, then tail-calls | `sdk/include/rswitch_helpers.h:372-382` |
| `RS_TAIL_CALL_NEXT_OR_DROP` | Ingress call | Runs `RS_TAIL_CALL_NEXT`, then records `RS_DROP_TAILCALL_FAIL` and returns `XDP_DROP` if the tail call fell through | `sdk/include/rswitch_helpers.h:543-547` |
| `RS_TAIL_CALL_EGRESS_OR_DROP` | Egress call | Runs `RS_TAIL_CALL_EGRESS`, then records `RS_TAILCALL_FAIL` and returns `XDP_DROP` if the tail call fell through | `sdk/include/rswitch_helpers.h:554-558` |

Module flags (all `RS_API_STABLE`, bits 0-6; the loader treats them as declarative and never rejects a module for missing flags, `docs/development/ABI_POLICY.md:202-209`):

| Bit | Flag | Meaning | Evidence |
|---|---|---|---|
| 0 | `RS_FLAG_NEED_L2L3_PARSE` | Requires parsed L2/L3 headers | `sdk/include/rswitch_abi.h:131` |
| 1 | `RS_FLAG_NEED_VLAN_INFO` | Requires VLAN information | `sdk/include/rswitch_abi.h:132` |
| 2 | `RS_FLAG_NEED_FLOW_INFO` | Requires 5-tuple flow info | `sdk/include/rswitch_abi.h:133` |
| 3 | `RS_FLAG_MODIFIES_PACKET` | May modify packet data | `sdk/include/rswitch_abi.h:134` |
| 4 | `RS_FLAG_MAY_DROP` | May drop packets | `sdk/include/rswitch_abi.h:135` |
| 5 | `RS_FLAG_CREATES_EVENTS` | Generates ringbuf events | `sdk/include/rswitch_abi.h:136` |
| 6 | `RS_FLAG_MAY_REDIRECT` | May redirect packets | `sdk/include/rswitch_abi.h:137` |

Drop and observability helper interfaces:

| Interface | Direction | Contract | Evidence |
|---|---|---|---|
| `RS_RECORD_DROP(ctx, rctx, reason)` | Call | Sets `drop_reason` and `action = XDP_DROP`; updates `rs_drop_stats_map` and `rs_obs_stats_map` unless `RS_NO_OBS_MAPS` | `sdk/include/rswitch_helpers.h:486-536` |
| `RS_OBS_STAGE_HIT` / `RS_OBS_FINAL_ACTION` | Call | Updates stage-hit map and histogram; final action records packet and byte counters plus packet-length histogram | `sdk/include/rswitch_helpers.h:455-484`, `sdk/include/rswitch_helpers.h:560-594` |
| `RS_EMIT_EVENT` / `RS_EMIT_SAMPLED_EVENT` | Call | Raw ringbuf submit on `rs_event_bus`; sampled variant applies L1 gates, sampling, and burst limit first | `sdk/include/rswitch_helpers.h:385-394`, `sdk/include/rswitch_helpers.h:682-731` |

### 3.3 Module-owned versus shared maps

| Pattern | Contract | Evidence |
|---|---|---|
| Shared pipeline maps | `rswitch_module.h` provides ABI and helpers without map definitions; pipeline macros rely on `extern` declarations for `rs_ctx_map`, `rs_progs`, `rs_prog_chain`, and `rs_event_bus` resolved to pinned instances at load time | `sdk/include/rswitch_module.h:5-17`, `sdk/include/rswitch_helpers.h:261-293` |
| Opt-in shared data maps | `rswitch_maps.h` instantiates shared map definitions only when included directly; `rswitch_common.h` is the legacy umbrella | `sdk/include/rswitch_maps.h:1-21`, `sdk/include/rswitch_common.h:1-24` |
| `RS_DEFINE_PIPELINE_MAPS` | If defined and `rswitch_maps.h` is not already included, `rswitch_helpers.h` includes `rswitch_maps.h` to emit concrete pipeline map definitions instead of externs | `sdk/include/rswitch_helpers.h:257-259` |
| `RS_NO_OBS_MAPS` | Build-time opt-out that removes observability map definitions and compiles helper bodies to no-ops; advertised by capability bit `RS_CAP_OBS_OPT_OUT` | `sdk/include/rswitch_helpers.h:295-335`, `sdk/include/rswitch_helpers.h:406-413`, `sdk/include/rswitch_maps.h:270-320`, `sdk/include/rswitch_abi.h:80` |
| Single-owner maps | `LIBBPF_PIN_BY_NAME` pins a map under `/sys/fs/bpf/<map_name>`; one object defines the map and others use an `extern` declaration or loader `bpf_map__reuse_fd` binding | `sdk/include/rswitch_helpers.h:158-165`, `sdk/include/rswitch_maps.h:216-231`, `user/loader/rswitch_loader.c:1239-1267` |
| Core flat pin names | Core `rs_*` maps are pinned flat under `/sys/fs/bpf/`; loader reads `/sys/fs/bpf/rs_ctx_map`, `rs_progs`, `rs_prog_chain`, `rs_port_config_map`, `rs_stats_map`, `rs_event_bus`, and other core `rs_*` names | `sdk/include/rswitch_helpers.h:165`, `user/loader/rswitch_loader.c:1020-1061` |
| Namespaced module maps | When `--pin-namespace` or `settings.map_pin_namespace` is set, non-`rs_*` module maps pin under `/sys/fs/bpf/<namespace>/`; `rs_*` maps and dispatcher maps stay flat | `user/loader/rswitch_loader.c:1269-1321`, `user/loader/rswitch_loader.c:1195-1210` |
| `RS_MAC_TABLE_OWNER` | Owner module defines `rs_mac_table` and skips the extern plus MAC helpers; other modules receive the extern declaration | `sdk/include/rswitch_maps.h:216-231`, `sdk/include/rswitch_maps.h:349-373` |
| QinQ maps | `qinq` ingress owns `rs_qinq_config_map`, `rs_qinq_tpid_map`, `rs_qinq_xlate_map`, and ingress-only `rs_qinq_untag_map`; `egress_qinq` binds the three shared pinned instances before load and fails if the owner is absent | `bpf/modules/qinq_map.h:11-54`, `user/loader/rswitch_loader.c:1216-1267`, `user/loader/rswitch_loader.c:2018-2051` |
| Legacy map headers | `map_defs.h`, `rswitch_bpf.h`, and `module_abi.h` emit deprecation warnings and forward to current headers | `sdk/include/map_defs.h:12-23`, `sdk/include/rswitch_bpf.h:5-30`, `sdk/include/module_abi.h:14-16` |

QinQ UAPI header summary (full data-path behavior is in document 11):

| Type / constant | Layout / value | Purpose | Evidence |
|---|---|---|---|
| `RS_QINQ_TPID_DEFAULT` | `0x88A8u` | Default outer TPID when no entry or `outer_tpid == 0` | `sdk/include/rswitch_qinq_uapi.h:3`, `bpf/modules/qinq.bpf.c:49-53` |
| `RS_QINQ_TPID_9100` / `RS_QINQ_TPID_9200` | `0x9100u` / `0x9200u` | Accepted alternative outer TPIDs | `sdk/include/rswitch_qinq_uapi.h:4-5` |
| `RS_MAX_QINQ_XLATES` | `8192` | `rs_qinq_xlate_map` max entries | `sdk/include/rswitch_qinq_uapi.h:6`, `bpf/modules/qinq_map.h:32-38` |
| `struct rs_qinq_tpid_cfg` | 4 bytes: `outer_tpid` u16, `reserved` u16 | `rs_qinq_tpid_map` value keyed by ifindex | `sdk/include/rswitch_qinq_uapi.h:7`, `user/loader/rswitch_loader.c:2030-2039` |
| `enum rs_qinq_xlate_dir` | ingress 0, egress 1 | Translation direction in `rs_qinq_xlate_map` key | `sdk/include/rswitch_qinq_uapi.h:8`, `bpf/modules/egress_qinq.bpf.c:41-47` |
| `enum rs_qinq_xlate_kind` | `RS_QINQ_XLATE_C = 0`, `RS_QINQ_XLATE_S = 1` | C-VLAN or S-VLAN translation kind | `sdk/include/rswitch_qinq_uapi.h:9` |
| `struct rs_qinq_xlate_key` | 8 bytes: ifindex u32, vid u16, dir u8, kind u8 | Translation lookup key | `sdk/include/rswitch_qinq_uapi.h:10` |
| `struct rs_qinq_xlate_val` | 4 bytes: new_vid u16, reserved u16 | Translation result | `sdk/include/rswitch_qinq_uapi.h:11` |
| `struct rs_qinq_untag_cfg` | 6 bytes: c_vlan u16, pcp u8, dei u8, reserved u16 | Opt-in untagged/priority-tag provisioning (c_vlan 0 = disabled) | `sdk/include/rswitch_qinq_uapi.h:14` |
| `rs_qinq_untag_map` | pinned HASH, ifindex -> `struct rs_qinq_untag_cfg` | Ingress-only QinQ map (not bound into `egress_qinq`) | `bpf/modules/qinq_map.h:44-53` |

## 4. Data Structures
### 4.1 `struct rs_ctx` and `struct rs_layers` (ABI 2.3)

`sizeof(struct rs_ctx) == 144`; offsets below were computed from the current header and match the header comments and asserts. Evidence for the struct definition is `sdk/include/rswitch_abi.h:296-333`; reserved accessors are at `sdk/include/rswitch_abi.h:449-465`.

| Field | Offset | Size | Type | Meaning | Evidence |
|---|---|---|---|---|---|
| `ifindex` | 0 | 4 | `__u32` | Ingress interface index | `sdk/include/rswitch_abi.h:298` |
| `timestamp` | 4 | 4 | `__u32` | Packet arrival timestamp | `sdk/include/rswitch_abi.h:299` |
| `parsed` | 8 | 1 | `__u8` | 0 not parsed, 1 L2/L3 parsed | `sdk/include/rswitch_abi.h:302` |
| `modified` | 9 | 1 | `__u8` | 0 unchanged, 1 packet modified | `sdk/include/rswitch_abi.h:303` |
| `pad` | 10 | 2 | `__u8[2]` | Alignment padding; do not repurpose without major bump | `sdk/include/rswitch_abi.h:304`, `docs/development/ABI_POLICY.md:145-146` |
| `layers` | 12 | 36 | `struct rs_layers` | Parsed layer metadata | `sdk/include/rswitch_abi.h:305` |
| `ingress_vlan` | 48 | 2 | `__u16` | VLAN ID determined at ingress | `sdk/include/rswitch_abi.h:308` |
| `egress_vlan` | 50 | 2 | `__u16` | VLAN ID for egress | `sdk/include/rswitch_abi.h:309` |
| `prio` | 52 | 1 | `__u8` | Priority 0-7 | `sdk/include/rswitch_abi.h:312` |
| `dscp` | 53 | 1 | `__u8` | DSCP value | `sdk/include/rswitch_abi.h:313` |
| `ecn` | 54 | 1 | `__u8` | ECN bits | `sdk/include/rswitch_abi.h:314` |
| `traffic_class` | 55 | 1 | `__u8` | User-defined traffic class | `sdk/include/rswitch_abi.h:315` |
| `egress_ifindex` | 56 | 4 | `__u32` | Target egress interface | `sdk/include/rswitch_abi.h:318` |
| `action` | 60 | 1 | `__u8` | XDP action value | `sdk/include/rswitch_abi.h:319` |
| `mirror` | 61 | 1 | `__u8` | 0 no mirror, 1 mirror required | `sdk/include/rswitch_abi.h:320` |
| `mirror_port` | 62 | 2 | `__u16` | Mirror destination port | `sdk/include/rswitch_abi.h:321` |
| `error` | 64 | 4 | `__u32` | Error code, 0 means none | `sdk/include/rswitch_abi.h:324` |
| `drop_reason` | 68 | 4 | `__u32` | Drop reason value | `sdk/include/rswitch_abi.h:325` |
| `next_prog_id` | 72 | 4 | `__u32` | Next tail-call program slot | `sdk/include/rswitch_abi.h:328` |
| `call_depth` | 76 | 4 | `__u32` | Current tail-call depth, limit 32 | `sdk/include/rswitch_abi.h:329` |
| `reserved` | 80 | 64 | `__u32[16]` | Reserved partition, see below | `sdk/include/rswitch_abi.h:332` |

`struct rs_layers` is 36 bytes, defined at `sdk/include/rswitch_abi.h:270-292`:

| Field | Offset | Size | Type | Meaning | Evidence |
|---|---|---|---|---|---|
| `eth_proto` | 0 | 2 | `__u16` | Ethernet protocol | `sdk/include/rswitch_abi.h:271` |
| `vlan_ids` | 2 | 4 | `__u16[2]` | VLAN IDs outer to inner | `sdk/include/rswitch_abi.h:272` |
| `vlan_depth` | 6 | 1 | `__u8` | Number of VLAN tags, 0-2 | `sdk/include/rswitch_abi.h:274` |
| `ip_proto` | 7 | 1 | `__u8` | IP protocol | `sdk/include/rswitch_abi.h:275` |
| `pad` | 8 | 2 | `__u8[2]` | Alignment padding | `sdk/include/rswitch_abi.h:276` |
| `saddr` | 12 | 4 | `__be32` | IPv4 source address | `sdk/include/rswitch_abi.h:279` |
| `daddr` | 16 | 4 | `__be32` | IPv4 destination address | `sdk/include/rswitch_abi.h:280` |
| `sport` | 20 | 2 | `__be16` | L4 source port | `sdk/include/rswitch_abi.h:283` |
| `dport` | 22 | 2 | `__be16` | L4 destination port | `sdk/include/rswitch_abi.h:284` |
| `l2_offset` | 24 | 2 | `__u16` | Ethernet header offset | `sdk/include/rswitch_abi.h:287` |
| `l3_offset` | 26 | 2 | `__u16` | IP header offset | `sdk/include/rswitch_abi.h:288` |
| `l4_offset` | 28 | 2 | `__u16` | TCP/UDP header offset | `sdk/include/rswitch_abi.h:289` |
| `payload_offset` | 30 | 2 | `__u16` | Payload offset | `sdk/include/rswitch_abi.h:290` |
| `payload_len` | 32 | 4 | `__u32` | Payload length | `sdk/include/rswitch_abi.h:291` |

Reserved partition in `rs_ctx.reserved[16]` (bytes 80-143 absolute; relative bytes 0-63):

| Index | Relative bytes | Owner | Macro / purpose | Added | Evidence |
|---|---|---|---|---|---|
| `reserved[0..11]` | 0-47 | USER | Downstream scratch, 12 words; example `jz_sniff_rn` uses bytes 0-7 | 2.1 | `sdk/include/rswitch_abi.h:451-452`, `sdk/include/rswitch_abi.h:459`, `docs/development/ABI_POLICY.md:168-186` |
| `reserved[12]` | 48-51 | CORE | `RS_CTX_PIPELINE_ID(rctx)` current pipeline ID | 2.1 | `sdk/include/rswitch_abi.h:454`, `sdk/include/rswitch_abi.h:462` |
| `reserved[13]` | 52-55 | CORE | `RS_CTX_PROFILE_ID(rctx)` active profile ID | 2.1 | `sdk/include/rswitch_abi.h:455`, `sdk/include/rswitch_abi.h:463` |
| `reserved[14]` | 56-59 | CORE | `RS_CTX_OBS_BURST_USED(rctx)` L1 per-packet burst counter | 2.1 | `sdk/include/rswitch_abi.h:456`, `sdk/include/rswitch_abi.h:464` |
| `reserved[15]` | 60-63 | CORE | `RS_CTX_OBS_FLOW_HASH(rctx)` flow hash for observability sampling | 2.1 | `sdk/include/rswitch_abi.h:457`, `sdk/include/rswitch_abi.h:465` |

Downstream modules may use `reserved[0..11]` and must not write `reserved[12..15]`. Existing `pad[]` fields (`rs_ctx.pad`, `rs_layers.pad`, `rs_qinq_config.pad`, and reserved fields) must not be repurposed without a major bump, `docs/development/ABI_POLICY.md:140-160`, `docs/development/ABI_POLICY.md:173-186`.

### 4.2 `struct rs_abi_meta` and the pinned `rs_meta` map

| Field | Offset | Size | Type | Meaning | Evidence |
|---|---|---|---|---|---|
| `abi_major` | 0 | 4 | `__u32` | `RS_ABI_VERSION_MAJOR` of running loader | `sdk/include/rswitch_abi.h:112` |
| `abi_minor` | 4 | 4 | `__u32` | `RS_ABI_VERSION_MINOR` of running loader | `sdk/include/rswitch_abi.h:113` |
| `capabilities` | 8 | 4 | `__u32` | OR of `RS_CAP_*` bits | `sdk/include/rswitch_abi.h:114` |
| `reserved` | 12 | 4 | `__u32` | Written as 0, readers must ignore | `sdk/include/rswitch_abi.h:115` |
| `version` | 16 | 32 | `char[32]` | NUL-terminated string such as `rswitch 2.2` | `sdk/include/rswitch_abi.h:116`, `sdk/include/rswitch_abi.h:98` |

`rs_meta` map contract: `BPF_MAP_TYPE_ARRAY`, `max_entries = 1`, key `__u32` 0, value `struct rs_abi_meta`, `LIBBPF_PIN_BY_NAME`, defined only in the dispatcher core at `bpf/core/dispatcher.bpf.c:39-45`, pinned at `/sys/fs/bpf/rs_meta`, and written by `rswitch_loader` in `publish_abi_meta()` immediately after the dispatcher loads and before modules load. The loader sets `capabilities = RS_CAPS_IMPLEMENTED`, `reserved = 0`, and version text `rswitch %u.%u`; a missing map or write failure only logs a warning because the datapath does not read `rs_meta`. Evidence: `user/loader/rswitch_loader.c:60-61`, `user/loader/rswitch_loader.c:974-1010`, `user/loader/rswitch_loader.c:4156-4162`.

| Bit | Mask | Constant | Feature | Evidence |
|---|---|---|---|---|
| 0 | `0x001` | `RS_CAP_USER_STAGE_RANGE` | User ingress 200-299 and egress 400-499 stages | `sdk/include/rswitch_abi.h:76` |
| 1 | `0x002` | `RS_CAP_PIPELINE_MANIFEST` | Loader publishes `/run/rswitch/pipeline_manifest.json` | `sdk/include/rswitch_abi.h:77`, `user/loader/rswitch_loader.c:3305-3445` |
| 2 | `0x004` | `RS_CAP_MAP_PIN_NAMESPACE` | `--pin-namespace` / `settings.map_pin_namespace` map isolation | `sdk/include/rswitch_abi.h:78` |
| 3 | `0x008` | `RS_CAP_AUX_XDP_HOOKS` | Profile `aux_xdp_hooks` attachments | `sdk/include/rswitch_abi.h:79` |
| 4 | `0x010` | `RS_CAP_OBS_OPT_OUT` | Build-time `RS_NO_OBS_MAPS` opt-out | `sdk/include/rswitch_abi.h:80` |
| 5 | `0x020` | `RS_CAP_FAILCLOSED_TAILCALL` | `RS_TAIL_CALL_NEXT_OR_DROP` and `RS_TAIL_CALL_EGRESS_OR_DROP` | `sdk/include/rswitch_abi.h:81` |
| 6 | `0x040` | `RS_CAP_QINQ_TPID` | Per-port QinQ outer TPID via `rs_qinq_tpid_map`, values `0x88A8`, `0x9100`, `0x9200` | `sdk/include/rswitch_abi.h:82` |
| 7 | `0x080` | `RS_CAP_QINQ_CVID_XLATE` | Per-port QinQ C-VLAN translation in and out via `rs_qinq_xlate_map` | `sdk/include/rswitch_abi.h:83` |
| 9 | `0x200` | `RS_CAP_QINQ_SVID_XLATE` | Per-port QinQ S-VLAN translation in and out via `rs_qinq_xlate_map` (`kind=S`) | `sdk/include/rswitch_abi.h:85` |
| 10 | `0x400` | `RS_CAP_QINQ_UNTAG_PROVISION` | Opt-in untagged and priority-tag auto-provisioning via `rs_qinq_untag_map` | `sdk/include/rswitch_abi.h:86` |
| 11 | `0x800` | `RS_CAP_QINQ_ROUTED_REBUILD` | Egress C+S rebuild from `rs_ctx` when no wire tag remains | `sdk/include/rswitch_abi.h:87` |
| 8 | `0x100` | `RS_CAP_QINQ_INNER_PCP_DEI` | Egress carries inner C-tag PCP/DEI and received outer DEI | `sdk/include/rswitch_abi.h:84` |

On ABI 2.3 `RS_CAPS_IMPLEMENTED` sets bits 0-11, value `0xfff`, `sdk/include/rswitch_abi.h:87-96`.

### 4.3 `struct rs_module_desc` and `struct rs_module_deps`

| Structure / field | Offset | Size | Type | Meaning | Evidence |
|---|---|---|---|---|---|
| `rs_module_desc` | 0 | 128 | aligned 8 | `.rodata.mod` payload; offsets below computed from header | `sdk/include/rswitch_abi.h:141-149` |
| `abi_version` | 0 | 4 | `__u32` | Must equal `RS_ABI_VERSION` at build time | `sdk/include/rswitch_abi.h:142` |
| `hook` | 4 | 4 | `__u32` | `enum rs_hook_point` | `sdk/include/rswitch_abi.h:143` |
| `stage` | 8 | 4 | `__u32` | Pipeline stage, lower runs earlier | `sdk/include/rswitch_abi.h:144` |
| `flags` | 12 | 4 | `__u32` | Bitwise OR of `RS_FLAG_*` | `sdk/include/rswitch_abi.h:145` |
| `name` | 16 | 32 | `char[32]` | Module name, NUL-terminated | `sdk/include/rswitch_abi.h:146` |
| `description` | 48 | 64 | `char[64]` | Human-readable description | `sdk/include/rswitch_abi.h:147` |
| `reserved` | 112 | 16 | `__u32[4]` | Reserved for minor-version extension | `sdk/include/rswitch_abi.h:148` |
| `rs_module_deps` | 0 | 136 | aligned 8, experimental | `.rodata.moddep` payload; `dep_count` u32 at offset 0, `deps` `char[4][32]` at offset 4; loader clamps `dep_count` to `RS_MAX_DEPS` | `sdk/include/rswitch_abi.h:154-157`, `sdk/include/rswitch_abi.h:151`, `user/loader/rswitch_loader.c:437-438` |

Module descriptor format is frozen within a major version: offsets, section name `.rodata.mod`, and name and description lengths are stable; `reserved[4]` is reserved for minor extensions, `docs/development/ABI_POLICY.md:148-152`. The loader copies the descriptor from `.rodata.mod`, forces terminating NUL bytes, and negotiates before accepting it, `user/loader/rswitch_loader.c:321-347`.

### 4.4 `enum rs_drop_reason`

`enum rs_drop_reason` at `sdk/include/rswitch_abi.h:384-443` is the authoritative taxonomy. Legacy macros in `sdk/include/uapi.h:138-153` and `bpf/core/uapi.h:138-153` are deprecated numeric aliases for a subset; `rswitch_abi.h` explicitly undefines them before defining the enum (`sdk/include/rswitch_abi.h:367-382`). Values in `docs/development/API_Reference.md:290-301` (0-7) are stale and do not match the enum.

| Category | Range | Important values | Evidence |
|---|---|---|---|
| No drop | 0 | `RS_DROP_NONE = 0` | `sdk/include/rswitch_abi.h:386` |
| Parse errors | 1-15 | `RS_DROP_PARSE_ETH = 1`, `RS_DROP_PARSE_VLAN_TAG = 2`, `RS_DROP_PARSE_IP = 3`, `RS_DROP_PARSE_IP6 = 4`, `RS_DROP_PARSE_L4 = 5`, `RS_DROP_PARSE_ARP = 6`, `RS_DROP_PARSE_TRUNCATED = 7` | `sdk/include/rswitch_abi.h:389-395` |
| VLAN | 16-31 | `RS_DROP_VLAN_FILTER = 16`, `RS_DROP_VLAN_NO_MEMBER = 17`, `RS_DROP_VLAN_NATIVE_MISMATCH = 18`, `RS_DROP_VLAN_DEPTH_EXCEEDED = 19` | `sdk/include/rswitch_abi.h:398-401` |
| ACL / security | 32-47 | `RS_DROP_ACL_DENY = 32`, `RS_DROP_ACL_RATE_LIMIT = 33`, `RS_DROP_ACL_PORT_SECURITY = 34`, `RS_DROP_ACL_MAC_LIMIT = 35`, `RS_DROP_ACL_BLOCK = 36` | `sdk/include/rswitch_abi.h:404-408` |
| Routing / forwarding | 48-63 | `RS_DROP_NO_ROUTE = 48`, `RS_DROP_TTL_EXCEEDED = 49`, `RS_DROP_BLACKHOLE = 50`, `RS_DROP_NO_FWD_ENTRY = 51`, `RS_DROP_FIB_LOOKUP_FAIL = 52` | `sdk/include/rswitch_abi.h:411-415` |
| QoS / scheduling | 64-79 | `RS_DROP_QUEUE_FULL = 64`, `RS_DROP_RATE_EXCEEDED = 65`, `RS_DROP_RATE_LIMIT = 65` alias, `RS_DROP_CONGESTION = 66`, `RS_DROP_WRED = 67` | `sdk/include/rswitch_abi.h:418-422` |
| Mirror / redirect | 80-95 | `RS_DROP_MIRROR_TARGET_DOWN = 80`, `RS_DROP_REDIRECT_FAIL = 81`, `RS_DROP_DEVMAP_FULL = 82`, `RS_DROP_REDIRECT_LOOP = 83` | `sdk/include/rswitch_abi.h:425-428` |
| Internal / framework | 96-111 | `RS_DROP_MAP_ERROR = 96`, `RS_DROP_TAILCALL_FAIL = 97`, `RS_DROP_CTX_ERROR = 98`, `RS_DROP_INTERNAL = 99`, `RS_DROP_PROG_NOT_FOUND = 100`, `RS_DROP_UNHANDLED = 101` | `sdk/include/rswitch_abi.h:431-436` |
| User-defined | 128-255 | `RS_DROP_USER_BASE = 128`, `RS_DROP_USER_MAX = 255`; `RS_DROP_REASON_MAX = 256` | `sdk/include/rswitch_abi.h:439-445` |

`RS_RECORD_DROP` and `RS_TAIL_CALL_*_OR_DROP` pass reasons into `rs_record_drop(struct xdp_md *, struct rs_ctx *, __u16)`, so stored `drop_reason` values fit 16 bits, `sdk/include/rswitch_helpers.h:486-491`, `sdk/include/rswitch_helpers.h:543-558`. User tools map canonical names including `UNHANDLED` and `REDIRECT_FAIL` at `user/tools/rsdiag.c:193-212`.

## 5. Configuration

| Key / field | Default | Values / constraints | Evidence |
|---|---|---|---|
| `settings.map_pin_namespace` | empty | Non-empty `[A-Za-z0-9_-]`; inherited by `extends` when absent in child; CLI `--pin-namespace` overrides profile value | `user/loader/profile_parser.c:104`, `user/loader/profile_parser.c:284-288`, `user/loader/profile_parser.c:717-735`, `user/loader/rswitch_loader.c:4037-4042`, `user/loader/rswitch_loader.c:4094-4097` |
| `--pin-namespace <ns>` | none | Pins non-`rs_*` module maps under `/sys/fs/bpf/<ns>/`; `rs_*` maps and dispatcher maps remain flat | `user/loader/rswitch_loader.c:3952`, `user/loader/rswitch_loader.c:1269-1321` |
| `RS_NO_OBS_MAPS` | not defined | Compile definition omits observability map instances and makes observability helper bodies no-ops; platform advertises via `RS_CAP_OBS_OPT_OUT` | `sdk/include/rswitch_helpers.h:295-335`, `sdk/include/rswitch_helpers.h:406-413`, `sdk/include/rswitch_helpers.h:530-532`, `sdk/include/rswitch_maps.h:270-320`, `sdk/include/rswitch_abi.h:80` |
| `RS_DEFINE_PIPELINE_MAPS` | not defined | Compile definition includes concrete pipeline map definitions through `rswitch_maps.h` when that header was not otherwise included | `sdk/include/rswitch_helpers.h:257-259` |
| `RS_MAC_TABLE_OWNER` | not defined | Owner module defines `rs_mac_table` and skips extern declaration and MAC helpers | `sdk/include/rswitch_maps.h:216-231`, `sdk/include/rswitch_maps.h:349-373` |
| `outer_tpid` (profile key) | `0x88A8` / 0 | Decimal or `0x` hex; allowed `0x88A8`, `0x9100`, `0x9200`; 0 or omitted means `0x88A8`; `0x8100` and other values fail parse | `docs/development/QinQ_Module.md:114`, `user/loader/profile_parser.c:817` |
| `c_vlan_translate_in` / `c_vlan_translate_out`, `s_vlan_translate_in` / `s_vlan_translate_out` | empty identity | Per-port `ports:` keys only; decimal VIDs 1-4094; `from != to`; no duplicate `from` per (port, dir, kind); at most 2048 entries per profile; kind C for `c_*`, kind S for `s_*` in `rs_qinq_xlate_map`; S ingress entries must map to port `s_vlan` and S egress entries must map from it | `docs/development/QinQ_Module.md:115-125`, `user/loader/profile_parser.c:37-41`, `user/loader/rswitch_loader.c:1950-2010` |
| `RS_ABI_VERSION_MAJOR` / `MINOR` | 2 / 3 | Compile-time constants embedded by `RS_DECLARE_MODULE` into every module descriptor | `sdk/include/rswitch_abi.h:56-64`, `sdk/include/rswitch_abi.h:161-170` |

## 6. Lifecycle and Failure Handling
### 6.1 Build and SDK packaging

The recommended SDK entry point is `rswitch_module.h`, which includes `rswitch_helpers.h` and `rswitch_obs.h` and does not instantiate shared maps, `sdk/include/rswitch_module.h:5-18`. Modules that need shared map definitions include `rswitch_maps.h` explicitly; `rswitch_common.h` remains the legacy umbrella, `sdk/include/rswitch_maps.h:1-21`, `sdk/include/rswitch_common.h:1-24`.

| Packaging item | Installed / build behavior | Evidence |
|---|---|---|
| `make install-sdk` | Installs `rswitch_module.h`, `rswitch_abi.h`, `rswitch_qinq_uapi.h`, `rswitch_obs.h`, `rswitch_helpers.h`, `rswitch_maps.h`, `rswitch_common.h`, `rswitch_bpf.h`, `module_abi.h`, `uapi.h`, `map_defs.h`, and optional `vmlinux.h` under `/usr/local/include/rswitch/` | `Makefile:734-754` |
| pkg-config file | `sdk/rswitch.pc.in` expands `prefix`, `includedir=${prefix}/include/rswitch`, and version; installed to `/usr/local/lib/pkgconfig/rswitch.pc`; default `RSWITCH_VERSION ?= 2.0.0` unless overridden | `sdk/rswitch.pc.in:1-9`, `Makefile:738`, `Makefile:755-757` |
| Templates and build rules | Installs `sdk/templates/*.bpf.c` and `sdk/Makefile.module` under `/usr/local/share/rswitch/` | `Makefile:758-766` |
| `sdk/Makefile.module` | Usage `make -f Makefile.module MODULE=my_module`; prefers `pkg-config --cflags rswitch`, falls back to `SDK_DIR/include`; compiles with clang BPF flags `-g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -Wall -Werror -D__BPF__`; `verify` dumps `.rodata.mod` with `llvm-readelf` | `sdk/Makefile.module:1-57` |
| SDK templates | `simple_module.bpf.c` ingress, `stateful_module.bpf.c` ingress with private map, `egress_module.bpf.c` egress via `SEC("xdp/devmap")` | `sdk/templates/simple_module.bpf.c:1-76`, `sdk/templates/stateful_module.bpf.c:1-84`, `sdk/templates/egress_module.bpf.c:1-40` |

### 6.2 Load, publish, and rejection lifecycle

1. `rswitch_loader` creates `/sys/fs/bpf`, discovers module objects, reads `.rodata.mod` and `.rodata.moddep`, runs ABI negotiation, and validates dependencies (`user/loader/rswitch_loader.c:4139-4154`, `user/loader/rswitch_loader.c:305-354`, `user/loader/rswitch_loader.c:707-718`).
2. Core dispatcher loads with `pin_root_path = /sys/fs/bpf`, so `rs_meta` and shared `rs_*` maps pin automatically; egress core loads without `pin_root_path` and manually reuses compatible maps except its own `rs_progs`; `publish_abi_meta()` then writes `rs_meta[0]`, with failure non-fatal (`user/loader/rswitch_loader.c:843-939`, `user/loader/rswitch_loader.c:982-1010`, `user/loader/rswitch_loader.c:4162`).
3. Modules load in stage order. Ingress objects open with `/sys/fs/bpf` pin root and reuse shared maps; egress objects open without `pin_root_path`, reuse core/egress maps, bind QinQ maps to the ingress owner, and fail load if a required QinQ map is not pinned; module maps get namespace pin paths before `bpf_object__load` (`user/loader/rswitch_loader.c:1269-1469`, `user/loader/rswitch_loader.c:2018-2051`).
4. After load, the loader programs profile maps including QinQ config, TPID, and translation entries; missing pins for a QinQ profile fail with an error naming the map (`user/loader/rswitch_loader.c:1975-2051`).
5. On shutdown, the loader removes the pipeline manifest and unpins maps in `/sys/fs/bpf` and the namespace directory (`user/loader/rswitch_loader.c:3450-3456`, `user/loader/rswitch_loader.c:3774-3780`, `user/loader/rswitch_loader.c:3865`).

Failure behavior summary:

| Failure | Behavior | Evidence |
|---|---|---|
| Wanted module ABI rejected | Discovery aborts and pipeline load is refused | `user/loader/rswitch_loader.c:680-694` |
| Unreferenced stale module ABI rejected | WARN and continue | `user/loader/rswitch_loader.c:695-696` |
| Hot-reload ABI rejected | Reload aborts before swap | `user/reload/hot_reload.c:208-224` |
| `rs_meta` absent or write fails | WARN; datapath continues | `user/loader/rswitch_loader.c:988-1005` |
| QinQ profile lacks ingress owner or current map | Load fails with map-specific error | `user/loader/rswitch_loader.c:2023-2050` |
| `egress_qinq` present without `qinq` | Load fails with `egress_qinq requires the qinq ingress module in the profile` | `user/loader/rswitch_loader.c:1248-1254` |
| Tail-call fallthrough with `_OR_DROP` | Records `RS_DROP_TAILCALL_FAIL` and returns `XDP_DROP` | `sdk/include/rswitch_helpers.h:543-558` |

### 6.3 Version compatibility and migration

| Transition | ABI change | Compatibility and migration notes | Evidence |
|---|---|---|---|
| 1.0 to 2.0 | Major bump; `rs_ctx.reserved` grows from 4 to 16 words (16 to 64 bytes); user stage and event ranges; `RS_FLAG_MAY_REDIRECT`; `RS_DEPENDS_ON`; unified SDK headers | All v1 objects must be recompiled; loader decodes legacy raw `1` as 1.0 and rejects on 2.x; migration guide covers include and header changes | `docs/development/ABI_Migration_v1_to_v2.md:1-50`, `docs/development/ABI_POLICY.md:254-257`, `user/loader/rswitch_loader.c:377-388` |
| 2.0 to 2.1 | Partitioned `rs_ctx.reserved[16]`: user bytes 0-47 and core bytes 48-63; four core accessors; `RS_DROP_UNHANDLED = 101`; `rs_ctx` layout asserts; `rs_meta` map and load-time negotiation | Struct size and all field offsets unchanged; downstream using low reserved bytes such as `jz_sniff_rn` on bytes 0-7 needs no migration; core metadata writes `reserved[12..15]` | `docs/development/ABI_POLICY.md:255`, `sdk/include/rswitch_abi.h:447-465`, `sdk/include/rswitch_abi.h:336-339`, `docs/development/ABI_POLICY.md:176-186` |
| 2.1 to 2.2 | Capability bits 6-8 for QinQ TPID, C-VLAN translation, and inner PCP/DEI (`RS_CAPS_IMPLEMENTED = 0x1ff`); new `rswitch_qinq_uapi.h`; additive QinQ maps; core parser recognizes `0x9100` and `0x9200` | No struct layout change, no new reserved allocation, no pad repurposed; absent TPID or translation entries keep pre-2.2 defaults; downstream binding core parse results now see `0x9100` and `0x9200` as VLAN tags on all ports | `docs/development/ABI_POLICY.md:81-89`, `sdk/include/rswitch_abi.h:76-96`, `bpf/include/parsing_helpers.h:156-162` |
| 2.2 to 2.3 | Capability bits 9-11 for QinQ S-VLAN translation, untagged provisioning, and routed/stripped rebuild (`RS_CAPS_IMPLEMENTED = 0xfff`); new `rs_qinq_untag_map`; `RS_QINQ_XLATE_S` kind | No struct layout change, no new reserved allocation, no pad repurposed; absent new config keeps pre-2.3 behavior | `docs/development/ABI_POLICY.md:81-92`, `sdk/include/rswitch_abi.h:76-102`, `sdk/include/rswitch_qinq_uapi.h:1-14` |

Downstream note: `jz_sniff_rn` is a production downstream that binds core parse ABI and uses `rs_ctx` reserved bytes 0-7 for its own state, `sdk/docs/SDK_Quick_Start.md:920-949`, `docs/development/ABI_POLICY.md:180-186`. Since ABI 2.3 the shared `parse_ethhdr_vlan()` parser treats `0x8100`, `0x88A8`, `0x9100`, and `0x9200` as VLAN TPIDs, so such downstream code sees `0x9100` and `0x9200` frames parsed into `layers.vlan_ids`, `layers.vlan_depth`, and shifted L3 offsets, `bpf/include/parsing_helpers.h:156-162`, `bpf/include/rswitch_parsing.h:57`, `docs/development/QinQ_Module.md:58`.

## 7. Observability

| Surface | Behavior | Evidence |
|---|---|---|
| Capability discovery | `rs_meta[0]` exposes ABI major, minor, capability mask, version string; read directly from `/sys/fs/bpf/rs_meta`; loader logs `ABI meta: ... caps=0x...` after publish | `bpf/core/dispatcher.bpf.c:31-45`, `user/loader/rswitch_loader.c:982-1010`, `docs/development/ABI_POLICY.md:75-79` |
| Core context metadata | `rs_ctx` core reserved words carry pipeline ID, profile ID, L1 burst counter, flow hash; helper keys include pipeline and profile IDs | `sdk/include/rswitch_abi.h:447-465`, `sdk/include/rswitch_helpers.h:428-436`, `sdk/include/rswitch_helpers.h:494-502`, `sdk/include/rswitch_helpers.h:681-695` |
| Drop counters | `rs_record_drop` writes `drop_reason` and `action`, increments `rs_drop_stats_map` per reason and `rs_obs_stats_map` drop action | `sdk/include/rswitch_helpers.h:486-533`, `sdk/include/rswitch_obs.h:75-88` |
| L0 stats | `RS_OBS_STAGE_HIT`, `RS_OBS_FINAL_ACTION`, and histogram helpers update stage-hit, observation, and histogram maps; `RS_NO_OBS_MAPS` disables both map instances and updates | `sdk/include/rswitch_helpers.h:424-484`, `sdk/include/rswitch_helpers.h:560-594`, `sdk/include/rswitch_maps.h:270-320` |
| L1 sampled events | `RS_EMIT_SAMPLED_EVENT` enforces level, event gate mask, per-module sampling multipliers, burst limit, and writes to `rs_event_bus` | `sdk/include/rswitch_helpers.h:598-731`, `sdk/include/rswitch_obs.h:25-49` |
| User-side drop naming | `rsdiag` and telemetry switch on canonical enum values including `RS_DROP_UNHANDLED` and `RS_DROP_REDIRECT_FAIL` | `user/tools/rsdiag.c:193-212` |

## 8. Tests

| Test | Scope | Command / location | Expected result |
|---|---|---|---|
| Compile-time layout guards | Compile / unit | `make vmlinux && make` includes `rswitch_abi.h` | `rs_abi_meta == 48` and `rs_ctx` reserved asserts compile; any layout break fails the build (`sdk/include/rswitch_abi.h:119`, `sdk/include/rswitch_abi.h:336-339`) |
| QinQ ingress unit | Unit, `BPF_PROG_TEST_RUN` | `sudo ./build/test_qinq build/bpf/qinq.bpf.o`; `test/unit/run_tests.sh:95` | Ingress default TPID and identity translation paths, drop reasons including `RS_DROP_VLAN_FILTER = 16`, tag push and metadata (`test/unit/test_qinq.c:27`, `docs/development/QinQ_Module.md:78-89`) |
| `egress_qinq` load and map shape | Unit | `test/unit/test_egress_qinq.c` via `test/unit/run_tests.sh:98-99` | Object loads with `XDP_DEVMAP` type and expected map shapes; tag rewrite not run because `BPF_PROG_TEST_RUN` is unavailable for devmap on the development kernel (`test/unit/test_egress_qinq.c:18-19`, `test/unit/test_egress_qinq.c:118-125`, `docs/development/QinQ_Module.md:91`) |
| QinQ e2e redirect | Integration, root and veth | `make test-qinq-e2e` | Real devmap redirect tag rewrite; 36 vectors and 685 assertions cover TPID, C/S translation, PCP/DEI and routed/stripped rebuild (`Makefile:616-618`, `test/integration/run_qinq_e2e.sh`) |
| ABI negotiation and `rs_meta` publish | Coverage gap | Not covered by unit tests; manual `bpftool map dump pinned /sys/fs/bpf/rs_meta` | Runtime map contents match loader publish fields; no automated regression test exists |

## 9. Known Limitations

- No CLI reads runtime `rs_meta`: `rswitchctl show-abi` prints compiled constants only (`user/ctl/rswitchctl.c:1332-1339`), while `sdk/docs/SDK_Quick_Start.md:829` describes module compatibility; use `bpftool map dump pinned /sys/fs/bpf/rs_meta` for runtime discovery (`docs/development/ABI_POLICY.md:75-79`).
- Layout guards assert total `rs_ctx` size, reserved tail placement, and `rs_abi_meta` size only, not every individual field offset (`sdk/include/rswitch_abi.h:119`, `sdk/include/rswitch_abi.h:336-339`). Explicit `pad[]` fields and unallocated reserved space must not be repurposed without a major bump (`docs/development/ABI_POLICY.md:145-146`, `sdk/include/rswitch_abi.h:276`, `sdk/include/rswitch_abi.h:304`, `sdk/include/rswitch_abi.h:256`).
- `hot_reload.c` duplicates ABI version macros and `struct rs_module_desc` instead of including `rswitch_abi.h`, creating drift risk (`user/reload/hot_reload.c:51-70`).
- `sdk/include/rswitch_qinq_uapi.h` has no platform type includes; it requires `vmlinux.h` or `<linux/types.h>` to define `__u16` and `__u32` before inclusion (`sdk/include/rswitch_qinq_uapi.h:1-12`, `bpf/modules/qinq_map.h:6-9`).
- Legacy docs drift from source: `docs/development/API_Reference_Generated.md:547-551` still reports ABI 1.0; `docs/development/API_Reference.md:99-107` omits `RS_FLAG_MAY_REDIRECT`; `docs/development/API_Reference.md:290-301` lists stale drop values 0-7 and `docs/development/API_Reference.md:564-570` lists only ABI 1; `docs/development/Module_Developer_Guide.md:535` says the pipeline manifest is still being added although `write_pipeline_manifest()` exists at `user/loader/rswitch_loader.c:3305-3445`; `sdk/docs/SDK_Quick_Start.md:339` says ABI v2.0 `0x00020000` and `sdk/docs/SDK_Quick_Start.md:407` describes `reserved[16]` as generic future space rather than the 2.1 partition; `sdk/docs/SDK_Quick_Start.md:11-20` omits `rswitch_qinq_uapi.h` and `rswitch_obs.h`; `sdk/docs/Module_Development_Spec.md:75-81` prescribes legacy relative includes and `sdk/docs/Module_Development_Spec.md:143-148` omits `RS_FLAG_NEED_VLAN_INFO`.
- Legacy version macros in the compatibility header still report 1.0.0 (`sdk/include/rswitch_common.h:50-52`); the ABI version in `rswitch_abi.h` is authoritative. `make install-sdk` defaults `RSWITCH_VERSION` to `2.0.0` for the pkg-config version unless overridden (`Makefile:738`).
- Unit tests do not cover ABI negotiation rejection paths or host `rs_meta` publication; egress devmap `BPF_PROG_TEST_RUN` is unsupported on some kernels and is covered by the isolated-netns e2e redirect test instead.
- QinQ untagged provisioning is opt-in; inner PCP/DEI are not preserved across true tag stripping (see document 11); translation endpoints are validated by the loader (S ingress maps to `s_vlan`, S egress maps from `s_vlan`).

## 10. References

- Legacy documents (see `docs/spec/SUPERSEDED_MAP.md`): `docs/development/ABI_POLICY.md`, `docs/development/API_Reference.md`, `docs/development/API_Reference_Generated.md`, `docs/development/Module_Developer_Guide.md`, `docs/development/QinQ_Module.md`, `docs/development/ABI_Migration_v1_to_v2.md`, `sdk/docs/Module_Development_Spec.md`, `sdk/docs/SDK_Quick_Start.md`, `sdk/docs/SDK_Migration_Guide.md`.
- Source headers and UAPI: `sdk/include/rswitch_abi.h`, `sdk/include/rswitch_qinq_uapi.h`, `sdk/include/rswitch_module.h`, `sdk/include/rswitch_helpers.h`, `sdk/include/rswitch_maps.h`, `sdk/include/rswitch_obs.h`, `sdk/include/map_defs.h`, `sdk/include/uapi.h`.
- Core, modules, and loader: `bpf/core/dispatcher.bpf.c`, `bpf/modules/qinq.bpf.c`, `bpf/modules/egress_qinq.bpf.c`, `bpf/modules/qinq_map.h`, `bpf/include/parsing_helpers.h`, `user/loader/rswitch_loader.c`, `user/reload/hot_reload.c`, `user/ctl/rswitchctl.c`.
- Packaging: `sdk/Makefile.module`, `sdk/rswitch.pc.in`, `sdk/templates/`, `Makefile`.
- Related spec documents: [01. Overall Architecture](01-OVERALL-ARCHITECTURE.md), [02. Data Plane and XDP Pipeline](02-DATA-PLANE-XDP-PIPELINE.md), [04. Control Plane Maps and Lifecycle](04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md), [05. Module Catalog and Stages](05-MODULE-CATALOG-AND-STAGES.md), [06. Configuration and Profile Schema](06-CONFIGURATION-AND-PROFILE-SCHEMA.md), [11. QinQ Module](11-QINQ-MODULE.md), [12. Aux XDP Hooks and Extensions](12-AUX-XDP-HOOKS-AND-EXTENSIONS.md).
