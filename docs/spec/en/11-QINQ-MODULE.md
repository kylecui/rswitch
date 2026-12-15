# 11. QinQ Module (`2.2.0`)

> **Authoritative baseline**: `VERSION = 2.2.0` (`f25a15d`)
> **Source scope**: `bpf/modules/qinq.bpf.c`, `bpf/modules/egress_qinq.bpf.c`, `bpf/modules/qinq_map.h`, `sdk/include/rswitch_qinq_uapi.h`, `sdk/include/rswitch_abi.h`, `bpf/include/parsing_helpers.h`, `bpf/include/rswitch_parsing.h`, `user/loader/profile_parser.h`, `user/loader/profile_parser.c`, `user/loader/rswitch_loader.c`, `user/reload/hot_reload.c`, `user/tools/rsvlanctl.c`, `scripts/unload.sh`, `scripts/verify_pin_paths.sh`, `etc/profiles/l2-qinq.yaml`, `test/unit/test_qinq.c`, `test/unit/test_egress_qinq.c`, `test/unit/test_profile_parser.c`, `test/integration/test_qinq_egress_redirect.c`, `test/integration/test_rsvlanctl_qinq.sh`, `test/integration/run_qinq_e2e.sh`
>
> **Single source of truth**: repository source (`file:line`); legacy documents are tracked in `docs/spec/SUPERSEDED_MAP.md`.

---

**Evidence convention**: cite source inline as `path/to/file.c:123` or `path/to/file.c:123-145`. Every behavior statement must trace to the current tree; if code and legacy docs disagree, source code and this spec win.

## 1. Overview

QinQ (IEEE 802.1ad) stacks a service VLAN (S-VLAN) outside a customer VLAN (C-VLAN). rSwitch implements it as two optional modules: `qinq` on ingress stage 21 and `egress_qinq` on egress stage 185. The core packet parser is frozen and ABI-stable: it recognizes `0x8100`, `0x88A8`, `0x9100` and `0x9200` as VLAN TPIDs on every port and records up to two VLAN IDs. The QinQ data path itself exists only when the optional modules are selected by the profile; without `qinq`, no QinQ program, stage slot, or `rs_qinq_*` map is created.

Capability model: the ABI contract is mandatory and stable, while the modules are optional deployments. `RS_VLAN_MODE_QINQ = 4` and `struct rs_qinq_config` are `RS_API_STABLE` ABI types in `sdk/include/rswitch_abi.h`; ABI 2.3 advertises capability bits 6 to 11 (`RS_CAP_QINQ_TPID`, `RS_CAP_QINQ_CVID_XLATE`, `RS_CAP_QINQ_INNER_PCP_DEI`, `RS_CAP_QINQ_SVID_XLATE`, `RS_CAP_QINQ_UNTAG_PROVISION`, `RS_CAP_QINQ_ROUTED_REBUILD`) through `RS_CAPS_IMPLEMENTED` and `rs_meta` (`sdk/include/rswitch_abi.h:82-102`, `sdk/include/rswitch_abi.h:240-257`). Modules load in stage order, so the ingress owner stage 21 loads before the egress consumer stage 185 (`user/loader/rswitch_loader.c:1379-1382`). On non-QinQ ports both modules tail-call the next stage unchanged; `vlan` skips `vlan_mode == qinq` (`bpf/modules/vlan.bpf.c:183-186`), and `egress_vlan` still runs VLAN isolation before skipping its tag logic for QinQ ports (`bpf/modules/egress_vlan.bpf.c:215-250`).

| Module | Hook | Stage | Flags | Role | Evidence |
|---|---|---|---|---|---|
| `qinq` | `RS_HOOK_XDP_INGRESS` | 21 | `RS_FLAG_NEED_L2L3_PARSE`, `RS_FLAG_NEED_VLAN_INFO`, `RS_FLAG_MODIFIES_PACKET`, `RS_FLAG_MAY_DROP` | Owns config/TPID/xlate/untag maps; validates Case A, pushes S-tag in Case B, provisions Case U, drops Case C, translates C/S VLANs | `bpf/modules/qinq.bpf.c:6-9`, `bpf/modules/qinq.bpf.c:38-44` |
| `egress_qinq` | `RS_HOOK_XDP_EGRESS` | 185 | `RS_FLAG_MODIFIES_PACKET`, `RS_FLAG_MAY_DROP` | Binds owner maps; snapshots wire tags, pops up to two tags, pushes C then S | `bpf/modules/egress_qinq.bpf.c:6-9`, `bpf/modules/egress_qinq.bpf.c:13-19` |

**Frame formats.** The TCI layout is `PCP[15:13]`, `DEI[12]`, `VID[11:0]`; QinQ rewrites only the VID bits when translating a C-tag and preserves PCP/DEI (`bpf/modules/qinq.bpf.c:72-76`, `bpf/modules/egress_qinq.bpf.c:140-153`).

| TPID | Name | Use in rSwitch | Evidence |
|---|---|---|---|
| `0x8100` | IEEE 802.1Q C-tag | Customer tag and egress inner tag; rejected as `outer_tpid` | `bpf/include/parsing_helpers.h:156-162`, `user/loader/profile_parser.c:889-896` |
| `0x88A8` | IEEE 802.1ad S-tag | Default outer TPID when no entry or `outer_tpid == 0` | `sdk/include/rswitch_qinq_uapi.h:3`, `bpf/modules/qinq.bpf.c:46-54` |
| `0x9100` | Legacy QinQ TPID | Selectable per-port outer TPID | `sdk/include/rswitch_qinq_uapi.h:4`, `user/loader/profile_parser.c:817-819` |
| `0x9200` | Legacy QinQ TPID | Selectable per-port outer TPID | `sdk/include/rswitch_qinq_uapi.h:5`, `user/loader/profile_parser.c:817-819` |

```text
TCI (2 bytes): | PCP[15:13] | DEI[12] | VID[11:0] |

Untagged:     | dst MAC 6 | src MAC 6 | ethertype 2 | payload |
802.1Q C-tag: | dst MAC 6 | src MAC 6 | 0x8100 | C-TCI | ethertype 2 | payload |
802.1ad QinQ: | dst MAC 6 | src MAC 6 | S-TPID | S-TCI | 0x8100 | C-TCI | ethertype 2 | payload |
```

The shared parser calls `proto_is_vlan()` on all four TPIDs in a two-iteration loop and records `vlan_ids[]` plus `vlan_depth` up to `RS_VLAN_MAX_DEPTH = 2` (`bpf/include/parsing_helpers.h:139-141`, `bpf/include/parsing_helpers.h:189-203`, `bpf/include/rswitch_parsing.h:56-78`, `sdk/include/rswitch_abi.h:232`).

## 2. Architecture

The control plane owns the three pinned maps through the loader and `rsvlanctl`; the ingress module creates and pins them, and the egress module reuses the same map instances through `bpf_map__reuse_fd`. Ingress normalizes a QinQ port frame to an S+C stack before ACL and learning; egress normalizes the frame back to the egress port's configured S+C stack after the `egress_vlan` isolation check.

```mermaid
flowchart LR
    CFG["profile_parser / rsvlanctl"] --> MAPS["pinned rs_qinq_config_map, rs_qinq_tpid_map, rs_qinq_xlate_map, rs_qinq_untag_map"]
    IN["XDP ingress dispatcher (4 TPIDs parsed)"] --> V["vlan stage 20: skip QINQ port"]
    V --> Q["qinq stage 21: validate or push S-tag"]
    Q -->|"lookup config, tpid, ingress xlate"| MAPS
    Q --> NEXT["acl, l2learn, lastcall stages"]
    NEXT --> EGR["devmap egress entry"]
    EGR --> EV["egress_vlan stage 180: isolation check, skip tag ops"]
    EV --> EQ["egress_qinq stage 185: pop, translate, push C+S"]
    EQ -->|"lookup config, tpid, egress xlate"| MAPS
    EQ --> EF["egress_final stage 190"]
```

| Boundary | Behavior | Evidence |
|---|---|---|
| Core parse | Four TPIDs recognized, at most two VLAN IDs stored; no QinQ-specific logic | `bpf/include/parsing_helpers.h:156-162`, `bpf/include/rswitch_parsing.h:56-78` |
| Ingress stage 20 | `vlan` tail-calls for `RS_VLAN_MODE_QINQ`, leaving `prio` at its default until stage 21 | `bpf/modules/vlan.bpf.c:183-186` |
| Ingress stage 21 | Optional owner module; pass-through on non-QinQ ports or missing port config | `bpf/modules/qinq.bpf.c:340-368` |
| Egress stage 180 | VLAN isolation runs for non-routed traffic before the QinQ pass-through check | `bpf/modules/egress_vlan.bpf.c:215-250` |
| Egress stage 185 | Optional consumer module; pass-through when no egress port, non-QinQ port, or no VLAN info | `bpf/modules/egress_qinq.bpf.c:234-291` |
| Map ownership | Single owner is ingress `qinq`; `egress_qinq` never creates or pins copies | `bpf/modules/qinq_map.h:11-38`, `user/loader/rswitch_loader.c:1216-1267` |

## 3. Interfaces

| Interface | Direction | Contract | Evidence |
|---|---|---|---|
| `qinq_ingress` | XDP ingress hook | Entry point for stage 21; returns drop or tail-calls next stage | `bpf/modules/qinq.bpf.c:340-368` |
| `process_qinq_ingress` | Ingress call | Config lookup, TPID selection, Case A/B/U/C dispatch | `bpf/modules/qinq.bpf.c:236-445` |
| `qinq_push_stag` / `qinq_provision_untagged` | Ingress call | Case B push S (adjust_head -4) and Case U push C+S (adjust_head -8), metadata and offset updates | `bpf/modules/qinq.bpf.c:150-385` |
| `qinq_port_tpid` | Ingress helper | Reads `rs_qinq_tpid_map[ifindex]`; missing or zero returns `0x88A8` | `bpf/modules/qinq.bpf.c:46-54` |
| `qinq_ingress_xlate_c` | Ingress helper | Lookup `{ifindex, wire VID, INGRESS, C}`; missing returns identity | `bpf/modules/qinq.bpf.c:56-70` |
| `validate_vlan_peers` | Ingress helper | Checks `rs_vlan_map` exists, has members, and contains ingress port; sets `ingress_vlan` | `bpf/modules/qinq.bpf.c:94-128` |
| `egress_qinq_xdp` | XDP devmap egress hook | Entry point for stage 185; pass-through or drop or tail-call next egress stage | `bpf/modules/egress_qinq.bpf.c:234-291` |
| `egress_process_qinq` | Egress call | Snapshot, translate, pop two tags, push C and S, update layers | `bpf/modules/egress_qinq.bpf.c:184-232` |
| `egress_snapshot_tags` | Egress helper | Captures inner TCI, inner presence, outer DEI before any pop | `bpf/modules/egress_qinq.bpf.c:61-103` |
| `egress_add_vlan_tag_with_tpid` | Egress helper | Pushes 4-byte tag with chosen TPID, PCP, DEI, VID | `bpf/modules/egress_qinq.bpf.c:140-182` |
| `proto_is_vlan` | Parser helper | True for `0x8100`, `0x88A8`, `0x9100`, `0x9200` | `bpf/include/parsing_helpers.h:156-162` |
| `vlan_tag_pop` / `vlan_tag_push` | Parser helpers | Pop outer VLAN header or push `0x8100` tag with adjust head and bounds checks | `bpf/include/parsing_helpers.h:560-646` |
| `configure_qinq` | Loader call | Validates and writes config, TPID, and translation maps after module load and port config | `user/loader/rswitch_loader.c:1975-2113`, `user/loader/rswitch_loader.c:4210-4217` |
| `bind_egress_qinq_map` | Loader and hot-reload helper | Clears pin path, opens pinned owner map, reuses fd; fails if owner map missing | `user/loader/rswitch_loader.c:1239-1267`, `user/reload/hot_reload.c:618-649` |
| `rs_abi_negotiate_module` | Loader call | Enforces same major and module minor not greater than platform minor | `user/loader/rswitch_loader.c:357-413` |
| `publish_abi_meta` | Loader call | Writes ABI version, `RS_CAPS_IMPLEMENTED`, and `rswitch 2.2` to `rs_meta` | `user/loader/rswitch_loader.c:974-1011` |

**Ingress contract (`qinq`).** A frame reaches Case A, B, or C only when the port config exists and `vlan_mode == RS_VLAN_MODE_QINQ`; otherwise the module tail-calls the next stage without checking stale QinQ map entries (`bpf/modules/qinq.bpf.c:354-358`). A QinQ port with no `rs_qinq_config_map` entry is dropped with `RS_ERROR_INVALID_VLAN` and `RS_DROP_VLAN_FILTER` (`bpf/modules/qinq.bpf.c:254-260`). If `ctx->parsed` is false, the module sets `RS_ERROR_PARSE_FAILED` and `RS_DROP_PARSE_ETH` and drops (`bpf/modules/qinq.bpf.c:360-365`).

| Case | Wire condition | Action | Result metadata | Evidence |
|---|---|---|---|---|
| A | Outer EtherType equals port TPID, inner EtherType is `0x8100` | Translate S wire->internal and require internal equals `s_vlan`; validate wire C range, internal C translation and membership; rewrite inner VID only if translated; rewrite outer S VID if translated | `vlan_ids[0]=internal S`, `vlan_ids[1]=internal C`, depth 2, `prio` from S-tag PCP, `ingress_vlan=internal C` | `bpf/modules/qinq.bpf.c:263-336`, `bpf/modules/qinq.bpf.c:455-505` |
| U | Untagged, or single `0x8100` priority-tag with VID 0, and `rs_qinq_untag_map[ifindex].c_vlan != 0` | Provision: configured wire C in range, translate C wire->internal, membership on internal; push C and S tags (priority-tag preserves received PCP/DEI, untagged uses configured pcp/dei) | `vlan_ids[0]=s_vlan`, `vlan_ids[1]=internal C`, depth 2, `prio`=C PCP, offsets +8 | `bpf/modules/qinq.bpf.c:265-385` |
| B | Outer EtherType is `0x8100` and parsed `vlan_depth == 1` | Same C checks before mutation; push outer S-tag with port TPID and VID `s_vlan`; S-PCP from C-PCP, S-DEI 0; C PCP/DEI preserved | `vlan_ids[0]=s_vlan`, `vlan_ids[1]=internal C`, depth 2, `prio=C PCP`, l3/l4/payload offsets +4 when nonzero | `bpf/modules/qinq.bpf.c:150-234`, `bpf/modules/qinq.bpf.c:265-267` |
| C | Untagged, non-VLAN EtherType, stacked C-tags, VID-0 priority tag failing wire range, or truncated | Drop. Untagged customer frames are not auto-provisioned | No packet rewrite | `bpf/modules/qinq.bpf.c:269-293`, `bpf/modules/qinq.bpf.c:162-164`, `bpf/modules/qinq.bpf.c:168-174` |

**Admission checks and errors.** Cases A, B, and U check the wire C-VLAN against `c_vlan_start..c_vlan_end`, translate it with ingress lookup `{ifindex, wire VID, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C}`, and check membership on the internal C-VLAN in `rs_vlan_map` (tagged or untagged bit). Missing VLAN, zero members, or missing port membership all set `ctx->error = RS_ERROR_INVALID_VLAN` and `RS_RECORD_DROP(..., RS_DROP_VLAN_FILTER)` (`bpf/modules/qinq.bpf.c:94-128`, `bpf/modules/qinq.bpf.c:168-179`, `bpf/modules/qinq.bpf.c:308-321`). `RS_ERROR_INVALID_VLAN` is `2`, `RS_DROP_VLAN_FILTER` is `16`, `RS_ERROR_PARSE_FAILED` is `1`, and `RS_DROP_PARSE_ETH` is `1` (`sdk/include/rswitch_abi.h:343-349`, `sdk/include/rswitch_abi.h:389-401`). S-VLAN translation uses `{ifindex, wire S, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_S}` and Case A requires the translated internal S to equal `s_vlan`. Structural failures such as insufficient Ethernet or tag bytes and `bpf_xdp_adjust_head` failure return `XDP_DROP` directly without setting `drop_reason`.

Case A sets `ctx->prio` from the outer TCI PCP and leaves `ctx->ecn` untouched; Case B sets `ctx->prio` from the C-tag PCP and leaves `ctx->ecn` untouched; Case U sets `ctx->prio` from the provisioned C-tag PCP. The dispatcher IP ECN survives (`bpf/modules/qinq.bpf.c:140-148`, `bpf/modules/qinq.bpf.c:183-185`, `bpf/modules/qinq.bpf.c:218-227`, `bpf/modules/qinq.bpf.c:331`). `ctx->modified` is deliberately not set on ingress paths because `egress_vlan` treats `modified == 1` as routed traffic and skips isolation (`bpf/modules/qinq.bpf.c:147-148`, `bpf/modules/egress_vlan.bpf.c:215-238`). The module declares `RS_FLAG_MODIFIES_PACKET` and `RS_FLAG_MAY_DROP` (`bpf/modules/qinq.bpf.c:42`, `sdk/include/rswitch_abi.h:134-135`).

**Egress contract (`egress_qinq`).** Non-QinQ egress ports, `egress_ifindex == 0`, and frames with no resolved VLAN (`egress_vlan` else `ingress_vlan`) are passed through untouched (`bpf/modules/egress_qinq.bpf.c:248-270`). For a QinQ port with VLAN info, the module snapshots wire tags before mutation.

| Wire pre-state | `inner_tci` / `inner_present` | `outer_dei` | Evidence |
|---|---|---|---|
| Untagged | 0 / 0 | 0 | `bpf/modules/egress_qinq.bpf.c:69-78` |
| Single `0x8100` C-tag | C-tag TCI / 1 | 0 | `bpf/modules/egress_qinq.bpf.c:86-93` |
| Single S-TPID tag (`0x88A8`, `0x9100`, `0x9200`) | 0 / 0 | bit 12 of that tag TCI | `bpf/modules/egress_qinq.bpf.c:86-93` |
| Two tags (first is any of the four TPIDs, second is any of the four TPIDs) | second tag TCI / 1 | bit 12 of first tag TCI | `bpf/modules/egress_qinq.bpf.c:96-102` |
| Truncated tag area | snapshot fails | snapshot fails | `bpf/modules/egress_qinq.bpf.c:73-74`, `bpf/modules/egress_qinq.bpf.c:80-81`, `bpf/modules/egress_qinq.bpf.c:96-97` |

| Egress step | Behavior | Evidence |
|---|---|---|
| 1. Config lookup | `rs_qinq_config_map[egress_ifindex]`; missing returns failure and caller drops | `bpf/modules/egress_qinq.bpf.c:189-196`, `bpf/modules/egress_qinq.bpf.c:276-279` |
| 2. Snapshot | Capture inner TCI/presence and outer DEI before any pop | `bpf/modules/egress_qinq.bpf.c:198-199`, `bpf/modules/egress_qinq.bpf.c:61-103` |
| 3. TPID | `rs_qinq_tpid_map[egress_ifindex]`; missing or zero means `0x88A8` | `bpf/modules/egress_qinq.bpf.c:29-36`, `bpf/modules/egress_qinq.bpf.c:201` |
| 4. Translate and range | Egress lookup `{egress_ifindex, internal C, RS_QINQ_XLATE_EGRESS, RS_QINQ_XLATE_C}`; wire VID must be inside `c_vlan_start..c_vlan_end` | `bpf/modules/egress_qinq.bpf.c:38-52`, `bpf/modules/egress_qinq.bpf.c:203-206` |
| 5. Pop up to two tags | `egress_packet_is_vlan_tagged` and `vlan_tag_pop` accept all four TPIDs; second pop runs only if still tagged | `bpf/modules/egress_qinq.bpf.c:105-138`, `bpf/modules/egress_qinq.bpf.c:208-215`, `bpf/include/parsing_helpers.h:560-602` |
| 6. Push inner C-tag | TPID `0x8100`, VID `wire_c`; PCP/DEI from snapshot inner tag, else PCP `ctx->prio` and DEI 0 | `bpf/modules/egress_qinq.bpf.c:217-223` |
| 7. Push outer S-tag | Port TPID, VID `s_vlan`, PCP `ctx->prio`, DEI from snapshot `outer_dei` | `bpf/modules/egress_qinq.bpf.c:224-225`, `bpf/modules/egress_qinq.bpf.c:140-182` |
| 8. Layers | `vlan_depth=2`, `vlan_ids[0]=s_vlan`, `vlan_ids[1]=wire_c` | `bpf/modules/egress_qinq.bpf.c:227-229` |
| 9. Offsets | `old_depth` capped at 2; delta is `(2 - old_depth) * 4`; non-zero `l3_offset` and `l4_offset` shift by delta; `payload_offset` is not adjusted here | `bpf/modules/egress_qinq.bpf.c:272-287` |

Egress drop conditions are: missing `rs_qinq_config_map`, truncated snapshot, wire C-VLAN range failure after translation, missing/out-of-range translated S-VLAN, pop failure, or push/adjust failure; each returns `XDP_DROP` from `egress_qinq_xdp` without calling `RS_RECORD_DROP` (`bpf/modules/egress_qinq.bpf.c:184-232`, `bpf/modules/egress_qinq.bpf.c:276-279`). The module leaves `ctx->prio`, `ctx->egress_vlan`, `ctx->ingress_vlan`, and `ctx->modified` unchanged. VLAN isolation still occurs in `egress_vlan` before stage 185 for non-modified traffic; a QinQ egress port is only passed through to stage 185 after that check (`bpf/modules/egress_vlan.bpf.c:215-250`).
**Egress S translation and routed/stripped rebuild.** Egress translates canonical `qcfg->s_vlan` (internal S) through `{ifindex, s_vlan, RS_QINQ_XLATE_EGRESS, RS_QINQ_XLATE_S}` to the wire S-VLAN and requires the result to be 1..4094; no entry is identity (`bpf/modules/egress_qinq.bpf.c:224-232`). The snapshot records the actual number of wire tags (0, 1, or 2); offsets shift by `(2 - actual_popped) * 4` applied to `l3_offset`, `l4_offset`, and `payload_offset` (`bpf/modules/egress_qinq.bpf.c:186-232`, `bpf/modules/egress_qinq.bpf.c:281-290`). When no wire tag remains (stripped by an external stage), egress rebuilds C+S from `egress_vlan ?: ingress_vlan` (translated C-VLAN) and config, using PCP `ctx->prio & 7` and DEI 0 for both tags; when a wire inner tag is present, its PCP/DEI and the wire outer DEI are preserved (`bpf/modules/egress_qinq.bpf.c:56-103`, `bpf/modules/egress_qinq.bpf.c:184-232`).

## 4. Data Structures

| Structure / field | Type / size | Meaning | Evidence |
|---|---|---|---|
| `enum rs_vlan_mode` | enum | `OFF=0`, `ACCESS=1`, `TRUNK=2`, `HYBRID=3`, `QINQ=4`; public ABI type | `sdk/include/rswitch_abi.h:240-246` |
| `struct rs_qinq_config` | 8 bytes | `s_vlan`, `c_vlan_start`, `c_vlan_end`, `pad` (2 bytes each); public ABI type | `sdk/include/rswitch_abi.h:252-257` |
| `RS_VLAN_MAX_DEPTH` | macro | `2`; core parser and `rs_layers.vlan_ids` depth | `sdk/include/rswitch_abi.h:232`, `sdk/include/rswitch_abi.h:272-274` |
| `RS_MAX_INTERFACES` | macro | `256`; max entries for QinQ config and TPID maps | `sdk/include/rswitch_abi.h:229`, `bpf/modules/qinq_map.h:13`, `bpf/modules/qinq_map.h:23` |
| `RS_MAX_QINQ_XLATES` | macro | `8192`; max entries in translation map | `sdk/include/rswitch_qinq_uapi.h:6`, `bpf/modules/qinq_map.h:34` |
| `RS_QINQ_TPID_DEFAULT` / `_9100` / `_9200` | macro | `0x88A8`, `0x9100`, `0x9200`; allowed outer TPIDs | `sdk/include/rswitch_qinq_uapi.h:3-5` |
| `struct rs_qinq_tpid_cfg` | 4 bytes | `outer_tpid`, `reserved`; map value | `sdk/include/rswitch_qinq_uapi.h:7` |
| `enum rs_qinq_xlate_dir` | enum | `INGRESS=0` (wire to internal), `EGRESS=1` (internal to wire) | `sdk/include/rswitch_qinq_uapi.h:8` |
| `enum rs_qinq_xlate_kind` | enum | `RS_QINQ_XLATE_C=0` (C-VLAN), `RS_QINQ_XLATE_S=1` (S-VLAN) | `sdk/include/rswitch_qinq_uapi.h:9` |
| `struct rs_qinq_xlate_key` | 8 bytes | `ifindex`, `vid`, `dir`, `kind` | `sdk/include/rswitch_qinq_uapi.h:10` |
| `struct rs_qinq_xlate_val` | 4 bytes | `new_vid`, `reserved` | `sdk/include/rswitch_qinq_uapi.h:11` |
| Capability bits 6 to 11 | flags | `RS_CAP_QINQ_TPID=1<<6`, `RS_CAP_QINQ_CVID_XLATE=1<<7`, `RS_CAP_QINQ_INNER_PCP_DEI=1<<8`, `RS_CAP_QINQ_SVID_XLATE=1<<9`, `RS_CAP_QINQ_UNTAG_PROVISION=1<<10`, `RS_CAP_QINQ_ROUTED_REBUILD=1<<11`; `RS_CAPS_IMPLEMENTED=0xfff` | `sdk/include/rswitch_abi.h:82-102` |
| `struct rs_qinq_untag_cfg` | 6 bytes | `{ c_vlan, pcp, dei, reserved }`; `c_vlan=0` disables provisioning | `sdk/include/rswitch_qinq_uapi.h:14` |
| `struct rs_abi_meta` | 48 bytes | `abi_major=2`, `abi_minor=2`, `capabilities`, `reserved=0`, `version[32]`; pinned as `rs_meta` | `sdk/include/rswitch_abi.h:111-119`, `bpf/core/dispatcher.bpf.c:32-45` |
| `rs_ctx.layers.vlan_ids` / `vlan_depth` | array[2] / u8 | Ingress stores `[s_vlan, internal C]`; egress stores `[s_vlan, wire C]` | `sdk/include/rswitch_abi.h:270-274`, `bpf/modules/qinq.bpf.c:326-329`, `bpf/modules/egress_qinq.bpf.c:227-229` |
| `rs_ctx.prio` | u8 | Set to outer S-tag PCP on ingress; egress uses it for outer PCP and untagged-inner fallback | `bpf/modules/qinq.bpf.c:218`, `bpf/modules/qinq.bpf.c:331`, `bpf/modules/egress_qinq.bpf.c:191`, `bpf/modules/egress_qinq.bpf.c:219-224` |
| `rs_ctx.ecn` | u8 | Dispatcher IP ECN; qinq ingress does not overwrite it | `bpf/modules/qinq.bpf.c:140-148`, `test/unit/test_qinq.c:2007-2073` |
| `rs_ctx.modified` | u8 | Deliberately untouched by `qinq` so `egress_vlan` isolation remains active | `bpf/modules/qinq.bpf.c:147-148`, `bpf/modules/egress_vlan.bpf.c:215-238` |

| Map | Type / key / value | Max entries | Owner and pinning | Evidence |
|---|---|---|---|---|
| `rs_qinq_config_map` | HASH / `__u32 ifindex` / `struct rs_qinq_config` | `RS_MAX_INTERFACES` | Defined and pinned by ingress `qinq`; read by both modules; `LIBBPF_PIN_BY_NAME` | `bpf/modules/qinq_map.h:11-17` |
| `rs_qinq_tpid_map` | HASH / `__u32 ifindex` / `struct rs_qinq_tpid_cfg` | `RS_MAX_INTERFACES` | Defined and pinned by ingress `qinq`; read by both modules; `LIBBPF_PIN_BY_NAME` | `bpf/modules/qinq_map.h:19-27` |
| `rs_qinq_xlate_map` | HASH / `struct rs_qinq_xlate_key` / `struct rs_qinq_xlate_val` | `RS_MAX_QINQ_XLATES` (8192) | Defined and pinned by ingress `qinq`; `ingress` used by `qinq`, `egress` used by `egress_qinq`; kinds C and S; `LIBBPF_PIN_BY_NAME` | `bpf/modules/qinq_map.h:29-38` |
| `rs_qinq_untag_map` | HASH / `__u32` ifindex / `struct rs_qinq_untag_cfg` | `RS_MAX_INTERFACES` | Defined and pinned by ingress `qinq` only; carries opt-in untagged provisioning; not bound into `egress_qinq` | `bpf/modules/qinq_map.h:44-53` |

**Ownership, binding, and pin namespace.** The loader opens ingress objects with `pin_root_path = /sys/fs/bpf`, so `qinq` creates and pins four maps (`rs_qinq_config_map`, `rs_qinq_tpid_map`, `rs_qinq_xlate_map`, `rs_qinq_untag_map`); egress objects open without `pin_root_path` and the three shared maps listed in `rs_qinq_shared_maps[]` (config, TPID, xlate) are bound before load by clearing their pin path, opening `/sys/fs/bpf/<name>`, and calling `bpf_map__reuse_fd` (`user/loader/rswitch_loader.c:1212-1267`, `user/loader/rswitch_loader.c:1397-1428`). `rs_qinq_untag_map` is ingress-only and is never bound into `egress_qinq`. The hot-reload path repeats the three-map binding (`user/reload/hot_reload.c:607-649`, `user/reload/hot_reload.c:690-699`). If an egress object has a QinQ shared map but the ingress owner pin is absent, binding fails with `egress_qinq requires the qinq ingress module in the profile` (`user/loader/rswitch_loader.c:1248-1253`, `user/reload/hot_reload.c:632-638`).

`map_pin_namespace` does not apply to `rs_*` maps: `open_pinned_module_map` uses the namespace subdirectory only when the map name does not start with `rs_`, and `apply_module_map_pin_namespace` skips names starting with `rs_`; hot reload does the same (`user/loader/rswitch_loader.c:1195-1210`, `user/loader/rswitch_loader.c:1269-1292`, `user/reload/hot_reload.c:551-575`). All three QinQ maps therefore remain at flat paths `/sys/fs/bpf/rs_qinq_*` regardless of namespace.

## 5. Configuration

| Profile key | Default | Values / constraints | Evidence |
|---|---|---|---|
| `vlan_mode` | `off` | String; `qinq` maps to `4`; only QinQ ports enter either module | `user/loader/profile_parser.c:780-789`, `bpf/modules/qinq.bpf.c:354-358` |
| `s_vlan` | unset (`0`) | Integer `1..4094` validated by loader; parse accepts `0..4094` then loader rejects invalid | `user/loader/profile_parser.c:857-874`, `user/loader/rswitch_loader.c:1881-1902` |
| `c_vlan_start` / `c_vlan_end` | unset (`0`) | Integers `1..4094`, `start <= end`; inclusive range checked on wire VID | `user/loader/profile_parser.c:857-874`, `user/loader/rswitch_loader.c:1881-1902` |
| `c_vlan_range` | unset | Quoted or plain `"A-B"` shorthand for start/end; A and B `1..4094`, A <= B; parser writes both fields | `user/loader/profile_parser.c:834-855` |
| `s_vlan_translate_in/out` | per-port S-VLAN translation via xlate kind=S | `s_vlan` is canonical internal S; ingress maps wire->internal (must map to s_vlan); egress maps internal->wire; ports only; 1..4094 | `user/loader/profile_parser.c:962-1019`, `user/loader/rswitch_loader.c:1970-1995` |
| `untagged_c_vlan` | per-port default wire C-VLAN for Case U; 0 disables | Allowed in ports and port_defaults; must be inside c range when enabled; enables rs_qinq_untag_map entry | `user/loader/profile_parser.c:881-903`, `user/loader/rswitch_loader.c:1906-1919` |
| `untagged_pcp` / `untagged_dei` | default inner C-tag PCP/DEI for untagged (non-priority-tag) frames | pcp 0..7, dei 0/1; priority-tag VID 0 preserves received PCP/DEI instead | `user/loader/profile_parser.c:881-903`, `user/loader/rswitch_loader.c:2047-2056` |
| `outer_tpid` | `0` (means `0x88A8`) | Decimal or `0x` hex; allowed `0`, `0x88A8`, `0x9100`, `0x9200`; `0x8100` and any other value rejected at parse | `user/loader/profile_parser.c:804-820`, `user/loader/profile_parser.c:876-900` |
| `c_vlan_translate_in` | no entries (identity) | `"from:to[,from:to...]"`, optional brackets and whitespace; wire to internal; `ports:` items only; profile cap 2048 entries | `user/loader/profile_parser.c:931-1019`, `user/loader/profile_parser.h:157-171` |
| `c_vlan_translate_out` | no entries (identity) | Same syntax and limits; internal to wire; `ports:` items only | `user/loader/profile_parser.c:931-1019`, `user/loader/profile_parser.c:1182-1186` |
| `port_defaults` QinQ keys | inherited only when no `ports:` list | `vlan_mode`, `s_vlan`, `c_vlan_range/start/end`, `outer_tpid`, `untagged_c_vlan`, `untagged_pcp`, `untagged_dei` accepted; C and S translation keys rejected; explicit `ports:` entries are not merged with defaults | `user/loader/profile_parser.c:1123-1198`, `user/loader/profile_parser.c:1182-1186`, `user/loader/rswitch_loader.c:1991-2018` |

**Translation validation and limits.** C and S translation entries must have decimal VIDs `1..4094`, `from != to`, no duplicate `(port, dir, kind, from)`, and at most 2048 entries per profile (`RS_MAX_PROFILE_XLATES`); a line longer than 1023 data characters is rejected (`user/loader/profile_parser.c:917-1011`, `user/loader/profile_parser.h:157-158`). The loader checks total entries against `RS_MAX_QINQ_XLATES` (8192), opens `rs_qinq_xlate_map` only when entries exist, and validates S endpoints: ingress S `to` must equal port `s_vlan`, egress S `from` must equal port `s_vlan` (`user/loader/rswitch_loader.c:1960-2010`). Untagged provisioning requires `rs_qinq_untag_map` and `untagged_c_vlan` inside the C-VLAN range; the loader gates untagged provisioning and S translation on the loaded `qinq`/`egress_qinq` module ABI minor >= 3 (`user/loader/rswitch_loader.c:2092-2125`, `user/loader/rswitch_loader.c:2158-2190`). Entries on a non-QinQ port are ignored with a warning (`user/loader/rswitch_loader.c:2000-2004`).

**Profile programming.** `configure_qinq` selects explicit `ports:` entries when `port_count > 0`; otherwise it applies `port_defaults` to every `--ifaces` interface (`user/loader/rswitch_loader.c:1991-2018`, `user/loader/rswitch_loader.c:1681-1822`). For each QinQ port it writes `rs_qinq_config_map[ifindex]`, `rs_qinq_tpid_map[ifindex]` (default `0x88A8` when `outer_tpid == 0`), `rs_qinq_untag_map[ifindex]` when `untagged_c_vlan != 0`, and translation entries with the entry kind (C or S) (`user/loader/rswitch_loader.c:1906-2090`). `l2-qinq.yaml` ships as a working example (`etc/profiles/l2-qinq.yaml:28-83`):

```yaml
name: l2-qinq
version: "2.0"
ingress: [vlan, qinq, acl, l2learn, lastcall]
egress: [egress_vlan, egress_qinq, egress_final]
port_defaults:
  vlan_mode: qinq
  s_vlan: 200
  c_vlan_start: 10
  c_vlan_end: 199
  # c_vlan_range: "10-199"
  # outer_tpid: 0x9100
  mac_learning: true
  default_priority: 1
```

```yaml
ports:
  - interface: "ens35"
    vlan_mode: qinq
    s_vlan: 200
    c_vlan_range: "10-199"
    outer_tpid: 0x9100
    c_vlan_translate_in: "10:100, 11:101"
    c_vlan_translate_out: "100:10, 101:11"
    mac_learning: true
```

| CLI command | Syntax and behavior | Validation / errors | Evidence |
|---|---|---|---|
| `set-qinq` | `set-qinq <ifname> --s-vlan <id> --c-vlan-range <a-b> [--outer-tpid <tpid>]`; options any order; updates config and TPID, flips `vlan_mode` to `qinq` | Requires exactly one `--s-vlan`, one `--c-vlan-range`, at most one `--outer-tpid`; VIDs `1..4094`, start <= end; TPID allowed set; rejects `0x8100`; port must exist in `rs_port_config_map`; missing maps exit non-zero; omitted TPID keeps existing entry or defaults to `0x88A8`; xlate entries untouched | `user/tools/rsvlanctl.c:433-516`, `user/tools/rsvlanctl.c:844-904` |
| `set-qinq --untagged-*` | `set-qinq ... --untagged-c-vlan <vid> --untagged-pcp <0-7> --untagged-dei <0\|1>` | Writes `rs_qinq_untag_map[ifindex]`; values validated; omitted flags preserve existing entry | `user/tools/rsvlanctl.c` |
| `show-qinq` | Prints interface, ifindex, S-VLAN, C range, outer TPID; labels default `0x88A8` when entry missing or zero | Requires config and TPID maps pinned | `user/tools/rsvlanctl.c:518-576` |
| `del-qinq` | Deletes config, TPID, untag entry, and all C/S translation entries of ifindex, sets `vlan_mode` to `off` when port exists | Opens config/TPID/untag/xlate maps first; fails if config entry missing or required maps absent | `user/tools/rsvlanctl.c:709-805` |
| `set-qinq-map` | `set-qinq-map <ifname> <ingress\|egress> <from> <to> [--kind c\|s]`; writes `{ifindex, from, dir, kind}` to `to` | VIDs `1..4094`; `from != to`; direction `ingress` or `egress`; kind defaults to `c`; for kind `s` endpoint relation checked against `s_vlan` if config exists | `user/tools/rsvlanctl.c:578-618`, `user/tools/rsvlanctl.c:906-945` |
| `del-qinq-map` | `del-qinq-map <ifname> <ingress\|egress> <from> [--kind c\|s]`; deletes one key (default deletes both kinds) | Requires existing key; missing map or key exits non-zero | `user/tools/rsvlanctl.c:620-653`, `user/tools/rsvlanctl.c:906-945` |
| `show-qinq-map` | `show-qinq-map [ifname]`; dumps entries with Kind column (c/s) | Optional interface must exist; requires translation map pinned | `user/tools/rsvlanctl.c:655-707` |

All QinQ subcommands call `open_qinq_map`, which reports `The map exists only while the 'qinq' ingress module is loaded` and exits non-zero when the pin is absent (`user/tools/rsvlanctl.c:104-116`, `user/tools/rsvlanctl.c:807-840`).

## 6. Lifecycle and Failure Handling

1. **Parse and validate profile.** `profile_load` parses QinQ fields and translation lists; syntax, duplicate, self-translation, `port_defaults` restriction, line-length, and 2048-entry cap errors fail the profile load (`user/loader/profile_parser.c:931-1019`, `user/loader/profile_parser.c:1182-1186`). Loader validation then checks `s_vlan` and C range `1..4094` and `start <= end` for every QinQ port (`user/loader/rswitch_loader.c:1881-1902`).
2. **Discover and select modules.** `qinq` and `egress_qinq` are loaded only when listed in the profile; `egress_final` is always allowed (`user/loader/rswitch_loader.c:584-601`). Module ABI descriptors must match platform major and not exceed platform minor, otherwise discovery aborts with `ABI REJECT` (`user/loader/rswitch_loader.c:370-413`, `user/loader/rswitch_loader.c:680-698`).
3. **Load in stage order and bind maps.** `load_modules()` sorts by stage before loading so owner stage 21 creates and pins the maps before consumer stage 185 binds them (`user/loader/rswitch_loader.c:1379-1382`). For every egress QinQ map, `bind_egress_qinq_map` clears the pin path and reuses the pinned ingress fd; a missing owner pin fails the load (`user/loader/rswitch_loader.c:1423-1428`, `user/loader/rswitch_loader.c:1239-1267`).
4. **Build pipeline and configure maps.** `build_prog_array` runs, then `configure_ports` writes `vlan_mode` and other port fields, then `configure_qinq` runs before VLAN map initialization and XDP attach (`user/loader/rswitch_loader.c:4202-4217`, `user/loader/rswitch_loader.c:4219-4249`). Missing `rs_qinq_config_map`, `rs_qinq_tpid_map`, `rs_qinq_untag_map` (when untagged provisioning is configured), or `rs_qinq_xlate_map` (when translations exist), invalid S endpoints, or a `qinq`/`egress_qinq` module ABI minor < 3 for 2.3 features causes `configure_qinq` to fail and the loader to exit 1 (`user/loader/rswitch_loader.c:2023-2190`, `user/loader/rswitch_loader.c:4213-4217`).
5. **Publish runtime state.** Loader writes `rs_meta` after dispatcher load (`user/loader/rswitch_loader.c:4162`, `user/loader/rswitch_loader.c:974-1011`) and writes the pipeline manifest after attach (`user/loader/rswitch_loader.c:4251-4253`).
6. **Hot reload.** Reload pre-verifies module name, hook, ABI, and dependencies; for egress hook objects it calls `bind_egress_qinq_map` before load and applies pin namespace skipping `rs_*` (`user/reload/hot_reload.c:653-699`, `user/reload/hot_reload.c:818-830`). Post-load swap updates the `rs_progs` stage slot in one map operation and verifies the resulting program id, restoring the old fd on mismatch (`user/reload/hot_reload.c:734-769`).
7. **Teardown.** Loader cleanup closes objects, unpins managed names including `rs_*` from flat and namespace directories, then removes the manifest (`user/loader/rswitch_loader.c:3450-3455`, `user/loader/rswitch_loader.c:3712-3783`, `user/loader/rswitch_loader.c:3903`). `scripts/unload.sh` explicitly lists all four QinQ maps and also removes legacy `/sys/fs/bpf/qinq_config_map` plus one-level namespace copies (`scripts/unload.sh:27-44`). `scripts/verify_pin_paths.sh` lists all four under optional maps so absence is reported as not loaded rather than an error (`scripts/verify_pin_paths.sh:38-52`, `scripts/verify_pin_paths.sh:84-92`).

| Failure path | Trigger | Result | Evidence |
|---|---|---|---|
| Profile enables QinQ without `qinq` module | No pinned `rs_qinq_config_map` | `configure_qinq` fails, cleanup, exit `1` | `user/loader/rswitch_loader.c:2023-2028`, `user/loader/rswitch_loader.c:4213-4217` |
| Pinned `qinq` from pre-2.2 build | `rs_qinq_tpid_map` or `rs_qinq_xlate_map` missing | Load fails naming the missing map | `user/loader/rswitch_loader.c:2030-2050` |
| Egress module without ingress owner | `egress_qinq` in profile, `qinq` absent | Bind fails before load; no private egress copy | `user/loader/rswitch_loader.c:1248-1253`, `user/loader/rswitch_loader.c:1423-1428`, `user/reload/hot_reload.c:632-638` |
| Runtime ingress admission failure | Missing config, wrong S TPID/proto, wrong S-VLAN, wire C out of range, internal C not member | `ctx->error=RS_ERROR_INVALID_VLAN`, drop reason `RS_DROP_VLAN_FILTER`, `XDP_DROP` before mutation | `bpf/modules/qinq.bpf.c:94-128`, `bpf/modules/qinq.bpf.c:254-321` |
| Runtime structural failure | Truncated header/tag or failed `bpf_xdp_adjust_head` | `XDP_DROP` directly, no `RS_RECORD_DROP` | `bpf/modules/qinq.bpf.c:162-164`, `bpf/modules/qinq.bpf.c:196-197`, `bpf/modules/qinq.bpf.c:251-252` |
| Runtime egress failure | Missing config, truncated snapshot, wire C range, pop or push failure | `egress_process_qinq` returns `-1`; `egress_qinq_xdp` returns `XDP_DROP` without drop reason | `bpf/modules/egress_qinq.bpf.c:184-232`, `bpf/modules/egress_qinq.bpf.c:276-279` |

**Capability negotiation and compatibility.** `RS_CAPS_IMPLEMENTED` includes bits 6 to 11 on ABI 2.3 (`sdk/include/rswitch_abi.h:87-102`), and `publish_abi_meta` writes `capabilities = RS_CAPS_IMPLEMENTED` plus `abi_major=2`, `abi_minor=3` into `rs_meta` for runtime probing (`user/loader/rswitch_loader.c:974-1011`, `sdk/include/rswitch_abi.h:111-119`). ABI 2.3 QinQ additions are additive: `rs_ctx`, `rs_layers`, `rs_qinq_config`, and `rs_abi_meta` layouts are unchanged; `rs_qinq_config.pad` remains padding written as zero; absent TPID, untagged, and translation entries keep prior behavior (`docs/development/ABI_POLICY.md:81-92`). The loader enforces ABI compatibility for every module object; older minor modules are accepted, newer minor and differing major are rejected (`user/loader/rswitch_loader.c:370-413`). For 2.3-only QinQ features `configure_qinq` additionally requires the loaded `qinq`/`egress_qinq` module ABI minor >= 3 (`user/loader/rswitch_loader.c:2098-2125`).

## 7. Observability

| Signal | Current behavior | Evidence |
|---|---|---|
| Ingress drop reason | Admission failures set `ctx->drop_reason = RS_DROP_VLAN_FILTER (16)` via `RS_RECORD_DROP`; parse failure sets `RS_DROP_PARSE_ETH (1)` and `RS_ERROR_PARSE_FAILED` | `bpf/modules/qinq.bpf.c:102-123`, `bpf/modules/qinq.bpf.c:168-172`, `bpf/modules/qinq.bpf.c:256-321`, `bpf/modules/qinq.bpf.c:362-363`, `bpf/include/rswitch_bpf.h:363` |
| Egress drop reason | `egress_qinq_xdp` drops directly on processing failure and does not call `RS_RECORD_DROP`, so it does not set `drop_reason` or update `rs_stats_map` | `bpf/modules/egress_qinq.bpf.c:276-279`, `bpf/modules/egress_qinq.bpf.c:184-232` |
| Egress isolation stats | `egress_vlan` increments `rs_stats_map[egress_ifindex].tx_drops` when isolation rejects a non-member before stage 185 | `bpf/modules/egress_vlan.bpf.c:215-232` |
| Stage-hit instrumentation | Both modules call `RS_OBS_STAGE_HIT`; in the current shared header that macro is a no-op stub, so no per-stage hit counter is recorded from these calls | `bpf/modules/qinq.bpf.c:349-352`, `bpf/modules/egress_qinq.bpf.c:243-246`, `bpf/include/rswitch_bpf.h:358-363` |
| Pipeline manifest | Generated `/run/rswitch/pipeline_manifest.json` contains ingress and egress module entries with `slot`, `name`, `stage`, `prog_id` (ingress also `xdp_mode`); `qinq` appears at stage 21 and `egress_qinq` at stage 185 when loaded | `user/loader/rswitch_loader.c:3305-3445`, `user/loader/rswitch_loader.c:4251-4253` |
| Diagnostics module mapping | Loader maps module names `qinq` to module id `20` (`RS_MOD_VLAN`) and `egress_qinq` to `180` (`RS_MOD_EGRESS_VLAN`) for `rsdiag` targets; modules declare the same enum ids internally | `user/loader/rswitch_loader.c:2544-2558`, `bpf/modules/qinq.bpf.c:6-9`, `bpf/modules/egress_qinq.bpf.c:6-9` |
| Runtime capability discovery | `rs_meta` carries `abi_major`, `abi_minor`, `capabilities`, and `version` string; inspect with `bpftool map dump pinned /sys/fs/bpf/rs_meta` | `sdk/include/rswitch_abi.h:111-119`, `user/loader/rswitch_loader.c:982-1011`, `docs/development/ABI_POLICY.md:42-79` |
| Logs | BPF debug logs cover push/pass/drop reasons via `rs_debug`; loader logs warnings on ignored translations and errors on missing modules/maps; `rsvlanctl` logs command validation errors | `bpf/modules/qinq.bpf.c:229-230`, `bpf/modules/qinq.bpf.c:273-334`, `user/loader/rswitch_loader.c:2002-2004`, `user/loader/rswitch_loader.c:2024-2050`, `user/tools/rsvlanctl.c:877-899` |

## 8. Tests

| Test | Scope | Command / location | Expected result |
|---|---|---|---|
| `test_qinq` | Unit, 53 cases: I/P Case A/B/C, A TPID, B translation, C PCP/ECN, S S-VLAN translation, untagged/priority-tag provisioning, negative cases | `sudo ./build/test_qinq build/bpf/qinq.bpf.o` | `53/53 tests passed`; BPF_PROG_TEST_RUN asserts rewritten bytes and ctx fields |
| `test_egress_qinq` | Unit, 7 cases E0 to E6: object load, prog type/attach, map shapes, dependency maps, test-run attempt, TPID/xlate shape and roundtrip | `sudo ./build/test_egress_qinq build/bpf/egress_qinq.bpf.o`; `test/unit/test_egress_qinq.c:320-326` | `7/7 tests passed`; E4 logs INFO that `BPF_PROG_TEST_RUN` is unsupported for `xdp/devmap` on this kernel (`-EINVAL`), so tag rewrite is left to e2e |
| `test_profile_parser` | Unit, 39 cases including QinQ outer TPID, C/S translations, untagged keys, and shipped profiles | `./build/test_profile_parser` | `39/39 tests passed` |
| `test_rsvlanctl_qinq.sh` | Integration, rsvlanctl CLI smoke in private mount and network namespace with private bpffs and veth | `make test-qinq-cli` or `sudo bash test/integration/test_rsvlanctl_qinq.sh`; `test/integration/test_rsvlanctl_qinq.sh:1-25`, `test/integration/test_rsvlanctl_qinq.sh:186-293` | `66 passed, 0 failed`; checks map contents and validation failures |
| `test_qinq_egress_redirect` | Integration, real devmap redirect data plane in unshared netns; 36 vectors | `make test-qinq-e2e` | `685 passed, 0 failed (36/36 vectors clean)`; covers TPID, C/S translation, PCP/DEI, routed/stripped rebuild |
| `test_rsvlanctl_qinq.sh` | rsvlanctl CLI smoke | 175 assertions: set/show/del-qinq, --outer-tpid, --kind c/s, --untagged-*, del cleanup | Isolated netns/veth; not in `make test` | `test/integration/test_rsvlanctl_qinq.sh` |

**Coverage boundary.** Ingress and profile unit tests cover default/custom TPID, C/S translation, membership and range ordering, untagged and priority-tag provisioning, metadata, ECN/PCP/DEI, truncated frames, and non-QinQ pass-through. Egress vector tests cover per-port TPID, pop of 0x9100/0x9200, range checks after translation, inner/outer PCP/DEI carry-through, lone S-tag and single C-tag shapes, untagged frames, routed/stripped rebuild with stale depth, pass-through, and missing config. Known gaps: loader-side `configure_qinq` and `bind_egress_qinq_map` failure paths are not covered by a dedicated automated test beyond the CLI smoke; egress truncated-snapshot and adjust/pop failure branches are not exhaustively exercised.

## 9. Known Limitations

- **Untagged provisioning is opt-in.** Ports without `untagged_c_vlan` still drop untagged/priority-tag frames as Case C; when enabled, the frame gets the configured C-VLAN (priority-tag PCP/DEI preserved, untagged uses `untagged_pcp`/`untagged_dei`) plus S-tag (`bpf/modules/qinq.bpf.c`, `sdk/include/rswitch_qinq_uapi.h`).
- **S-VLAN translation is table-driven per port.** `s_vlan` is the canonical internal S; `s_vlan_translate_in/out` map wire<->internal via `rs_qinq_xlate_map` kind=S (no entry = identity). S-VLAN swap is also achievable by setting per-port `s_vlan`; multi-S-tag stacks are not supported (`bpf/modules/qinq.bpf.c`, `bpf/modules/egress_qinq.bpf.c`).
- **Inner PCP/DEI are not preserved across true tag stripping.** Normal route/NAT keep wire tags, so inner PCP/DEI and outer DEI survive; if tags are stripped externally, egress rebuilds C+S from `rs_ctx` with PCP `ctx->prio & 7` and DEI 0. Preserving inner PCP/DEI across stripping would require a new per-packet field (ABI major) or forbidden pad/ctx repurposing (`bpf/modules/egress_qinq.bpf.c`).
- **No multi-S-tag or arbitrary tag-stack support.** Core parsing and `rs_layers` store depth at most 2 (`RS_VLAN_MAX_DEPTH`), and ingress accepts only S+C or pushes S before a single C (`bpf/include/rswitch_parsing.h:56-78`, `bpf/modules/qinq.bpf.c:284-298`, `sdk/include/rswitch_abi.h:232`).
- **Egress normalizes all tag stacks.** Pop removes up to two tags and push always emits C (`0x8100`) then S (port TPID); original inner/outer tags beyond PCP/DEI carry-through are not preserved. Lone S-tag frames get inner fallback PCP from `ctx->prio` and DEI 0 (`bpf/modules/egress_qinq.bpf.c:208-225`).
- **S-VLAN disable via `outer_tpid: 0x8100` is rejected.** `0x8100` is the C-tag TPID; only `0x88A8`, `0x9100`, and `0x9200` are allowed, and no per-port "no S-tag" outer mode exists (`user/loader/profile_parser.c:889-896`, `user/tools/rsvlanctl.c:395-407`).
- **Profile cap is lower than map cap.** The profile accepts at most 2048 translation entries and a 1023-character key line, while `rs_qinq_xlate_map` holds 8192 entries; long inline lists are rejected rather than split (`user/loader/profile_parser.h:157-158`, `user/loader/profile_parser.c:31`, `user/loader/profile_parser.c:943-947`, `sdk/include/rswitch_qinq_uapi.h:6`).
- **Loader validates S endpoints and untagged range; membership is runtime.** S translation endpoints must match `s_vlan`, and `untagged_c_vlan` must be inside the C-VLAN range; internal VID membership is still checked per packet at runtime (`user/loader/rswitch_loader.c:1906-2010`).
- **Egress offsets shift by the actual wire tag delta.** Egress computes `(2 - actual_popped) * 4` from the packet snapshot and updates `l3_offset`, `l4_offset`, and `payload_offset`; ingress paths shift by the bytes they push (`bpf/modules/qinq.bpf.c`, `bpf/modules/egress_qinq.bpf.c`).
- **Limited drop telemetry.** Egress failures return `XDP_DROP` without setting `drop_reason`; ingress structural truncation and adjust-head failures also skip `RS_RECORD_DROP`. Stage-hit calls expand to a no-op stub in the current header (`bpf/modules/egress_qinq.bpf.c:276-279`, `bpf/modules/qinq.bpf.c:162-164`, `bpf/include/rswitch_bpf.h:360-363`).
- **Port defaults and per-port translation interaction.** `c_vlan_translate_in/out` are rejected under `port_defaults`; explicit `ports:` items do not inherit `outer_tpid` from `port_defaults`; translation entries inherit only with the parent port list under `extends` (`user/loader/profile_parser.c:1182-1186`, `test/unit/test_profile_parser.c:577-600`, `user/loader/profile_parser.c:373-395`).
- **Legacy documentation drift.** `docs/development/QinQ_Module.md` is updated for 2.3; `docs/backlog/product-backlog.md:17-21` may still list implemented TPID/translation/inner PCP-DEI items as gaps. Source and this spec supersede those stale statements.

## 10. References

- Legacy QinQ document: `docs/development/QinQ_Module.md` (see `docs/spec/SUPERSEDED_MAP.md`, mapped to `[11]`); its testing and gap sections are stale as noted in section 9.
- ABI stability policy: `docs/development/ABI_POLICY.md` (ABI 2.3 capability bits, additive maps, and `rs_meta`).
- Product backlog: `docs/backlog/product-backlog.md` section 1.1 QinQ / 802.1ad; treat remaining-gap lines `17-21` as stale relative to ABI 2.3 source.
- Sibling specifications: `docs/spec/en/02-DATA-PLANE-XDP-PIPELINE.md`, `docs/spec/en/03-ABI-AND-MODULE-INTERFACE.md`, `docs/spec/en/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md`, `docs/spec/en/05-MODULE-CATALOG-AND-STAGES.md`, `docs/spec/en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md`, `docs/spec/en/09-TESTING-AND-VERIFICATION.md`, `docs/spec/en/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md`.
- BPF data path: `bpf/modules/qinq.bpf.c`, `bpf/modules/egress_qinq.bpf.c`, `bpf/modules/qinq_map.h`, `bpf/modules/vlan.bpf.c`, `bpf/modules/egress_vlan.bpf.c`, `bpf/include/parsing_helpers.h`, `bpf/include/rswitch_parsing.h`.
- Shared ABI and UAPI: `sdk/include/rswitch_abi.h`, `sdk/include/rswitch_qinq_uapi.h`.
- Control plane: `user/loader/profile_parser.h`, `user/loader/profile_parser.c`, `user/loader/rswitch_loader.c`, `user/reload/hot_reload.c`, `user/tools/rsvlanctl.c`, `etc/profiles/l2-qinq.yaml`.
- Operational scripts: `scripts/unload.sh`, `scripts/verify_pin_paths.sh`.
- Tests: `test/unit/test_qinq.c`, `test/unit/test_egress_qinq.c`, `test/unit/test_profile_parser.c`, `test/integration/test_qinq_egress_redirect.c`, `test/integration/test_rsvlanctl_qinq.sh`, `test/integration/run_qinq_e2e.sh`.
