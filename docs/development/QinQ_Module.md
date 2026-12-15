# QinQ Optional Modules (Superseded by docs/spec/en/11; see note at end)

QinQ (IEEE 802.1ad, "Q-in-Q") stacks a service VLAN (S-VLAN) outside a customer VLAN (C-VLAN). In rSwitch it is implemented as **two optional modules** rather than a single monolithic VLAN module:

| Module | Hook | Stage | Runs after | Purpose |
|--------|------|-------|------------|---------|
| `qinq` | ingress | 21 | `vlan` (stage 20) | Validate double-tagged customer frames, translate the customer C-VLAN and the service S-VLAN, push an S-tag onto single C-tagged frames, provision untagged and priority-tagged frames when the port opts in, record both VLAN IDs |
| `egress_qinq` | egress | 185 | `egress_vlan` (stage 180) | Pop existing tags and push the customer C-VLAN (translated) plus the wire S-VLAN (translated); rebuild both tags from `rs_ctx` when a routed frame arrives with no tag left |

Both modules are optional. They are not loaded unless a profile lists them, and even when loaded they pass non-QinQ ports through unchanged. A port participates in QinQ only when its `vlan_mode` is `qinq`.

## Maps

The modules share three pinned maps. The inbound `qinq` module defines and owns them, and the `egress_qinq` module refers to the same map symbols. A fourth map is used by the ingress module only. Each is pinned at `/sys/fs/bpf/<map_name>`. The key and value layouts are defined in `sdk/include/rswitch_qinq_uapi.h` so user space and BPF agree on them:

| Map | Key | Value | Purpose |
|-----|-----|-------|---------|
| `rs_qinq_config_map` | `__u32 ifindex` | `struct rs_qinq_config` (`s_vlan`, `c_vlan_start`, `c_vlan_end`) | Per-port S-VLAN and accepted C-VLAN range |
| `rs_qinq_tpid_map` | `__u32 ifindex` | `struct rs_qinq_tpid_cfg` (`outer_tpid`) | Per-port outer (S-tag) TPID. A missing entry or `outer_tpid == 0` selects `0x88A8`; `0x9100` and `0x9200` are also accepted |
| `rs_qinq_xlate_map` | `struct rs_qinq_xlate_key` (`ifindex`, `vid`, `dir`, `kind`) | `struct rs_qinq_xlate_val` (`new_vid`) | VLAN translation entries, up to `RS_MAX_QINQ_XLATES` (8192). `dir` is `RS_QINQ_XLATE_INGRESS` (wire to internal, used by `qinq`) or `RS_QINQ_XLATE_EGRESS` (internal to wire, used by `egress_qinq`); `kind` is `RS_QINQ_XLATE_C` for the customer C-VLAN or `RS_QINQ_XLATE_S` for the service S-VLAN. A missing key is the identity translation |
| `rs_qinq_untag_map` | `__u32 ifindex` | `struct rs_qinq_untag_cfg` (`c_vlan`, `pcp`, `dei`) | Ingress only: the C-VLAN that untagged and VID-0 priority-tagged frames of the port are admitted as, with the PCP/DEI written into the C-tag of an untagged frame. A missing entry or `c_vlan == 0` disables provisioning (ABI 2.3) |

The S-VLAN is the per-port `s_vlan` from `rs_qinq_config_map` inside the switch: the value a double-tagged frame is normalized to on ingress and the value pushed onto single C-tagged or provisioned frames. On egress it is translated back per egress port with the lookup `{egress_ifindex, s_vlan, RS_QINQ_XLATE_EGRESS, RS_QINQ_XLATE_S}`; without an entry the wire S-VLAN is `s_vlan`.

**Ownership and binding.** The `qinq` ingress module is the only owner of the three shared maps: it creates and pins them. The loader (`load_modules()`) and `hot_reload` bind every QinQ map that an egress module contains to the pinned instance before the object is loaded (`bpf_map__reuse_fd`, pin path cleared), so `egress_qinq` never creates or pins a copy. Modules load in stage order, so `qinq` (21) is loaded before `egress_qinq` (185). If `egress_qinq` is in the profile but `qinq` is not, the loader fails with `egress_qinq requires the qinq ingress module in the profile (<map> not pinned)` instead of starting with two private maps. `rs_qinq_untag_map` is compiled into the `qinq` object only (`RS_QINQ_UNTAG_MAP_OWNER` in `qinq_map.h`), so it is pinned by the ingress owner and never bound into `egress_qinq`. The loader programs the maps from the profile (see [Profile schema](#profile-schema)) and `rsvlanctl` manages them at runtime (see [rsvlanctl usage](#rsvlanctl-usage)).

## Ingress stage 21: `qinq`

The ingress module normalizes customer traffic on a QinQ port to a double-tagged frame. It looks up the port in `rs_qinq_config_map` first (a QinQ port with no config entry is dropped), then classifies the frame by its outer EtherType and the `vlan_depth` the dispatcher parsed. The accepted outer EtherType is the per-port TPID from `rs_qinq_tpid_map` (default `0x88A8`):

| Case | Frame on the wire | Action |
|------|-------------------|--------|
| A | S-tag with the port TPID + `0x8100` C-tag (already double-tagged) | Translate the S-VLAN and the C-VLAN. Only a translated VID is rewritten. |
| B | exactly one `0x8100` tag with VID 1–4094 (customer C-tagged) | Validate and translate the C-VLAN, then push an outer S-tag. |
| U | untagged, or a single `0x8100` tag with VID 0 (priority tag) | Opt-in per port (`rs_qinq_untag_map`, ABI 2.3): admitted as the configured C-VLAN and pushed as C+S. Without an entry it is dropped like Case C. |
| C | anything else (stacked `0x8100` tags, any other VLAN TPID, and Case U frames on a port without provisioning) | Drop (`RS_DROP_VLAN_FILTER`). |

**Admission checks (Cases A, B and U).** The S-VLAN must resolve to `s_vlan` (Case A, after the S-VLAN translation), the **wire** C-VLAN must fall inside `c_vlan_start`..`c_vlan_end` (the configured `c_vlan` for Case U), and the port must be a member of the **internal** C-VLAN in `rs_vlan_map` (tagged or untagged membership). The internal C-VLAN is the result of the ingress translation lookup `{ifindex, wire C-VLAN, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C}`; with no entry it equals the wire C-VLAN. Any failed check records a VLAN filter drop and returns `XDP_DROP` before the frame is modified.

**Case A: validate a double-tagged frame.** After the admission checks the frame is left as is, except that a translated VID is written into the corresponding tag: only the 12 VID bits of the TCI change, the PCP/DEI bits (15..12) are preserved. The S-VLAN translation is the lookup `{ifindex, wire S-VLAN, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_S}`; the result must equal `s_vlan`, so an unmapped S-VLAN is still rejected exactly as before ABI 2.3, and a mapped outer tag is rewritten in place to the internal `s_vlan`.

**Case B: push an S-tag onto a single C-tagged frame.** The C-VLAN passes the admission checks *before* the packet is touched, so a rejected frame is dropped unchanged. The module then grows the frame by four bytes with `bpf_xdp_adjust_head(-4)`, moves the Ethernet MAC addresses up, writes a new tag at offset 12 (port TPID, `VID = s_vlan`), and leaves the original C-tag in place as the inner tag, rewriting only its VID bits when it was translated. The result on the wire is `<port TPID>/0x8100`, the same shape Case A accepts. The S-VLAN translation is not consulted: the pushed S-tag always carries the internal `s_vlan`.

**Case U: provision an untagged or priority-tagged frame (ABI 2.3).** The port opts in with an entry in `rs_qinq_untag_map`; a missing entry or `c_vlan == 0` leaves the frame on the default path, where it is dropped as before. With an entry the frame runs the same admission checks as Case B on the configured `c_vlan`, then leaves double-tagged:

- *Untagged frame*: the frame grows by eight bytes, the MAC addresses move up, and both tags are written: S-tag (port TPID, `VID = s_vlan`, PCP = `pcp` from the entry, DEI = 0) and C-tag (`0x8100`, VID = internal C-VLAN, PCP/DEI = `pcp`/`dei` from the entry), followed by the EtherType the frame carried and its untouched payload.
- *Priority tag*: the received `0x8100` tag is reused as the C-tag, so the frame grows by four bytes only and the technique is the one of Case B. The received PCP/DEI stay on the C-tag, only its VID is rewritten, and the received PCP is copied to the pushed S-tag.

The S-tag PCP is copied from the customer C-tag (the 802.1ad default: service priority follows the received priority; for an untagged frame that is the entry's `pcp`). The S-tag DEI bit is written as 0. The customer C-tag keeps its PCP and DEI.

In all cases the module then records the same metadata and tail-calls to the next ingress stage:

- `ingress_vlan` = internal (translated) C-VLAN
- `layers.vlan_ids[0] = ` internal S-VLAN (`s_vlan`), `layers.vlan_ids[1] = ` internal C-VLAN, `vlan_depth = 2`
- `prio` = outer (S) tag PCP
- `ecn` is **not** written by this module; it keeps the value the dispatcher derived from the IP header
- Cases B and U additionally shift `l3_offset`, `l4_offset` and `payload_offset` by the number of bytes the frame grew (+4 for Case B and a priority-tagged Case U frame, +8 for an untagged Case U frame) so they keep pointing at the moved headers. An offset of 0 means "not parsed" and stays 0.

`ctx->modified` is deliberately **not** set on any path: `egress_vlan` reads `modified == 1` as "routed by the route module" and skips its VLAN isolation check for such packets.

Ports whose `vlan_mode` is not `qinq` skip this module entirely, even if stale `rs_qinq_*_map` entries exist for the port.

Because the module rewrites frames, it declares `RS_FLAG_MODIFIES_PACKET`.

**TPIDs recognised by the core parser.** The dispatcher, and every module using the shared `parse_ethhdr_vlan()` helper, treats `0x8100`, `0x88A8`, `0x9100` and `0x9200` as VLAN TPIDs. A frame tagged `0x9100` or `0x9200` is therefore parsed as VLAN on every port, not only QinQ ones: VLAN IDs are recorded, `vlan_depth` is incremented and the L3 header is found behind the tag. Downstream code that binds to the core parse results sees the same change.

## Egress stage 185: `egress_qinq`

The egress module runs after `egress_vlan` and only acts on QinQ egress ports. For a matching port it:

1. Looks up the egress port in `rs_qinq_config_map`. Missing config means no QinQ handling.
2. Resolves the customer VLAN from `egress_vlan` or, if unset, `ingress_vlan` (the internal C-VLAN).
3. Snapshots the tags on the wire before touching the frame: the inner tag TCI (if any) and the outer DEI.
4. Reads the per-port outer TPID from `rs_qinq_tpid_map` (default `0x88A8`).
5. Translates the C-VLAN for egress with the lookup `{egress_ifindex, internal C-VLAN, RS_QINQ_XLATE_EGRESS, RS_QINQ_XLATE_C}`; no entry means identity. The resulting **wire** C-VLAN must fall inside the configured C-VLAN range, otherwise the frame is dropped unchanged.
6. Translates the S-VLAN for egress with the lookup `{egress_ifindex, s_vlan, RS_QINQ_XLATE_EGRESS, RS_QINQ_XLATE_S}` (ABI 2.3); no entry means `s_vlan`. The resulting **wire** S-VLAN must be 1–4094, otherwise the frame is dropped unchanged.
7. Pops up to two existing VLAN tags if present (any of the four TPIDs) and counts how many were really popped (0, 1 or 2).
8. Pushes a C-VLAN tag with TPID `0x8100` and VID = wire C-VLAN. Its PCP and DEI come from the inner tag the frame carried; if there was no inner tag, PCP = `ctx->prio & 0x07` and DEI = 0.
9. Pushes an S-VLAN tag with the port TPID on the outside, VID = wire S-VLAN, PCP = `ctx->prio & 0x07`, DEI = the outer DEI captured in step 3 (0 when the frame was untagged).
10. Updates `layers.vlan_ids` / `vlan_depth` and shifts `l3_offset`, `l4_offset` and `payload_offset` by `(2 - tags popped) * 4`.

The net effect is a normalized C+S stack on egress regardless of how many tags arrived on the frame. The internal S-VLAN is replaced by the egress port's wire S-VLAN (`s_vlan` unless translated), so an ingress S-VLAN never leaks out unchanged. The C-VLAN is the ingress (internal) C-VLAN unless an egress translation entry rewrites it. `ctx->prio`, `ctx->egress_vlan` and `ctx->ingress_vlan` are left as they were.

**Routed and stripped-tag frames (ABI 2.3).** A frame can reach `egress_qinq` with no tag left on the wire while `rs_ctx` still reports `vlan_depth = 2`: a routed (`modified == 1`) or encapsulated frame whose tags were removed by another module (user stage modules, the tunnel / veth paths). The in-tree `route` module itself only rewrites the MAC addresses and keeps the tags. In that case step 7 pops nothing and both tags are rebuilt from `rs_ctx`: C-VLAN from `egress_vlan` / `ingress_vlan`, PCP from `ctx->prio`, DEI = 0. The header offsets are shifted by the number of tags that were **actually** popped, not by `layers.vlan_depth`: the previous depth-based arithmetic left `l3_offset`/`l4_offset` of such a frame pointing 8 bytes in front of the IP header. Limitation: the inner C-tag PCP/DEI of a stripped tag cannot be recovered (`rs_ctx` has no field for them and none is repurposed), so a stripped frame leaves with PCP = `ctx->prio & 0x07` and DEI = 0 on both tags.

## Testing

`test/unit/test_qinq.c` runs the ingress program through `BPF_PROG_TEST_RUN` in isolation (maps unpinned, `rs_progs` empty, so the final tail call fails and the program returns `XDP_DROP`). The kernel hands the rewritten frame back in `data_out`, which is how the pushed tag is asserted byte-for-byte.

- `I1`–`I9`: double-tag validation (Case A), config/port failures, truncation.
- `P1`/`P1b`: single C-tag → S-tag pushed; outer TPID/VID/PCP, inner C-tag preserved, `rs_ctx` metadata and +4 offsets. `P1b` uses PCP 7 with the `0xFF` port-default sentinel in `ctx->prio` to prove the S-tag PCP comes from the C-tag.
- `P2`/`P3`: single C-tag rejected by range / membership → dropped before any push, frame unchanged.
- `P4`: untagged and unknown-EtherType frames dropped (Case C).
- `P5`: double-tagged frame accepted unchanged (regression of I1 with `data_out`).
- `P6`: non-QinQ port pass-through, no push, even with a stale QinQ config entry.
- `P7`: stacked `0x8100` tags dropped, no push.
- `P8`: truncated single-tag frame dropped without a push.

Run with `sudo ./build/test_qinq build/bpf/qinq.bpf.o`. These tests run with empty `rs_qinq_tpid_map` and `rs_qinq_xlate_map`, so they cover the default TPID and the identity translation. No test exercises a non-default TPID or a translation entry yet.

`test/unit/test_egress_qinq.c` only checks that the egress object loads with the expected maps, because `BPF_PROG_TEST_RUN` is unavailable for `xdp/devmap` programs on the development kernel. The tag rewrite is exercised by `test/integration/test_qinq_egress_redirect.c` (`make test-qinq-e2e`, root + veth, not part of `make test`). Its case 3 still asserts that both tags get PCP = `ctx->prio`; since ABI 2.2 the inner C-tag carries the PCP and DEI of the received inner tag, so that expectation is outdated and the case needs updating.

## Profile schema

QinQ is configured per port with `vlan_mode: qinq` plus the S-VLAN and C-VLAN range. The same keys work under `port_defaults:` or an individual `ports:` entry.

```yaml
port_defaults:
  vlan_mode: qinq
  s_vlan: 200
  c_vlan_start: 10
  c_vlan_end: 199
  # c_vlan_range: "10-199"   # alternative to c_vlan_start/c_vlan_end
  mac_learning: true
```

| Key | Type | Meaning |
|-----|------|---------|
| `vlan_mode` | string | Must be `qinq` to engage either module on the port |
| `s_vlan` | int | Expected / pushed service VLAN ID (1-4094) |
| `c_vlan_start` | int | Low end of the accepted customer VLAN range |
| `c_vlan_end` | int | High end of the accepted customer VLAN range |
| `c_vlan_range` | string | `"A-B"` shorthand that sets `c_vlan_start`/`c_vlan_end` |
| `outer_tpid` | int | Outer (S-tag) TPID, decimal or `0x` hex: `0x88A8` (default), `0x9100` or `0x9200`. `0` or omitted means `0x88A8`. Accepted under `port_defaults:` and `ports:`. `0x8100` and any other value fail the parse |
| `untagged_c_vlan` | int | Untagged / VID-0 priority-tag auto-provisioning (ABI 2.3): the C-VLAN such frames are admitted as on ingress. `0` or omitted = disabled (default drop); otherwise `1-4094` and, validated by the loader, inside the port's C-VLAN range. Accepted under `port_defaults:` and `ports:` |
| `untagged_pcp` | int | PCP (`0-7`) written into the C-tag of an untagged frame and copied to the pushed S-tag. Default `0`; only meaningful with `untagged_c_vlan` |
| `untagged_dei` | int | DEI (`0` or `1`) written into the C-tag of an untagged frame. Default `0`; only meaningful with `untagged_c_vlan` |
| `c_vlan_translate_in` | string | Ingress C-VLAN translation, wire to internal: `"from:to,from:to,..."`. `ports:` items only |
| `c_vlan_translate_out` | string | Egress C-VLAN translation, internal to wire: `"from:to,from:to,..."`. `ports:` items only |
| `s_vlan_translate_in` | string | Ingress S-VLAN translation, wire S-VLAN to the internal `s_vlan`: `"from:to,from:to,..."`. Every `to` must equal the port's `s_vlan`. `ports:` items only (ABI 2.3) |
| `s_vlan_translate_out` | string | Egress S-VLAN translation, internal `s_vlan` to the wire S-VLAN: `"from:to,from:to,..."`. Every `from` must equal the port's `s_vlan`. `ports:` items only (ABI 2.3) |

The C-VLAN range applies to the wire C-VLAN: on ingress to the received VID, on egress to the VID after translation. It also applies to `untagged_c_vlan`: the ingress module runs the same range check on the provisioned VID, so the loader rejects a value outside `c_vlan_start`..`c_vlan_end`.

Translation entries are per-port by nature (they name the VIDs of one customer port), so the four `*_translate_*` keys are rejected under `port_defaults:` with `port_defaults: <key> is a per-port setting, put it on a ports: item instead`. They also have no profile-level default: a port without entries uses the identity translation. Entries must be quoted: a YAML 1.1 parser reads an unquoted pair whose second VID is 59 or less as a base-60 integer (`"10:30"` unquoted becomes `630`). The parser enforces, per port, direction **and kind**, decimal VIDs 1-4094, `from != to`, and no duplicate `from` for the same `(port, direction, kind)`; the same `from` may exist once as a C-VLAN entry and once as an S-VLAN entry. At most 2048 entries per profile (`RS_MAX_PROFILE_XLATES`, below the 8192 entries `rs_qinq_xlate_map` holds). A key line is limited to 1023 characters, roughly 100 entries; a longer line is rejected rather than cut.

The S-VLAN entries are not free-form: the data path only looks the S-VLAN up across the internal `s_vlan`. `qinq` translates the received wire S-VLAN and requires the result to be `s_vlan` (Case A), and `egress_qinq` looks up `{s_vlan → wire S-VLAN}`. The loader therefore rejects an `s_vlan_translate_in` entry whose `to` is not the port's `s_vlan`, and an `s_vlan_translate_out` entry whose `from` is not the port's `s_vlan`, before any map is written. A port that combines all of the keys:

```yaml
ports:
  - interface: "ens35"
    vlan_mode: qinq
    s_vlan: 200
    c_vlan_range: "10-199"
    outer_tpid: 0x9100
    untagged_c_vlan: 10        # untagged / priority-tagged frames are admitted as C-VLAN 10
    untagged_pcp: 3
    untagged_dei: 1
    c_vlan_translate_in: "10:100, 11:101"     # customer 10/11 arrive as internal 100/101
    c_vlan_translate_out: "100:10, 101:11"    # internal 100/101 leave as customer 10/11
    s_vlan_translate_in: "500:200"            # wire S-VLAN 500 is normalized to the internal 200
    s_vlan_translate_out: "200:500"           # internal 200 leaves as wire S-VLAN 500
    mac_learning: true
```

A `ports:` item without `*_translate_*` and `untagged_*` keys behaves exactly as before: default TPID `0x88A8`, identity translation, untagged frames dropped. Translation entries on a port whose `vlan_mode` is not `qinq` are ignored with a loader warning, and so is `untagged_c_vlan`. Under `extends:`, translation entries are inherited only when the port list is inherited (a child that defines its own `ports:` does not pick up the parent's entries, since they index the parent's port list).

The loader writes, for every QinQ port of the profile: `rs_qinq_config_map[ifindex] = {s_vlan, c_vlan_start, c_vlan_end}`, `rs_qinq_tpid_map[ifindex] = {outer_tpid or 0x88A8, 0}`, `rs_qinq_untag_map[ifindex] = {untagged_c_vlan, untagged_pcp, untagged_dei, 0}` when `untagged_c_vlan` is not 0 (no entry is written for 0), and one `rs_qinq_xlate_map[{ifindex, from, dir, kind}] = {to, 0}` per entry (`*_translate_in` → `dir = RS_QINQ_XLATE_INGRESS`, `*_translate_out` → `dir = RS_QINQ_XLATE_EGRESS`; `c_vlan_*` → `kind = RS_QINQ_XLATE_C`, `s_vlan_*` → `kind = RS_QINQ_XLATE_S`). This happens after the modules are loaded and before XDP is attached. Under `port_defaults:` the same keys apply to every `--ifaces` interface, except the per-port translation keys.

The TPID map is required whenever the profile has a QinQ port, the xlate map whenever it has an entry, and the untag map whenever a QinQ port has `untagged_c_vlan` set; a missing pin fails the load with a message naming the map. Before any of that is written, the loader gates on the ABI the module objects were compiled against (the `abi_version` of each `.rodata.mod` descriptor, read at discovery): a profile with untagged provisioning or ingress S-VLAN translation needs a `qinq` module of ABI 2.3 or newer, egress S-VLAN translation needs an `egress_qinq` module of ABI 2.3 or newer (an older module predates `rs_qinq_untag_map` and never matches `kind = RS_QINQ_XLATE_S`, so the entries would be silently dead). The error names the module and its compiled ABI. When `egress_qinq` is not in the profile at all, egress S-VLAN entries are accepted with a warning that nothing reads them, like egress C-VLAN entries.

A complete example profile ships as `etc/profiles/l2-qinq.yaml`. See [Configuration](../deployment/Configuration.md) for the surrounding profile structure and [Module_Developer_Guide.md](Module_Developer_Guide.md) for how optional modules are declared and dispatched.

## rsvlanctl usage

The `rsvlanctl` tool manages the QinQ maps at runtime. They exist only while the `qinq` ingress module is loaded; every QinQ subcommand exits non-zero when a map it needs is not pinned.

```bash
# Program a port: S-VLAN 200, C-VLAN range 10-200
sudo rsvlanctl set-qinq ens35 --s-vlan 200 --c-vlan-range 10-200

# Same, with a non-default outer TPID. The flags may be given in any order.
sudo rsvlanctl set-qinq ens35 --c-vlan-range 10-200 --outer-tpid 0x9100 --s-vlan 200

# Admit untagged and priority-tagged frames as C-VLAN 10 with PCP 3 / DEI 1 (ABI 2.3)
sudo rsvlanctl set-qinq ens35 --untagged-c-vlan 10 --untagged-pcp 3 --untagged-dei 1 \
    --s-vlan 200 --c-vlan-range 10-200

# Disable untagged provisioning again (keep the rest of the port config)
sudo rsvlanctl set-qinq ens35 --s-vlan 200 --c-vlan-range 10-200 --untagged-c-vlan 0

# Show all programmed QinQ ports (S-VLAN, C-VLAN range, outer TPID, untagged provisioning)
sudo rsvlanctl show-qinq

# Remove a port's QinQ configuration
sudo rsvlanctl del-qinq ens35

# C-VLAN translation entries of a port
sudo rsvlanctl set-qinq-map ens35 ingress 10 100     # wire 10     -> internal 100
sudo rsvlanctl set-qinq-map ens35 egress 100 10      # internal 100 -> wire 10

# S-VLAN translation entries of a port (ABI 2.3): wire S-VLAN 500 <-> internal 200
sudo rsvlanctl set-qinq-map ens35 ingress 500 200 --kind s
sudo rsvlanctl set-qinq-map ens35 egress 200 500 --kind s

sudo rsvlanctl show-qinq-map                          # all entries, with their kind
sudo rsvlanctl show-qinq-map ens35                    # one port
sudo rsvlanctl del-qinq-map ens35 ingress 10          # C-VLAN entry (default kind)
sudo rsvlanctl del-qinq-map ens35 ingress 500 --kind s
sudo rsvlanctl del-qinq-map ens35 ingress 10 --kind c # one kind only
```

`set-qinq` also flips the port's `vlan_mode` to `qinq` in `rs_port_config_map`, so the BPF modules start enforcing the entry without a reload. `--outer-tpid` accepts `0x88A8`, `0x9100` or `0x9200` (decimal or `0x` hex) and rejects `0x8100` with a dedicated message. Without `--outer-tpid` the port keeps its current `rs_qinq_tpid_map` entry, or gets `0x88A8` when it has none.

`--untagged-c-vlan` takes `0` (disable) or `1-4094`, and the value must be inside the `--c-vlan-range` of the same command: the ingress module applies the range check to the provisioned VID, so a value outside it could never admit a frame. `--untagged-pcp` (`0-7`) and `--untagged-dei` (`0` or `1`) default to `0` and require `--untagged-c-vlan`. When none of the three flags is given the port's `rs_qinq_untag_map` entry is left untouched; the flags need a `qinq` module of ABI 2.3 or newer (`rs_qinq_untag_map` pinned), otherwise `set-qinq` fails before touching the port. `show-qinq` prints the untagged C-VLAN, PCP and DEI per port (`disabled` without an entry) and notes when the map is missing.

`set-qinq-map` takes `<ifname> <ingress|egress> <from-vlan> <to-vlan> [--kind c|s]`: `ingress` is the wire-to-internal direction read by `qinq`, `egress` the internal-to-wire direction read by `egress_qinq`. Both VIDs must be 1-4094 and differ. `--kind` selects the translated tag, `c` for the customer C-VLAN (the default, so the four-argument form is unchanged) and `s` for the service S-VLAN. The two directions are independent entries: a typical symmetric setup programs the inverse pair, as in the example above. The data path keys an S-VLAN entry on the port's S-VLAN, so `rsvlanctl` checks an `s` entry against the port's `rs_qinq_config_map` entry when there is one: an ingress entry must translate **to** the configured S-VLAN and an egress entry must translate **from** it, otherwise the command is rejected. Without a QinQ config for the port the entry is accepted with a warning. `rsvlanctl` cannot see the ABI of the loaded module: against a `qinq.bpf.o` built before 2.3 an `s` entry is stored but never matched.

`del-qinq-map` takes `<ifname> <ingress|egress> <from-vlan> [--kind c|s]`; without `--kind` it deletes the entry of both kinds for that direction and VID and fails when neither exists. `del-qinq` removes the port's config entry, its TPID entry, its untagged provisioning entry and all of its translation entries (both kinds), and sets `vlan_mode` back to `off`.

## Teardown and unpinning

The QinQ maps are module-owned and exist only while the `qinq` module is loaded. On a clean exit the loader closes the module objects and removes every `rs_*` pin, which covers all four QinQ maps (the three shared ones and the ingress-only `rs_qinq_untag_map`). `scripts/unload.sh` lists `rs_qinq_config_map`, `rs_qinq_tpid_map`, `rs_qinq_xlate_map` and `rs_qinq_untag_map` in its explicit cleanup list, and also best-effort deletes the legacy shared pin `/sys/fs/bpf/qinq_config_map` (flat path and a one-level namespace subdirectory) so upgrades from older builds do not leave a stale map behind. `scripts/verify_pin_paths.sh` lists all four under optional maps, so a missing map is reported as "not loaded" rather than an error.

## Known gaps

Ingress validates double-tagged frames, translates the customer C-VLAN and the service S-VLAN, pushes an S-tag onto single C-tagged frames and, per port opt-in, provisions untagged and priority-tagged frames; egress normalizes to a C+S stack with a per-port outer TPID, C-VLAN and S-VLAN translation, PCP/DEI carry-through and a rebuild from `rs_ctx` for routed / stripped frames. Profile keys, the loader and `rsvlanctl` program all four maps. The following gaps remain:

- **PCP/DEI is not carried across a tag strip.** When a frame reaches egress with no tag left on the wire, both tags are rebuilt with PCP = `ctx->prio & 0x07` and DEI = 0; the original inner PCP/DEI were lost with the stripped tag. `rs_ctx` has no field for them and none is repurposed for this. The VIDs are rebuilt correctly (C-VLAN from `egress_vlan` / `ingress_vlan`, S-VLAN from the per-port lookup), only the priority bits of the stripped inner tag cannot be recovered.
- **Translation entries are not validated against VLAN membership.** The parser and the loader check syntax, duplicates, the S-VLAN relation and the per-profile cap; the loader also checks `untagged_c_vlan` against the C-VLAN range. An entry whose internal C-VLAN has no member in `rs_vlan_map` is dropped by the ingress admission check at run time, not at load time.
- **`rsvlanctl` cannot gate on the module ABI.** The loader reads each module's compiled ABI from its descriptor; a CLI tool only sees pinned maps. `rs_qinq_untag_map` doubles as the probe for untagged provisioning (it is absent with an older module), but an S-VLAN entry written to a pre-2.3 `qinq` object is accepted and never matched. `rs_meta.capabilities` would not help: it is the loader's compile-time capability set, written before any module is loaded.
- **An unclean exit leaves stale per-port entries.** A clean exit unpins every `rs_*` map. After a crash or `SIGKILL` the pins survive, and the next loader run reuses them (libbpf opens the existing pins of its `LIBBPF_PIN_BY_NAME` maps), so a `rs_qinq_untag_map` or `rs_qinq_xlate_map` entry that the profile no longer lists stays in the map: the loader writes the entries it has, it does not delete the ones it lacks. `rsvlanctl del-qinq <ifname>` (or unpinning) removes them. This is the pre-existing behaviour of every QinQ map, but it matters more now that an untag entry changes what a port admits.
- **No test coverage for the new behaviour.** A non-default TPID, ingress and egress translation entries, the PCP/DEI carry-through, untagged / priority-tag provisioning, S-VLAN translation and the routed / stripped-tag rebuild are not exercised by any committed test, and the profile keys and `rsvlanctl` commands above have no test cases yet.

These items track against Product Backlog 1.1 in `docs/backlog/product-backlog.md`.

---
> **Superseded / 已取代**: This legacy document is retained for historical reference only. / 本历史文档仅作参考，不再作为权威基线。
> **Authoritative baseline / 权威基线**: [11 EN](../spec/en/11-QINQ-MODULE.md) · [11 中文](../spec/zh-CN/11-QINQ-MODULE.md)
> **Mapping / 映射**: [`docs/spec/SUPERSEDED_MAP.md`](../spec/SUPERSEDED_MAP.md)
