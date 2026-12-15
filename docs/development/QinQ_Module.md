# QinQ Optional Modules (Superseded by docs/spec/en/11; see note at end)

QinQ (IEEE 802.1ad, "Q-in-Q") stacks a service VLAN (S-VLAN) outside a customer VLAN (C-VLAN). In rSwitch it is implemented as **two optional modules** rather than a single monolithic VLAN module:

| Module | Hook | Stage | Runs after | Purpose |
|--------|------|-------|------------|---------|
| `qinq` | ingress | 21 | `vlan` (stage 20) | Validate double-tagged customer frames, translate the customer C-VLAN, push an S-tag onto single C-tagged frames, record both VLAN IDs |
| `egress_qinq` | egress | 185 | `egress_vlan` (stage 180) | Pop existing tags and push the customer C-VLAN (translated) plus the configured S-VLAN |

Both modules are optional. They are not loaded unless a profile lists them, and even when loaded they pass non-QinQ ports through unchanged. A port participates in QinQ only when its `vlan_mode` is `qinq`.

## Maps

The modules share three pinned maps. The inbound `qinq` module defines and owns them, and the `egress_qinq` module refers to the same map symbols. Each is pinned at `/sys/fs/bpf/<map_name>`. The key and value layouts are defined in `sdk/include/rswitch_qinq_uapi.h` so user space and BPF agree on them:

| Map | Key | Value | Purpose |
|-----|-----|-------|---------|
| `rs_qinq_config_map` | `__u32 ifindex` | `struct rs_qinq_config` (`s_vlan`, `c_vlan_start`, `c_vlan_end`) | Per-port S-VLAN and accepted C-VLAN range |
| `rs_qinq_tpid_map` | `__u32 ifindex` | `struct rs_qinq_tpid_cfg` (`outer_tpid`) | Per-port outer (S-tag) TPID. A missing entry or `outer_tpid == 0` selects `0x88A8`; `0x9100` and `0x9200` are also accepted |
| `rs_qinq_xlate_map` | `struct rs_qinq_xlate_key` (`ifindex`, `vid`, `dir`, `kind`) | `struct rs_qinq_xlate_val` (`new_vid`) | C-VLAN translation entries, up to `RS_MAX_QINQ_XLATES` (8192). `dir` is `RS_QINQ_XLATE_INGRESS` (wire to internal, used by `qinq`) or `RS_QINQ_XLATE_EGRESS` (internal to wire, used by `egress_qinq`); `kind` is `RS_QINQ_XLATE_C`. A missing key is the identity translation |

The S-VLAN is not translated through a table. It is the per-port `s_vlan` from `rs_qinq_config_map`: the value validated on ingress and the value pushed on egress.

**Ownership and binding.** The `qinq` ingress module is the only owner of the three maps: it creates and pins them. The loader (`load_modules()`) and `hot_reload` bind every QinQ map that an egress module contains to the pinned instance before the object is loaded (`bpf_map__reuse_fd`, pin path cleared), so `egress_qinq` never creates or pins a copy. Modules load in stage order, so `qinq` (21) is loaded before `egress_qinq` (185). If `egress_qinq` is in the profile but `qinq` is not, the loader fails with `egress_qinq requires the qinq ingress module in the profile (<map> not pinned)` instead of starting with two private maps. The loader programs the maps from the profile (see [Profile schema](#profile-schema)) and `rsvlanctl` manages them at runtime (see [rsvlanctl usage](#rsvlanctl-usage)).

## Ingress stage 21: `qinq`

The ingress module normalizes customer traffic on a QinQ port to a double-tagged frame. It looks up the port in `rs_qinq_config_map` first (a QinQ port with no config entry is dropped), then classifies the frame by its outer EtherType and the `vlan_depth` the dispatcher parsed. The accepted outer EtherType is the per-port TPID from `rs_qinq_tpid_map` (default `0x88A8`):

| Case | Frame on the wire | Action |
|------|-------------------|--------|
| A | S-tag with the port TPID + `0x8100` C-tag (already double-tagged) | Validate and translate the C-VLAN. Only a translated inner VID is rewritten. |
| B | exactly one `0x8100` tag (customer C-tagged) | Validate and translate the C-VLAN, then push an outer S-tag. |
| C | untagged, VID-0 priority tag, stacked `0x8100` tags, any other EtherType | Drop (`RS_DROP_VLAN_FILTER`). Untagged customer frames are not auto-provisioned. |

**Admission checks (both cases).** The S-VLAN must equal `s_vlan` (Case A), the **wire** C-VLAN must fall inside `c_vlan_start`..`c_vlan_end`, and the port must be a member of the **internal** C-VLAN in `rs_vlan_map` (tagged or untagged membership). The internal C-VLAN is the result of the ingress translation lookup `{ifindex, wire C-VLAN, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C}`; with no entry it equals the wire C-VLAN. Any failed check records a VLAN filter drop and returns `XDP_DROP` before the frame is modified.

**Case A: validate a double-tagged frame.** After the admission checks the frame is left as is, except that a translated C-VLAN is written into the inner tag: only the 12 VID bits of the TCI change, the PCP/DEI bits (15..12) are preserved.

**Case B: push an S-tag onto a single C-tagged frame.** The C-VLAN passes the admission checks *before* the packet is touched, so a rejected frame is dropped unchanged. The module then grows the frame by four bytes with `bpf_xdp_adjust_head(-4)`, moves the Ethernet MAC addresses up, writes a new tag at offset 12 (port TPID, `VID = s_vlan`), and leaves the original C-tag in place as the inner tag, rewriting only its VID bits when it was translated. The result on the wire is `<port TPID>/0x8100`, the same shape Case A accepts.

The S-tag PCP is copied from the customer C-tag (the 802.1ad default: service priority follows the received priority). The S-tag DEI bit is written as 0. The customer C-tag keeps its PCP and DEI.

In both cases the module then records the same metadata and tail-calls to the next ingress stage:

- `ingress_vlan` = internal (translated) C-VLAN
- `layers.vlan_ids[0] = s_vlan`, `layers.vlan_ids[1] = ` internal C-VLAN, `vlan_depth = 2`
- `prio` = outer (S) tag PCP
- `ecn` is **not** written by this module; it keeps the value the dispatcher derived from the IP header
- Case B additionally shifts `l3_offset`, `l4_offset` and `payload_offset` by +4 so they keep pointing at the moved headers. An offset of 0 means "not parsed" and stays 0.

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
6. Pops up to two existing VLAN tags if present (any of the four TPIDs).
7. Pushes a C-VLAN tag with TPID `0x8100` and VID = wire C-VLAN. Its PCP and DEI come from the inner tag the frame carried; if there was no inner tag, PCP = `ctx->prio` and DEI = 0.
8. Pushes an S-VLAN tag with the port TPID on the outside, VID = `s_vlan`, PCP = `ctx->prio`, DEI = the outer DEI captured in step 3 (0 when the frame was untagged).
9. Updates `layers.vlan_ids` / `vlan_depth` and adjusts L3/L4 offsets for the new header size.

The net effect is a normalized C+S stack on egress regardless of how many tags arrived on the frame. The S-VLAN is always the egress port's `s_vlan`, so an ingress S-VLAN is replaced on egress. The C-VLAN is the ingress (internal) C-VLAN unless an egress translation entry rewrites it. `ctx->prio`, `ctx->egress_vlan` and `ctx->ingress_vlan` are left as they were.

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
| `c_vlan_translate_in` | string | Ingress C-VLAN translation, wire to internal: `"from:to,from:to,..."`. `ports:` items only |
| `c_vlan_translate_out` | string | Egress C-VLAN translation, internal to wire: `"from:to,from:to,..."`. `ports:` items only |

The C-VLAN range applies to the wire C-VLAN: on ingress to the received VID, on egress to the VID after translation.

Translation entries are per-port by nature (they name the VIDs of one customer port), so the two `c_vlan_translate_*` keys are rejected under `port_defaults:` with `port_defaults: c_vlan_translate_in is a per-port setting, put it on a ports: item instead`. They also have no profile-level default: a port without entries uses the identity translation. Entries must be quoted: a YAML 1.1 parser reads an unquoted pair whose second VID is 59 or less as a base-60 integer (`"10:30"` unquoted becomes `630`). The parser enforces, per port and direction: decimal VIDs 1-4094, `from != to`, no duplicate `from`, and at most 2048 entries per profile (`RS_MAX_PROFILE_XLATES`, below the 8192 entries `rs_qinq_xlate_map` holds). A key line is limited to 1023 characters, roughly 100 entries; a longer line is rejected rather than cut.

```yaml
ports:
  - interface: "ens35"
    vlan_mode: qinq
    s_vlan: 200
    c_vlan_range: "10-199"
    outer_tpid: 0x9100
    c_vlan_translate_in: "10:100, 11:101"     # customer 10/11 arrive as internal 100/101
    c_vlan_translate_out: "100:10, 101:11"    # internal 100/101 leave as customer 10/11
    mac_learning: true
```

A `ports:` item without `c_vlan_translate_*` behaves exactly as before: default TPID `0x88A8`, identity translation. Entries on a port whose `vlan_mode` is not `qinq` are ignored with a loader warning. Under `extends:`, translation entries are inherited only when the port list is inherited (a child that defines its own `ports:` does not pick up the parent's entries, since they index the parent's port list).

The loader writes, for every QinQ port of the profile: `rs_qinq_config_map[ifindex] = {s_vlan, c_vlan_start, c_vlan_end}`, `rs_qinq_tpid_map[ifindex] = {outer_tpid or 0x88A8, 0}` and one `rs_qinq_xlate_map[{ifindex, from, dir, RS_QINQ_XLATE_C}] = {to, 0}` per entry (`c_vlan_translate_in` → `dir = RS_QINQ_XLATE_INGRESS`, `c_vlan_translate_out` → `dir = RS_QINQ_XLATE_EGRESS`). This happens after the modules are loaded and before XDP is attached. The TPID map is required whenever the profile has a QinQ port and the xlate map whenever it has an entry; a missing pin (for example a `qinq.bpf.o` built before ABI 2.2) fails the load with a message naming the map.

A complete example profile ships as `etc/profiles/l2-qinq.yaml`. See [Configuration](../deployment/Configuration.md) for the surrounding profile structure and [Module_Developer_Guide.md](Module_Developer_Guide.md) for how optional modules are declared and dispatched.

## rsvlanctl usage

The `rsvlanctl` tool manages the three QinQ maps at runtime. They exist only while the `qinq` ingress module is loaded; every QinQ subcommand exits non-zero when a map it needs is not pinned.

```bash
# Program a port: S-VLAN 200, C-VLAN range 10-200
sudo rsvlanctl set-qinq ens35 --s-vlan 200 --c-vlan-range 10-200

# Same, with a non-default outer TPID. The flags may be given in any order.
sudo rsvlanctl set-qinq ens35 --c-vlan-range 10-200 --outer-tpid 0x9100 --s-vlan 200

# Show all programmed QinQ ports (S-VLAN, C-VLAN range, outer TPID)
sudo rsvlanctl show-qinq

# Remove a port's QinQ configuration
sudo rsvlanctl del-qinq ens35

# C-VLAN translation entries of a port
sudo rsvlanctl set-qinq-map ens35 ingress 10 100     # wire 10     -> internal 100
sudo rsvlanctl set-qinq-map ens35 egress 100 10      # internal 100 -> wire 10
sudo rsvlanctl show-qinq-map                          # all entries
sudo rsvlanctl show-qinq-map ens35                    # one port
sudo rsvlanctl del-qinq-map ens35 ingress 10
```

`set-qinq` also flips the port's `vlan_mode` to `qinq` in `rs_port_config_map`, so the BPF modules start enforcing the entry without a reload. `--outer-tpid` accepts `0x88A8`, `0x9100` or `0x9200` (decimal or `0x` hex) and rejects `0x8100` with a dedicated message. Without `--outer-tpid` the port keeps its current `rs_qinq_tpid_map` entry, or gets `0x88A8` when it has none.

`set-qinq-map` takes `<ifname> <ingress|egress> <from-vlan> <to-vlan>`: `ingress` is the wire-to-internal direction read by `qinq`, `egress` the internal-to-wire direction read by `egress_qinq`. Both VIDs must be 1-4094 and differ. The two directions are independent entries: a typical symmetric setup programs the inverse pair, as in the example above. `del-qinq` removes the port's config entry, its TPID entry and all of its translation entries, and sets `vlan_mode` back to `off`.

## Teardown and unpinning

The QinQ maps are module-owned and exist only while the `qinq` module is loaded. On a clean exit the loader closes the module objects and removes every `rs_*` pin, which covers all three QinQ maps. `scripts/unload.sh` lists `rs_qinq_config_map`, `rs_qinq_tpid_map` and `rs_qinq_xlate_map` in its explicit cleanup list, and also best-effort deletes the legacy shared pin `/sys/fs/bpf/qinq_config_map` (flat path and a one-level namespace subdirectory) so upgrades from older builds do not leave a stale map behind. `scripts/verify_pin_paths.sh` lists all three under optional maps, so a missing map is reported as "not loaded" rather than an error.

## Known gaps

Ingress validates double-tagged frames, translates the customer C-VLAN and pushes an S-tag onto single C-tagged frames; egress normalizes to a C+S stack with a per-port outer TPID, egress translation and PCP/DEI carry-through. The following gaps remain:

- **No auto-provisioning of untagged customer frames.** An untagged frame on a QinQ port is dropped (ingress Case C). There is no per-port default C-VLAN, so a push of both C-tag and S-tag is not attempted.
- **S-VLAN is not table-driven.** The service VLAN is the per-port `s_vlan`; it is validated on ingress and re-emitted on egress, which replaces whatever S-VLAN the frame carried, but there is no S-VLAN to S-VLAN mapping table.
- **Translation entries are not validated against the C-VLAN range or VLAN membership.** The profile parser checks syntax, duplicates and the per-profile cap only. An entry whose internal VID has no member in `rs_vlan_map` is dropped by the ingress admission check at run time, not at load time.
- **No test coverage for the new behaviour.** A non-default TPID, ingress and egress translation entries, and the PCP/DEI carry-through are not exercised by any test, and the profile keys and `rsvlanctl` commands above have no test cases yet.

These items track against Product Backlog 1.1 in `docs/backlog/product-backlog.md`.

---
> **Superseded / 已取代**: This legacy document is retained for historical reference only. / 本历史文档仅作参考，不再作为权威基线。
> **Authoritative baseline / 权威基线**: [11 EN](../spec/en/11-QINQ-MODULE.md) · [11 中文](../spec/zh-CN/11-QINQ-MODULE.md)
> **Mapping / 映射**: [`docs/spec/SUPERSEDED_MAP.md`](../spec/SUPERSEDED_MAP.md)
