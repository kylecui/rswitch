# QinQ Optional Modules

QinQ (IEEE 802.1ad, "Q-in-Q") stacks a service VLAN (S-VLAN) outside a customer VLAN (C-VLAN). In rSwitch it is implemented as **two optional modules** rather than a single monolithic VLAN module:

| Module | Hook | Stage | Runs after | Purpose |
|--------|------|-------|------------|---------|
| `qinq` | ingress | 21 | `vlan` (stage 20) | Validate double-tagged customer frames, push an S-tag onto single C-tagged frames, record both VLAN IDs |
| `egress_qinq` | egress | 185 | `egress_vlan` (stage 180) | Pop existing tags and push the configured C-VLAN + S-VLAN stack |

Both modules are optional. They are not loaded unless a profile lists them, and even when loaded they pass non-QinQ ports through unchanged. A port participates in QinQ only when its `vlan_mode` is `qinq`.

The modules share one pinned map, `rs_qinq_config_map`. The inbound `qinq` module defines and owns it. The `egress_qinq` module refers to the same map symbol, and the loader binds the egress program to the already-pinned map so both directions see identical configuration. The map is pinned at `/sys/fs/bpf/rs_qinq_config_map` and keyed by interface index with a `struct rs_qinq_config` value (`s_vlan`, `c_vlan_start`, `c_vlan_end`).

## Ingress stage 21: `qinq`

The ingress module normalizes customer traffic on a QinQ port to a double-tagged frame. It looks up the port in `rs_qinq_config_map` first (a QinQ port with no config entry is dropped), then classifies the frame by its outer EtherType and the `vlan_depth` the dispatcher parsed:

| Case | Frame on the wire | Action |
|------|-------------------|--------|
| A | `0x88A8` S-tag + `0x8100` C-tag (already double-tagged) | Validate only. The frame is not modified. |
| B | exactly one `0x8100` tag (customer C-tagged) | Validate the C-VLAN, then push an outer S-tag. |
| C | untagged, VID-0 priority tag, stacked `0x8100` tags, any other EtherType | Drop (`RS_DROP_VLAN_FILTER`). Untagged customer frames are not auto-provisioned. |

**Case A: validate a double-tagged frame.** The S-VLAN must equal `s_vlan`, the C-VLAN must fall inside `c_vlan_start`..`c_vlan_end`, and the port must be a member of the C-VLAN in `rs_vlan_map` (tagged or untagged membership). Any failed check records a VLAN filter drop and returns `XDP_DROP`.

**Case B: push an S-tag onto a single C-tagged frame.** The C-VLAN passes the same two admission checks (range, then membership) *before* the packet is touched, so a rejected frame is dropped unchanged. The module then grows the frame by four bytes with `bpf_xdp_adjust_head(-4)`, moves the Ethernet MAC addresses up, writes a new tag at offset 12 (`TPID 0x88A8`, `VID = s_vlan`), and leaves the original C-tag in place as the inner tag. The result on the wire is `0x88A8/0x8100`, the same shape Case A accepts.

The S-tag PCP is copied from the customer C-tag (the 802.1ad default: service priority follows the received priority). The S-tag DEI bit is written as 0. The customer C-tag itself is preserved byte-for-byte.

In both cases the module then records the same metadata and tail-calls to the next ingress stage:

- `ingress_vlan = c_vlan`
- `layers.vlan_ids[0] = s_vlan`, `layers.vlan_ids[1] = c_vlan`, `vlan_depth = 2`
- `prio` = outer (S) tag PCP, `ecn` derived from the outer tag DEI (Case A only; Case B leaves `ecn` untouched)
- Case B additionally shifts `l3_offset`, `l4_offset` and `payload_offset` by +4 so they keep pointing at the moved headers. An offset of 0 means "not parsed" and stays 0.

`ctx->modified` is deliberately **not** set on the push path: `egress_vlan` reads `modified == 1` as "routed by the route module" and skips its VLAN isolation check for such packets.

Ports whose `vlan_mode` is not `qinq` skip this module entirely, even if a stale `rs_qinq_config_map` entry exists for the port.

Because the module now rewrites frames, it declares `RS_FLAG_MODIFIES_PACKET`.

## Egress stage 185: `egress_qinq`

The egress module runs after `egress_vlan` and only acts on QinQ egress ports. For a matching port it:

1. Looks up the egress port in `rs_qinq_config_map`. Missing config means no QinQ handling.
2. Resolves the customer VLAN from `egress_vlan` or, if unset, `ingress_vlan`, and checks it falls inside the configured C-VLAN range.
3. Pops up to two existing VLAN tags if present (pop-2).
4. Pushes a C-VLAN tag with TPID `0x8100`.
5. Pushes an S-VLAN tag with TPID `0x88A8` on the outside, using the configured `s_vlan` and the packet priority as PCP.
6. Updates `layers.vlan_ids` / `vlan_depth` and adjusts L3/L4 offsets for the new header size.

The net effect is a normalized C+S stack on egress, regardless of how many tags arrived on the frame. Frames that entered through a QinQ port reach this stage already double-tagged (ingress Case A or B); the pop/push still runs and rewrites both tags, so both PCP fields end up as `ctx->prio`.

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

Run with `sudo ./build/test_qinq build/bpf/qinq.bpf.o`.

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

A complete example profile ships as `etc/profiles/l2-qinq.yaml`. See [Configuration](../deployment/Configuration.md) for the surrounding profile structure and [Module_Developer_Guide.md](Module_Developer_Guide.md) for how optional modules are declared and dispatched.

## rsvlanctl usage

The `rsvlanctl` tool manages the QinQ map at runtime:

```bash
# Program a port: S-VLAN 200, C-VLAN range 10-200
sudo rsvlanctl set-qinq ens35 --s-vlan 200 --c-vlan-range 10-200

# Show all programmed QinQ ports
sudo rsvlanctl show-qinq

# Remove a port's QinQ configuration
sudo rsvlanctl del-qinq ens35
```

`set-qinq` also flips the port's `vlan_mode` to `qinq` in `rs_port_config_map`, so the BPF modules start enforcing the entry without a reload.

## Teardown and unpinning

`rs_qinq_config_map` is a module-owned map and exists only while the `qinq` module is loaded. `scripts/unload.sh` removes it in its explicit cleanup list, and also best-effort deletes the legacy shared pin `/sys/fs/bpf/qinq_config_map` (flat path and a one-level namespace subdirectory) so upgrades from older builds do not leave a stale map behind. `scripts/verify_pin_paths.sh` lists `rs_qinq_config_map` under optional maps, so a missing map is reported as "not loaded" rather than an error.

## Known gaps

Ingress now validates double-tagged frames **and** pushes an S-tag onto single C-tagged frames; egress normalizes to a C+S stack. The following provider-bridge features are still missing:

- **No auto-provisioning of untagged customer frames.** An untagged frame on a QinQ port is dropped (ingress Case C). There is no per-port default C-VLAN, so a push of both C-tag and S-tag is not attempted.
- **No per-port outer TPID.** The outer TPID is fixed at `0x88A8` for both the pushed and the validated S-tag; ports cannot be configured for a different service TPID.
- **No S-VLAN to C-VLAN translation table.** Translation is validation plus re-emit, not an arbitrary map-driven rewrite.
- **Inner PCP/DEI not preserved as metadata.** `prio`/`ecn` describe the outer (S) tag only. On the push path the S-tag PCP is copied from the C-tag, but the C-tag DEI is not carried into the S-tag (written as 0), and egress rewrites both PCP fields from `ctx->prio`.

These items track against Product Backlog 1.1 in `docs/backlog/product-backlog.md`.
