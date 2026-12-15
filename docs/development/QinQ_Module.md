# QinQ Optional Modules

QinQ (IEEE 802.1ad, "Q-in-Q") stacks a service VLAN (S-VLAN) outside a customer VLAN (C-VLAN). In rSwitch it is implemented as **two optional modules** rather than a single monolithic VLAN module:

| Module | Hook | Stage | Runs after | Purpose |
|--------|------|-------|------------|---------|
| `qinq` | ingress | 21 | `vlan` (stage 20) | Validate double-tagged customer frames and record both VLAN IDs |
| `egress_qinq` | egress | 185 | `egress_vlan` (stage 180) | Pop existing tags and push the configured C-VLAN + S-VLAN stack |

Both modules are optional. They are not loaded unless a profile lists them, and even when loaded they pass non-QinQ ports through unchanged. A port participates in QinQ only when its `vlan_mode` is `qinq`.

The modules share one pinned map, `rs_qinq_config_map`. The inbound `qinq` module defines and owns it. The `egress_qinq` module refers to the same map symbol, and the loader binds the egress program to the already-pinned map so both directions see identical configuration. The map is pinned at `/sys/fs/bpf/rs_qinq_config_map` and keyed by interface index with a `struct rs_qinq_config` value (`s_vlan`, `c_vlan_start`, `c_vlan_end`).

## Ingress stage 21: `qinq`

The ingress module expects frames that are **already double-tagged** when they reach a QinQ port. It does not add a service tag to single-tagged traffic (see Known Gaps). The validation sequence is:

1. Look up the port in `rs_qinq_config_map` by ifindex. A QinQ port with no config entry is dropped.
2. Require the outer EtherType to be `0x88A8` (802.1ad S-tag).
3. Require the inner EtherType to be `0x8100` (802.1Q C-tag).
4. Match the outer VLAN ID against `s_vlan`.
5. Check the inner VLAN ID is within `c_vlan_start`..`c_vlan_end`.
6. Confirm the port is a member of the C-VLAN in `rs_vlan_map` (tagged or untagged membership).
7. Record `ingress_vlan = c_vlan`, fill `layers.vlan_ids[0] = s_vlan` and `layers.vlan_ids[1] = c_vlan`, set `vlan_depth = 2`, and derive priority from the outer PCP.

Any failed check records a VLAN filter drop and returns `XDP_DROP`. On success the packet tail-calls to the next ingress stage.

Ports whose `vlan_mode` is not `qinq` skip this module entirely.

## Egress stage 185: `egress_qinq`

The egress module runs after `egress_vlan` and only acts on QinQ egress ports. For a matching port it:

1. Looks up the egress port in `rs_qinq_config_map`. Missing config means no QinQ handling.
2. Resolves the customer VLAN from `egress_vlan` or, if unset, `ingress_vlan`, and checks it falls inside the configured C-VLAN range.
3. Pops up to two existing VLAN tags if present (pop-2).
4. Pushes a C-VLAN tag with TPID `0x8100`.
5. Pushes an S-VLAN tag with TPID `0x88A8` on the outside, using the configured `s_vlan` and the packet priority as PCP.
6. Updates `layers.vlan_ids` / `vlan_depth` and adjusts L3/L4 offsets for the new header size.

The net effect is a normalized C+S stack on egress, regardless of how many tags arrived on the frame.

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

The current implementation covers double-tag validation on ingress and C+S push on egress, but several provider-bridge features are still missing:

- **No ingress S-tag push.** Single-tagged customer frames are not encapsulated with an S-tag. The ingress module validates frames that arrive already double-tagged.
- **No per-port outer TPID.** The outer TPID is fixed at `0x88A8`; ports cannot be configured for a different service TPID.
- **No S-VLAN to C-VLAN translation table.** Translation is validation plus re-emit, not an arbitrary map-driven rewrite.
- **Inner PCP/DEI not preserved.** Priority is derived from the outer tag; inner PCP/DEI bits are not carried through the pipeline.

These items track against Product Backlog 1.1 in `docs/backlog/product-backlog.md`.
