# 04. Control Plane Maps and Lifecycle (`2.2.0`)

> **Authoritative baseline**: `VERSION = 2.2.0` (`607fb40`)
> **Source scope**: `bpf/core/map_defs.h`, `bpf/core/uapi.h`, `bpf/core/dispatcher.bpf.c`, `bpf/core/egress.bpf.c`, `bpf/modules/qinq_map.h`, `bpf/modules/qinq.bpf.c`, `bpf/modules/egress_qinq.bpf.c`, `bpf/modules/l2learn.bpf.c`, `bpf/modules/lastcall.bpf.c`, `bpf/modules/killswitch.bpf.c`, `bpf/modules/afxdp_redirect.bpf.c`, `bpf/modules/acl.bpf.c`, `bpf/modules/mirror.bpf.c`, `bpf/modules/route.bpf.c`, `bpf/modules/qos_classify.bpf.c`, `bpf/diag/diag_common.h`, `sdk/include/rswitch_maps.h`, `sdk/include/rswitch_helpers.h`, `sdk/include/rswitch_abi.h`, `sdk/include/rswitch_qinq_uapi.h`, `user/loader/rswitch_loader.c`, `user/loader/profile_parser.c`, `user/loader/profile_parser.h`, `user/loader/aux_hooks.c`, `user/reload/hot_reload.c`, `user/tools/rsvlanctl.c`, `scripts/unload.sh`, `scripts/verify_pin_paths.sh`, `scripts/hot-reload.sh`
>
> **Single source of truth**: `user/loader/rswitch_loader.c` for load, pin, manifest, and cleanup behavior; `bpf/core/map_defs.h` and `bpf/core/uapi.h` for core map definitions; `bpf/modules/qinq_map.h` for QinQ map definitions

---

**Evidence convention**: cite source inline as `path/to/file.c:123` or `path/to/file.c:123-145`. Every behavior statement must trace to the current tree; if code and legacy docs disagree, source code and this spec win.

## 1. Overview

rSwitch keeps runtime state in pinned BPF maps under `/sys/fs/bpf` plus a JSON pipeline manifest under `/run/rswitch/pipeline_manifest.json`. Core `rs_*` maps are created by the dispatcher and shared with every module through `bpf_map__reuse_fd()`, module-owned maps are pinned by their owner object, and the ingress `qinq` module owns three QinQ maps that `egress_qinq` binds to before load. The loader creates the pin root and optional namespace directory, publishes runtime ABI metadata in `rs_meta[0]`, configures profile-driven maps, attaches XDP, writes the manifest atomically, mirrors namespace and QinQ binding rules in `hot_reload`, and unpins managed prefixes on cleanup. This document defines the map inventory, ownership patterns, pin path conventions, manifest and `rs_meta` contracts, load and hot-reload lifecycle, and cleanup behavior.

| Ownership pattern | Contract | Evidence |
|---|---|---|
| Core shared maps | Dispatcher opens with `pin_root_path = /sys/fs/bpf`, pins `rs_meta` and shared `rs_*` maps; modules and egress core reuse FDs via `bpf_map__reuse_fd()` | `user/loader/rswitch_loader.c:843-856`, `user/loader/rswitch_loader.c:901-934`, `user/loader/rswitch_loader.c:1146-1186` |
| Single-owner module maps | One module defines a map with `LIBBPF_PIN_BY_NAME`; other objects use an `extern` declaration or loader `reuse_fd`; examples `rs_mac_table` (l2learn) and `rs_xdp_devmap` (lastcall) | `bpf/modules/l2learn.bpf.c:47-55`, `bpf/modules/lastcall.bpf.c:32-42`, `bpf/core/map_defs.h:149-165` |
| Module-private maps | Ordinary module maps pin by name under `/sys/fs/bpf/<name>` or `/sys/fs/bpf/<namespace>/<name>` when a pin namespace is set; names beginning `rs_` stay flat | `user/loader/rswitch_loader.c:1269-1321`, `user/loader/rswitch_loader.c:3712-3729` |
| QinQ shared maps | `qinq` pins `rs_qinq_config_map`, `rs_qinq_tpid_map`, `rs_qinq_xlate_map`; `egress_qinq` clears its pin path and binds each map to the ingress instance by `reuse_fd`, failing if the owner is absent | `bpf/modules/qinq_map.h:11-38`, `user/loader/rswitch_loader.c:1212-1267`, `user/loader/rswitch_loader.c:1423-1429` |

## 2. Architecture

The control plane has three map producers: the dispatcher core for shared pipeline maps, module objects for module-owned maps, and the loader for profile configuration. The loader resolves pin locations before `bpf_object__load()`, then writes profile data into pinned maps, attaches programs, and publishes discovery artifacts.

```mermaid
flowchart LR
    P["Profile + --pin-namespace"] --> C["load_core_programs()<br/>dispatcher pin_root=/sys/fs/bpf"]
    C --> M["publish_abi_meta()<br/>/sys/fs/bpf/rs_meta"]
    M --> I["load_modules() ingress<br/>reuse_shared_maps() + namespace"]
    I --> E["load_modules() egress<br/>reuse_fd + bind_egress_qinq_map()"]
    E --> W["configure_*()<br/>port, module, QinQ, VLAN, obs, devmaps"]
    W --> A["attach_xdp()"]
    A --> J["write_pipeline_manifest()<br/>/run/rswitch/pipeline_manifest.json"]
    J --> R["Runtime<br/>rsvlanctl updates, hot_reload swaps"]
    R --> U["cleanup()<br/>detach, unlink manifest, unpin, rmdir namespace"]
```

Key architectural invariants:

- `rs_*` core maps are flat under `/sys/fs/bpf`; only non-`rs_` module maps move under `/sys/fs/bpf/<namespace>/` when `settings.map_pin_namespace` or `--pin-namespace` is set (`user/loader/rswitch_loader.c:1282-1294`).
- The ingress pin namespace directory is created lazily with mode `0755` before the first namespaced map load and reused for all modules in the run (`user/loader/rswitch_loader.c:1296-1300`, `user/loader/rswitch_loader.c:273-291`).
- The egress core opens without a custom pin root and keeps a private `rs_progs` instance with `XDP_DEVMAP` owner type; its FD is captured as `rs_egress_progs_fd` and reused by egress modules (`user/loader/rswitch_loader.c:875-952`, `user/loader/rswitch_loader.c:1411-1420`).
- QinQ binding runs before object load; on missing ingress pins the loader aborts module loading with an error naming the map and the required `qinq` profile module (`user/loader/rswitch_loader.c:1246-1254`, `user/loader/rswitch_loader.c:1423-1429`).

## 3. Interfaces

### 3.1 Loader map lifecycle functions

| Interface | Direction | Contract | Evidence |
|---|---|---|---|
| `create_pin_dir(path)` | Loader startup and namespace | Creates a directory with mode `0755`; rejects an existing non-directory path | `user/loader/rswitch_loader.c:273-291` |
| `get_pinned_maps(ctx)` | Loader after core load and `rs_meta` publish | Opens flat pinned FDs for `rs_ctx_map`, `rs_progs`, `rs_prog_chain`, `rs_port_config_map`, `rs_xdp_devmap` or `rs_devmap`, `rs_ifindex_to_port_map`, `rs_stats_map`, `rs_event_bus`, `rs_vlan_map`, `rs_module_config_map`, `rs_obs_cfg_map`, `rs_diag_targets`; falls back to dispatcher object maps | `user/loader/rswitch_loader.c:1013-1131` |
| `reuse_shared_maps(obj, ctx)` | Ingress module load | Reuses shared map FDs in named order: `rs_ctx_map`, `rs_progs`, `rs_prog_chain`, `rs_port_config_map`, `rs_ifindex_to_port_map`, `rs_stats_map`, `rs_event_bus`, `rs_vlan_map`, `rs_module_config_map`, `rs_devmap`, `rs_xdp_devmap`, `rs_obs_cfg_map`, `rs_obs_stats_map`, `rs_drop_stats_map`, `rs_hist_map`, `rs_stage_hit_map`, `rs_diag_targets`; unavailable FDs are skipped | `user/loader/rswitch_loader.c:1146-1186` |
| `open_pinned_module_map(ctx, name)` | Loader runtime map writes | For non-`rs_` names with a namespace, tries `/sys/fs/bpf/<ns>/<name>` first, then falls back to `/sys/fs/bpf/<name>` | `user/loader/rswitch_loader.c:1195-1210` |
| `is_qinq_shared_map(name)` | Egress module load | Matches the hardcoded three-name `rs_qinq_shared_maps` list | `user/loader/rswitch_loader.c:1212-1230` |
| `bind_egress_qinq_map(ctx, mod, map)` | Egress module load before `bpf_object__load()` | Clears the map pin path, opens the pinned ingress map, and binds it with `bpf_map__reuse_fd()`; missing pin or bind failure returns `-1` | `user/loader/rswitch_loader.c:1232-1267` |
| `apply_module_map_pin_namespace(ctx, obj, mod)` | Ingress and egress module load before `bpf_object__load()` | Skips internal maps, maps without pin paths, `rs_*` names, and maps present in the dispatcher object; rewrites pin paths of remaining maps to `/sys/fs/bpf/<ns>/<name>` | `user/loader/rswitch_loader.c:1269-1321` |
| `publish_abi_meta(ctx)` | Loader after dispatcher load, before modules | Finds `rs_meta` in the dispatcher object, fills `struct rs_abi_meta`, writes key `0`; missing map or write failure only warns | `user/loader/rswitch_loader.c:982-1010`, `user/loader/rswitch_loader.c:4162` |
| `write_pipeline_manifest(ctx)` | Loader after `attach_xdp()` | Writes JSON to a temp file in `/run/rswitch`, fsyncs, renames to `/run/rswitch/pipeline_manifest.json`; failure is non-fatal | `user/loader/rswitch_loader.c:3305-3448`, `user/loader/rswitch_loader.c:4251-4253` |
| `is_rswitch_managed_pin_name(name)` | Loader cleanup and scripts parity | Prefix allowlist: `rs_`, `acl_`, `afxdp_`, `qos_`, `voq_`, `voqd_`, `arp_`, `route_`, `mirror_`, `iface_`, `egress_`, `ingress_`, `veth_egress_`, plus exact `xsks_map` and `qdepth_map` | `user/loader/rswitch_loader.c:3712-3729` |
| `unpin_maps(ctx)` | Loader cleanup | Unlinks regular files with managed names in `/sys/fs/bpf`, then in `/sys/fs/bpf/<namespace>` and calls `rmdir()` on the namespace directory | `user/loader/rswitch_loader.c:3731-3784` |
| `profile_validate_pin_namespace(ns)` | Profile parse and CLI | Requires non-empty value shorter than 64 chars using only `[A-Za-z0-9_-]` | `user/loader/profile_parser.c:104-122` |

### 3.2 Hot-reload map functions

| Interface | Direction | Contract | Evidence |
|---|---|---|---|
| `ensure_rs_progs_fd(ctx)` | Hot-reload startup per command | Uses caller supplied `-p` FD or opens `/sys/fs/bpf/rs_progs`; also attempts to open `/sys/fs/bpf/rs_prog_chain` | `user/reload/hot_reload.c:115-140` |
| `validate_pin_namespace(ns)` / `apply_pin_namespace()` | Hot-reload pre-swap | Validates `--pin-namespace` or `RSWITCH_PIN_NAMESPACE` and rewrites non-`rs_` map pin paths of the new object to `/sys/fs/bpf/<ns>/<name>` | `user/reload/hot_reload.c:531-605`, `user/reload/hot_reload.c:1231-1241` |
| `bind_egress_qinq_map(obj, mod)` | Egress module reload pre-swap | For egress objects, rebinds `rs_qinq_config_map`, `rs_qinq_tpid_map`, and `rs_qinq_xlate_map` to flat pinned ingress maps, clearing pin paths first | `user/reload/hot_reload.c:607-651`, `user/reload/hot_reload.c:696-701` |
| `read_module_metadata(path, desc)` | Reload and unload | Reads `.rodata.mod`, decodes legacy raw value `1` as ABI 1.0, rejects major mismatch and newer minor before any swap | `user/reload/hot_reload.c:143-236` |
| `verify_module_before_swap()` | Reload pre-swap | Checks descriptor name and hook, opens with `pin_root_path = /sys/fs/bpf`, applies namespace and egress QinQ binding, loads the object through the verifier; dry-run stops before swap | `user/reload/hot_reload.c:653-732` |
| `atomic_module_swap()` | Reload apply | Reads new prog ID, updates `rs_progs[slot]` with `bpf_map_update_elem(..., BPF_ANY)`, reads back and restores `old_fd` on mismatch, closes the old object | `user/reload/hot_reload.c:734-799` |
| `find_module_slot()` / `find_module_by_stage()` | Reload target resolution and `verify` | Scans pinned `rs_progs` slots `0..255` by program name; derives expected hook from slot (`slot >= 128` means egress); `verify` scans loaded programs by stage metadata | `user/reload/hot_reload.c:313-416`, `user/reload/hot_reload.c:459-493` |
| CLI actions | Operator | Commands: `reload <module>`, `unload <module>`, `list`, `verify <stages...>`; options `-p/--prog-fd`, `--pin-namespace`, `-n/--dry-run`, `-v/--verbose`, `-h/--help` | `user/reload/hot_reload.c:1084-1117`, `user/reload/hot_reload.c:1119-1283` |
| `scripts/hot-reload.sh` | Wrapper | Finds `rs_progs` FD via `bpftool` pinned path or name search, then invokes `build/hot_reload` with `-p`; supports `reload`, `unload`, `list`, `verify` | `scripts/hot-reload.sh:20-87`, `scripts/hot-reload.sh:152-169` |

### 3.3 Runtime map editors

| Interface | Direction | Contract | Evidence |
|---|---|---|---|
| `rsvlanctl` QinQ commands | Operator to `rs_qinq_*` and `rs_port_config_map` | `set-qinq` updates config and TPID maps and sets `vlan_mode = RS_VLAN_MODE_QINQ`; `del-qinq` removes all three per-port entries; `set-qinq-map` / `del-qinq-map` / `show-qinq-map` edit the xlate map | `user/tools/rsvlanctl.c:433-510`, `user/tools/rsvlanctl.c:578-638`, `user/tools/rsvlanctl.c:743-804`, `user/tools/rsvlanctl.c:807-839` |
| `rsvlanctl` VLAN commands | Operator to `rs_vlan_map` and `rs_port_config_map` | `list`, `show`, `create`, `delete`, `add-port`, `del-port` open flat `/sys/fs/bpf/rs_vlan_map` and ports via `bpf_obj_get` | `user/tools/rsvlanctl.c:76-117`, `user/tools/rsvlanctl.c:947-1000` |

## 4. Data Structures

### 4.1 Core and shared map inventory

All maps below pin with `LIBBPF_PIN_BY_NAME` and live flat under `/sys/fs/bpf`; the dispatcher and modules share the ingress copies through loader FD reuse unless noted.

| Map | Type / max entries | Key / value | Pin and owner | Evidence |
|---|---|---|---|---|
| `rs_meta` | `ARRAY` / 1 | `__u32` key 0 / `struct rs_abi_meta` | `/sys/fs/bpf/rs_meta`; dispatcher only | `bpf/core/dispatcher.bpf.c:39-45`, `sdk/include/rswitch_abi.h:99-119` |
| `rs_ctx_map` | `PERCPU_ARRAY` / 1 | `__u32` / `struct rs_ctx` | Flat; pipeline shared map | `bpf/core/uapi.h:162-168`, `sdk/include/rswitch_maps.h:156-162` |
| `rs_progs` | `PROG_ARRAY` / `RS_MAX_PROGS` (256) | `__u32` slot / prog FD | Flat ingress instance owned by dispatcher; egress core holds a separate unpinned `XDP_DEVMAP`-compatible instance via FD | `bpf/core/uapi.h:177-183`, `user/loader/rswitch_loader.c:875-952`, `user/loader/rswitch_loader.c:1411-1420` |
| `rs_prog_chain` | `ARRAY` / 256 | `__u32` slot / next `__u32` slot | Flat; loader populates ingress and egress chains, key `0` is first egress slot | `bpf/core/uapi.h:203-209`, `user/loader/rswitch_loader.c:1577-1672` |
| `rs_event_bus` | `RINGBUF` / 1 MiB | raw event records | Flat; shared event bus | `bpf/core/uapi.h:221-225`, `sdk/include/rswitch_maps.h:183-187` |
| `rs_port_config_map` | `HASH` / `RS_MAX_INTERFACES` (256) | `__u32` ifindex / `struct rs_port_config` | Flat; core shared | `bpf/core/map_defs.h:64-70`, `sdk/include/rswitch_abi.h:229` |
| `rs_ifindex_to_port_map` | `HASH` / 256 | `__u32` ifindex / `__u32` port index | Flat; core shared | `bpf/core/map_defs.h:77-83` |
| `rs_module_config_map` | `HASH` / 256 | `struct rs_module_config_key` / `struct rs_module_config_value` | Flat; core shared | `bpf/core/map_defs.h:90-111` |
| `rs_vlan_map` | `HASH` / `RS_MAX_VLANS` (4096) | `__u16` vlan / `struct rs_vlan_members` | Flat; core shared; `rs_vlan_members` is a value struct, not a map | `bpf/core/map_defs.h:172-191` |
| `rs_stats_map` | `PERCPU_ARRAY` / 256 | `__u32` ifindex / `struct rs_stats` | Flat; core shared | `bpf/core/map_defs.h:205-224` |
| `rs_module_stats_map` | `PERCPU_ARRAY` / 64 | `__u32` module idx / `struct rs_module_stats` | Flat; core shared | `bpf/core/map_defs.h:227-245` |
| `rs_obs_cfg_map` | `ARRAY` / 1 | `__u32` / `struct rs_obs_cfg` | Flat; observability; `rswitch_maps.h` adds `BPF_F_MMAPABLE` | `bpf/core/map_defs.h:257-263`, `sdk/include/rswitch_maps.h:272-279` |
| `rs_obs_stats_map` | `PERCPU_HASH` / 65536, `NO_PREALLOC` | `struct rs_obs_stats_key` / `struct rs_obs_stats_val` | Flat; observability | `bpf/core/map_defs.h:265-272` |
| `rs_drop_stats_map` | `PERCPU_HASH` / 65536, `NO_PREALLOC` | `struct rs_drop_stats_key` / `struct rs_drop_stats_val` | Flat; observability | `bpf/core/map_defs.h:274-281` |
| `rs_hist_map` | `PERCPU_HASH` / 32768, `NO_PREALLOC` | `struct rs_hist_key` / `struct rs_hist_val` | Flat; observability | `bpf/core/map_defs.h:283-290` |
| `rs_stage_hit_map` | `PERCPU_HASH` / 8192, `NO_PREALLOC` | `struct rs_stage_hit_key` / `struct rs_stage_hit_val` | Flat; observability | `bpf/core/map_defs.h:292-299` |
| `rs_diag_targets` | `HASH` / 128 | `struct rs_diag_target_key` / `struct rs_diag_target` | Flat; populated by loader, read by `rsdiag` | `bpf/diag/diag_common.h:23-29`, `user/loader/rswitch_loader.c:2485-2590` |
| `rs_diag_ringbuf` | `RINGBUF` / 256 KiB | raw diagnostic events | Flat; loaded only by `rsdiag` | `bpf/diag/diag_common.h:13-20` |
| `rs_mac_table` | `HASH` / 65536 | `struct rs_mac_key` / `struct rs_mac_entry` | Flat; single owner `l2learn`; other objects use `extern` | `bpf/modules/l2learn.bpf.c:47-55`, `bpf/core/map_defs.h:158-165`, `user/loader/rswitch_loader.c:4181-4198` |
| `rs_xdp_devmap` | `DEVMAP` / 256 | `__u32` ifindex / `struct bpf_devmap_val` | Flat; single owner `lastcall`; loader attaches egress hook and interfaces | `bpf/modules/lastcall.bpf.c:32-42`, `user/loader/rswitch_loader.c:1028-1033`, `user/loader/rswitch_loader.c:2630-2705` |
| `rs_killswitch_map`, `rs_killswitch_cfg` | `ARRAY` / 1 each | `__u32` / `struct rs_killswitch_state`, `struct rs_killswitch_cfg` | Flat; owner `killswitch` module | `bpf/modules/killswitch.bpf.c:32-45`, `sdk/include/rswitch_killswitch.h:41-60` |

### 4.2 QinQ module-owned maps

| Map | Type / max entries | Key / value | Ownership and binding | Evidence |
|---|---|---|---|---|
| `rs_qinq_config_map` | `HASH` / 256 | `__u32` ifindex / `struct rs_qinq_config` (8 bytes: s_vlan, c_vlan_start, c_vlan_end, pad) | Defined and pinned by ingress `qinq`; `egress_qinq` binds by `reuse_fd` | `bpf/modules/qinq_map.h:11-17`, `sdk/include/rswitch_abi.h:249-259`, `user/loader/rswitch_loader.c:1216-1267` |
| `rs_qinq_tpid_map` | `HASH` / 256 | `__u32` ifindex / `struct rs_qinq_tpid_cfg` (4 bytes: outer_tpid, reserved) | Defined and pinned by ingress `qinq`; accepted TPIDs `0x88A8`, `0x9100`, `0x9200` | `bpf/modules/qinq_map.h:19-27`, `sdk/include/rswitch_qinq_uapi.h:3-7`, `user/loader/rswitch_loader.c:2030-2039` |
| `rs_qinq_xlate_map` | `HASH` / `RS_MAX_QINQ_XLATES` (8192) | `struct rs_qinq_xlate_key` (8 bytes) / `struct rs_qinq_xlate_val` (4 bytes) | Defined and pinned by ingress `qinq`; directions ingress `0`, egress `1`; kind C `0` | `bpf/modules/qinq_map.h:29-38`, `sdk/include/rswitch_qinq_uapi.h:6-11`, `bpf/modules/qinq.bpf.c:47-60` |

QinQ map contract: profile population writes `rs_qinq_config_map[ifindex]`, `rs_qinq_tpid_map[ifindex]`, and one xlate entry per configured translation; a missing config or TPID pin, or a missing xlate pin when translations are configured, fails `configure_qinq()` with a map-specific error (`user/loader/rswitch_loader.c:1930-1973`, `user/loader/rswitch_loader.c:2023-2051`). All three names start with `rs_`, so they remain on the flat pin path even when a namespace is configured (`user/loader/rswitch_loader.c:1291-1292`). Details of the data path are in document 11.

### 4.3 Module-owned and private map groups

| Group / owner | Representative maps | Pin behavior | Evidence |
|---|---|---|---|
| ACL (`acl`) | `acl_5tuple_map`, `acl_pdp_map`, `acl_psp_map`, `acl_pp_map`, `acl_lpm_src_map`, `acl_lpm_dst_map`, `acl_config_map`, `acl_stats_map` | If namespace set, non-`rs_` names go under `/sys/fs/bpf/<ns>/`; loader cleanup covers `acl_` prefix | `bpf/modules/acl.bpf.c:89-257`, `user/loader/rswitch_loader.c:3714` |
| AF_XDP / VOQ (`afxdp_redirect`, `egress_qos`) | `voq_ringbuf` (64 MiB ringbuf), `qos_config_map`, `voqd_state_map`, `qdepth_map`, `afxdp_cpumap` (CPUMAP 128), `xsks_map` (XSKMAP 128), `afxdp_devmap` (DEVMAP_HASH 256) | Namespaced by default rule; `afxdp_`, `qos_`, `voq_`, `voqd_`, `xsks_map`, `qdepth_map` covered by cleanup allowlist | `bpf/modules/afxdp_redirect.bpf.c:35-101`, `bpf/modules/egress_qos.bpf.c:161-183`, `user/loader/rswitch_loader.c:3715-3728` |
| Mirror (`mirror`) | `mirror_config_map`, `mirror_session_stats`, `port_mirror_map`, `mirror_filter_rules`, `mirror_stats`, `mirror_pcap_rb`, `tx_port` | Namespaced by default rule; `mirror_` prefix covered | `bpf/modules/mirror.bpf.c:133-183`, `user/loader/rswitch_loader.c:3722` |
| Routing and ARP (`route`, `arp_learn`) | `route_tbl`, `arp_tbl`, `ecmp_groups`, `iface_cfg`, `route_stats`, `route_cfg`, `arp_config` | Namespaced; `route_`, `arp_`, `iface_` prefixes covered | `bpf/modules/route.bpf.c:150-205`, `bpf/modules/arp_learn.bpf.c:56-92`, `user/loader/rswitch_loader.c:3720-3723` |
| QoS classification (`qos_classify`) | `qos_dscp_map`, `qos_port_map`, `qos_vlan_map`, `qos_subnet_map`, `qos_config_map`, `qos_stats_map` | Namespaced; `qos_` prefix covered | `bpf/modules/qos_classify.bpf.c:55-99`, `user/loader/rswitch_loader.c:3717` |
| Other modules | Examples: `dhcp_snoop_config_map`, `sg_config_map`, `lacp_agg_map`, `lldp_neighbor_map`, `stp_port_state_map`, `flow_table_map`, `nat_table`, `tunnel_config_map`, `egress_final_stats` | Namespaced by default rule; many of these prefixes are not in the loader cleanup allowlist | `bpf/modules/dhcp_snoop.bpf.c:83-108`, `bpf/modules/source_guard.bpf.c:60-84`, `bpf/modules/lacp.bpf.c:62-71`, `bpf/modules/lldp.bpf.c:46-47`, `user/loader/rswitch_loader.c:3712-3729` |
| Veth egress | `voq_egress_devmap`, `veth_egress_config_map`, `veth_egress_stats` | Loaded separately when veth egress is enabled; `veth_egress_` prefix covered for the stats/config names beginning with it | `bpf/modules/veth_egress.bpf.c:26-42`, `user/loader/rswitch_loader.c:2832-2840` |

### 4.4 ABI metadata and QinQ value layout

| Structure / field | Type / size | Meaning | Evidence |
|---|---|---|---|
| `rs_abi_meta.abi_major` | `__u32` / 4 | Loader ABI major, `RS_ABI_VERSION_MAJOR` (2) | `sdk/include/rswitch_abi.h:111-112`, `user/loader/rswitch_loader.c:993-999` |
| `rs_abi_meta.abi_minor` | `__u32` / 4 | Loader ABI minor, `RS_ABI_VERSION_MINOR` (2) | `sdk/include/rswitch_abi.h:113`, `user/loader/rswitch_loader.c:995` |
| `rs_abi_meta.capabilities` | `__u32` / 4 | `RS_CAPS_IMPLEMENTED` (`0x1ff`: stage range, manifest, pin namespace, aux hooks, obs opt-out, fail-closed tailcall, QinQ TPID, CVID xlate, inner PCP/DEI) | `sdk/include/rswitch_abi.h:76-96`, `user/loader/rswitch_loader.c:996` |
| `rs_abi_meta.reserved` | `__u32` / 4 | Written as 0; readers ignore | `sdk/include/rswitch_abi.h:114-115`, `user/loader/rswitch_loader.c:997` |
| `rs_abi_meta.version` | `char[32]` / 32 | `rswitch <major>.<minor>` NUL-terminated string, total struct size 48 | `sdk/include/rswitch_abi.h:116-119`, `user/loader/rswitch_loader.c:998-999` |
| `rs_qinq_config` | 8 bytes | `s_vlan`, `c_vlan_start`, `c_vlan_end`, `pad` | `sdk/include/rswitch_abi.h:252-257` |
| `rs_qinq_tpid_cfg` | 4 bytes | `outer_tpid` (`__u16`), `reserved` (`__u16`) | `sdk/include/rswitch_qinq_uapi.h:7` |
| `rs_qinq_xlate_key` / `rs_qinq_xlate_val` | 8 bytes / 4 bytes | Key `{ifindex, vid, dir, kind}`; value `{new_vid, reserved}` | `sdk/include/rswitch_qinq_uapi.h:8-11` |

### 4.5 Pipeline manifest schema

`/run/rswitch/pipeline_manifest.json` is written after `attach_xdp()` succeeds, using `mkstemp()` in `/run/rswitch` with pattern `.pipeline_manifest.json.XXXXXX`, `fchmod(0644)`, `fflush`, `fsync`, and `rename()` for atomic publication (`user/loader/rswitch_loader.c:3333-3443`). The loader logs `  Pipeline manifest: /run/rswitch/pipeline_manifest.json` on success and only warns if creation or rename fails (`user/loader/rswitch_loader.c:3445`, `user/loader/rswitch_loader.c:4251-4253`).

| Field | Type | Meaning | Evidence |
|---|---|---|---|
| `schema_version` | number | Manifest schema version, currently `1` | `user/loader/rswitch_loader.c:3353-3354` |
| `generated_at` | string | Loader wall-clock seconds from `time(NULL)` as a decimal string | `user/loader/rswitch_loader.c:3355` |
| `ingress[]` | array of objects | Loaded ingress modules: `slot`, `name`, `stage`, `prog_id`, `xdp_mode` | `user/loader/rswitch_loader.c:3357-3378` |
| `ingress[].xdp_mode` | string | `generic` if any interface is generic, else `native` if any is native, else `unknown` | `user/loader/rswitch_loader.c:3321-3331` |
| `egress[]` | array of objects | Loaded egress modules: `slot`, `name`, `stage`, `prog_id`; no `xdp_mode` field is emitted for egress entries | `user/loader/rswitch_loader.c:3380-3399` |
| `interfaces[]` | array of objects | Attached interfaces: `ifindex`, `name`, `xdp_mode` | `user/loader/rswitch_loader.c:3401-3419` |
| `prog_id` | number | Kernel program ID from `bpf_prog_get_info_by_fd()` | `user/loader/rswitch_loader.c:3291-3303`, `user/loader/rswitch_loader.c:3368` |

Example shape:

```json
{
  "schema_version": 1,
  "generated_at": "1760000000",
  "ingress": [
    { "slot": 1, "name": "qinq", "stage": 21, "prog_id": 123, "xdp_mode": "native" }
  ],
  "egress": [
    { "slot": 255, "name": "egress_qinq", "stage": 185, "prog_id": 456 }
  ],
  "interfaces": [
    { "ifindex": 2, "name": "eth0", "xdp_mode": "native" }
  ]
}
```

The manifest is removed by `remove_pipeline_manifest()` during `cleanup()` after XDP detach and aux hook teardown (`user/loader/rswitch_loader.c:3450-3458`, `user/loader/rswitch_loader.c:3861-3865`). Capability bit `RS_CAP_PIPELINE_MANIFEST` advertises this contract to external consumers (`sdk/include/rswitch_abi.h:77`). No in-tree tool currently reads the file; it is a downstream discovery contract, and the loader does not rewrite it during hot reload.

## 5. Configuration

### 5.1 Pin path and naming conventions

| Path / name pattern | Producer | Cleanup and verification behavior | Evidence |
|---|---|---|---|
| `/sys/fs/bpf/rs_*` | Core dispatcher and `rs_`-prefixed module maps (`rs_mac_table`, `rs_xdp_devmap`, `rs_qinq_*`, `rs_killswitch_*`, `rs_diag_*`, `rs_meta`) | Always flat; loader unpins any regular file starting `rs_`; `scripts/unload.sh` also has an explicit list | `user/loader/rswitch_loader.c:1291-1292`, `user/loader/rswitch_loader.c:3714`, `scripts/unload.sh:27-35` |
| `/sys/fs/bpf/<namespace>/<map>` | Non-`rs_` module maps when `settings.map_pin_namespace` or `--pin-namespace` is set | Created with `create_pin_dir()` and mode `0755`; loader removes managed names in the directory then `rmdir()`; `rs_` maps and dispatcher maps are skipped | `user/loader/rswitch_loader.c:1269-1321`, `user/loader/rswitch_loader.c:3776-3781`, `user/loader/rswitch_loader.c:273-291` |
| Loader allowlisted prefixes | `rs_`, `acl_`, `afxdp_`, `qos_`, `voq_`, `voqd_`, `arp_`, `route_`, `mirror_`, `iface_`, `egress_`, `ingress_`, `veth_egress_`, exact `xsks_map`, `qdepth_map` | `is_rswitch_managed_pin_name()` decides which entries `unpin_maps_in_dir()` unlinks; only `S_ISREG` entries are considered | `user/loader/rswitch_loader.c:3712-3766` |
| Other module prefixes | For example `dhcp_`, `sg_`, `ct_`, `lacp_`, `lldp_`, `stp_`, `flow_`, `nat_`, `tunnel_`, `sflow_`, `rl_` | Not matched by the loader allowlist, so loader cleanup leaves them pinned; they remain reachable in the same directory or namespace | `user/loader/rswitch_loader.c:3712-3729`, `bpf/modules/dhcp_snoop.bpf.c:83-108`, `bpf/modules/conntrack.bpf.c:86-103` |
| Legacy `qinq_config_map` | Earlier builds that pinned the QinQ config map without the `rs_` prefix | Loader does not remove it because it does not match `rs_`; `scripts/unload.sh` deletes `/sys/fs/bpf/qinq_config_map` and one-level `/sys/fs/bpf/*/qinq_config_map` | `scripts/unload.sh:37-44`, `docs/development/QinQ_Module.md:171` |
| `scripts/verify_pin_paths.sh` | Operator diagnostic | Missing `CORE_MAPS` fails the script; missing `MODULE_MAPS` (`rs_mac_table`) prints a warning; missing `OPTIONAL_MAPS` entries are ignored, and an all-missing optional list only prints a note; flags stale `/sys/fs/bpf/rswitch` directory; uses `bpftool map show` to count `rs_` maps | `scripts/verify_pin_paths.sh:25-52`, `scripts/verify_pin_paths.sh:81-103`, `scripts/verify_pin_paths.sh:130-137` |

### 5.2 Configuration knobs

| Key / macro | Default | Values / constraints | Evidence |
|---|---|---|---|
| `settings.map_pin_namespace` | empty (flat `/sys/fs/bpf`) | Non-empty string up to 63 chars matching `[A-Za-z0-9_-]`; inherited by `extends` when absent in child; CLI `--pin-namespace` overrides profile value | `user/loader/profile_parser.h:136`, `user/loader/profile_parser.c:104-122`, `user/loader/profile_parser.c:284-288`, `user/loader/profile_parser.c:717-735`, `user/loader/rswitch_loader.c:4094-4098` |
| Loader `--pin-namespace <ns>` | none | Same validation; prints resolved namespace at startup; applies only to non-`rs_` module maps | `user/loader/rswitch_loader.c:3952`, `user/loader/rswitch_loader.c:4037-4042`, `user/loader/rswitch_loader.c:4121-4124` |
| Hot-reload `--pin-namespace` / `RSWITCH_PIN_NAMESPACE` | none | CLI wins; env fallback when option absent; same `[A-Za-z0-9_-]` and length rules | `user/reload/hot_reload.c:531-549`, `user/reload/hot_reload.c:1158-1165`, `user/reload/hot_reload.c:1231-1241` |
| `RS_NO_OBS_MAPS` | not defined | Build definition that omits observability map definitions and compiles helper updates to no-ops; honored in `sdk/include/rswitch_maps.h` and `sdk/include/rswitch_helpers.h`, not guarded in `bpf/core/map_defs.h` | `sdk/include/rswitch_maps.h:270-320`, `sdk/include/rswitch_helpers.h:295-335`, `bpf/core/map_defs.h:257-299` |
| `RS_DEFINE_PIPELINE_MAPS` | not defined | When defined and `rswitch_maps.h` has not been included, `rswitch_helpers.h` includes `rswitch_maps.h` to emit concrete pipeline maps instead of externs | `sdk/include/rswitch_helpers.h:257-259` |
| `RS_MAC_TABLE_OWNER` | not defined | Owner module defines `rs_mac_table` and skips extern declaration and MAC helpers; `l2learn` is the current owner | `sdk/include/rswitch_maps.h:216-231`, `sdk/include/rswitch_maps.h:349-373`, `bpf/modules/l2learn.bpf.c:15-17` |
| QinQ profile keys | disabled | `vlan_mode: qinq`, `s_vlan`, `c_vlan_range` or `c_vlan_start`/`c_vlan_end`, `outer_tpid` (`0x88A8`, `0x9100`, `0x9200`), `c_vlan_translate_in` / `c_vlan_translate_out` on `ports:` entries; populate `rs_qinq_*` maps | `user/loader/profile_parser.c:806-938`, `user/loader/rswitch_loader.c:1881-1913`, `user/loader/rswitch_loader.c:1982-2051` |
| Module entry `config` | none | Per-entry module key/value parameters written to `rs_module_config_map` after module load | `user/loader/rswitch_loader.c:2132-2182` |
| `aux_xdp_hooks` | none | Loader attaches auxiliary project objects with `bpf_object__open_file()` and `bpf_object__load()`; loader does not apply `map_pin_namespace` to these objects and teardown only detaches and closes them | `user/loader/aux_hooks.c:139-146`, `user/loader/aux_hooks.c:208-235`, `user/loader/rswitch_loader.c:4255-4257` |
| `rsvlanctl` runtime edits | live maps | `set-qinq`, `del-qinq`, `set-qinq-map`, `del-qinq-map` require `rs_qinq_*` pins; `list`/`create`/`add-port`/`del-port` edit `rs_vlan_map` and `rs_port_config_map` | `user/tools/rsvlanctl.c:104-117`, `user/tools/rsvlanctl.c:807-839`, `user/tools/rsvlanctl.c:947-1000` |

## 6. Lifecycle and Failure Handling

### 6.1 Startup and cleanup sequence

1. **Parse profile and resolve namespace.** Loader parses `--profile`, inherits `settings.map_pin_namespace`, and applies `--pin-namespace` override; validates interfaces and creates `/sys/fs/bpf` (`user/loader/rswitch_loader.c:4058-4141`, `user/loader/rswitch_loader.c:4094-4098`).
2. **Discover modules and validate dependencies.** `discover_modules()` scans `build/bpf`, filters by profile, and `validate_dependencies()` rejects missing or cyclic dependencies before any map is created (`user/loader/rswitch_loader.c:4145-4154`, `user/loader/rswitch_loader.c:546-556`, `user/loader/rswitch_loader.c:707-718`).
3. **Load core programs.** Dispatcher opens with `pin_root_path = /sys/fs/bpf`, pinning `rs_meta` and shared core maps; egress core opens without custom pin root, clears `rs_progs` pin path, reuses compatible dispatcher maps, and keeps its own `XDP_DEVMAP` `rs_progs` FD (`user/loader/rswitch_loader.c:834-952`).
4. **Publish `rs_meta`.** `publish_abi_meta()` writes key `0` of `rs_meta` with ABI 2.2 and capabilities before any module load; failure only logs a warning (`user/loader/rswitch_loader.c:982-1010`, `user/loader/rswitch_loader.c:4162`).
5. **Resolve pinned FDs.** `get_pinned_maps()` opens shared map FDs from flat `/sys/fs/bpf` paths and falls back to the dispatcher object (`user/loader/rswitch_loader.c:1013-1131`, `user/loader/rswitch_loader.c:4165`).
6. **Load ingress modules.** `load_modules()` sorts by stage so owner modules load first; ingress objects open with pin root, call `reuse_shared_maps()`, apply namespace pin paths to non-`rs_` maps, then load (`user/loader/rswitch_loader.c:1375-1503`, `user/loader/rswitch_loader.c:1450-1469`).
7. **Load egress modules and bind QinQ maps.** Egress objects open without pin root, clear `rs_progs` pin path and reuse egress core `rs_progs`, bind `rs_qinq_*` maps to pinned ingress instances via `reuse_fd`, reuse other shared data maps, and apply namespace paths; a missing QinQ pin aborts loading (`user/loader/rswitch_loader.c:1388-1466`).
8. **Populate configuration maps.** `build_prog_array()` fills ingress and egress slots and `rs_prog_chain`; then loader writes module configs, ports, QinQ maps, default VLAN membership, observability config, diagnostic targets, and devmaps (`user/loader/rswitch_loader.c:1506-1677`, `user/loader/rswitch_loader.c:4202-4232`).
9. **Attach and publish manifest.** `attach_xdp()` attaches the dispatcher; `write_pipeline_manifest()` writes JSON atomically; aux hooks, management veth, and VOQd start afterward; lifecycle state is restored before pipeline build and saved on shutdown (`user/loader/rswitch_loader.c:4246-4271`, `user/loader/rswitch_loader.c:4200`, `user/loader/rswitch_loader.c:4293`, `user/loader/rswitch_loader.c:3975-3981`).
10. **Cleanup.** On signal or setup failure, `cleanup()` stops VOQd, tears down management veth, flushes TX queues, detaches XDP, tears down aux hooks, removes the manifest, closes FDs and objects, unpins managed names in `/sys/fs/bpf` and the namespace directory, and removes the namespace directory (`user/loader/rswitch_loader.c:3787-3904`, `user/loader/rswitch_loader.c:4288-4316`).

```mermaid
sequenceDiagram
    participant OP as Operator
    participant LD as rswitch_loader
    participant BPF as bpffs /run
    OP->>LD: profile + --pin-namespace
    LD->>BPF: create /sys/fs/bpf and namespace dir
    LD->>BPF: load dispatcher (pin rs_meta + shared rs_*)
    LD->>BPF: publish rs_meta[0]
    LD->>BPF: load ingress modules (reuse_fd + namespace)
    LD->>BPF: load qinq (pins rs_qinq_*)
    LD->>BPF: load egress modules (bind rs_qinq_* by reuse_fd)
    LD->>BPF: write port, module, QinQ, VLAN, obs, devmap maps
    LD->>BPF: attach XDP, write pipeline_manifest.json atomically
    OP->>BPF: rsvlanctl / hot_reload runtime updates
    LD->>BPF: cleanup: unlink manifest, unpin managed files, rmdir namespace
```

### 6.2 Hot-reload sequence

1. **Resolve map FD.** `ensure_rs_progs_fd()` opens pinned `/sys/fs/bpf/rs_progs` unless `-p` provided; it also opens `rs_prog_chain` (`user/reload/hot_reload.c:115-140`).
2. **Locate target slot.** `find_module_slot()` scans slots `0..255` in pinned `rs_progs` and matches XDP program names; hook is inferred by slot threshold `128` (`user/reload/hot_reload.c:459-493`, `user/reload/hot_reload.c:440-443`).
3. **Validate replacement object.** `read_module_metadata()` reads `.rodata.mod` and enforces ABI major equality and minor `<=` platform; `verify_module_before_swap()` checks name and hook, opens with pin root, applies namespace and egress QinQ binding, and loads the object (`user/reload/hot_reload.c:143-236`, `user/reload/hot_reload.c:653-732`).
4. **Dry-run and verify.** `--dry-run` stops after pre-verification without touching `rs_progs`; `verify <stages...>` checks loaded program metadata for expected stages and does not mutate maps (`user/reload/hot_reload.c:727-737`, `user/reload/hot_reload.c:396-416`).
5. **Atomic swap and rollback.** `atomic_module_swap()` updates `rs_progs[slot]` with `BPF_ANY`, reads back the prog ID, and restores the old FD if the readback mismatches (`user/reload/hot_reload.c:734-769`).
6. **Close and log.** Old object is closed only after successful verification; failures emit `RELOAD <module> FAILED` log lines and optional `rs_event_bus` open attempt (`user/reload/hot_reload.c:418-440`, `user/reload/hot_reload.c:827-854`).
7. **Process shutdown.** `hot_reload` is short-lived and exits after one command; pipeline state, manifest, and pins are owned by the long-running loader and are not changed by the reload tool (`user/reload/hot_reload.c:1246-1281`).

### 6.3 Failure handling

| Failure | Behavior | Evidence |
|---|---|---|
| `rs_meta` absent or write fails | Warning only; loader continues to module load because datapath never reads the map | `user/loader/rswitch_loader.c:988-1005` |
| Namespace path exists but is not a directory | `create_pin_dir()` logs error and loader aborts | `user/loader/rswitch_loader.c:275-291`, `user/loader/rswitch_loader.c:1296-1299` |
| Namespace pin path too long or `set_pin_path` fails | Module load aborts with map-specific error after closing object | `user/loader/rswitch_loader.c:1302-1314`, `user/loader/rswitch_loader.c:1462-1466` |
| `egress_qinq` without ingress `qinq` pins | `bind_egress_qinq_map()` logs `egress_qinq requires the qinq ingress module in the profile` and returns `-1`, aborting load | `user/loader/rswitch_loader.c:1248-1254`, `user/loader/rswitch_loader.c:1423-1429` |
| QinQ profile port but `rs_qinq_config_map` or `rs_qinq_tpid_map` missing | `configure_qinq()` fails with the missing map name and calls cleanup | `user/loader/rswitch_loader.c:2023-2039`, `user/loader/rswitch_loader.c:4214-4217` |
| QinQ translation entries exceed `RS_MAX_QINQ_XLATES` | Profile check rejects before opening maps | `user/loader/rswitch_loader.c:2007-2011`, `user/loader/rswitch_loader.c:1962-1965` |
| Manifest directory, temp file, write, or rename failure | Warning only; loader continues running | `user/loader/rswitch_loader.c:3315-3319`, `user/loader/rswitch_loader.c:3421-3442`, `user/loader/rswitch_loader.c:4251-4253` |
| Hot-reload ABI, name, hook, verifier, or open failure | Pre-verification fails before swap; old module stays active | `user/reload/hot_reload.c:199-224`, `user/reload/hot_reload.c:665-725` |
| Hot-reload readback mismatch | Restores old FD into the slot and closes the new object | `user/reload/hot_reload.c:761-769` |
| `unpin_maps_in_dir()` unlink failure | Logs warning and increments failed count; continues cleanup | `user/loader/rswitch_loader.c:3754-3761` |
| Loader setup failure after maps exist | `cleanup()` runs from failure path and removes manifest, unpins managed files, closes objects | `user/loader/rswitch_loader.c:4157-4171`, `user/loader/rswitch_loader.c:4203-4253` |

## 7. Observability

| Surface | Content | How to use | Evidence |
|---|---|---|---|
| Pinned map dump | All pinned map contents and shapes | `bpftool map dump pinned /sys/fs/bpf/<name>`; `bpftool map show pinned /sys/fs/bpf/rs_progs` | `user/loader/rswitch_loader.c:1013-1062`, `test/integration/test_rsvlanctl_qinq.sh:84-117` |
| Pin path checker | Mandatory core maps, optional module maps, flat names, legacy directory check | `sudo ./scripts/verify_pin_paths.sh` | `scripts/verify_pin_paths.sh:24-52`, `scripts/verify_pin_paths.sh:95-120` |
| Pipeline manifest | Loaded ingress/egress slots, stages, prog IDs, interface modes | Read `/run/rswitch/pipeline_manifest.json`; absent after clean shutdown | `user/loader/rswitch_loader.c:3305-3448`, `user/loader/rswitch_loader.c:3865` |
| `rs_meta` discovery | ABI major/minor, capability mask, version string | `bpftool map dump pinned /sys/fs/bpf/rs_meta`; loader prints `ABI meta: ...` on publish | `bpf/core/dispatcher.bpf.c:39-45`, `user/loader/rswitch_loader.c:1007-1008` |
| Loader lifecycle logs | Unpinned names, manifest removal, errors, namespace resolution | Loader stdout and `RS_LOG_*` messages | `user/loader/rswitch_loader.c:3759-3783`, `user/loader/rswitch_loader.c:3452-3456`, `user/loader/rswitch_loader.c:4121-4124` |
| Hot-reload diagnostics | Swap result, verify stage status, loaded modules list | `sudo ./build/hot_reload reload <module> --dry-run`; `list`; `verify <stages...>`; wrapper `scripts/hot-reload.sh` | `user/reload/hot_reload.c:396-416`, `user/reload/hot_reload.c:1001-1082`, `scripts/hot-reload.sh:152-169` |
| QinQ map inspection | Per-port config, TPID, translation entries | `rsvlanctl show-qinq`, `rsvlanctl show-qinq-map [ifname]` | `user/tools/rsvlanctl.c:518-576`, `user/tools/rsvlanctl.c:655-705` |

## 8. Tests

| Test | Scope | Command / location | Expected result |
|---|---|---|---|
| QinQ profile parser unit | Unit | `test/unit/test_profile_parser.c:480-612`, `test/unit/test_profile_parser.c:941-952`; run via `test/unit/run_tests.sh` | TPID values, xlate syntax, port defaults, and shipped `l2-qinq.yaml` parse as declared; no test covers `map_pin_namespace` validation |
| QinQ ingress map shapes | Unit | `test/unit/test_qinq.c:313-328`; `sudo ./test/unit/run_tests.sh` | `rs_qinq_config_map`, `rs_qinq_tpid_map`, `rs_qinq_xlate_map` exist with HASH type and expected key/value sizes |
| `egress_qinq` map shapes and roundtrip | Unit | `test/unit/test_egress_qinq.c:127-180`, `test/unit/test_egress_qinq.c:191-245`; `test/unit/run_tests.sh:98-99` | `egress_qinq` object loads, has expected shared map shapes, and TPID/xlate entries round-trip through UAPI layout |
| `rsvlanctl` QinQ map edits | Integration, root, bpftool, private bpffs | `make test-qinq-cli`; `test/integration/test_rsvlanctl_qinq.sh:186-281` | `set-qinq`, `set-qinq-map`, `del-qinq-map`, `del-qinq` update and remove config, TPID, xlate, and port mode entries as expected |
| QinQ egress redirect | Integration, root and veth | `make test-qinq-e2e`; `Makefile:616-618` | Real devmap redirect reads the configured QinQ maps; case 3 PCP expectation is outdated per ABI 2.2 |
| Hot-reload smoke | Integration | `test/integration/test_hotreload.sh:16-49` | Binary exists, help/usage works, dry-run path is reachable; no real slot swap test |
| Map pin script | Manual diagnostic | `sudo ./scripts/verify_pin_paths.sh` | Core maps found and no legacy `/sys/fs/bpf/rswitch` directory; optional maps are informational only |
| Loader map lifecycle, namespace, manifest, `rs_meta`, unpin | Coverage gap | No dedicated unit or integration test in current tree | Manual `bpftool` and manifest inspection only; none of these behaviors are automatically regression tested |

## 9. Known Limitations

- The egress QinQ binding list is hardcoded to the three `rs_qinq_*` maps in both loader and hot reload; any future cross-module shared map needs an explicit list update (`user/loader/rswitch_loader.c:1212-1230`, `user/reload/hot_reload.c:607-613`).
- Namespace isolation applies only to non-`rs_` module maps; `rs_*` maps, including `rs_qinq_*`, `rs_mac_table`, `rs_xdp_devmap`, and `rs_killswitch_*`, remain flat and are not isolated per project (`user/loader/rswitch_loader.c:1282-1294`, `user/loader/rswitch_loader.c:3712-3729`).
- Loader cleanup uses a prefix allowlist and ignores other prefixes such as `dhcp_`, `sg_`, `ct_`, `lacp_`, `lldp_`, `stp_`, `flow_`, `nat_`, `tunnel_`, `sflow_`, and `rl_`; namespace `rmdir()` return value is ignored, and the loader does not remove legacy `qinq_config_map` pins (only `scripts/unload.sh` does) (`user/loader/rswitch_loader.c:3712-3729`, `user/loader/rswitch_loader.c:3776-3781`, `scripts/unload.sh:37-44`).
- Startup does not purge existing pins; compatible pinned maps are reused by `reuse_shared_maps()` or libbpf pin-name reuse, so stale state can survive restarts, and an incompatible stale pin at the same path can fail `bpf_object__load()` instead of being reset (`user/loader/rswitch_loader.c:1146-1186`, `user/loader/rswitch_loader.c:1469-1476`, `user/loader/rswitch_loader.c:4139-4171`).
- Hot reload operates on pinned `/sys/fs/bpf/rs_progs` only, while the egress pipeline uses a separate private unpinned `rs_progs` FD captured by the loader; egress slots therefore cannot be located through the pinned map in the normal loader configuration, and `unload` deletes key equal to declared `desc.stage` rather than the resolved slot (`user/loader/rswitch_loader.c:875-952`, `user/loader/rswitch_loader.c:1411-1420`, `user/reload/hot_reload.c:864-946`).
- Hot reload resolves `rs_prog_chain` FD but never reads or writes it; `list` scans all loaded XDP programs in the kernel rather than `rs_progs` slots; `bind_egress_qinq_map()` opens flat `/sys/fs/bpf/<name>` without namespace fallback, which is harmless today only because QinQ names start `rs_` (`user/reload/hot_reload.c:91`, `user/reload/hot_reload.c:618-648`, `user/reload/hot_reload.c:1001-1082`).
- `RS_NO_OBS_MAPS` is honored by `sdk/include/rswitch_maps.h` and helper bodies, but `bpf/core/map_defs.h` defines all five observability maps unconditionally and omits `BPF_F_MMAPABLE` on `rs_obs_cfg_map`, unlike the SDK header (`bpf/core/map_defs.h:257-299`, `sdk/include/rswitch_maps.h:270-320`).
- `scripts/verify_pin_paths.sh` has stale optional names (`acl_rules`, `acl_rule_order`, `mirror_stats` naming) versus current module maps (`acl_5tuple_map`, `acl_stats_map`, `mirror_session_stats`, `mirror_filter_rules`), does not check observability, killswitch, diagnostic, module stats, or namespace maps, and only checks the legacy `/sys/fs/bpf/rswitch` directory for staleness (`scripts/verify_pin_paths.sh:38-52`, `bpf/modules/acl.bpf.c:89-257`, `bpf/modules/mirror.bpf.c:133-183`).
- Legacy names in documentation are not real maps in the current tree: `rs_stats_snapshot` and `rs_progs_egress` do not exist; `rs_stats_map` and `rs_module_stats_map` are the stats maps, egress uses a private `rs_progs` FD, and `rs_vlan_members` is a map value struct rather than a map (`bpf/core/map_defs.h:172-245`, `user/loader/rswitch_loader.c:942-952`).
- Size constants disagree in legacy SDK headers: `sdk/include/uapi.h:26` still says `RS_MAX_INTERFACES 64`, while `bpf/core/uapi.h:26` and `sdk/include/rswitch_abi.h:229` define 256 and the core map definitions use the 256 value. `bpf/core/map_defs.h:194-198` still comments that `rs_xdp_devmap` needs no pinning, while `lastcall` pins it.
- Auxiliary XDP hooks load external project objects with default libbpf pin root and do not apply `map_pin_namespace`; teardown detaches and closes objects but does not unpin any maps those objects created (`user/loader/aux_hooks.c:139-146`, `user/loader/aux_hooks.c:208-235`).
- The manifest has no in-tree reader, is not refreshed during hot reload, and egress entries omit `xdp_mode`; `generated_at` is emitted as a string, not a JSON number (`user/loader/rswitch_loader.c:3355`, `user/loader/rswitch_loader.c:3380-3399`).
- Legacy documentation drift: `docs/development/MAP_PINNING.md` lists a nonexistent `rs_progs_egress` map and does not document `map_pin_namespace`; `docs/development/Platform_Architecture.md` and `docs/development/API_Reference.md` carry incomplete map lists as tracked in `docs/spec/SUPERSEDED_MAP.md:25`, `docs/spec/SUPERSEDED_MAP.md:17`, `docs/spec/SUPERSEDED_MAP.md:21`.

## 10. References

- Legacy documents (see `docs/spec/SUPERSEDED_MAP.md`): `docs/development/MAP_PINNING.md`, `docs/development/Hot_Reload.md`, `docs/development/Distributed_State_Sync.md`, `docs/development/Platform_Architecture.md`, `docs/development/API_Reference.md`, `docs/development/API_Reference_Generated.md`, `docs/development/Module_Developer_Guide.md`, `docs/development/QinQ_Module.md`, `docs/development/Aux_XDP_Hooks.md`.
- Core map and pipeline sources: `bpf/core/map_defs.h`, `bpf/core/uapi.h`, `bpf/core/dispatcher.bpf.c`, `bpf/core/egress.bpf.c`, `bpf/diag/diag_common.h`.
- Module map sources: `bpf/modules/qinq_map.h`, `bpf/modules/qinq.bpf.c`, `bpf/modules/egress_qinq.bpf.c`, `bpf/modules/l2learn.bpf.c`, `bpf/modules/lastcall.bpf.c`, `bpf/modules/killswitch.bpf.c`, `bpf/modules/acl.bpf.c`, `bpf/modules/afxdp_redirect.bpf.c`, `bpf/modules/mirror.bpf.c`, `bpf/modules/route.bpf.c`, `bpf/modules/qos_classify.bpf.c`.
- SDK headers: `sdk/include/rswitch_maps.h`, `sdk/include/rswitch_helpers.h`, `sdk/include/rswitch_abi.h`, `sdk/include/rswitch_qinq_uapi.h`, `sdk/include/rswitch_killswitch.h`.
- Loader, reload, tools, and scripts: `user/loader/rswitch_loader.c`, `user/loader/profile_parser.c`, `user/loader/profile_parser.h`, `user/loader/aux_hooks.c`, `user/reload/hot_reload.c`, `user/tools/rsvlanctl.c`, `scripts/unload.sh`, `scripts/verify_pin_paths.sh`, `scripts/hot-reload.sh`.
- Related spec documents: [01. Overall Architecture](01-OVERALL-ARCHITECTURE.md), [02. Data Plane and XDP Pipeline](02-DATA-PLANE-XDP-PIPELINE.md), [03. ABI and Module Interface](03-ABI-AND-MODULE-INTERFACE.md), [05. Module Catalog and Stages](05-MODULE-CATALOG-AND-STAGES.md), [06. Configuration and Profile Schema](06-CONFIGURATION-AND-PROFILE-SCHEMA.md), [11. QinQ Module](11-QINQ-MODULE.md), [12. Aux XDP Hooks and Extensions](12-AUX-XDP-HOOKS-AND-EXTENSIONS.md).
