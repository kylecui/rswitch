# 01. Overall Architecture (`2.2.0`)

> **Authoritative baseline**: `VERSION = 2.2.0` (`f25a15d`)
> **Source scope**: `bpf/core/`, `bpf/modules/`, `sdk/include/`, `user/`, `etc/profiles/`, `etc/systemd/`, `scripts/`, `test/`
>
> **Single source of truth**: repository source (`file:line`); legacy documents are tracked in `docs/spec/SUPERSEDED_MAP.md`.

---

**Evidence convention**: cite source inline as `path/to/file.c:123` or `path/to/file.c:123-145`. Every behavior statement must trace to the current tree; if code and legacy docs disagree, source code and this spec win.

## 1. Overview

rSwitch is a profile-driven, reconfigurable Linux XDP switch. Its data plane combines a unified ingress XDP dispatcher with a devmap egress hook, each running an ordered chain of optional BPF modules selected by a YAML profile. The current tree targets ABI 2.3 (`sdk/include/rswitch_abi.h:56-58`), ships 28 module objects under `bpf/modules/` plus two core objects (`bpf/core/dispatcher.bpf.c`, `bpf/core/egress.bpf.c`), and provides six active profiles under `etc/profiles/` with legacy profiles under `etc/profiles/archive/`. Versioned, profile-scoped behavior is expressed in source first and documented here with inline evidence.

| Aspect | Current state | Evidence |
|---|---|---|
| Version baseline / ABI | `2.2.0` baseline; ABI `MAJOR=2`, `MINOR=3` | `sdk/include/rswitch_abi.h:56-58` |
| Ingress entry | `rswitch_dispatcher` XDP program, profile-selected tail-call chain | `bpf/core/dispatcher.bpf.c:207-285` |
| Egress entry | `rswitch_egress` devmap program, egress tail-call chain | `bpf/core/egress.bpf.c:55-162` |
| Core objects | `dispatcher.bpf.o`, `egress.bpf.o` loaded before modules | `user/loader/rswitch_loader.c:834-971` |
| Module inventory | 28 module BPF objects, self-described in `.rodata.mod` | `Makefile:85-88`, module table in Section 2 |
| Active profiles | `all`, `dumb`, `l2-unmanaged`, `l2-simple-managed`, `l3-full`, `l2-qinq` | `etc/profiles/all.yaml:13`, `etc/profiles/l2-qinq.yaml:28` |
| Stage ranges | Core ingress `10-99`, core egress `100-199`; user ingress `200-299`, user egress `400-499` | `sdk/include/rswitch_abi.h:208-223`, `user/loader/rswitch_loader.c:522-543` |
| Persistent state | Pinned BPF maps at `/sys/fs/bpf/rs_*`; runtime manifest at `/run/rswitch/pipeline_manifest.json` | `user/loader/rswitch_loader.c:1013-1131`, `user/loader/rswitch_loader.c:3305-3448` |

## 2. Architecture

### 2.1 Planes and component boundaries

| Plane | Primary components | Responsibility | Evidence |
|---|---|---|---|
| Data plane | `dispatcher.bpf.c`, `egress.bpf.c`, 28 modules, `rs_progs`, `rs_prog_chain`, `rs_ctx_map`, `rs_xdp_devmap` | Parse packets, run ordered ingress and egress modules, forward via devmap to NIC TX | `bpf/core/dispatcher.bpf.c:207-285`, `bpf/core/egress.bpf.c:55-162`, `bpf/modules/lastcall.bpf.c:28-42` |
| Control plane | `rswitch_loader`, `profile_parser`, `hot_reload`, pinned maps, `rs_meta`, pipeline manifest, map pin namespace | Validate profiles and ABI, load/attach programs, populate maps and chain slots, swap modules atomically | `user/loader/rswitch_loader.c:3972-4318`, `user/reload/hot_reload.c:734-855` |
| Management and observability plane | `rswitchctl` and typed CLIs, `rsvlanctl`, `rswitch-mgmtd`, `rswitch-voqd`, `rswitch-telemetry`, `rswitch-prometheus`, `rswitch-events`, `rswitch-sflow`, `rsdiag`, `rs_packet_trace` | Runtime configuration, REST/portal management, QoS scheduling, metrics, events, diagnostics | `Makefile:53-80`, `user/mgmt/mgmtd.c:6403-6452`, `user/voqd/voqd.c:356-373`, `user/telemetry/telemetry.c:791-835` |

### 2.2 Data path

```mermaid
flowchart LR
    NIC_IN["NIC RX / ingress XDP"] --> DISP["rswitch_dispatcher"]
    DISP --> IPIPE["Ingress tail-call pipeline<br/>rs_progs[0..N]"]
    IPIPE --> LAST["lastcall stage 90"]
    LAST --> DEVMAP["rs_xdp_devmap<br/>bpf_redirect_map"]
    DEVMAP --> EGRESS["rswitch_egress<br/>devmap hook"]
    EGRESS --> EPIPE["Egress tail-call pipeline<br/>rs_progs[255..] via rs_prog_chain"]
    EPIPE --> NIC_OUT["NIC TX"]
    CTL["rswitch_loader / profile / hot_reload"] -.-> IPIPE
    CTL -.-> EPIPE
```

| Path segment | Behavior | Evidence |
|---|---|---|
| Ingress bypass and parse | Unconfigured, dumb (`mgmt_type == 0`), or disabled ports bypass to `XDP_PASS`; managed ports get a zeroed per-CPU `rs_ctx`, Ethernet/VLAN/IP/L4 parsing, and drop on malformed Ethernet | `bpf/core/dispatcher.bpf.c:51-61`, `bpf/core/dispatcher.bpf.c:64-184`, `bpf/core/dispatcher.bpf.c:216-240` |
| Ingress dispatch | Dispatcher sets slot index `0`, updates RX stats and L0 observation, then tail-calls `rs_progs[0]`; tail-call failure records `RS_DROP_TAILCALL_FAIL` and drops | `bpf/core/dispatcher.bpf.c:253-285`, `sdk/include/rswitch_helpers.h:359-365` |
| Ingress modules | Modules run in ascending stage order from slot `0`; `RS_TAIL_CALL_NEXT` increments `next_prog_id`; fail-closed variants drop on missing next slot | `user/loader/rswitch_loader.c:1516-1593`, `sdk/include/rswitch_helpers.h:543-547` |
| Forwarding to devmap | `lastcall` owns `rs_xdp_devmap`; unicast uses `bpf_redirect_map(..., egress_ifindex, 0)`, flooding uses `BPF_F_BROADCAST | BPF_F_EXCLUDE_INGRESS` | `bpf/modules/lastcall.bpf.c:28-42`, `bpf/modules/lastcall.bpf.c:123-130`, `bpf/modules/lastcall.bpf.c:160-167` |
| Devmap population | Loader finds `rs_xdp_devmap` in `lastcall` and attaches `rswitch_egress` as `bpf_devmap_val.bpf_prog.fd` for every interface | `user/loader/rswitch_loader.c:2630-2705` |
| Egress entry | `rswitch_egress` adds TX stats, reads `rs_prog_chain[0]` for the first egress slot, and tail-calls it; missing chain or failed tail-call falls back to `XDP_PASS` | `bpf/core/egress.bpf.c:62-83`, `bpf/core/egress.bpf.c:135-161` |
| Egress modules | Egress slots start at `255` and descend; `RS_TAIL_CALL_EGRESS` looks up the next slot in `rs_prog_chain`; `egress_final` closes the path | `user/loader/rswitch_loader.c:1595-1673`, `sdk/include/rswitch_helpers.h:372-382` |
| Mirror egress | `rswitch_egress_mirror` updates TX counters and returns `XDP_PASS` without running the egress module chain | `bpf/core/egress.bpf.c:169-189` |

### 2.3 Stage, slot, and module catalog

| Item | Rule | Evidence |
|---|---|---|
| Stage ranges | Core ingress `10-99`, core egress `100-199`; user ingress `200-299`, user egress `400-499`; loader rejects out-of-range stages | `sdk/include/rswitch_abi.h:208-223`, `user/loader/rswitch_loader.c:522-543` |
| Ordering | Modules are sorted ascending by effective stage; same hook and same stage is a hard conflict | `user/loader/rswitch_loader.c:824-831`, `user/loader/rswitch_loader.c:629-637` |
| Dependencies | `RS_DEPENDS_ON` metadata is topologically validated; missing dependencies and cycles reject the load | `sdk/include/rswitch_abi.h:174-186`, `user/loader/rswitch_loader.c:707-789` |
| Ingress slots | Ascending slots `0..N` in sorted order; only profile-selected modules consume a slot | `user/loader/rswitch_loader.c:1541-1593` |
| Egress slots | Descending slots `255..` in a separate `XDP_DEVMAP`-compatible `rs_progs` instance; `rs_prog_chain[0]` points to the first egress slot | `user/loader/rswitch_loader.c:875-951`, `user/loader/rswitch_loader.c:1542`, `user/loader/rswitch_loader.c:1595-1673` |
| Profile selection | Modules absent from the active profile are skipped; `egress_final` is always loaded; optional entries honor `condition`; per-entry `stage` overrides the compiled default | `user/loader/rswitch_loader.c:589-621` |

All 28 module objects under `bpf/modules/` are listed below. "Optional" marks modules documented or used as optional additions; "selectable" means profile membership controls whether the object is loaded at all.

| Module | Hook | Stage | Notes | Evidence |
|---|---|---|---|---|
| `veth_egress` | ingress | 0 | Standalone XDP on `veth_voq_out`, not part of the tail-call chain | `bpf/modules/veth_egress.bpf.c:12-18` |
| `killswitch` | ingress | 10 | Emergency stop trigger; selectable | `bpf/modules/killswitch.bpf.c:23-29` |
| `lacp` | ingress | 11 | LACP control protocol | `bpf/modules/lacp.bpf.c:12-15` |
| `lldp` | ingress | 11 | LLDP protocol/events | `bpf/modules/lldp.bpf.c:13-16` |
| `stp` | ingress | 12 | Spanning tree protocol | `bpf/modules/stp.bpf.c:13-16` |
| `tunnel` | ingress | 15 | VXLAN/GRE encapsulation/decapsulation | `bpf/modules/tunnel.bpf.c:12-16` |
| `source_guard` | ingress | 18 | IP-MAC-port source validation | `bpf/modules/source_guard.bpf.c:12-15` |
| `dhcp_snoop` | ingress | 19 | DHCP snooping and trusted ports | `bpf/modules/dhcp_snoop.bpf.c:12-16` |
| `vlan` | ingress | 20 | 802.1Q access/trunk/hybrid enforcement | `bpf/modules/vlan.bpf.c:27-33` |
| `qinq` | ingress | 21 | Optional 802.1ad ingress validation, translation, S-tag push | `bpf/modules/qinq.bpf.c:38-44` |
| `arp_learn` | ingress | 25 | Passive ARP learning for `route` | `bpf/modules/arp_learn.bpf.c:25-27` |
| `qos_classify` | ingress | 25 | QoS traffic classification | `bpf/modules/qos_classify.bpf.c:13-16` |
| `rate_limiter` | ingress | 28 | Token-bucket rate limiting | `bpf/modules/rate_limiter.bpf.c:13-16` |
| `acl` | ingress | 30 | Multi-level packet filtering | `bpf/modules/acl.bpf.c:42-47` |
| `conntrack` | ingress | 32 | Stateful connection tracking | `bpf/modules/conntrack.bpf.c:12-15` |
| `mirror` | ingress | 45 | SPAN/RSPAN/ERSPAN mirroring | `bpf/modules/mirror.bpf.c:19-25` |
| `route` | ingress | 50 | IPv4 LPM routing | `bpf/modules/route.bpf.c:39-42` |
| `nat` | ingress | 55 | SNAT/DNAT translation | `bpf/modules/nat.bpf.c:12-16` |
| `flow_table` | ingress | 60 | OpenFlow-style per-flow forwarding | `bpf/modules/flow_table.bpf.c:13-18` |
| `l2learn` | ingress | 80 | MAC learning and forwarding table | `bpf/modules/l2learn.bpf.c:28-33` |
| `afxdp_redirect` | ingress | 85 | High-priority AF_XDP redirect | `bpf/modules/afxdp_redirect.bpf.c:27-33` |
| `core_stats` | ingress | 85 | CO-RE statistics example (`core_example.bpf.c`) | `bpf/modules/core_example.bpf.c:31-32` |
| `sflow` | ingress | 85 | sFlow/NetFlow sampling | `bpf/modules/sflow.bpf.c:13-17` |
| `lastcall` | ingress | 90 | Final forwarding decision and devmap redirect | `bpf/modules/lastcall.bpf.c:45-51` |
| `egress_qos` | egress | 170 | Egress priority classification and marking | `bpf/modules/egress_qos.bpf.c:42-48` |
| `egress_vlan` | egress | 180 | Egress VLAN tag manipulation and isolation | `bpf/modules/egress_vlan.bpf.c:40-46` |
| `egress_qinq` | egress | 185 | Optional 802.1ad egress stack normalization | `bpf/modules/egress_qinq.bpf.c:13-19` |
| `egress_final` | egress | 190 | Final egress stage; loader always includes it | `bpf/modules/egress_final.bpf.c:33-39`, `user/loader/rswitch_loader.c:592-594` |

The two core objects are `dispatcher.bpf.c` (entries `rswitch_dispatcher`, `rswitch_bypass`, and `rs_meta`) and `egress.bpf.c` (entries `rswitch_egress`, `rswitch_egress_mirror`); discovery explicitly skips them and the loader opens them separately (`user/loader/rswitch_loader.c:565-571`, `user/loader/rswitch_loader.c:834-970`, `bpf/core/dispatcher.bpf.c:39-45`, `bpf/core/egress.bpf.c:55-56`, `bpf/core/egress.bpf.c:169-170`).

### 2.4 Runtime components, processes, and privileges

| Component / binary | Role | Privilege and process model | Evidence |
|---|---|---|---|
| `rswitch_loader` | Discovers modules, loads core and module objects, builds chains, configures maps/ports/devmaps, attaches XDP, starts optional VOQd, writes manifest | Foreground long-running process; requires root and `RLIMIT_MEMLOCK=infinity`; sends `sd_notify` `STATUS`, `READY=1`, `STOPPING=1` | `user/loader/rswitch_loader.c:257-269`, `user/loader/rswitch_loader.c:3460-3493`, `user/loader/rswitch_loader.c:4143`, `user/loader/rswitch_loader.c:4273`, `user/loader/rswitch_loader.c:4292`, `scripts/load.sh:90-103` |
| `hot_reload` | Validates new module object, swaps `rs_progs[slot]` atomically, verifies, rolls back on mismatch; supports `reload`, `unload`, `list`, `verify` | Root tool operating on pinned `rs_progs` and `rs_prog_chain`; optional `--pin-namespace` | `user/reload/hot_reload.c:734-855`, `user/reload/hot_reload.c:1084-1117`, `user/reload/hot_reload.c:1247-1280`, `scripts/hot-reload.sh:20-49` |
| `rswitchctl` and typed CLIs (`rsportctl`, `rsvlanctl`, `rsaclctl`, `rsroutectl`, `rsqosctl`, `rsflowctl`, `rsnatctl`, `rsvoqctl`, `rstunnelctl`) | Inspect and mutate pinned maps, profiles, statistics, ACLs, mirroring, VLAN/QinQ, routing, QoS, tunnels | User-space tools reading `/sys/fs/bpf`; map access requires BPF permissions; `rsvlanctl` toggles `vlan_mode` in `rs_port_config_map` for QinQ | `Makefile:59-68`, `user/ctl/rswitchctl.c:2211-2251`, `user/tools/rsvlanctl.c:817-839`, `user/tools/rsvlanctl.c:961-992` |
| `rswitch-voqd` | User-space VOQ scheduler with `bypass`, `shadow`, `active` modes and optional software queues | Spawned by loader when `voqd_config.enabled`; loader watches liveness; requests root/BPF access for AF_XDP and maps | `user/voqd/voqd.c:356-373`, `user/loader/rswitch_loader.c:3496-3609`, `user/loader/rswitch_loader.c:4266-4271` |
| `rswitch-mgmtd` | HTTP management portal and REST API (`/api/system`, `/api/ports`, `/api/modules`, `/api/vlans`, `/api/acls`, `/api/routes`, `/api/profiles`, ...) | Listens on `http://0.0.0.0:8080` by default; can enter management netns and optionally require auth; started by wrapper when `management.enabled` | `user/mgmt/mgmtd.c:1529-1550`, `user/mgmt/mgmtd.c:6403-6452`, `user/mgmt/mgmtd.c:6797`, `scripts/rswitch-mgmtd-start.sh:138-147` |
| Protocol/daemon helpers | `rswitch-stpd`, `rswitch-lldpd`, `rswitch-lacpd`, `rswitch-controller`, `rswitch-agent`, `rswitch-snmpagent`, `rswitch-watchdog`, `rs-killswitch-watchdog` | Separate user-space processes built alongside the core tools | `Makefile:56-58`, `Makefile:75-80` |
| Telemetry and diagnostics | `rswitch-telemetry`, `rswitch-prometheus`, `rswitch-events`, `rswitch-sflow`, `rsdiag`, `rs_packet_trace` | Read pinned maps and ring buffers; expose HTTP metrics or log/stream records | `Makefile:69-78`, `user/telemetry/telemetry.c:791-835`, `user/exporter/prometheus_exporter.c:1150-1166`, `user/events/event_consumer.c:254-288`, `user/tools/rsdiag.c:562-576` |

Systemd units under `etc/systemd/`:

| Unit | Type | Purpose | Evidence |
|---|---|---|---|
| `rswitch.service` | `Type=notify` | Main service; `Wants` mgmtd, mgmt-sshd, killswitch; `OnFailure=rswitch-failsafe.service`; `LimitMEMLOCK=infinity` | `etc/systemd/rswitch.service:1-24` |
| `rswitch-dev.service` | `Type=forking` | Development launcher with init script and PID file | `etc/systemd/rswitch-dev.service:1-25` |
| `rswitch-dev-deploy.service` | `Type=oneshot` | Runs development deployment script | `etc/systemd/rswitch-dev-deploy.service:7-16` |
| `rswitch-failsafe.service` | `Type=oneshot` | L2 bridge fallback via `rswitch-failsafe.sh` | `etc/systemd/rswitch-failsafe.service:6-12` |
| `rswitch-mgmtd.service` | `Type=simple` | Management daemon wrapper; `BindsTo=rswitch.service` | `etc/systemd/rswitch-mgmtd.service:7-17` |
| `rswitch-mgmt-sshd.service` | `Type=simple` | Runs `sshd` inside the `rswitch-mgmt` netns | `etc/systemd/rswitch-mgmt-sshd.service:6-12` |
| `rswitch-killswitch.service` | `Type=simple` | Killswitch watchdog with key file | `etc/systemd/rswitch-killswitch.service:7-13` |
| `rswitch-watchdog.service` | `Type=notify` | Health watchdog; `WatchdogSec=30`; standalone code sends `READY=1` and `WATCHDOG=1` | `etc/systemd/rswitch-watchdog.service:7-13`, `user/watchdog/watchdog.c:813-840` |

## 3. Interfaces

| Interface | Direction | Contract | Evidence |
|---|---|---|---|
| `RS_DECLARE_MODULE(name, hook, stage, flags, desc)` | module to loader | Embeds `struct rs_module_desc` in `.rodata.mod` with `RS_ABI_VERSION`; loader reads it for discovery and ABI negotiation | `sdk/include/rswitch_abi.h:161-170`, `user/loader/rswitch_loader.c:305-348` |
| `RS_DEPENDS_ON(...)` | module to loader | Embeds dependency list in `.rodata.moddep`; loader rejects missing dependencies and cycles | `sdk/include/rswitch_abi.h:174-186`, `user/loader/rswitch_loader.c:404-449`, `user/loader/rswitch_loader.c:707-789` |
| `RS_GET_CTX`, `RS_TAIL_CALL_NEXT`, `RS_TAIL_CALL_EGRESS`, `RS_EMIT_EVENT` | module helper | Access per-CPU `rs_ctx`, advance ingress or egress chain, emit ringbuf event | `sdk/include/rswitch_helpers.h:338-394` |
| `RS_TAIL_CALL_NEXT_OR_DROP`, `RS_TAIL_CALL_EGRESS_OR_DROP` | module helper | Fail-closed chain advance: record `RS_DROP_TAILCALL_FAIL` and return `XDP_DROP` | `sdk/include/rswitch_helpers.h:543-558` |
| `rswitch_loader` CLI | operator to control plane | `--profile`, `--ifaces`, `--mode`, `--pin-namespace`, `--verbose`; profile absent falls back to `./etc/profiles/<mode>.yaml` then legacy all-module mode | `user/loader/rswitch_loader.c:4013-4051`, `user/loader/rswitch_loader.c:4058-4098` |
| `hot_reload` CLI | operator to control plane | `reload <module>`, `unload <module>`, `list`, `verify <stages...>`, `--dry-run`, `--pin-namespace`, `RSWITCH_PIN_NAMESPACE` | `user/reload/hot_reload.c:1084-1117`, `user/reload/hot_reload.c:1231-1280` |
| `rswitchctl` CLI | operator to control plane | Inspection, profile validation, reload, stats, ACL/mirror controls, `show-abi` | `user/ctl/rswitchctl.c:2211-2251`, `user/ctl/rswitchctl.c:2358-2371`, `user/ctl/rswitchctl_extended.c:95-137` |
| `rsvlanctl` CLI | operator to control plane | VLAN CRUD and QinQ `set-qinq`, `show-qinq`, `del-qinq`, `set-qinq-map`, `show-qinq-map`, `del-qinq-map` | `user/tools/rsvlanctl.c:817-839`, `user/tools/rsvlanctl.c:961-992` |
| `rswitch-mgmtd` HTTP/REST API | operator/browser to control plane | Portal plus JSON endpoints under `/api/*`; auth middleware applies to API routes except login | `user/mgmt/mgmtd.c:1529-1550`, `user/mgmt/mgmtd.c:6403-6452` |
| `rs_meta` map | user/control plane | Key `0` returns `struct rs_abi_meta` with ABI and capability bits; owned by dispatcher and pinned at `/sys/fs/bpf/rs_meta` | `bpf/core/dispatcher.bpf.c:39-45`, `sdk/include/rswitch_abi.h:111-119`, `user/loader/rswitch_loader.c:982-1010` |
| Pipeline manifest | tooling/observability | Atomically published JSON with `schema_version`, `generated_at`, ingress/egress `slot`, `name`, `stage`, `prog_id`, and interface `xdp_mode` | `user/loader/rswitch_loader.c:3305-3448` |
| `aux_xdp_hooks` profile interface | operator to loader | Declarative non-pipeline XDP attachments with `iface`, `object`, `program`, `mode`, `disable_offloads`; loader applies and tears them down | `user/loader/profile_parser.h:15-27`, `user/loader/profile_parser.c:1799-1800`, `user/loader/rswitch_loader.c:4255-4257`, `user/loader/aux_hooks.c:103-227` |

## 4. Data Structures

| Structure / field | Type / size | Meaning | Evidence |
|---|---|---|---|
| `struct rs_ctx` | per-CPU packet context in `rs_ctx_map` | Shared ingress/egress pipeline state: metadata, parsed layers, VLANs, QoS, forwarding decision, error/drop, chain state, reserved area | `sdk/include/rswitch_abi.h:296-339` |
| `rs_ctx.layers` (`struct rs_layers`) | offsets and 5-tuple fields | Ethernet protocol, VLAN IDs/depth, L2/L3/L4/payload offsets, addresses and ports | `sdk/include/rswitch_abi.h:270-292` |
| `rs_ctx.reserved[16]` | 64 bytes | Bytes `0-47` are USER scratch; bytes `48-63` are CORE observability (`pipeline_id`, `profile_id`, `obs_burst_used`, `obs_flow_hash`) | `sdk/include/rswitch_abi.h:449-465`, `docs/development/ABI_POLICY.md:170-184` |
| `struct rs_module_desc` | `.rodata.mod` metadata | `abi_version`, `hook`, `stage`, `flags`, `name[32]`, `description[64]`, `reserved[4]` | `sdk/include/rswitch_abi.h:141-149` |
| `struct rs_module_deps` | `.rodata.moddep` metadata | Up to 4 dependency names | `sdk/include/rswitch_abi.h:151-157` |
| `struct rs_abi_meta` | 48 bytes, frozen for ABI major 2 | `abi_major`, `abi_minor`, `capabilities`, reserved, `version[32]` | `sdk/include/rswitch_abi.h:111-119` |
| `struct rs_port_config` | `rs_port_config_map` value | Per-port enable, management mode, VLAN mode, learning, VLAN lists, QoS, security | `bpf/core/map_defs.h:31-60` |
| `rs_ctx_map` | `PERCPU_ARRAY` key `0`, 1 entry | Per-CPU `struct rs_ctx` passed across tail calls | `sdk/include/rswitch_maps.h:155-162` |
| `rs_progs` | `PROG_ARRAY`, `RS_MAX_PROGS=256` | Ingress slot array and separate egress `XDP_DEVMAP` prog array | `sdk/include/rswitch_maps.h:164-171`, `sdk/include/rswitch_abi.h:228`, `user/loader/rswitch_loader.c:875-951` |
| `rs_prog_chain` | `ARRAY`, 256 entries | Next-slot lookup for ingress/egress chains; key `0` is first egress slot | `sdk/include/rswitch_maps.h:173-180`, `user/loader/rswitch_loader.c:1658-1673` |
| `rs_event_bus` | `RINGBUF`, 1 MiB | Unified structured event bus | `sdk/include/rswitch_maps.h:182-187` |
| `rs_stats_map`, `rs_module_stats_map` | `PERCPU_ARRAY` (256 interfaces; 64 modules) | Per-interface and per-module packet/byte/drop/error counters | `bpf/core/map_defs.h:205-245` |
| `rs_obs_cfg_map`, `rs_obs_stats_map`, `rs_drop_stats_map`, `rs_hist_map`, `rs_stage_hit_map` | L0 observability maps | Configuration, action/stage counters, drop taxonomy, packet-length histogram, stage hits | `bpf/core/map_defs.h:257-299` |
| `rs_xdp_devmap` | devmap owned by `lastcall` | Maps egress ifindex to `bpf_devmap_val` with `rswitch_egress` attached | `bpf/modules/lastcall.bpf.c:28-42`, `user/loader/rswitch_loader.c:2640-2705` |
| QinQ maps | `rs_qinq_config_map`, `rs_qinq_tpid_map`, `rs_qinq_xlate_map` | Per-port S-VLAN config, outer TPID (`0x88A8`/`0x9100`/`0x9200`), and C-VLAN translation entries (up to 8192) | `bpf/modules/qinq_map.h:11-38`, `sdk/include/rswitch_qinq_uapi.h:1-11` |

## 5. Configuration

| Key / field | Default | Values / constraints | Evidence |
|---|---|---|---|
| Top-level profile keys | none | `name`, `description`, `version`, `extends`, `ingress`, `egress`, `settings`, `voqd_config`, `management`, `dhcp_snooping`, `ports`, `port_defaults`, `vlans`, `aux_xdp_hooks` | `user/loader/profile_parser.c:1754-1802` |
| `extends` | empty | Inherits parent profile; child module lists replace only when empty; ports/settings merge by defaults | `user/loader/profile_parser.c:1759-1769`, `user/loader/profile_parser.c:238-360` |
| `ingress` / `egress` entries | profile-driven | Plain module name or `name` plus `stage`, `optional`, `condition`, `config` child fields | `user/loader/profile_parser.c:539-665` |
| Module entry `optional` / `condition` | `false` / empty | Supported conditions include `debug_mode`, `stats_enabled`, `ringbuf_enabled`, `mac_learning`, `vlan_enforcement`; unmet condition skips the module | `user/loader/rswitch_loader.c:491-520`, `user/loader/rswitch_loader.c:604-621` |
| Module entry `config` | none | Up to 16 key/value params per entry written to `rs_module_config_map` with type inference for bool/int/string | `user/loader/profile_parser.h:12`, `user/loader/profile_parser.c:602-655`, `user/loader/rswitch_loader.c:2132-2182` |
| `settings` defaults | `mac_learning=0`, `mac_aging_time=300`, `vlan_enforcement=0`, `default_vlan=1`, floods `1`, `stats_enabled=1`, `ringbuf_enabled=0`, `debug=0` | `map_pin_namespace` is empty by default; non-empty value must match `[A-Za-z0-9_-]`, max 63 chars | `user/loader/profile_parser.c:141-150`, `user/loader/profile_parser.c:717-734` |
| `settings.map_pin_namespace` / `--pin-namespace` | empty (flat `/sys/fs/bpf`) | CLI wins over profile; non-`rs_*` module maps pin under `/sys/fs/bpf/<namespace>/` | `user/loader/rswitch_loader.c:1269-1320`, `user/loader/rswitch_loader.c:4094-4098` |
| `voqd_config.mode` | `0` (`BYPASS`) | `bypass` (0), `shadow` (1), `active` (2); priority mask default `0x0C`; software queues optional | `user/loader/profile_parser.c:153-171`, `user/voqd/voqd.c:359-366` |
| `management` | disabled, port `8080` | `enabled`, `port`, `web_root`, `use_namespace`, `namespace_name`, `iface_mode`, auth and rate-limit fields; mgmtd listens on `http://0.0.0.0:<port>` | `user/loader/profile_parser.c:173-182`, `user/loader/profile_parser.c:1471-1531`, `user/mgmt/mgmtd.c:1529-1550` |
| `ports` / `port_defaults` VLAN keys | `vlan_mode` unset/off | `vlan_mode`: `off|access|trunk|hybrid|qinq`; `access_vlan`, `native_vlan`, `pvid`, VLAN lists, `mac_learning`, `default_priority` | `user/loader/profile_parser.h:35-60`, `user/loader/profile_parser.c:1072-1082`, `user/loader/profile_parser.c:1156-1181` |
| QinQ port keys | `outer_tpid=0x88A8`, identity translation | `vlan_mode: qinq`, `s_vlan`, `c_vlan_start`/`c_vlan_end` or `c_vlan_range`, `outer_tpid` (`0x88A8`/`0x9100`/`0x9200`), per-port `c_vlan_translate_in`/`c_vlan_translate_out` | `user/loader/profile_parser.c:834-899`, `user/loader/profile_parser.c:1099-1120`, `user/loader/profile_parser.c:1182-1191`, `docs/development/QinQ_Module.md:107-120` |
| `aux_xdp_hooks` | none | Up to 32 hooks; fields `iface`, `object`, `program`, `mode` (`auto|native|generic`), `disable_offloads` | `user/loader/profile_parser.h:13-27`, `user/loader/profile_parser.c:1665-1711` |

Active profiles under `etc/profiles/` (legacy profiles are archived under `etc/profiles/archive/`):

| Profile | Ingress modules | Egress modules | Intent | Evidence |
|---|---|---|---|---|
| `all` | `killswitch`, `vlan`, `dhcp_snoop`, `arp_learn`, `acl`, `mirror`, `route`, `l2learn`, `afxdp_redirect`, `lastcall` | `egress_qos`, `egress_vlan`, `egress_final` | Development/test combination with VOQd enabled | `etc/profiles/all.yaml:13-32`, `etc/profiles/all.yaml:65-70` |
| `dumb` | `lastcall` | `egress_final` | Flooding hub with no learning or VLAN | `etc/profiles/dumb.yaml:12-20` |
| `l2-unmanaged` | `l2learn`, `lastcall` | `egress_final` | L2 learning switch without VLAN management | `etc/profiles/l2-unmanaged.yaml:12-21` |
| `l2-simple-managed` | `vlan`, `dhcp_snoop`, `l2learn`, `lastcall` | `egress_vlan`, `egress_final` | Managed L2 switch with DHCP snooping and portal | `etc/profiles/l2-simple-managed.yaml:15-27`, `etc/profiles/l2-simple-managed.yaml:50-64` |
| `l3-full` | `vlan`, `dhcp_snoop`, `acl`, `mirror`, `route`, `l2learn`, `lastcall` | `egress_qos`, `egress_vlan`, `egress_final` | L3 routing with ACL, mirroring, QoS | `etc/profiles/l3-full.yaml:19-35` |
| `l2-qinq` | `vlan`, `qinq`, `acl`, `l2learn`, `lastcall` | `egress_vlan`, `egress_qinq`, `egress_final` | 802.1ad QinQ validation and egress stack normalization | `etc/profiles/l2-qinq.yaml:28-42` |

## 6. Lifecycle and Failure Handling

| Phase | Behavior | Evidence |
|---|---|---|
| Build | `make vmlinux` prepares `bpf/include/vmlinux.h`; `make` builds user tools, core objects, and all module objects | `Makefile:127-131`, `Makefile:85-92`, `scripts/build.sh:36-37` |
| Configure | Loader parses `--profile` with inheritance, resolves `--pin-namespace` or `settings.map_pin_namespace`, validates interfaces | `user/loader/rswitch_loader.c:4058-4124`, `user/loader/rswitch_loader.c:4094-4098` |
| Discover and validate | Scans `build/bpf/*.bpf.o`, reads `.rodata.mod` and `.rodata.moddep`, enforces ABI negotiation, profile membership, optional conditions, stage override, stage ranges, conflict checks, and dependency cycles | `user/loader/rswitch_loader.c:546-705`, `user/loader/rswitch_loader.c:370-402`, `user/loader/rswitch_loader.c:604-637`, `user/loader/rswitch_loader.c:707-789` |
| Load core and modules | Loads dispatcher with pin root, loads egress without pin root to keep a separate `XDP_DEVMAP` `rs_progs`, publishes `rs_meta`, reuses shared maps for modules, loads in stage order | `user/loader/rswitch_loader.c:834-970`, `user/loader/rswitch_loader.c:982-1010`, `user/loader/rswitch_loader.c:1375-1503`, `user/loader/rswitch_loader.c:4162-4171` |
| Build chains and configure | Sorts modules, fills ingress/egress prog arrays and `rs_prog_chain`, writes module configs, configures ports, VLAN, QoS, observability, diag targets, devmaps, veth egress, attaches XDP, writes manifest, applies aux hooks, starts mgmt veth and VOQd | `user/loader/rswitch_loader.c:1506-1677`, `user/loader/rswitch_loader.c:4202-4271` |
| Ready | Loader sends `READY=1\nSTATUS=Pipeline loaded, attached to interfaces`; systemd `rswitch.service` uses `Type=notify` | `user/loader/rswitch_loader.c:4273`, `etc/systemd/rswitch.service:10-12` |
| Runtime and hot reload | Loader loops at 100 ms cadence, checks VOQd liveness every 10 s, handles `SIGINT`/`SIGTERM`/`SIGHUP`; `hot_reload` pre-verifies ABI/stage/pin namespace and atomically replaces `rs_progs[slot]` | `user/loader/rswitch_loader.c:250-254`, `user/loader/rswitch_loader.c:4127-4130`, `user/loader/rswitch_loader.c:4283-4311`, `user/reload/hot_reload.c:734-855` |
| Shutdown and cleanup | On signal, loader sends `STOPPING=1`, saves lifecycle state, flushes TX queues, detaches XDP, tears down aux hooks and management veth, removes manifest, closes FDs and objects, unpins managed prefixes and namespace directory | `user/loader/rswitch_loader.c:4288-4295`, `user/loader/rswitch_loader.c:3787-3912`, `user/loader/rswitch_loader.c:3712-3784`, `user/loader/rswitch_loader.c:3975-3981` |
| Helper scripts | `scripts/load.sh` loads a profile as root; `scripts/hot-reload.sh` wraps `hot_reload`; `scripts/rswitch-init.sh` is the systemd entrypoint; `scripts/unload.sh` force-detaches XDP and removes managed pins | `scripts/load.sh:90-103`, `scripts/hot-reload.sh:20-49`, `scripts/rswitch-init.sh:452-477`, `scripts/unload.sh:27-44` |

| Failure / edge case | Handling | Evidence |
|---|---|---|
| ABI mismatch | Major mismatch or module minor newer than platform rejects load; older minor is accepted with debug note | `user/loader/rswitch_loader.c:370-402`, `user/reload/hot_reload.c:200-225` |
| Stage conflict or invalid range | Loader rejects pipeline load with explicit error | `user/loader/rswitch_loader.c:522-543`, `user/loader/rswitch_loader.c:629-637` |
| Missing dependency or cycle | Loader rejects pipeline load | `user/loader/rswitch_loader.c:707-789` |
| Malformed ingress packet | Dispatcher records `RS_DROP_PARSE_ETH`, updates stats, returns `XDP_DROP` | `bpf/core/dispatcher.bpf.c:230-241`, `bpf/core/dispatcher.bpf.c:275-285` |
| Tail-call failure | Dispatcher returns `XDP_DROP`; fail-closed module macros return `XDP_DROP`; egress devmap entry falls back to `XDP_PASS` | `bpf/core/dispatcher.bpf.c:278-285`, `sdk/include/rswitch_helpers.h:543-558`, `bpf/core/egress.bpf.c:138-161` |
| Hot-reload failure | Pre-verify failure leaves old module active; post-swap verify mismatch restores old FD and closes new object | `user/reload/hot_reload.c:653-732`, `user/reload/hot_reload.c:761-769`, `user/reload/hot_reload.c:801-855` |
| Optional module condition unmet | Module is skipped with info log; `egress_final` is exempt from profile filtering | `user/loader/rswitch_loader.c:589-617` |
| VOQd or management setup failure | Loader warns and continues with fast path or without management plane | `user/loader/rswitch_loader.c:4259-4262`, `user/loader/rswitch_loader.c:4266-4271` |

## 7. Observability

| Surface | Content | Access path | Evidence |
|---|---|---|---|
| ABI/capability discovery | `rs_meta` map key `0` carries ABI major/minor, `RS_CAPS_IMPLEMENTED` (`0xfff` including QinQ bits), version string | Pinned map `/sys/fs/bpf/rs_meta`; populated by loader | `bpf/core/dispatcher.bpf.c:39-45`, `sdk/include/rswitch_abi.h:76-119`, `user/loader/rswitch_loader.c:982-1010` |
| Per-port and per-module counters | RX/TX/drop/error bytes and packets, module processing counters | `rs_stats_map`, `rs_module_stats_map`; `rswitchctl show-stats`, mgmtd, telemetry | `bpf/core/map_defs.h:205-245`, `user/ctl/rswitchctl_extended.c:243-267`, `user/loader/rswitch_loader.c:1013-1131` |
| L0 telemetry maps | Observation config, action/stage counts, drop reason counts, histogram, stage hits | `rs_obs_cfg_map`, `rs_obs_stats_map`, `rs_drop_stats_map`, `rs_hist_map`, `rs_stage_hit_map`; `rsdiag` and exporters | `bpf/core/map_defs.h:247-299`, `user/tools/rsdiag.c:258-290`, `user/telemetry/telemetry.c:28-34` |
| Structured events | Ring buffer event records emitted by modules and loader/hot-reload | `rs_event_bus` (1 MiB); `rswitch-events` consumes MAC/policy/error events | `sdk/include/rswitch_maps.h:182-187`, `sdk/include/rswitch_helpers.h:384-394`, `user/events/event_consumer.c:254-288` |
| Pipeline inspection | Active tail-call chain, loaded modules, ports, MACs, neighbors, health, ABI | `rswitchctl show-pipeline`, `show-ports`, `show-macs`, `show-neighbors`, `show-stats`, `health`, `show-abi`; mgmtd API | `user/ctl/rswitchctl.c:2211-2237`, `user/ctl/rswitchctl.c:2358-2371`, `user/ctl/rswitchctl_extended.c:95-137` |
| Runtime pipeline manifest | JSON slot/name/stage/prog_id/xdp_mode inventory for ingress, egress, interfaces | `/run/rswitch/pipeline_manifest.json`; removed on clean shutdown | `user/loader/rswitch_loader.c:3305-3448`, `user/loader/rswitch_loader.c:3450-3458`, `user/loader/rswitch_loader.c:3865` |
| Prometheus exporters | Snapshot metrics over HTTP; `rswitch-prometheus` defaults to port `9417` and `/metrics`; `rswitch-telemetry` defaults to `0.0.0.0:9090` | `rswitch-prometheus -p`, `rswitch-telemetry -p ADDR:PORT -i INTERVAL` | `user/exporter/prometheus_exporter.h:8-9`, `user/exporter/prometheus_exporter.c:960-1030`, `user/telemetry/telemetry.c:635-704`, `user/telemetry/telemetry.c:791-835` |
| sFlow/NetFlow export | Ring buffer flow samples and interface counters exported to collectors | `rswitch-sflow` | `user/sflow/sflow_export.c:452-472`, `user/sflow/sflow_export.c:557-609` |
| Management portal | Static portal plus REST JSON for system, ports, modules, VLANs, ACLs, routes, NAT, profiles, snapshots, audit | `rswitch-mgmtd` on `http://0.0.0.0:<port>` (default `8080`) | `user/mgmt/mgmtd.c:1529-1550`, `user/mgmt/mgmtd.c:6403-6452`, `user/mgmt/mgmtd.c:6797` |
| Packet tracing and diagnostics | Dump `rs_ctx_map` per CPU; observability matrix/reason/diff/diag stream | `rs_packet_trace`, `rs_packet_trace_v2`, `rsdiag start`, `rsdiag dump --view ...` | `user/tools/rs_packet_trace.c:96-120`, `user/tools/rsdiag.c:562-576` |

## 8. Tests

| Test | Scope | Command / location | Expected result |
|---|---|---|---|
| Unit test build and runner | Dispatcher, ACL, VLAN, STP, rate limiter, source guard, conntrack, ARP learn, L2 learn, route, mirror, QinQ, egress_qinq, profile parser target | `make test`, then `sudo ./test/unit/run_tests.sh` | Test binaries build; runner prints all BPF unit tests passed; requires root and stops/starts `rswitch` services while clearing `/sys/fs/bpf/*` (`Makefile:627-629`, `test/unit/run_tests.sh:7-29`, `test/unit/run_tests.sh:57-101`) |
| BPF_PROG_RUN harnesses | ACL, dispatcher, VLAN, route data-plane execution | `make test-bpf` | Root harness binaries run and produce JUnit XML (`Makefile:631-636`) |
| CI BPF harness build | Dispatcher, VLAN, route BPF harness binaries | `make test-ci` | Binaries build for CI execution (`Makefile:638-642`) |
| Integration suite | Loader, profiles, pipeline, hot reload, VLAN filtering, ACL rules, route forwarding | `make integration-test` or `sudo bash ./test/integration/run_all.sh` | Seven suites pass (`test/integration/run_all.sh:27-38`) |
| QinQ egress data-plane test | `egress_qinq` devmap redirect rewrite in isolated netns | `make test-qinq-e2e` | Harness unshares its own netns, attaches XDP, and asserts tag rewrite; not part of `make test` (`Makefile:616-618`, `test/integration/run_qinq_e2e.sh:1-17`, `docs/development/QinQ_Module.md:91`) |
| Fuzzing | ACL module parser/module harness | `make fuzz` | Harness executes 10000 iterations against `acl.bpf.o` (`Makefile:644-646`) |
| Benchmarks | Latency and throughput scripts | `make benchmark` | Runs benchmark suite under `test/benchmark/` (`Makefile:652-654`) |

## 9. Known Limitations

- QinQ does not auto-provision untagged customer frames: untagged frames on a QinQ port are dropped as a VLAN filter miss, and there is no per-port default C-VLAN (`docs/development/QinQ_Module.md:177`, `bpf/modules/qinq.bpf.c:31-34`).
- The QinQ S-VLAN is not table-driven: `s_vlan` is per-port and is re-emitted on egress, so there is no S-VLAN-to-S-VLAN mapping table or multi-S translation (`docs/development/QinQ_Module.md:22`, `docs/development/QinQ_Module.md:74`, `docs/development/QinQ_Module.md:178`).
- QinQ C-VLAN translation entries are validated for syntax, duplicates, and profile cap at load time, but not against the C-VLAN range or VLAN membership; invalid internal VIDs are dropped at runtime (`docs/development/QinQ_Module.md:179`, `user/loader/rswitch_loader.c:1982-2051`).
- QinQ untagged/priority-tag provisioning is opt-in via profile (`untagged_c_vlan`); without it untagged frames are still dropped. Inner PCP/DEI cannot be preserved across true tag stripping (egress rebuilds VIDs/S with PCP=`ctx->prio & 7`, DEI=0; normal routed/NAT packets keep their wire tags so PCP/DEI survive). Multiple stacked S-tags are not supported (see `docs/spec/en/11-QINQ-MODULE.md`).
- Egress devmap entry fail-open behavior differs from ingress fail-closed modules: missing `rs_prog_chain[0]` or failed egress tail call returns `XDP_PASS` rather than drop (`bpf/core/egress.bpf.c:138-161`, `sdk/include/rswitch_helpers.h:543-558`).
- `veth_egress` declares stage `0` and is attached as a standalone XDP program on `veth_voq_out`, so it is outside the ingress/egress tail-call chain and stage-range validation path (`bpf/modules/veth_egress.bpf.c:12-18`, `user/loader/rswitch_loader.c:3892-3899`).

## 10. References

- `docs/spec/en/02-DATA-PLANE-XDP-PIPELINE.md`: ingress/egress pipeline, dispatcher, stage ordering, packet paths, and failure handling.
- `docs/spec/en/03-ABI-AND-MODULE-INTERFACE.md`: ABI versioning, `rs_ctx` layout, module metadata, capability flags, and stability rules.
- `docs/spec/en/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md`: pinned maps, map ownership, hot reload, state sync, and pinning conventions.
- `docs/spec/en/05-MODULE-CATALOG-AND-STAGES.md`: complete module catalog, stage assignments, flags, dependencies, and egress behavior.
- `docs/spec/en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md`: YAML schema, inheritance, port defaults, namespace, aux hooks, and validation.
- `docs/spec/en/07-MANAGEMENT-OBSERVABILITY-TOOLS.md`: CLI/management tools, portal, REST/event bus, metrics, logs, and observability stack.
- `docs/spec/en/08-DEPLOYMENT-AND-OPERATIONS.md`: installation, NIC setup, systemd, VOQd, hardening, operations, and physical-machine XDP.
- `docs/spec/en/11-QINQ-MODULE.md`: QinQ architecture, tag handling, configuration, limits, and tests.
- `docs/spec/en/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md`: aux XDP hook model, extension points, and related backlog.
- Legacy documents mapped in `docs/spec/SUPERSEDED_MAP.md`: `docs/development/Platform_Architecture.md`, `docs/development/Architecture.md`, `docs/concepts/Reconfigurable_Architecture.md`, `docs/concepts/Framework_Guide.md`, `docs/development/QinQ_Module.md`, `docs/development/ABI_POLICY.md`.
- Source entry points: `sdk/include/rswitch_abi.h`, `bpf/core/dispatcher.bpf.c`, `bpf/core/egress.bpf.c`, `user/loader/rswitch_loader.c`, `user/loader/profile_parser.c`, `user/reload/hot_reload.c`, `user/mgmt/mgmtd.c`, `etc/profiles/`, `etc/systemd/`, `scripts/`, `test/`.
