# 07. Management, Observability, and Tools (`2.2.0`)

> **Authoritative baseline**: `VERSION = 2.2.0` (`f25a15d`)
> **Source scope**: `user/mgmt/`, `web/`, `user/tools/`, `user/ctl/`, `user/exporter/`, `user/telemetry/`, `user/events/`, `user/sflow/`, `user/voqd/`, `user/loader/rswitch_loader.c`, `sdk/include/rswitch_obs.h`, `sdk/include/rswitch_maps.h`, `sdk/include/rswitch_abi.h`, `bpf/diag/`, `etc/systemd/`, `Makefile`
>
> **Single source of truth**: current repository source (`file:line`); legacy documents are tracked in `docs/spec/SUPERSEDED_MAP.md`.

---

**Evidence convention**: cite source inline as `path/to/file.c:123` or `path/to/file.c:123-145`. Every behavior statement must trace to the current tree; if code and legacy docs disagree, source code and this spec win.

## 1. Overview

The management plane is an embedded Mongoose HTTP server in `rswitch-mgmtd`. It serves a static web portal, JSON REST APIs, and a `/api/ws` WebSocket, optionally inside the `rswitch-mgmt` network namespace with a `mgmt-br` / `mgmt0` veth registered in the XDP pipeline. Requests mutate pinned BPF maps, and portal events come from `rs_event_bus`, SQLite, the audit log, and profile or state files. The observability plane is a three-layer stack: L0 per-CPU counters, L1 sampled events on `rs_event_bus`, and L2 on-demand diagnostic probes loaded by `rsdiag`. Supporting tools read pinned maps directly, export Prometheus or sFlow/NetFlow, consume events, and inspect the pipeline. There is no Python virtualenv and no Node build; portal assets are static HTML and JS with vendored Alpine and htmx files.

| Component | Location / binary | Role | Evidence |
|---|---|---|---|
| Management daemon | `user/mgmt/mgmtd.c` -> `build/rswitch-mgmtd` | HTTP portal, REST, WebSocket, map CRUD, audit and event persistence | `Makefile:79`, `Makefile:301-310`, `user/mgmt/mgmtd.c:6403-6584` |
| Management interface helper | `user/mgmt/mgmt_iface.c` | Namespace, veth, DHCP or static IP, mDNS, XDP_PASS fallback | `user/mgmt/mgmt_iface.c:75-86`, `user/mgmt/mgmt_iface.c:471-546`, `user/mgmt/mgmt_iface.c:665-860` |
| Event database | `user/mgmt/event_db.c` -> linked into `rswitch-mgmtd` | SQLite event log with pruning and filtered queries | `user/mgmt/event_db.h:7-17`, `user/mgmt/event_db.c:26-127`, `Makefile:310` |
| Web portal | `web/*.html`, `web/auth.js`, `web/vendor/` | Static UI, login modal, WebSocket logs, map and profile editors | `web/auth.js:65-132`, `Makefile:723` |
| Embedded HTTP and WS library | `user/mgmt/mongoose.c`, `user/mgmt/mongoose.h` | HTTP, WebSocket, JSON, string helpers | `Makefile:284-286` |
| Configuration CLI tools | `rsvlanctl`, `rsaclctl`, `rsportctl`, `rsroutectl`, `rsnatctl`, `rstunnelctl`, `rsflowctl`, `rsqosctl`, `rsvoqctl` | Direct map or VOQd state control | `Makefile:59-68`, `Makefile:322-392` |
| Control and dev CLI | `user/ctl/rswitchctl.c` plus `rswitchctl_*.c` | Pipeline, stats, health, ACL, mirror, profiles, registry, rollback, dev workflows | `Makefile:313-320`, `user/ctl/rswitchctl.c:2188-2468` |
| Diagnostics CLI | `user/tools/rsdiag.c`, `bpf/diag/*.bpf.c` | L0/L1 dumps, L2 fentry/fexit start and live ringbuf stream | `Makefile:433-438`, `user/tools/rsdiag.c:25-27`, `bpf/diag/diag_common.h:15-29` |
| Packet trace | `user/tools/rs_packet_trace.c` (v1), `user/tools/rs_packet_trace_v2.c` (v2) | v1 polls `rs_ctx_map`; v2 loads a ringbuf BPF object | `user/tools/rs_packet_trace.c:111-215`, `user/tools/rs_packet_trace_v2.c:135-163`, `Makefile:411-446` |
| Event consumer | `user/events/event_consumer.c` -> `build/rswitch-events` | Consumes `rs_event_bus`, logs MAC, policy, and error events | `Makefile:70`, `Makefile:403-408`, `user/events/event_consumer.c:121-139` |
| Telemetry exporter | `user/telemetry/telemetry.c` -> `build/rswitch-telemetry` | Standalone Prometheus text server on port 9090 | `Makefile:395-400`, `user/telemetry/telemetry.c:791-863` |
| Prometheus exporter | `user/exporter/prometheus_exporter.c` -> `build/rswitch-prometheus` | Scrape server on port 9417 with metric cache | `Makefile:425-430`, `user/exporter/prometheus_exporter.h:8-10` |
| sFlow exporter | `user/sflow/sflow_export.c` -> `build/rswitch-sflow` | sFlow and NetFlow UDP export from ringbuf samples and stats maps | `Makefile:418-423`, `user/sflow/sflow_export.c:557-689` |
| VOQd daemon | `user/voqd/voqd.c` | User-space scheduler, state map, heartbeat, shaper, AF_XDP paths | `Makefile:216-225`, `user/voqd/voqd.c:262-606` |
| Loader discovery outputs | `rs_meta`, `/run/rswitch/pipeline_manifest.json` | Runtime ABI and capability map plus pipeline inventory file | `user/loader/rswitch_loader.c:982-1010`, `user/loader/rswitch_loader.c:3305-3448` |
| Service units | `etc/systemd/*.service` | Switch, mgmtd, namespace sshd, watchdog, killswitch, failsafe, dev units | `etc/systemd/rswitch.service:1-27`, `etc/systemd/rswitch-mgmtd.service:1-20` |

Repository layout note: there is no `user/diag/` directory; diagnostic BPF code lives under `bpf/diag/`. There is no separate `auth.c` or `routes.c`; authentication and route dispatch are inline in `user/mgmt/mgmtd.c:930-1126` and `user/mgmt/mgmtd.c:6403-6520`. `user/telemetry/rswitch-events.c` exists but is not referenced by the build; the `rswitch-events` target compiles `user/events/event_consumer.c` at `Makefile:403-408`.

## 2. Architecture

The portal path starts at `ev_handler`. `OPTIONS` gets a CORS preflight reply, `/api/ws` performs `check_auth` and upgrades, `/api/*` enters `dispatch_api`, and every other path is served from `web_root` with cache disabled (`user/mgmt/mgmtd.c:6522-6583`). `dispatch_api` exempts only `POST /api/auth/login` from `check_auth`; `POST /api/auth/logout` and all other endpoints check the `rs_session` cookie (`user/mgmt/mgmtd.c:6403-6415`). The daemon reads BPF maps by pinned path, persists audit rows to JSON and event rows to SQLite, and runs a WebSocket timer for live stats, health transitions, and link transitions.

Management networking is prepared by the loader. `setup_mgmt_veth` creates namespace `rswitch-mgmt`, creates veth `mgmt-br` (host) and `mgmt0` (namespace), disables TX checksum, SG, and TSO on both ends, attaches an `XDP_PASS` program to `mgmt0`, registers `mgmt-br` in `rs_ifindex_to_port_map`, `rs_port_config_map`, the devmap, and VLAN membership, and attaches the dispatcher with the same XDP mode as physical ports (`user/loader/rswitch_loader.c:2927-3195`). `mgmt_iface.c` holds a fallback path that creates the same objects when the loader did not, and also provides DHCP or static IP setup (`user/mgmt/mgmt_iface.c:471-546`). `rswitch-mgmtd` detects loader-managed state through `rs_mgmt_iface_ns_probe`, optionally creates missing objects, obtains an IP, opens maps and the event bus, then calls `setns` before binding the listener (`user/mgmt/mgmtd.c:6809-6855`).

```mermaid
flowchart LR
    subgraph DP["Data plane"]
        XDP["XDP pipeline modules"] --> BUS["rs_event_bus ringbuf 1MB"]
        XDP --> OBS["rs_obs_* / rs_drop_stats / rs_stage_hit / rs_hist maps"]
        XDP --> STATS["rs_stats_map / rs_module_stats_map"]
        XDP --> META["rs_meta + /run/rswitch/pipeline_manifest.json"]
        XDP --> SFMAP["sflow_config_map / sflow_counter_map"]
    end
    subgraph MGMT["Management plane"]
        LOADER["rswitch_loader"] --> VETH["mgmt-br / mgmt0 in rswitch-mgmt"]
        LOADER --> MGMTD["rswitch-mgmtd HTTP 8080"]
        MGMTD --> WEB["static portal + REST + /api/ws"]
        MGMTD --> PMAPS["pinned BPF maps (read/write)"]
        MGMTD --> STORE["SQLite events.db + audit.json + state files"]
        MGMTD --> BUS
    end
    subgraph TOOLS["Observability and CLI plane"]
        EV["rswitch-events"] --> BUS
        SFLOW["rswitch-sflow"] --> BUS
        SFLOW --> SFMAP
        PROM["rswitch-prometheus 9417"] --> OBS
        TEL["rswitch-telemetry 9090"] --> OBS
        DIAG["rsdiag"] --> DMAPS["rs_diag_targets / rs_diag_ringbuf"]
        CLITOOLS["rswitchctl and rs*ctl tools"] --> PMAPS
    end
    VETH --> XDP
    LOADER --> META
    LOADER --> DMAPS
```

## 3. Interfaces

### 3.1 CLI tools and daemons

| Tool | Commands or mode | Contract and notes | Evidence |
|---|---|---|---|
| `rswitchctl` | `show`, `set-mode`, `set-flags`, `reset-stats`, `list-modules`, `list-loaded-modules`, `show-pipeline`, `show-ports`, `show-macs`, `show-stats`, `show-neighbors`, `health`, `flush-macs`, `get-telemetry`, `show-abi`, `reload`, `validate-profile`, `apply`, `confirm`, `rollback`, `snapshot-list`, `snapshot-create`, `show-topology`, `audit-log`, `audit-rotate`, `module`, `new-module`, `mirror-session`, `shutdown`, `dev <watch|trace|inspect|benchmark|verify|debug>`, ACL and mirror groups | `show-abi` prints compile-time macros, `show-pipeline` reads `rs_progs`, `health` calls watchdog checks, `shutdown` signals `/var/run/rswitch.pid` | `user/ctl/rswitchctl.c:1882-2150`, `user/ctl/rswitchctl.c:2188-2320`, `user/ctl/rswitchctl.c:1332-1339`, `user/ctl/rswitchctl.c:1397-1439` |
| `rsvlanctl` | `list`, `show <vlan>`, `create <vlan>`, `delete <vlan>`, `add-port <vlan> <if> [tagged|untagged]`, `del-port`, `set-qinq`, `show-qinq`, `del-qinq`, `set-qinq-map`, `del-qinq-map`, `show-qinq-map` | Direct `rs_vlan_map` and QinQ map management; no `add` or `del` commands | `user/tools/rsvlanctl.c:807-840`, `user/tools/rsvlanctl.c:947-1001` |
| `rsaclctl` | `add-5t`, `add-proto-dst`, `add-proto-src`, `add-proto-port`, `add-lpm-src`, `add-lpm-dst`, `set-default`, `enable`, `disable`, `list`, `stats`, `clear`, conntrack, source guard, DHCP snooping | Seven-level ACL map selection plus conntrack, binding, and DHCP snooping controls | `user/tools/rsaclctl.c:1893-1951`, `user/tools/rsaclctl.c:1962-2030` |
| `rsportctl` | `<ifname> show` and `<ifname> set <vlan-mode|access-vlan|native-vlan|pvid|learning|allowed-vlans>` | Updates `rs_port_config_map` with `BPF_EXIST` | `user/tools/rsportctl.c:155-172`, `user/tools/rsportctl.c:217-301` |
| `rsroutectl` | `add`, `add-ecmp`, `show`, `show-arp`, `flush-arp`, `set-arp-timeout`, `auto-populate`, `route-add`, `route-del`, `route-show`, `arp-add`, `arp-del`, `arp-show`, `iface-set`, `enable`, `disable`, `stats` | IPv4 route, ECMP path, ARP, and interface state control | `user/tools/rsroutectl.c:1010-1045`, `user/tools/rsroutectl.c:1059-1093` |
| `rsnatctl` | `add-snat`, `add-masquerade`, `add-dnat`, `del-dnat`, `show`, `show-translations`, `stats`, `flush`, `enable`, `disable` | NAT rule and translation control; no `add` or `conntrack` verbs | `user/tools/rsnatctl.c:579-593`, `user/tools/rsnatctl.c:604-627` |
| `rstunnelctl` | `add-vxlan`, `del-vxlan`, `show-vxlan`, `add-gre`, `del-gre`, `show-gre`, `stats`, `enable`, `disable` | Tunnel map management and stats | `user/tools/rstunnelctl.c:470-483`, `user/tools/rstunnelctl.c:494-514` |
| `rsflowctl` | `add`, `del`, `show`, `flush`, `stats`, `enable`, `disable` | Flow table rule programming with match and action flags | `user/tools/rsflowctl.c:655-670`, `user/tools/rsflowctl.c:681-697` |
| `rsqosctl` | `add-dscp-rule`, `add-port-rule`, `add-vlan-rule`, `add-subnet-rule`, `show-classes`, `show-class-stats`, `enable`, `disable` | QoS classification maps; legacy `stats/queues/set-prio` are absent | `user/tools/rsqosctl.c:480-492`, `user/tools/rsqosctl.c:503-521` |
| `rsvoqctl` | `bypass`, `shadow`, `activate <mask>`, `status`, `queues`, `heartbeat`, `set-shaper`, `disable-shaper`, `show-shaper`, `set-wfq`, `show-wfq` | Writes `voqd_state_map` and shaper maps | `user/tools/rsvoqctl.c:54-87`, `user/tools/rsvoqctl.c:648-676` |
| `rsdiag` | `start [--dispatcher|--egress|--egress-final|--kernel|--module <name>|--all]`, `status`, `dump --view <matrix|reason|diff>`, `dump --diag-live` | Loads `bpf/diag` objects using hardcoded `./build/bpf/` paths and streams `rs_diag_ringbuf` | `user/tools/rsdiag.c:25-27`, `user/tools/rsdiag.c:562-577`, `user/tools/rsdiag.c:1184-1462` |
| `rs_packet_trace` | Runs until interrupt | v1 polls `/sys/fs/bpf/rs_ctx_map` every 50 ms and prints context fields | `user/tools/rs_packet_trace.c:96-215` |
| `rs_packet_trace_v2` | Runs until interrupt | Loads `./build/bpf/packet_trace.bpf.o`, attaches fentry, consumes `pkt_events` ringbuf; not in `all` | `user/tools/rs_packet_trace_v2.c:126-163`, `Makefile:92`, `Makefile:441-446` |
| `rswitch-events` | `-m` MAC logging, `-p` policy logging, `-e` error logging default on, `-h` | Actual binary is `user/events/event_consumer.c`; opens `/sys/fs/bpf/rs_event_bus` | `user/events/event_consumer.c:254-337`, `user/events/event_consumer.c:121-139` |
| `rswitch-voqd` | `-i/--interfaces`, `-m/--mode`, `-p/--ports`, `-P/--prio-mask`, `-z/--zero-copy`, `-q/--sw-queues`, `-Q/--queue-depth`, `-s/--scheduler`, `-S/--stats`, `-h` | Defaults to BYPASS mode and 10 s stats interval; state is in `/sys/fs/bpf/voqd_state_map` | `user/voqd/voqd.c:262-374`, `user/voqd/voqd.c:30-31` |
| `rswitch-telemetry` | `-p ADDR:PORT` default `0.0.0.0:9090`, `-i` seconds default 5, `-h` | Standalone HTTP server; port is parsed from `-p`, address part is ignored; interval thread is not started | `user/telemetry/telemetry.c:635-704`, `user/telemetry/telemetry.c:791-831`, `user/telemetry/telemetry.c:742-758` |
| `rswitch-prometheus` | `-p PORT` default 9417, `-i` refresh seconds default 5, `-h` | Binds `0.0.0.0`, serves only `GET /metrics` and `/metrics?...` | `user/exporter/prometheus_exporter.h:8-10`, `user/exporter/prometheus_exporter.c:256-292`, `user/exporter/prometheus_exporter.c:960-999` |
| `rswitch-sflow` | `-c/--collector IP:port`, `-a/--agent-ip`, `-s/--sample-rate`, `-n/--netflow-collector`, `-h` | Defaults 127.0.0.1:6343, 127.0.0.1:2055, sample 1:1000, header 128 B, counter export every 20 s | `user/sflow/sflow_export.c:557-615`, `user/sflow/sflow_export.c:25-26`, `user/sflow/sflow_export.h:11-16` |
| `rswitch_loader` management flags | `-i/--ifaces`, `-m/--mode`, `-p/--profile`, `--pin-namespace`, `-v`, `-h` | `--pin-namespace` applies to non-`rs_*` module maps; management veth uses profile `management:` fields | `user/loader/rswitch_loader.c:3944-3970`, `user/loader/rswitch_loader.c:4013-4043` |

### 3.2 REST and WebSocket endpoints

| Group | Methods and paths | Contract details | Evidence |
|---|---|---|---|
| Auth | `POST /api/auth/login`, `POST /api/auth/logout` | Login takes JSON `username` and `password`, returns `rs_session` cookie; logout clears session; login is the only unauthenticated API | `user/mgmt/mgmtd.c:6405-6412`, `user/mgmt/mgmtd.c:1000-1126` |
| System | `GET /api/system/info`, `GET /api/system/health`, `POST /api/system/reboot`, `POST /api/system/shutdown`, `GET/PUT /api/system/network` | Info returns host, hardcoded version, ABI, uptime, port count, IP, kernel, CPU, memory, profile; network PUT accepts `mode`, `static_ip`, `gateway` | `user/mgmt/mgmtd.c:6417-6428`, `user/mgmt/mgmtd.c:2130-2373` |
| Ports | `GET /api/ports`, `GET /api/ports/<id>/stats`, `PUT /api/ports/<id>/config` | Reads `rs_port_config_map` and per-CPU `rs_stats_map`; config update rewrites the map entry | `user/mgmt/mgmtd.c:6430-6435`, `user/mgmt/mgmtd.c:2410-2679` |
| Modules | `GET /api/modules`, `GET /api/modules/<name>/stats`, `POST /api/modules/<name>/reload`, `PUT /api/modules/<name>/config` | Stats come from `rs_module_stats_map`; reload currently only audits and replies OK; config writes `rs_module_config_map` | `user/mgmt/mgmtd.c:6437-6444`, `user/mgmt/mgmtd.c:2837-2915` |
| VLANs | `GET /api/vlans`, `POST /api/vlans`, `PUT /api/vlans/<id>`, `DELETE /api/vlans/<id>` | Create and update accept `vlan_id` and `tagged_ports` / `untagged_ports` arrays and resync port VLAN config | `user/mgmt/mgmtd.c:6446-6453`, `user/mgmt/mgmtd.c:3174-3341` |
| ACLs | `GET /api/acls`, `POST /api/acls`, `PUT /api/acls/<id>`, `DELETE /api/acls/<id>` | Rule fields are `action`, `src_ip`, `dst_ip`, `protocol`, `src_port`, `dst_port`, `priority`; CIDR selects LPM maps | `user/mgmt/mgmtd.c:6455-6462`, `user/mgmt/mgmtd.c:3926-4005`, `user/mgmt/mgmtd.c:4215-4445` |
| Routes | `GET /api/routes`, `POST /api/routes`, `DELETE /api/routes/<prefix>` | Add takes `prefix`, `next_hop`, `interface`, `metric`; delete parses a prefix from the URI path | `user/mgmt/mgmtd.c:6464-6469`, `user/mgmt/mgmtd.c:4522-4652` |
| NAT | `GET /api/nat/rules`, `POST /api/nat/rules`, `GET /api/nat/conntrack` | List calls `rsnatctl show`; add builds `rsnatctl add <args>` and conntrack calls `rsnatctl conntrack`, both missing CLI verbs | `user/mgmt/mgmtd.c:6471-6476`, `user/mgmt/mgmtd.c:4654-4746` |
| Profiles | `GET /api/profiles`, `GET /api/profiles/active`, `POST /api/profiles/apply`, `GET/PUT/DELETE /api/profiles/<name>` | Files come from `$RSWITCH_HOME/etc/profiles/` or `/etc/rswitch/profiles/`; apply writes systemd drop-ins and restarts `rswitch` | `user/mgmt/mgmtd.c:6478-6489`, `user/mgmt/mgmtd.c:4748-4761`, `user/mgmt/mgmtd.c:4831-4920` |
| Topology | `GET /api/topology` | Reads LLDP JSON files from `/var/lib/rswitch/lldp` | `user/mgmt/mgmtd.c:6491-6492`, `user/mgmt/mgmtd.c:5024-5087`, `user/topology/topology.h:9` |
| Config | `GET /api/config/snapshots`, `POST /api/config/save`, `POST /api/config/reset`, `POST /api/config/export`, `POST /api/config/snapshot`, `POST /api/config/rollback/<id>`, `GET /api/config/audit` | Save writes `<profile>.state.json` or `/var/lib/rswitch/running_state.json`; reset only unlinks it; export creates a new profile file | `user/mgmt/mgmtd.c:6494-6507`, `user/mgmt/mgmtd.c:5133-5141`, `user/mgmt/mgmtd.c:5637-5703` |
| Events | `GET /api/events` | Filters by `severity`, `category`, `search`, `before`, `after`, `limit` (max 1000, default 200) from SQLite | `user/mgmt/mgmtd.c:6509-6510`, `user/mgmt/mgmtd.c:6305-6396` |
| DHCP snooping | `GET /api/dhcp-snooping`, `POST /api/dhcp-snooping/config`, `POST /api/dhcp-snooping/trusted-ports` | Reads or writes `dhcp_snoop_config_map` and `dhcp_trusted_ports_map`; trusted ports take `action` (`add` or `remove`) and `port` | `user/mgmt/mgmtd.c:6512-6517`, `user/mgmt/mgmtd.c:6106-6303` |
| WebSocket and static | `GET /api/ws` and all non-`/api` paths | WebSocket requires auth and broadcasts events/stats; static files are served from `web_root` without auth | `user/mgmt/mgmtd.c:6539-6579`, `user/mgmt/mgmtd.c:5956-6094` |

Request playbook details: event database rows are stored as `events(id, timestamp, severity, category, message)` in SQLite (`user/mgmt/event_db.c:48-59`); `POST /api/config/snapshot` accepts `description` (`user/mgmt/mgmtd.c:5862-5879`); system reboot and shutdown call `/sbin/reboot` or `/sbin/shutdown -h now` through `safe_exec` (`user/mgmt/mgmtd.c:2235-2259`); network PUT reconfigures namespace IP through `rs_mgmt_iface_reconfigure` (`user/mgmt/mgmtd.c:2315-2373`).

### 3.3 Event bus contracts

| Event type or range | Producer and payload | Consumer behavior | Evidence |
|---|---|---|---|
| `0x0002-0x0005` observability events | `RS_EVENT_OBS_SAMPLE`, `DROP`, `REDIRECT_ERR`, `PROFILE_MARK`; payload `struct rs_obs_event` emitted through `RS_EMIT_SAMPLED_EVENT` | ABI constants; built `rswitch-events` does not decode this range; orphan `user/telemetry/rswitch-events.c` has decoders but is not built | `sdk/include/rswitch_abi.h:500-505`, `sdk/include/rswitch_helpers.h:698-731`, `user/telemetry/rswitch-events.c:430-556`, `Makefile:403-408` |
| `0x0101-0x0103` L2 learn | Constants for learned, moved, aged; `l2learn.bpf.c` emits learned and moved with `mac_learn_event` (`event_type`, `ifindex`, `vlan`, `mac[6]`, `timestamp`) | `mgmtd` callback and `rswitch-events` log; decoder offsets differ from the emitted packed layout | `bpf/modules/l2learn.bpf.c:58-64`, `bpf/modules/l2learn.bpf.c:82-98`, `bpf/modules/l2learn.bpf.c:133-156`, `user/mgmt/mgmtd.c:2003-2016`, `user/events/event_consumer.c:34-85` |
| `0x0110` STP BPDU | `stp.bpf.c`; payload `stp_bpdu_event` with frame and up to 128 bytes of BPDU | No dedicated decoder in mgmtd or built event consumer; generic event path | `bpf/modules/stp.bpf.c:56-63`, `bpf/modules/stp.bpf.c:79-110` |
| `0x0120` LACP | `lacp.bpf.c`; payload `lacp_event` with partner key, state, selected flags | Consumed by LACP daemon users and generic ringbuf readers | `bpf/modules/lacp.bpf.c:42-55`, `bpf/modules/lacp.bpf.c:73-101`, `user/lacpd/lacpd.c:430` |
| `0x0130` LLDP frame | `lldp.bpf.c`; payload `lldp_frame_event` with captured frame up to 2048 bytes | Consumed by `rswitch-lldpd` and used for portal topology JSON | `bpf/modules/lldp.bpf.c:17-19`, `bpf/modules/lldp.bpf.c:32-39`, `bpf/modules/lldp.bpf.c:79-98`, `user/lldpd/lldpd.c:467`, `user/topology/topology.h:9` |
| `0x0210` source guard violation | `source_guard.bpf.c`; payload `sg_violation_event` with addresses and MACs | Generic ringbuf stream; logged by users that decode violations | `bpf/modules/source_guard.bpf.c:37-44`, `bpf/modules/source_guard.bpf.c:99-115` |
| `0x0220` DHCP snooping | `dhcp_snoop.bpf.c`; payload `dhcp_snoop_event` with `msg_type`, `action`, `yiaddr`, `chaddr` | `mgmtd` decodes this event specially and persists it with category `dhcp` | `bpf/modules/dhcp_snoop.bpf.c:61-70`, `bpf/modules/dhcp_snoop.bpf.c:116-131`, `user/mgmt/mgmtd.c:2017-2056` |
| `0x0301-0x0302` route events | `route.bpf.c`; payload `route_event` for ARP stale and ICMP redirect needed markers | Generic ringbuf consumers | `bpf/modules/route.bpf.c:52-53`, `bpf/modules/route.bpf.c:114-122`, `bpf/modules/route.bpf.c:261-277` |
| `0x0510` sample and flow collision | `sflow.bpf.c` sample event and `flow_table.bpf.c` controller event share this value | `rswitch-sflow` casts any matching event to `sflow_sample_event`; payload layouts differ | `bpf/modules/sflow.bpf.c:18`, `bpf/modules/sflow.bpf.c:43-57`, `bpf/modules/flow_table.bpf.c:32`, `user/sflow/sflow_export.c:452-466` |
| `0xFF01-0xFF02` error events | ABI constants for parse error and map full | `mgmtd` maps errors to critical severity; built event consumer maps error range | `sdk/include/rswitch_abi.h:540-542`, `user/mgmt/mgmtd.c:1965-1988`, `user/events/event_consumer.c:61-63` |

### 3.4 BPF maps and pinned files

| Map or file | Type, key -> value | Purpose | Evidence |
|---|---|---|---|
| `rs_meta` | `ARRAY`, `u32(0)` -> `struct rs_abi_meta` | Runtime ABI version and capability discovery | `bpf/core/dispatcher.bpf.c:39-45`, `sdk/include/rswitch_abi.h:101-119` |
| `rs_event_bus` | `RINGBUF`, 1 MB | Unified event ring shared by modules and user space | `bpf/core/uapi.h:221-225`, `sdk/include/rswitch_maps.h:182-187` |
| `rs_obs_cfg_map` | `ARRAY`, 1 entry -> `struct rs_obs_cfg` | L1 sampling level, event mask, ppm, burst limit | `bpf/core/map_defs.h:257-263`, `sdk/include/rswitch_maps.h:272-279` |
| `rs_obs_stats_map` | `PERCPU_HASH`, 65536, `rs_obs_stats_key` -> `rs_obs_stats_val` | Per-port/stage/module packet and byte counters | `bpf/core/map_defs.h:265-272`, `sdk/include/rswitch_obs.h:59-73` |
| `rs_drop_stats_map` | `PERCPU_HASH`, 65536, `rs_drop_stats_key` -> `rs_drop_stats_val` | Drop reason counts by port, pipeline, profile, stage, module | `bpf/core/map_defs.h:274-281`, `sdk/include/rswitch_obs.h:75-88` |
| `rs_hist_map` | `PERCPU_HASH`, 32768, `rs_hist_key` -> `rs_hist_val` | Packet length histogram by metric and bucket | `bpf/core/map_defs.h:283-290`, `sdk/include/rswitch_obs.h:90-102` |
| `rs_stage_hit_map` | `PERCPU_HASH`, 8192, `rs_stage_hit_key` -> `rs_stage_hit_val` | Stage and module hit matrix | `bpf/core/map_defs.h:292-299`, `sdk/include/rswitch_obs.h:104-113` |
| `rs_diag_ringbuf` | `RINGBUF`, 256 KB | L2 diagnostic event stream loaded only by `rsdiag` | `bpf/diag/diag_common.h:15-20` |
| `rs_diag_targets` | `HASH`, 128, `rs_diag_target_key` -> `rs_diag_target` | Program IDs and BTF targets registered by loader for `rsdiag` | `bpf/diag/diag_common.h:22-29`, `user/loader/rswitch_loader.c:2484-2589` |
| `rs_stats_map` | `PERCPU_ARRAY`, 256, ifindex -> `struct rs_stats` | Per-interface RX/TX packet, byte, drop, error counters | `bpf/core/map_defs.h:205-225` |
| `rs_module_stats_map` | `PERCPU_ARRAY`, 64, module id -> `struct rs_module_stats` | Per-module processed, forwarded, dropped, error counters | `bpf/core/map_defs.h:227-245` |
| `rs_port_config_map`, `rs_vlan_map`, `rs_mac_table`, ACL maps, `route_tbl` | Hash or LPM maps opened at fixed pin paths | Portal port, VLAN, MAC, ACL, route, DHCP operations | `user/mgmt/mgmtd.c:72-90`, `user/mgmt/mgmtd.c:1581-1606` |
| `sflow_config_map`, `sflow_port_config_map`, `sflow_counter_map` | `ARRAY` 1 entry, `HASH` 64, `PERCPU_ARRAY` 1 | sFlow sampling configuration and drop counters | `user/sflow/sflow_export.h:7-9`, `bpf/modules/sflow.bpf.c:59-81` |
| `/run/rswitch/pipeline_manifest.json` | JSON file, schema version 1 | Ingress and egress slot, name, stage, prog_id, XDP mode, interfaces | `user/loader/rswitch_loader.c:3305-3448` |

### 3.5 Metrics, logs, and stream endpoints

| Endpoint or sink | Process and location | Format and content | Evidence |
|---|---|---|---|
| `GET /api/events` | `rswitch-mgmtd` | JSON `events` array from SQLite with pagination and filters | `user/mgmt/mgmtd.c:6305-6396`, `user/mgmt/event_db.c:129-210` |
| `GET /api/ws` | `rswitch-mgmtd` | JSON event frames on audit/BPF events plus periodic stats and health/link transitions | `user/mgmt/mgmtd.c:1906-1938`, `user/mgmt/mgmtd.c:5956-6094`, `user/mgmt/mgmtd.c:6539-6562` |
| `http://0.0.0.0:9417/metrics` | `rswitch-prometheus` | Prometheus text; port, module, VOQd, static, and obs families | `user/exporter/prometheus_exporter.c:106-139`, `user/exporter/prometheus_exporter.c:960-999` |
| `http://0.0.0.0:9090` | `rswitch-telemetry` | Prometheus text for any HTTP request; RX/bytes, VOQd mode/failovers, CPU, memory, obs config, top drops | `user/telemetry/telemetry.c:444-531`, `user/telemetry/telemetry.c:635-704` |
| UDP `127.0.0.1:6343` and `127.0.0.1:2055` | `rswitch-sflow` | sFlow flow samples and interface counters; NetFlow v9 template and data | `user/sflow/sflow_export.c:126-416`, `user/sflow/sflow_export.h:11-16` |
| `rsdiag start` and `dump --diag-live` stdout | `rsdiag` | L2 entries, exits, drops, redirects, checkpoints, exceptions | `user/tools/rsdiag.c:1038-1074`, `user/tools/rsdiag.c:1184-1462` |
| `rswitchctl dev trace` stdout | `rswitchctl` | Ringbuf events filtered by module, one line per event | `user/ctl/rswitchctl_dev.c:240-275`, `user/ctl/rswitchctl_dev.c:661-703` |
| `/var/log/rswitch/audit.json` | `rswitch-mgmtd` through `rs_audit_log_result` | JSON lines with timestamp, severity, category, action, user, success, detail | `user/audit/audit.h:7`, `user/audit/audit.c:99-136` |
| `/var/lib/rswitch/events.db` | `rswitch-mgmtd` through SQLite | Persisted event rows, max 50,000 with pruning every 5,000 inserts | `user/mgmt/event_db.h:7-9`, `user/mgmt/event_db.c:26-127` |
| stderr and journald | All tools and daemons through `rs_log` | Level-prefixed timestamped lines; systemd units route stdout and stderr to journal by default | `user/common/rs_log.c:53-94`, `etc/systemd/rswitch-mgmtd.service:1-20`, `etc/systemd/rswitch.service:10-24` |

### 3.6 Authentication and request security

| Mechanism | Actual behavior | Evidence |
|---|---|---|
| Enablement | `auth_enabled` defaults to 0; with auth disabled all API calls pass `check_auth`; passing `-u` or `-P` forces auth on | `user/mgmt/mgmtd.c:1539-1543`, `user/mgmt/mgmtd.c:930-942`, `user/mgmt/mgmtd.c:6786-6793` |
| Credentials | Profile stores `auth_user` and `auth_password`; password is hashed at startup with salt using SHA-256 HMAC construction when OpenSSL is available, otherwise a custom fallback hash; no default password | `user/mgmt/mgmtd.c:375-476`, `user/mgmt/mgmtd.c:1035-1065`, `user/mgmt/mgmtd.c:1542-1543` |
| Session | Login returns 64-character hex token from 32 random bytes; stored in memory for up to 64 sessions; expiry default 3600 s | `user/mgmt/mgmtd.c:722-743`, `user/mgmt/mgmtd.c:811-898`, `user/mgmt/mgmtd.c:1547` |
| Cookie | `rs_session` is `Path=/; HttpOnly; SameSite=Lax`; the `Secure` attribute is not set | `user/mgmt/mgmtd.c:1168-1172`, `user/mgmt/mgmtd.c:1120-1123` |
| Brute force | Five failed logins by default trigger a 300 s global lockout; lockout state is one global counter, not per source IP | `user/mgmt/mgmtd.c:732-737`, `user/mgmt/mgmtd.c:1022-1027`, `user/mgmt/mgmtd.c:1068-1075`, `user/mgmt/mgmtd.c:1548-1549` |
| CSRF and CORS | No CSRF token exists; state-changing requests rely on SameSite=Lax; `OPTIONS` is unauthenticated; CORS headers are emitted only if `cors_origin` is non-empty, and no profile parser key sets it | `user/mgmt/mgmtd.c:943-944`, `user/mgmt/mgmtd.c:1128-1140`, `user/mgmt/mgmtd.c:1550`, `user/mgmt/mgmtd.c:6096-6104`, `user/loader/profile_parser.c:1471-1531` |
| Static assets | Non-`/api` paths are served before any auth check; only information-free HTML, CSS, and JS are exposed | `user/mgmt/mgmtd.c:6564-6579` |
| Sensitive actions | Reboot and shutdown have no server-side confirmation beyond session auth; the dashboard's `hx-confirm` is client side only | `user/mgmt/mgmtd.c:2235-2259`, `web/index.html:84-86` |

## 4. Data Structures

| Structure or field | Type / size | Meaning | Evidence |
|---|---|---|---|
| `rs_abi_meta` | `u32 abi_major`, `u32 abi_minor`, `u32 capabilities`, `u32 reserved`, `char version[32]`; 48 B frozen | Runtime ABI identity written by loader, readable from `/sys/fs/bpf/rs_meta` | `sdk/include/rswitch_abi.h:111-119`, `user/loader/rswitch_loader.c:982-1010` |
| Capability bits | `RS_CAP_USER_STAGE_RANGE` through `RS_CAP_QINQ_INNER_PCP_DEI` bits 0..8 | Advertised platform features; append-only inside ABI major 2 | `sdk/include/rswitch_abi.h:68-96` |
| `rs_obs_cfg` | `u32 level`, `u32 sample_ppm`, `u64 event_mask`, `u32 burst_limit`, `u32 reserved` | L1 configuration: level L0/L1/L2, 0..1,000,000 ppm, gate mask, per-packet burst cap | `sdk/include/rswitch_obs.h:43-49`, `sdk/include/rswitch_abi.h:467-473` |
| `rs_obs_stats_key` / `rs_obs_stats_val` | key: `u32 ifindex`, `u16 rxq`, `u16 pipeline_id`, `u16 profile_id`, `u16 stage_id`, `u16 module_id`, `u8 proto`, `u8 action`; value: `u64 packets`, `u64 bytes` | Stage-aware L0 packet and byte counters | `sdk/include/rswitch_obs.h:59-73` |
| `rs_drop_stats_key` / `rs_drop_stats_val` | key: `u32 ifindex`, `u16 rxq`, pipeline/profile/stage/module/reason/reserved `u16`; value: `u64 packets` | Drop distribution by reason and pipeline stage | `sdk/include/rswitch_obs.h:75-88` |
| `rs_hist_key` / `rs_hist_val` | key: `u32 ifindex`, pipeline/profile/stage/module `u16`, `u8 metric`, `u8 bucket`; value: `u64 count` | Log2 packet length histogram, 16 buckets | `sdk/include/rswitch_obs.h:53-57`, `sdk/include/rswitch_obs.h:90-102` |
| `rs_stage_hit_key` / `rs_stage_hit_val` | key: `u16 pipeline_id`, `profile_id`, `stage_id`, `module_id`; value: `u64 hits` | Stage hit matrix | `sdk/include/rswitch_obs.h:104-113` |
| `rs_obs_event` | 56 B natural layout: `u16 event_type`, `u16 event_len`, `u32 ifindex`, `u32 rxq`, `u64 ts_ns`, four `u16` pipeline/profile/stage/module, `u16 pkt_len`, `u16 reason`, `u8 ip_proto`, `u8 action`, `u16 flags`, `u32 flow_hash`, `u32 saddr`, `u32 daddr`, `u16 sport`, `u16 dport` | L1 sampled event envelope with sampling and exception flags | `sdk/include/rswitch_obs.h:117-145` |
| `rs_obs_event_gate_bit` | Enum bits 0..12 | Whitelist gates for drop, pass, redirect, parse, VLAN, ACL, route, QoS, mirror, internal, user, diag | `sdk/include/rswitch_obs.h:25-39` |
| `enum rs_drop_reason` | `u16` values: 0 none; 1-15 parse; 16-31 VLAN; 32-47 ACL; 48-63 routing; 64-79 QoS; 80-95 mirror or redirect; 96-111 internal; 128-255 user | Canonical drop taxonomy shared by BPF and tools | `sdk/include/rswitch_abi.h:351-443` |
| `rs_ctx.reserved[12..15]` | 16 bytes at offsets 48..63 | Core obs slots: `RS_CTX_PIPELINE_ID`, `RS_CTX_PROFILE_ID`, `RS_CTX_OBS_BURST_USED`, `RS_CTX_OBS_FLOW_HASH` | `sdk/include/rswitch_abi.h:447-465` |
| `struct mac_learn_event` | packed: `u32 event_type`, `u32 ifindex`, `u16 vlan`, `u8 mac[6]`, `u64 timestamp` | L2 learn and move event payload | `bpf/modules/l2learn.bpf.c:58-64` |
| `struct dhcp_snoop_event` | `u32 event_type`, `u32 ifindex`, `u8 msg_type`, `u8 action`, `u16 pad`, `__be32 yiaddr`, `u8 chaddr[6]`, `u8 pad2[2]` | DHCP snooping observation, rogue drop, and binding create event | `bpf/modules/dhcp_snoop.bpf.c:61-70` |
| `struct sflow_sample_event` | `u32 event_type`, `u32 ifindex`, `u64 timestamp_ns`, `u32 packet_len`, `u32 captured_len`, `__be32` IPs, `__be16` ports, `u8` proto, `u8` dscp, `u16` vlan, `u8 header[256]` | sFlow packet sample payload | `bpf/modules/sflow.bpf.c:43-57`, `user/sflow/sflow_export.h:32-46` |
| `struct rs_diag_event` and `struct rs_diag_target` | event: timestamps, IDs, addresses, stage/module/tag/reason/action; target: prog ID, BTF ID, stage/module, hook, kind, names | L2 diagnostic payload and attach discovery record | `sdk/include/rswitch_obs.h:164-195` |
| `struct rs_health_status` | five status ints, `uptime_sec`, `last_check_ns`, 16 detail strings of 128 B | Watchdog health result; overall 0 healthy, 1 degraded, 2 critical | `user/watchdog/watchdog.h:9-19`, `user/watchdog/watchdog.c:568-626` |
| `struct rs_mgmt_iface_config` | parent iface, namespace, veth names, mode, static IP, gateway, management VLAN | Management namespace and interface configuration | `user/mgmt/mgmt_iface.h:11-20` |
| `struct auth_session` | token `char[65]`, `time_t created`, `time_t last_seen`, `char remote_ip[64]` | In-memory portal session record | `user/mgmt/mgmtd.c:722-737` |
| `struct event_row` | `int64_t id`, `int64_t timestamp`, `char severity[16]`, `char category[32]`, `char message[512]` | SQLite event query result row | `user/mgmt/event_db.h:11-17` |

## 5. Configuration

| Key, flag, or environment variable | Default | Values and constraints | Evidence |
|---|---|---|---|
| `management.enabled` | `false` | Profile bool; loader and start script skip management veth and mgmtd startup when false | `user/loader/profile_parser.c:173`, `user/loader/profile_parser.c:1496-1497`, `user/loader/rswitch_loader.c:2773-2776`, `scripts/rswitch-mgmtd-start.sh:138-141` |
| `management.port` | `8080` | 1..65535; profile value overwrites `-p` when management is enabled | `user/loader/profile_parser.c:174`, `user/mgmt/mgmtd.c:6661-6662`, `user/mgmt/mgmtd.c:6616-6622` |
| `management.web_root` | `/usr/share/rswitch/web` | Directory path; invalid or missing path falls back to `$RSWITCH_HOME/web` or `/usr/share/rswitch/web` | `user/loader/profile_parser.c:175`, `user/mgmt/mgmtd.c:6663-6684` |
| `management.use_namespace` | `false` | Bool; enables namespace creation, setns, and mDNS | `user/loader/profile_parser.c:176`, `user/loader/profile_parser.c:1502-1503`, `user/mgmt/mgmtd.c:6809-6851` |
| `management.namespace_name` | `rswitch-mgmt` | Namespace name used by loader, start script, and mgmtd | `user/loader/profile_parser.c:177`, `user/mgmt/mgmt_iface.h:5`, `scripts/rswitch-mgmtd-start.sh:108` |
| `management.iface_mode` | `dhcp` | `dhcp` (0) or `static` (1) | `user/loader/profile_parser.c:178`, `user/loader/profile_parser.c:1506-1508` |
| `management.static_ip` | empty | Required when mode is static; CIDR string accepted by `ip addr add` | `user/loader/profile_parser.c:1509-1510`, `user/mgmt/mgmt_iface.c:498-521` |
| `management.gateway` | empty | Optional default gateway for static mode | `user/loader/profile_parser.c:1511-1512`, `user/mgmt/mgmt_iface.c:512-519` |
| `management.mgmt_vlan` | `0` in struct, effective `1` in loader | Non-zero VLAN is added as untagged member of `mgmt-br`; loader maps 0 to 1 | `user/loader/profile_parser.c:1513-1514`, `user/loader/rswitch_loader.c:2950-2952` |
| `management.auth_enabled` | `false` | Require session auth on API and WebSocket | `user/loader/profile_parser.c:179`, `user/mgmt/mgmtd.c:6687` |
| `management.auth_user` | empty in profile struct; `admin` only in standalone mgmtd default | Profile value overwrites the default when management is enabled; must be set explicitly for auth | `user/loader/profile_parser.h:106`, `user/loader/profile_parser.c:1517-1518`, `user/mgmt/mgmtd.c:1541`, `user/mgmt/mgmtd.c:6688` |
| `management.auth_password` | empty | Plaintext in profile, hashed at startup; empty login fails with 401 | `user/loader/profile_parser.h:107`, `user/mgmt/mgmtd.c:461-476`, `user/mgmt/mgmtd.c:1035-1038` |
| `management.session_timeout` | `3600` | Seconds; session expiry checked on each auth check | `user/loader/profile_parser.c:180`, `user/mgmt/mgmtd.c:883-898` |
| `management.rate_limit_max_fails` | `5` | Failed logins before lockout | `user/loader/profile_parser.c:181`, `user/mgmt/mgmtd.c:1068-1075` |
| `management.rate_limit_lockout_sec` | `300` | Global lockout duration in seconds | `user/loader/profile_parser.c:182`, `user/mgmt/mgmtd.c:1548-1549` |
| `mgmtd -p PORT` | `8080` | CLI port; overwritten by profile when `management.enabled` is true | `user/mgmt/mgmtd.c:6586-6591`, `user/mgmt/mgmtd.c:6616-6622` |
| `mgmtd -w WEBROOT` | `/usr/share/rswitch/web` | Static asset directory; overwritten by profile when enabled | `user/mgmt/mgmtd.h:7-9`, `user/mgmt/mgmtd.c:6623-6625` |
| `mgmtd -n` | off | Enable namespace setup, setns, and mDNS | `user/mgmt/mgmtd.c:6626-6628` |
| `mgmtd -f PROFILE` | none | Load management, modules, DHCP snooping from profile; failure exits 1 | `user/mgmt/mgmtd.c:6629-6631`, `user/mgmt/mgmtd.c:6649-6659` |
| `mgmtd -u USER`, `-P PASS` | none | Override auth credentials after profile load and force `auth_enabled=1` | `user/mgmt/mgmtd.c:6632-6641`, `user/mgmt/mgmtd.c:6786-6793` |
| `RSWITCH_HOME`, `RSWITCH_PROFILE`, `RSWITCH_INTERFACES` | `/opt/rswitch`, profile default in unit, interface list in unit | Locate build, web root, profiles, and loader interfaces | `user/loader/rswitch_loader.c:152-160`, `user/mgmt/mgmtd.c:6670-6674`, `scripts/rswitch-mgmtd-start.sh:12-20`, `etc/systemd/rswitch-mgmtd.service:9-13` |
| `MGMT_NAMESPACE`, `MGMT_NS_TIMEOUT` | `rswitch-mgmt`, service 60 s, script 10 s | Override namespace name and wait timeout in start script | `scripts/rswitch-mgmtd-start.sh:12-14`, `scripts/rswitch-mgmtd-start.sh:136-171`, `etc/systemd/rswitch-mgmtd.service:11-12` |
| `--pin-namespace` and `settings.map_pin_namespace` | none | CLI overrides profile; pins non-`rs_*` module maps under `/sys/fs/bpf/<ns>/` | `user/loader/rswitch_loader.c:3952`, `user/loader/rswitch_loader.c:4013-4043` |
| `rs_diag` compile-time object paths | `./build/bpf/diag_*.bpf.o` | Hardcoded relative paths; must run from tree root with diag objects built | `user/tools/rsdiag.c:23-27`, `Makefile:148-153` |
| `rswitch-prometheus -p`, `-i` | port `9417`, refresh `5` s | Port 1..65535, refresh > 0; binds `0.0.0.0` | `user/exporter/prometheus_exporter.h:8-10`, `user/exporter/prometheus_exporter.c:256-292`, `user/exporter/prometheus_exporter.c:1016-1019` |
| `rswitch-telemetry -p`, `-i` | `0.0.0.0:9090`, `5` s | `-p` stores full bind string but server uses only the port after `:`; `-i` is stored for an unstarted collection thread | `user/telemetry/telemetry.c:654-663`, `user/telemetry/telemetry.c:791-831`, `user/telemetry/telemetry.c:742-758` |
| `rswitch-sflow --collector`, `--netflow-collector`, `--sample-rate`, `--agent-ip` | `127.0.0.1:6343`, `127.0.0.1:2055`, `1000`, `127.0.0.1` | Sample rate 1:N; header max 256 B; config written to `sflow_config_map` | `user/sflow/sflow_export.c:557-658`, `user/sflow/sflow_export.c:520-537`, `user/sflow/sflow_export.h:11-16` |
| `rswitch-voqd` flags | mode `bypass`, `num_ports 4`, stats interval 10 s, queue depth 1024, prio mask 0 | State map `/sys/fs/bpf/voqd_state_map`; ringbuf `/sys/fs/bpf/voq_ringbuf` | `user/voqd/voqd.c:30-31`, `user/voqd/voqd.c:262-374` |

## 6. Lifecycle and Failure Handling

| Step | Component | Behavior | Evidence |
|---|---|---|---|
| 1 | `rswitch_loader` | Installs signals, initializes lifecycle state, raises memlock limit, creates bpffs pin directory, sends `STATUS=Loading BPF pipeline...` | `user/loader/rswitch_loader.c:4127-4143` |
| 2 | `rswitch_loader` | Discovers and loads core and profile modules, writes maps, registers diag targets, writes pipeline manifest, applies aux hooks | `user/loader/rswitch_loader.c:4146-4257`, `user/loader/rswitch_loader.c:4229` |
| 3 | `rswitch_loader` | Calls `setup_mgmt_veth` when profile enables management and namespaces; creates `mgmt-br` / `mgmt0`, registers maps and devmap, attaches dispatcher | `user/loader/rswitch_loader.c:4259-4262`, `user/loader/rswitch_loader.c:2927-3195` |
| 4 | `rswitch_loader` | Starts VOQd when profile enables it, sends `READY=1`, enters main loop, and checks VOQd liveness every 10 s | `user/loader/rswitch_loader.c:4266-4273`, `user/loader/rswitch_loader.c:4285-4310` |
| 5 | `rswitch-mgmtd` start script | Checks profile `management.enabled`, optionally waits for namespace and runs DHCP client, then `exec nsenter ... rswitch-mgmtd -f PROFILE -n`; falls back to root namespace with mgmtd self-managed mode | `scripts/rswitch-mgmtd-start.sh:135-178` |
| 6 | `rswitch-mgmtd` | Parses CLI and profile, applies auth overrides and hashing, initializes log and audit, handles signals | `user/mgmt/mgmtd.c:6610-6807` |
| 7 | `rswitch-mgmtd` | Creates or validates namespace, obtains IP, opens pinned maps, cleans stale port configs, loads running state, starts event bus consumer, opens SQLite event DB | `user/mgmt/mgmtd.c:6809-6835` |
| 8 | `rswitch-mgmtd` | Enters namespace, initializes Mongoose, listens on `http://0.0.0.0:<port>`, starts mDNS, adds WS timer, polls manager loop | `user/mgmt/mgmtd.c:6843-6879` |
| 9 | Shutdown | `SIGINT` or `SIGTERM` clears running flag; loader sends `STOPPING=1`, saves lifecycle state if configured, stops VOQd, cleans grants and veth; mgmtd frees manager, closes DB, event bus, maps, and optionally destroys veth | `user/mgmt/mgmtd.c:1178-1182`, `user/mgmt/mgmtd.c:6881-6888`, `user/loader/rswitch_loader.c:4288-4295`, `user/loader/rswitch_loader.c:3794-3822` |

| Failure or condition | Response | Evidence |
|---|---|---|
| Loader manifest write fail | Warning only, loader continues | `user/loader/rswitch_loader.c:4251-4253` |
| Management veth setup fail | Warning only, data plane continues without management plane | `user/loader/rswitch_loader.c:4259-4262` |
| VOQd start fail | Warning only, fast path continues | `user/loader/rswitch_loader.c:4266-4271` |
| Profile load fail in mgmtd | Logs error and exits 1 | `user/mgmt/mgmtd.c:6649-6659` |
| Pinned map missing | `map_try_open` warns; `mgmtd_maps_ensure` retries on each call; endpoints return 503 or empty arrays | `user/mgmt/mgmtd.c:1569-1579`, `user/mgmt/mgmtd.c:1672-1675`, `user/mgmt/mgmtd.c:2427-2430` |
| Event bus unavailable | Warning and no consumer thread; portal continues without live ringbuf events | `user/mgmt/mgmtd.c:2087-2113` |
| Event DB unavailable | Warning only; events are not persisted | `user/mgmt/mgmtd.c:6834-6835` |
| Listener bind fail | Frees manager, closes DB, event bus, maps, destroys owned veth if not loader-managed, exits 1 | `user/mgmt/mgmtd.c:6856-6865` |
| Namespace enter fail | Warning; portal keeps running but may be unreachable through management IP | `user/mgmt/mgmtd.c:6843-6851` |
| Auth failures | HTTP 401; repeated failures return HTTP 429 with `retry_after` until lockout expires | `user/mgmt/mgmtd.c:959-978`, `user/mgmt/mgmtd.c:1022-1027`, `user/mgmt/mgmtd.c:1068-1075` |
| Profile apply | Writes systemd drop-ins and schedules `systemctl restart rswitch` via `systemd-run`; response returns status restarting | `user/mgmt/mgmtd.c:4831-4920` |
| VOQd heartbeat timeout | State map drives auto-failover to BYPASS; VOQd cleanup writes BYPASS on exit | `user/voqd/state_ctrl.c:314-343`, `user/voqd/voqd.c:547-576` |
| Exporter map missing | `rswitch-prometheus` warns once per map and retries on later scrapes; missing maps yield partial metrics | `user/exporter/prometheus_exporter.c:302-322`, `user/exporter/prometheus_exporter.c:899-924` |
| sFlow required map missing | Logs error, closes resources, exits 1 | `user/sflow/sflow_export.c:645-654` |
| Watchdog unhealthy | Logs degraded or critical details; with `-r` runs recovery; sends `WATCHDOG=1` while healthy | `user/watchdog/watchdog.c:568-626`, `user/watchdog/watchdog.c:782-848` |

| Systemd unit | Type and readiness | Behavior | Evidence |
|---|---|---|---|
| `rswitch.service` | `Type=notify`, `NotifyAccess=all` | Waits for loader READY, pulls mgmtd, namespace sshd, killswitch, failsafe on failure | `etc/systemd/rswitch.service:1-27` |
| `rswitch-mgmtd.service` | `Type=simple` | `BindsTo` rswitch, runs start script with 60 s namespace timeout, restart on failure; no sd_notify from mgmtd | `etc/systemd/rswitch-mgmtd.service:1-20` |
| `rswitch-mgmt-sshd.service` | `Type=simple` | Waits up to 30 s for namespace then runs sshd inside `rswitch-mgmt` | `etc/systemd/rswitch-mgmt-sshd.service:1-15` |
| `rswitch-watchdog.service` | `Type=notify`, `WatchdogSec=30` | Runs `rswitch-watchdog -i 10 -r`, sends READY and WATCHDOG notifications | `etc/systemd/rswitch-watchdog.service:1-16`, `user/watchdog/watchdog.c:813-840` |
| `rswitch-killswitch.service` | `Type=simple` | Runs killswitch watchdog with key file, restart on failure | `etc/systemd/rswitch-killswitch.service:1-16` |
| `rswitch-failsafe.service` | `Type=oneshot`, `RemainAfterExit=yes` | Brings up fail-safe bridge on rswitch failure | `etc/systemd/rswitch-failsafe.service:1-12` |
| `rswitch-dev.service`, `rswitch-dev-deploy.service` | `Type=forking` and `Type=oneshot` | Development helpers with hardcoded `/home/kylecui/dev/rswitch` and `/opt/rswitch-src` paths | `etc/systemd/rswitch-dev.service:1-28`, `etc/systemd/rswitch-dev-deploy.service:1-19` |

## 7. Observability

L0 instrumentation is always on: modules call `RS_OBS_STAGE_HIT`, `RS_RECORD_DROP`, and `RS_OBS_FINAL_ACTION` to update per-CPU maps (`sdk/include/rswitch_helpers.h:452-593`). The loader initializes `rs_obs_cfg_map` to level 0 (L0 only), sample 1,000 ppm, mask `0xFFFF`, burst 4 (`user/loader/rswitch_loader.c:2592-2622`). L1 sampling checks the gate whitelist, module-specific ppm scaling, drop or exception overrides, and burst count before reserving from `rs_event_bus` (`sdk/include/rswitch_helpers.h:598-731`). L2 diagnostics live in a separate ring buffer, targets are discovered through `rs_diag_targets`, and `rsdiag start` opens `bpf/diag` objects, retargets fentry/fexit programs, attaches them, and streams events (`user/tools/rsdiag.c:1184-1462`).

| Observation surface | Data product | Details | Evidence |
|---|---|---|---|
| Pipeline ABI and inventory | `/sys/fs/bpf/rs_meta`, `/run/rswitch/pipeline_manifest.json` | ABI 2.3, capability mask, version string; ingress and egress slots, module names, stages, program IDs, interfaces and XDP modes | `user/loader/rswitch_loader.c:982-1010`, `user/loader/rswitch_loader.c:3305-3448`, `sdk/include/rswitch_abi.h:56-96` |
| `rswitch-prometheus` families | Counters and gauges | `rswitch_port_rx/tx_packets_total`, bytes, drop/error; `rswitch_module_packets_*` and bytes; `rswitch_voqd_mode`, `rswitch_voqd_queue_depth`; `rswitch_mac_table_entries`, `rswitch_vlan_count`, `rswitch_uptime_seconds`, `rswitch_info`; `rswitch_obs_stage_packets_total`, `rswitch_obs_stage_bytes_total`, `rswitch_drop_reason_total`, `rswitch_profile_stage_hit_total`, `rswitch_obs_config` | `user/exporter/prometheus_exporter.c:106-139`, `user/exporter/prometheus_exporter.c:766-897` |
| `rswitch-telemetry` families | Counters and gauges | `rswitch_rx_packets`, `rswitch_rx_bytes`, `rswitch_voqd_mode`, `rswitch_voqd_failovers`, `rswitch_cpu_percent`, `rswitch_memory_mb`, `rswitch_obs_config_level`, `rswitch_obs_config_sample_ppm`, `rswitch_obs_config_event_mask`, `rswitch_obs_config_burst_limit`, `rswitch_top_drop_packets` | `user/telemetry/telemetry.c:444-531` |
| Event stream | `rs_event_bus` | Multiple readers receive the same events; `mgmtd` persists audit and BPF event rows and broadcasts over `/api/ws`; `rswitch-events`, `rswitch-sflow`, and `rswitchctl dev trace` are additional consumers | `user/mgmt/mgmtd.c:2087-2113`, `user/events/event_consumer.c:121-139`, `user/sflow/sflow_export.c:645-659`, `user/ctl/rswitchctl_dev.c:661-703` |
| Event and audit persistence | SQLite and JSON | `events.db` keeps the newest 50,000 rows and prunes in batches; `audit.json` appends escaped JSON lines and supports rotation to timestamped archive | `user/mgmt/event_db.h:7-9`, `user/mgmt/event_db.c:81-127`, `user/audit/audit.c:99-136`, `user/audit/audit.c:309-332` |
| Health and watchdog | `rs_health_status`, JSON | Checks pinned programs, map readability, VOQd process, counter progress, and module staleness; overall score 0, 1, 2; mgmtd `/api/system/health` and `rswitchctl health` share the same checker | `user/watchdog/watchdog.c:568-672`, `user/mgmt/mgmtd.c:2214-2233`, `user/ctl/rswitchctl.c:1813-1848` |
| L2 diagnostic dumps | stdout tables | `dump --view matrix`, `--view reason`, `--view diff`, and `--diag-live` read `rs_stage_hit_map`, `rs_drop_stats_map`, and `rs_diag_ringbuf` | `user/tools/rsdiag.c:760-1173` |
| Logs | stderr and journald, plus audit JSON | `rs_log` writes level, local timestamp, component, file, line, and message; `rs_log_set_output` can redirect; mgmtd has no dedicated persistent text log | `user/common/rs_log.c:53-94`, `etc/systemd/rswitch-mgmtd.service:1-20` |
| Self-monitoring behavior | Portal and watchdog internals | Health transitions and port link changes are detected only in `ws_timer_fn`, which returns immediately when no WebSocket client is connected; ringbuf reserve failures are not counted globally | `user/mgmt/mgmtd.c:5956-6094`, `sdk/include/rswitch_helpers.h:715-721` |

## 8. Tests

| Test | Scope | Command / location | Expected result |
|---|---|---|---|
| Unit test build and parser check | Unit | `make test` builds module tests plus `test_profile_parser`; `test_profile_parser.c` asserts `management.enabled=1` and `management.port=8080` for `l3-full.yaml` | Build succeeds; parser assertions pass | `Makefile:633`, `test/unit/test_profile_parser.c:195-224` |
| Unit test runner | Unit | `sudo ./test/unit/run_tests.sh` stops rswitch, runs 12 module binaries, restarts services | All BPF module unit tests pass; profile parser binary is not invoked by this runner | `test/unit/run_tests.sh:16-41`, `test/unit/run_tests.sh:57-110` |
| rsvlanctl QinQ smoke test | Integration for CLI and maps | `make test-qinq-cli` -> `test/integration/test_rsvlanctl_qinq.sh` | Isolated netns and bpffs; QinQ set/show/delete and map commands assert map contents | `Makefile:620-624`, `test/integration/test_rsvlanctl_qinq.sh:1-25` |
| Pipeline map integration test | Integration | `test/integration/test_pipeline.sh` | Dispatcher loads and pinned maps `rs_ctx_map`, `rs_progs`, `rs_prog_chain`, `rs_event_bus`, `rs_port_config_map`, `rs_stats_map` exist | `test/integration/test_pipeline.sh:36-59` |
| Telemetry demo script | Manual smoke, not assertion based | `scripts/test_qos_telemetry.sh` starts `rswitch-telemetry` on 127.0.0.1:9090 and runs `rswitch-events --help` | Manual observation only | `scripts/test_qos_telemetry.sh:8-22` |
| Automated coverage gap | Unit and integration | `make test` target list covers modules and profile parser only | No automated tests cover mgmtd HTTP, auth, WebSocket, SQLite persistence, rsdiag, rswitch-prometheus, rswitch-sflow, rswitch-events, or rswitch-voqd daemon | `Makefile:633-635` |

See document 09 for the full test inventory and CI matrix.

## 9. Known Limitations

- Legacy `Event_Bus_Architecture.md` describes a 16 MB ring buffer and older event structs and enums; current source defines a 1 MB `rs_event_bus` at `bpf/core/uapi.h:221-225` and canonical event ranges at `sdk/include/rswitch_abi.h:507-542`.
- Legacy `OBSERVABILITY.md` lists `PERCPU_ARRAY` for `rs_obs_stats_map` with four counters per value; current maps are `PERCPU_HASH` with `rs_obs_stats_key` and two fields (`packets`, `bytes`) at `bpf/core/map_defs.h:265-272` and `sdk/include/rswitch_obs.h:59-73`. Its drop reason ranges and Prometheus metric names also differ from `sdk/include/rswitch_abi.h:351-443` and `user/exporter/prometheus_exporter.c:106-139`.
- Legacy `CLI_Reference.md` documents commands that do not exist: `rswitchctl mac-table`, `mac-add`, `mac-del`, `show-events`, `stats`; `rsvlanctl add` and `del`; `rsaclctl add` and `del`; `rsqosctl stats`, `queues`, `set-prio`. Actual dispatch is at `user/ctl/rswitchctl.c:2188-2320`, `user/tools/rsvlanctl.c:947-1001`, `user/tools/rsaclctl.c:1962-2030`, and `user/tools/rsqosctl.c:503-521`.
- Legacy CLI helper script entries `scripts/unpin_maps.sh`, `tools/scripts/all/disable_vlan_offload.sh`, and `tools/scripts/all/promisc_switch.sh` do not exist in the tree; `scripts/` contains `unload.sh`, `promisc_switch_generic.sh`, and other differently named helpers.
- Legacy `Management_Portal.md` lists `web_root` default `./web`; profile default is `/usr/share/rswitch/web` at `user/loader/profile_parser.c:175`, with fallback to `$RSWITCH_HOME/web` or `/usr/share/rswitch/web` at `user/mgmt/mgmtd.c:6665-6684`. Its page list omits `dhcp.html`, `network.html`, and `profiles.html`, which are present in `web/` and read APIs at `web/dhcp.html:176`, `web/network.html:165`, and `web/profiles.html:200-220`.
- Legacy `Management_Portal_Guide.md` says WebSocket logs stream from `rswitch-events`; actual `rswitch-mgmtd` consumes `rs_event_bus` directly in its own thread and serves `/api/ws` at `user/mgmt/mgmtd.c:2077-2113` and `user/mgmt/mgmtd.c:6539-6562`.
- Portal auth is session-cookie based, not HTTP Basic, despite comments and help text mentioning Basic auth (`user/mgmt/mgmtd.c:6594-6595`, `user/loader/profile_parser.h:105`). There is no CSRF token, the cookie lacks `Secure`, lockout is global across all clients, and static assets are served without auth (`user/mgmt/mgmtd.c:943-944`, `user/mgmt/mgmtd.c:1128-1172`, `user/mgmt/mgmtd.c:6564-6579`).
- Shipped managed profiles contain example credentials `admin` / `rswitch` (`etc/profiles/l2-simple-managed.yaml:57-59`, `etc/profiles/l3-full.yaml:76-78`, `etc/profiles/all.yaml:92-94`); these are profile examples and should be changed before deployment.
- `POST /api/modules/<name>/reload` only writes an audit row and returns OK; it does not invoke hot reload (`user/mgmt/mgmtd.c:2837-2856`).
- NAT portal handlers are not wired to real CLI verbs: `POST /api/nat/rules` runs `rsnatctl add <args>` and `GET /api/nat/conntrack` runs `rsnatctl conntrack`, neither of which exists in `user/tools/rsnatctl.c:604-627`.
- `POST /api/config/reset` only unlinks the state file and tells the caller to restart mgmtd; it does not reset BPF state (`user/mgmt/mgmtd.c:5637-5653`). `POST /api/profiles/apply` depends on `systemd-run`, `nsenter`, shell redirection, and systemd drop-ins (`user/mgmt/mgmtd.c:4831-4920`).
- `rswitch-mgmtd` system info reports hardcoded version `1.0.0` rather than 2.2.0 (`user/mgmt/mgmtd.c:2200-2211`); ABI fields come from compile-time macros, not `rs_meta`.
- `rswitchctl show-abi` reads compile-time macros and never opens `/sys/fs/bpf/rs_meta` (`user/ctl/rswitchctl.c:1332-1339`); `rswitchctl show-pipeline` reads `rs_progs`, not `/run/rswitch/pipeline_manifest.json` (`user/ctl/rswitchctl_extended.c:95-137`). The manifest is only written and removed by the loader (`user/loader/rswitch_loader.c:3305-3458`).
- `rswitchctl dev trace` filters events by a guessed `dev_event_header` or event type mapping, while module event payloads have module-specific layouts (`user/ctl/rswitchctl_dev.c:240-275`, `bpf/modules/l2learn.bpf.c:58-64`).
- `rsdiag` hardcodes `./build/bpf/diag_dispatcher.bpf.o`, `diag_egress.bpf.o`, and `diag_kernel.bpf.o` (`user/tools/rsdiag.c:25-27`), and `make all` does not include `DIAG_OBJS` (`Makefile:87-92`); diag objects must be built explicitly before `rsdiag start` can work.
- `rs_packet_trace` v1 defines a stale local `rs_ctx` without the 64-byte reserved tail (`user/tools/rs_packet_trace.c:46-70` versus `bpf/core/uapi.h:89-126`), while `rs_ctx_map` stores the full structure; the map lookup can overrun the local buffer. `rs_packet_trace_v2` is also not part of `all` (`Makefile:441-446`).
- Built `rswitch-events` uses `event_consumer.c` handlers whose structures do not match the emitted payloads (`user/events/event_consumer.h:21-57` versus `bpf/modules/l2learn.bpf.c:58-64`), and its `-e` option registers the MAC handler instead of an error handler (`user/events/event_consumer.c:305-315`). The separate `user/telemetry/rswitch-events.c` is not built and opens a non-existent `/sys/fs/bpf/rs_event_ringbuf` (`user/telemetry/rswitch-events.c:720`).
- `mgmtd`'s MAC event decoder reads `mac`, `vlan`, and `ifindex` at offsets that do not match `struct mac_learn_event` (`user/mgmt/mgmtd.c:2003-2016` versus `bpf/modules/l2learn.bpf.c:58-64`), so portal MAC event detail strings are misaligned.
- Event type `0x0510` is defined for both `sflow_sample_event` (`bpf/modules/sflow.bpf.c:18`, `user/sflow/sflow_export.h:11`) and `flow_controller_event` (`bpf/modules/flow_table.bpf.c:32`); `rswitch-sflow` casts any `0x0510` event to the sFlow struct (`user/sflow/sflow_export.c:452-466`).
- `rswitch-telemetry` opens `rs_obs_stats_map` and `rs_hist_map` but closes them without reading (`user/telemetry/telemetry.c:408-414`), its HTTP server ignores the request method and path (`user/telemetry/telemetry.c:679-699`), its `collection_thread` is never started (`user/telemetry/telemetry.c:742-758`), and Kafka export is unimplemented (`user/telemetry/telemetry.c:751-755`, `user/telemetry/telemetry.c:777-787`).
- `rswitch-prometheus` does not read `rs_hist_map`; the histogram remains unexported (`user/exporter/prometheus_exporter.c:66-102`, `user/exporter/prometheus_exporter.c:106-139`).
- `mgmtd` health transition detection, periodic stats events, and port link change events all run inside `ws_timer_fn`, which returns before doing work when `mgmtd_ws_client_count` is zero (`user/mgmt/mgmtd.c:5956-5972`, `user/mgmt/mgmtd.c:5998-6094`).
- `rswitch-mgmtd.service` uses `Type=simple` with no `sd_notify` from mgmtd (`etc/systemd/rswitch-mgmtd.service:8`); loader `READY=1` and `STOPPING=1` arrive through `rs_sd_notify` (`user/loader/rswitch_loader.c:143-150`, `user/loader/rswitch_loader.c:4273`, `user/loader/rswitch_loader.c:4292`), and watchdog `READY=1` / `WATCHDOG=1` are implemented by manual socket send (`user/watchdog/watchdog.c:675-712`, `user/watchdog/watchdog.c:816-840`), so legacy "sd_notify planned" prose is stale while mgmtd itself remains simple.
- `rswitch-dev.service` hardcodes `/home/kylecui/dev/rswitch` paths (`etc/systemd/rswitch-dev.service:12-26`), making it unsuitable as a packaged unit.
- Event database persistence is best-effort; failure to open SQLite only logs a warning (`user/mgmt/mgmtd.c:6834-6835`). Writes prune every 5,000 inserts to 50,000 rows (`user/mgmt/event_db.h:7-9`, `user/mgmt/event_db.c:81-127`).

## 10. References

- Legacy documents superseded by this spec (see `SUPERSEDED_MAP.md`): `docs/deployment/Management_Portal.md`, `docs/usage/Management_Portal_Guide.md`, `docs/development/OBSERVABILITY.md`, `docs/usage/CLI_Reference.md`, `docs/paperwork/Event_Bus_Architecture.md`.
- Source files: `user/mgmt/mgmtd.c`, `user/mgmt/mgmt_iface.c`, `user/mgmt/event_db.c`, `user/mgmt/mongoose.c`, `web/`, `user/tools/`, `user/ctl/`, `user/exporter/prometheus_exporter.c`, `user/telemetry/telemetry.c`, `user/telemetry/rswitch-events.c`, `user/events/event_consumer.c`, `user/sflow/sflow_export.c`, `user/voqd/voqd.c`, `user/loader/rswitch_loader.c`, `bpf/diag/`, `sdk/include/rswitch_obs.h`, `sdk/include/rswitch_maps.h`, `sdk/include/rswitch_abi.h`, `etc/systemd/`, `Makefile`.
- Runtime discovery and tests: `docs/development/ABI_POLICY.md`, `docs/development/MAP_PINNING.md`, `test/integration/test_pipeline.sh`, `test/integration/test_rsvlanctl_qinq.sh`, `test/unit/test_profile_parser.c`, `docs/spec/en/09-TESTING-AND-VERIFICATION.md`.
- Backlog inputs: `docs/backlog/platform-backlog.md`, `docs/backlog/api-backlog.md`, `docs/backlog/product-backlog.md`, `docs/backlog/ecosystem-backlog.md`.
