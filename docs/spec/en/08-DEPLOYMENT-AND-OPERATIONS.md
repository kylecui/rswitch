# 08. Deployment and Operations (`2.2.0`)

> **Authoritative baseline**: `VERSION = 2.2.0` (`f25a15d`)
> **Source scope**: `Makefile`, `scripts/install.sh`, `scripts/uninstall.sh`, `scripts/build.sh`, `scripts/load.sh`, `scripts/unload.sh`, `scripts/hot-reload.sh`, `scripts/rswitch-init.sh`, `scripts/setup_veth_egress.sh`, `scripts/rswitch-mgmtd-start.sh`, `scripts/rswitch_start.sh`, `scripts/verify_pin_paths.sh`, `scripts/setup_nic_queues.sh`, `scripts/rswitch-failsafe.sh`, `etc/systemd/*.service`, `etc/profiles/*.yaml`, `user/loader/rswitch_loader.c`, `user/watchdog/watchdog.c`, `user/mgmt/mgmtd.c`, `user/mgmt/mgmt_iface.c`, `user/voqd/voqd.c`
>
> **Single source of truth**: repository source (`file:line`); legacy documents are tracked in `docs/spec/SUPERSEDED_MAP.md`.

---

**Evidence convention**: cite source inline as `path/to/file.c:123` or `path/to/file.c:123-145`. Every behavior statement must trace to the current tree; if code and legacy docs disagree, source code and this spec win.

## 1. Overview

rSwitch deployment is a source build followed by a profile-driven loader launch, normally supervised by systemd. The loader opens and pins core maps, loads the ingress and egress BPF objects selected by a YAML profile, configures maps, attaches XDP to `--ifaces`, writes the runtime manifest, optionally creates the management veth and namespace, and optionally starts VOQd as a child process. Production service units add `sd_notify` readiness, a failsafe bridge on failure, a management namespace with SSH and HTTP portal, a killswitch daemon, and an optional health watchdog with bounded systemd watchdog pings.

| Surface | Current contract | Evidence |
|---|---|---|
| Build | `make vmlinux` then `make` produces binaries and BPF objects under `build/` | `Makefile:92`, `Makefile:127-146` |
| Install | `make install` installs to `/opt/rswitch`; `install.sh` builds, installs, generates units, and starts services | `Makefile:671-725`, `scripts/install.sh:308-402`, `scripts/install.sh:490-721` |
| Runtime | `rswitch_loader --profile <yaml> --ifaces <list>`; `--ifaces` is mandatory | `user/loader/rswitch_loader.c:4058-4110` |
| Service manager | `rswitch.service` uses `Type=notify` and loader sends `READY=1`, `STOPPING=1` | `etc/systemd/rswitch.service:11`, `user/loader/rswitch_loader.c:143-150`, `user/loader/rswitch_loader.c:4273`, `user/loader/rswitch_loader.c:4292` |
| Management | `mgmt-br` joins the XDP pipeline; `mgmt0` lives in `rswitch-mgmt`, DHCP or static, portal on 8080 | `user/loader/rswitch_loader.c:2927-3195`, `user/mgmt/mgmtd.c:6797-6872` |
| QoS | VOQd modes `bypass`, `shadow`, `active`; loader starts it when profile `voqd_config.enabled` is true | `user/voqd/voqd.c:266-318`, `user/loader/rswitch_loader.c:3532-3608`, `user/loader/rswitch_loader.c:4266-4271` |

## 2. Architecture

```mermaid
flowchart LR
    SRC["source tree"] --> BUILD["make vmlinux / make"]
    BUILD --> INSTALL["make install or scripts/install.sh"]
    INSTALL --> UNITS["/etc/systemd/system + /opt/rswitch"]
    UNITS --> INIT["rswitch-init.sh prepare / start"]
    INIT --> LOADER["rswitch_loader --profile --ifaces"]
    LOADER --> BPF["pins + XDP attach + manifest + rs_meta"]
    LOADER --> MGMT["mgmt-br / mgmt0 + rswitch-mgmt"]
    MGMT --> MGMTD["rswitch-mgmtd :8080"]
    LOADER --> VOQD["rswitch-voqd child process"]
    LOADER --> NOTIFY["sd_notify READY / STOPPING"]
    NOTIFY --> SYSTEMD["systemd rswitch.service"]
    SYSTEMD --> WATCH["rswitch-watchdog and rswitch-failsafe"]
```

### 2.1 Build and install artifacts

| Artifact | Installed or runtime location | Contract | Evidence |
|---|---|---|---|
| Loader and tools | `build/rswitch_loader`, `hot_reload`, `rswitchctl`, `rsvlanctl`, `rsaclctl`, `rsqosctl`, `rsvoqctl`, `rswitch-mgmtd`, `rswitch-voqd`, `rswitch-watchdog`, `rs-killswitch-watchdog`, `rswitch-prometheus`, `rsdiag` | Built by `all`; install copies a named subset plus optional binaries when present | `Makefile:53-92`, `Makefile:681-704` |
| BPF objects | `build/bpf/*.bpf.o`; installed to `<prefix>/build/bpf/` | Dispatcher, egress core, and module objects are discovered from this directory | `Makefile:85-88`, `Makefile:706`, `user/loader/rswitch_loader.c:152-160` |
| Default install root | `/opt/rswitch` or `--prefix`, or `/usr/lib/rswitch` with `--fhs` | `INSTALL_PREFIX` defaults to `/opt/rswitch`; FHS sets it to `/usr/lib/rswitch` | `Makefile:671`, `scripts/install.sh:29-30`, `scripts/install.sh:975-978` |
| FHS links | `/etc/rswitch` and `/usr/share/doc/rswitch` | Symlinks or copies of installed `etc/` and `docs/`, plus `/var/log/rswitch` | `scripts/install.sh:378-395` |
| Scripts | `<prefix>/scripts/*.sh` | Installer copies init, failsafe, mgmtd start, unload, hot reload, veth, queue, detect, profile generator, installer, uninstaller, dev deploy, killswitch trigger; marks executable | `Makefile:707-718`, `scripts/install.sh:373-376` |
| Profiles and units | `<prefix>/etc/profiles/`, `<prefix>/etc/systemd/`, `<prefix>/web/` | `make install` copies all profile YAMLs, service templates, and web assets; `install.sh` writes active units to `/etc/systemd/system` | `Makefile:719-723`, `scripts/install.sh:490-621` |
| SDK | `/usr/local/include/rswitch`, `lib/pkgconfig/rswitch.pc`, `share/rswitch` | `make install-sdk` installs headers, `vmlinux.h` when built, pkg-config, templates, and module Makefile with mode 644 | `Makefile:740-772` |
| Runtime state | `/run/rswitch`, `/var/log/rswitch`, `/var/lib/rswitch`, `/tmp/rswitch-voqd.log`, `/etc/rswitch` | PID file, manifest, logs, persisted lifecycle state, VOQd log, killswitch key and env files | `scripts/rswitch-init.sh:11-14`, `user/loader/rswitch_loader.c:135-136`, `user/loader/rswitch_loader.c:3975-3981`, `user/loader/rswitch_loader.c:3573-3577` |

### 2.2 Install and boot sequence

| Step | Behavior | Evidence |
|---|---|---|
| Preflight | `install.sh` requires root, kernel 5.8+, `/sys/kernel/btf/vmlinux`, warns on untested arch, stops existing `rswitch` and `rswitch-mgmtd` before overwrite | `scripts/install.sh:89-143` |
| Dependencies | Detects apt, dnf, or yum; verifies `clang`, `llvm-strip`, `make`, `gcc`, `pkg-config`; installs or builds `bpftool` | `scripts/install.sh:146-306` |
| Build | Clones `RSWITCH_REPO`/`RSWITCH_BRANCH` or uses `RSWITCH_SRC`; builds vendored `external/libbpf/src`; runs `make vmlinux`, `make`, `make install INSTALL_PREFIX=...` | `scripts/install.sh:309-371` |
| Interface detection | Runs `rswitch-detect-ports.sh`; management NIC defaults to default-route interface; switch ports are physical PCI Ethernet NICs excluding management, loopback, wireless, and virtual names | `scripts/install.sh:405-457`, `scripts/rswitch-detect-ports.sh:28-102` |
| Profile choice | Interactive choices are `dumb`, `l2-unmanaged`, `l2-simple-managed` (default), `l3-full`, `all`; `RSWITCH_PROFILE=<name>` skips prompt and appends `.yaml` | `scripts/install.sh:466-488` |
| Unit generation | Writes `rswitch`, `rswitch-mgmtd`, `rswitch-failsafe`, `rswitch-watchdog`, `rswitch-mgmt-sshd`, `rswitch-killswitch`; reloads systemd | `scripts/install.sh:490-604`, `scripts/install.sh:606-621`, `scripts/install.sh:701-703` |
| IP suppression | Adds `denyinterfaces` to `/etc/dhcpcd.conf`; adds management NIC only when not a switch port and `systemd-networkd` or `NetworkManager` is active (issue #13 guard); writes unmanaged `.network` files; flushes switch-port IPs | `scripts/install.sh:641-699` |
| Enable and start | Enables `rswitch`, `rswitch-mgmtd`, `rswitch-mgmt-sshd`, `rswitch-killswitch`; starts `rswitch.service`, then `rswitch-mgmtd`, waits for namespace DHCP address | `scripts/install.sh:705-721`, `scripts/install.sh:829-894` |
| Readiness | `rswitch-init.sh start` backgrounds loader; loader calls `sd_notify(READY=1)` after attach, veth setup, and VOQd start | `scripts/rswitch-init.sh:318-358`, `user/loader/rswitch_loader.c:4264-4273` |

## 3. Interfaces

### 3.1 Loader, installer, and helper scripts

| Interface | Invocation | Contract | Evidence |
|---|---|---|---|
| `rswitch_loader` | `--profile <path>`, `--mode <preset>`, `--ifaces <list>`, `--pin-namespace <ns>`, `--verbose`, `--help` | Explicit profile wins over mode; mode defaults to `dumb` and loads `./etc/profiles/<mode>.yaml`, falling back to legacy all modules if missing; interfaces names or ifindex, max 64 | `user/loader/rswitch_loader.c:3944-3970`, `user/loader/rswitch_loader.c:4023-4052`, `user/loader/rswitch_loader.c:4058-4110`, `user/loader/rswitch_loader.c:3915-3942` |
| `scripts/install.sh` | `-i/--interfaces`, `-m/--mgmt-nic`, `-p/--prefix`, `-f/--fhs`, `-y/--yes`; env overrides in header | Six phases; exit codes 0 success, 1 preflight, 2 dependency, 3 build, 4 no ports, 5 install/setup; logs to `/var/log/rswitch/install.log`; interactive confirmations unless `RSWITCH_FORCE=1` | `scripts/install.sh:7-24`, `scripts/install.sh:75-86`, `scripts/install.sh:928-988`, `scripts/install.sh:990-999` |
| `scripts/rswitch-init.sh` | `prepare`, `start`, `stop`, `reload`, `restart`, `status` | Prepares NICs and veth, starts loader with PID file, stops loader and VOQd, unloads BPF, tears down veth; logs to `/var/log/rswitch/rswitch.log` | `scripts/rswitch-init.sh:8-14`, `scripts/rswitch-init.sh:290-390`, `scripts/rswitch-init.sh:392-478` |
| `scripts/load.sh` | `-p <profile>`, `-i <ifaces>`, `-m <mode>` | Executes `rswitch_loader --profile ... --ifaces ... --mode ...`; its `-m native/skb/hw` help text is misleading because loader `--mode` selects a profile preset, not XDP mode | `scripts/load.sh:10-32`, `scripts/load.sh:102-103`, `user/loader/rswitch_loader.c:3949-3968` |
| `scripts/unload.sh` | root only | Detaches XDP from all interfaces with xdp, removes an explicit pin list, and legacy `qinq_config_map` flat or one-level namespace paths | `scripts/unload.sh:7-46` |
| `scripts/hot-reload.sh` | `reload <module>`, `unload <module>`, `list`, `verify [stages...]`; `-n`, `-v` | Locates `rs_progs` FD by pinned path or `bpftool map list`, then invokes `build/hot_reload`; verify defaults to stages `20 80 90` | `scripts/hot-reload.sh:20-50`, `scripts/hot-reload.sh:66-87`, `scripts/hot-reload.sh:143-169` |
| `scripts/setup_veth_egress.sh` | `create|destroy|status`, `-p <profile>`, `-f` | Creates `veth_voq_in` and `veth_voq_out` only when profile enables VOQd, `use_veth_egress`, and an `afxdp_redirect` module, unless overridden; disables offloads, sets MTU and txqueue | `scripts/setup_veth_egress.sh:130-190`, `scripts/setup_veth_egress.sh:192-276`, `scripts/setup_veth_egress.sh:278-335` |
| `scripts/verify_pin_paths.sh` | root only | Checks core maps, `rs_mac_table`, optional module maps, legacy `/sys/fs/bpf/rswitch`, and counts `rs_` maps; fails when required core maps are absent | `scripts/verify_pin_paths.sh:24-52`, `scripts/verify_pin_paths.sh:54-138` |
| `scripts/setup_nic_queues.sh` | `<iface> [afxdp_cpu]` | Requires at least 4 combined queues; pins queue 0 IRQ to selected CPU; prints tuning recommendations; cleanup script restores affinity | `scripts/setup_nic_queues.sh:12-17`, `scripts/setup_nic_queues.sh:49-118`, `scripts/cleanup_nic_queues.sh:42-76` |
| `scripts/rswitch-failsafe.sh` | `setup`, `teardown`, `status` | Removes XDP, creates STP-disabled `rswitch-br` bridge, slaves configured interfaces, pins bridge MAC from `MAC_SOURCE_IFACE`, starts `dhcpcd` on bridge | `scripts/rswitch-failsafe.sh:8-12`, `scripts/rswitch-failsafe.sh:39-152` |
| `scripts/rswitch-mgmtd-start.sh` | invoked by unit with `RSWITCH_HOME`, `RSWITCH_PROFILE`, `MGMT_NAMESPACE`, `MGMT_NS_TIMEOUT` | Exits if management disabled; launches root namespace when `use_namespace=false`; waits for namespace and `mgmt0 UP`, starts `dhcpcd` then `dhclient`, `nsenter` into namespace, or self-managed fallback | `scripts/rswitch-mgmtd-start.sh:12-20`, `scripts/rswitch-mgmtd-start.sh:125-178` |
| Lab scripts | `scripts/rswitch_start.sh`, `scripts/rswitch_diag.sh` | Hardcode `/home/jzzn/dev/rswitch`, `enp3s0` to `enp5s0`, and `rc-local.service`; not portable production interfaces | `scripts/rswitch_start.sh:13-15`, `scripts/rswitch_diag.sh:36`, `scripts/rswitch_diag.sh:67`, `scripts/rswitch_diag.sh:105` |

### 3.2 Systemd units

| Unit | Type and dependencies | Contract | Evidence |
|---|---|---|---|
| `rswitch.service` | `Type=notify`, `NotifyAccess=all`, `Wants=network-online.target rswitch-mgmtd rswitch-mgmt-sshd rswitch-killswitch`, `OnFailure=rswitch-failsafe` | Pre-stop failsafe teardown, prepare NICs, start loader, stop via init script, reload via init script; `LimitMEMLOCK=infinity`, `LimitNOFILE=65535`; template env defaults include `RSWITCH_PROFILE=default.yaml` | `etc/systemd/rswitch.service:1-27` |
| `rswitch-mgmtd.service` | `Type=simple`, `BindsTo=rswitch.service`, `After=rswitch.service` | Runs `rswitch-mgmtd-start.sh`; env `RSWITCH_HOME`, `RSWITCH_PROFILE`, `MGMT_NAMESPACE=rswitch-mgmt`, `MGMT_NS_TIMEOUT`; restart on failure | `etc/systemd/rswitch-mgmtd.service:1-20` |
| `rswitch-mgmt-sshd.service` | `Type=simple`, `BindsTo=rswitch.service`, `After=rswitch-mgmtd.service` | Creates `/run/sshd`, waits up to 30s for `rswitch-mgmt` namespace, runs `sshd -D` inside namespace | `etc/systemd/rswitch-mgmt-sshd.service:1-15`, `scripts/install.sh:587-604` |
| `rswitch-killswitch.service` | `Type=simple`, `Requires=rswitch.service`, `After=rswitch.service` | Runs `rs-killswitch-watchdog --key-file /etc/rswitch/killswitch.key`; restart after 3s | `etc/systemd/rswitch-killswitch.service:1-16` |
| `rswitch-watchdog.service` | `Type=notify`, `PartOf=rswitch.service`, `After=rswitch.service`, `WatchdogSec=30` | Runs `rswitch-watchdog -i 10 -r`; watchdog sends `READY=1` and `WATCHDOG=1` at half interval; not enabled by `install.sh` | `etc/systemd/rswitch-watchdog.service:1-16`, `user/watchdog/watchdog.c:813-839`, `scripts/install.sh:567-585`, `scripts/install.sh:705-710` |
| `rswitch-failsafe.service` | `Type=oneshot`, `RemainAfterExit=yes`, `Conflicts=rswitch.service` | Runs `rswitch-failsafe.sh setup` and teardown; env `FAILSAFE_BRIDGE=rswitch-br`, `FAILSAFE_INTERFACES` | `etc/systemd/rswitch-failsafe.service:1-12` |
| `rswitch-dev.service` | `Type=forking`, host-specific paths, `PIDFile=/run/rswitch/rswitch_loader.pid` | Development unit pinned to `/home/kylecui/dev/rswitch` and `all-modules-test.yaml`; not part of installed production set | `etc/systemd/rswitch-dev.service:1-28` |
| `rswitch-dev-deploy.service` | `Type=oneshot`, `After=network-online.target` | Runs `/opt/rswitch/scripts/rswitch-dev-deploy.sh`; defaults `GRACE_PERIOD=60`, `RSWITCH_REPO=/opt/rswitch-src`, `RSWITCH_BRANCH=dev`, `AUTO_START=true` | `etc/systemd/rswitch-dev-deploy.service:1-19`, `scripts/rswitch-dev-deploy.sh:8-12`, `scripts/rswitch-dev-deploy.sh:51-103` |

### 3.3 Management plane and veth interface contract

| Item | Contract | Evidence |
|---|---|---|
| `mgmt-br` | Host-side veth created by loader, added to `rs_ifindex_to_port_map`, `rs_port_config_map` as ACCESS management port, VLAN map, and devmap; attached to dispatcher with same effective XDP mode as physical ports | `user/loader/rswitch_loader.c:2947-3090`, `user/loader/rswitch_loader.c:3163-3194` |
| `mgmt0` | Namespace-side veth moved into `rswitch-mgmt`; brought up; TX checksum, SG, TSO disabled on both ends | `user/loader/rswitch_loader.c:2969-2996` |
| XDP_PASS on `mgmt0` | Loader loads minimal XDP_PASS and attaches inside namespace so veth NAPI is active for devmap redirect | `user/loader/rswitch_loader.c:2998-3046`, `user/mgmt/mgmt_iface.c:162-198` |
| IP acquisition | `rswitch-mgmtd-start.sh` runs `dhcpcd -b --noipv4ll mgmt0` or `dhclient -nw mgmt0`; mgmtd fallback runs persistent `dhcpcd --noipv4ll`; static mode applies address and gateway inside namespace | `scripts/rswitch-mgmtd-start.sh:162-167`, `user/mgmt/mgmt_iface.c:498-543` |
| Portal listener | `http://0.0.0.0:<port>` default 8080; when `use_namespace` is set, `mgmtd` enters namespace before `mg_http_listen`; mDNS responder starts for `rswitch.local` | `user/mgmt/mgmtd.c:1535-1550`, `user/mgmt/mgmtd.c:6797-6872` |
| Teardown | Loader releases `dhcpcd`, deletes `mgmt-br`, deletes namespace; mgmtd destroys veth only when self-managed | `user/loader/rswitch_loader.c:3826-3841`, `user/mgmt/mgmtd.c:6875-6878` |
| Wait and recovery | Static unit timeout 60s in template, 10s in installer; mgmtd self-creates namespace when not ready; `mgmt-br` recreation occurs when namespace probe fails | `etc/systemd/rswitch-mgmtd.service:12`, `scripts/install.sh:540`, `user/mgmt/mgmtd.c:6810-6832`, `user/mgmt/mgmt_iface.c:593-616` |

## 4. Data Structures

### 4.1 Deployment configuration and runtime records

| Structure or field | Type or size | Meaning | Evidence |
|---|---|---|---|
| `settings.map_pin_namespace` | `char[64]`, name below 64 chars | Optional pin namespace for non-`rs_` module maps; allowed `[A-Za-z0-9_-]`; inherited by `extends`; CLI `--pin-namespace` overrides | `user/loader/profile_parser.h:136`, `user/loader/profile_parser.c:104-122`, `user/loader/profile_parser.c:284-288`, `user/loader/profile_parser.c:717-735`, `user/loader/rswitch_loader.c:4094-4098` |
| `struct rs_profile_voqd` | embedded fields | `enabled`, `mode` (0/1/2), `num_ports`, `prio_mask`, `enable_afxdp`, `zero_copy`, ring/frame/batch/poll/busy fields, `cpu_affinity`, `enable_scheduler`, `use_veth_egress`, `veth_in_ifname`, `enable_sw_queues`, `sw_queue_depth` | `user/loader/profile_parser.h:72-91`, `user/loader/profile_parser.c:153-171`, `user/loader/profile_parser.c:1349-1415` |
| `struct rs_profile_management` | embedded fields | `enabled`, `port`, `web_root`, `use_namespace`, `namespace_name`, `iface_mode`, `static_ip`, `gateway`, `mgmt_vlan`, `auth_enabled`, `auth_user`, `auth_password`, `session_timeout`, rate limits | `user/loader/profile_parser.h:96-111`, `user/loader/profile_parser.c:172-183`, `user/loader/profile_parser.c:1490-1527` |
| `struct mgmtd_config` | in-memory config | Default port 8080, web root `/usr/share/rswitch/web`, listen `http://0.0.0.0:8080`, auth disabled and empty password by default, empty CORS origin, session 3600s, 5 failures / 300s lockout | `user/mgmt/mgmtd.h:12-25`, `user/mgmt/mgmtd.c:1529-1551` |
| `struct rs_abi_meta` in `rs_meta[0]` | `ARRAY` 1 entry | Runtime ABI major/minor, capability mask, version string; written by loader after dispatcher load; failure non-fatal | `user/loader/rswitch_loader.c:974-1010`, `user/loader/rswitch_loader.c:4162` |
| Pipeline manifest | JSON file, mode 0644 | `schema_version`, `generated_at`, ingress slots/stages/prog IDs/xdp mode, egress slots/stages/prog IDs, interface ifindex/name/effective mode; written atomically after attach | `user/loader/rswitch_loader.c:3305-3448` |
| Killswitch key file | two text lines of 64 hex chars | Line 1 stop key, line 2 reboot key; default UDP port 19999; generated by installer and mode 600 | `scripts/install.sh:623-639`, `user/killswitch/rs_killswitch_watchdog.c:73-116`, `sdk/include/rswitch_killswitch.h:18`, `sdk/include/rswitch_killswitch.h:33` |
| VOQd state map | pinned `voqd_state_map` | Mode, prio mask, heartbeat, failover counters; mode changes detected by VOQd and failover logged | `user/voqd/state_ctrl.c:79-124`, `user/voqd/state_ctrl.c:314-343`, `scripts/voqd_check.sh:47-57` |
| Lifecycle state | `/var/lib/rswitch/` | Persists MAC table, routes, ACL counters, VOQd state, metadata and shutdown flag; restored before pipeline build | `user/lifecycle/lifecycle.c:30-41`, `user/lifecycle/lifecycle.c:764-827`, `user/loader/rswitch_loader.c:3975-3981`, `user/loader/rswitch_loader.c:4200` |

### 4.2 Pinned map and metadata artifacts

| Artifact | Path or scope | Meaning | Evidence |
|---|---|---|---|
| Core pin root | `/sys/fs/bpf/rs_*` | Dispatcher opens with `pin_root_path=/sys/fs/bpf`; core maps and `rs_meta` pin flat | `user/loader/rswitch_loader.c:839-844`, `user/loader/rswitch_loader.c:974-1010` |
| Module map namespace | `/sys/fs/bpf/<namespace>/<name>` | `apply_module_map_pin_namespace` rewrites only non-`rs_` maps not owned by dispatcher; core `rs_*` maps stay flat | `user/loader/rswitch_loader.c:1269-1321`, `user/loader/rswitch_loader.c:1282-1294` |
| Namespace read fallback | namespace path first, then flat | `open_pinned_module_map` tries namespaced path for non-`rs_` maps then falls back to flat path | `user/loader/rswitch_loader.c:1195-1209` |
| Cleanup scope | flat `/sys/fs/bpf` and namespace dir | Loader unlinks regular files with managed prefixes including `rs_`, `acl_`, `afxdp_`, `qos_`, `voq_`, `voqd_`, `arp_`, `route_`, `mirror_`, `iface_`, `egress_`, `ingress_`, `veth_egress_`, `xsks_map`, `qdepth_map`, then removes namespace dir | `user/loader/rswitch_loader.c:3712-3729`, `user/loader/rswitch_loader.c:3769-3784` |
| ABI negotiation | module load time | Loader negotiates module ABI major/minor and rejects incompatible objects; incompatible unreferenced modules are ignored with warning | `user/loader/rswitch_loader.c:370-402`, `user/loader/rswitch_loader.c:682-696` |

## 5. Configuration

### 5.1 Prerequisites and dependency checks

| Component | Requirement and verification | Evidence |
|---|---|---|
| Kernel | Linux 5.8+ for XDP and CO-RE; `install.sh` checks kernel major/minor; docs note 5.15+ for management portal features | `scripts/install.sh:98-108`, `docs/deployment/Installation.md:7-12`, `docs/deployment/Security_Hardening.md:20-23` |
| BTF | `/sys/kernel/btf/vmlinux` required; `make vmlinux` runs `bpftool btf dump file /sys/kernel/btf/vmlinux format c` | `Makefile:126-131`, `scripts/install.sh:110-114`, `scripts/gen_vmlinux.sh:20-30` |
| Architecture | Documented x86_64; installer accepts x86_64, aarch64, arm64 and warns otherwise | `docs/deployment/Installation.md:13-17`, `scripts/install.sh:116-126` |
| Clang and LLVM | `clang`, `llvm-strip`, `make`, `gcc`, `pkg-config` verified after dependency install; bpftool required for vmlinux generation | `scripts/install.sh:168-177`, `Makefile:4-6` |
| libbpf and libxdp | Makefile links `/usr/local/bpf/lib64 -lbpf` and detects libxdp by `pkg-config` with fallback `-lxdp`; installer builds vendored `external/libbpf/src` and installs it | `Makefile:16-23`, `scripts/install.sh:331-346` |
| User-space libraries | Loader links `-lsystemd`; `rswitch-mgmtd` links `-lpthread -lsqlite3 -lcrypto`; apt list installs `libsystemd-dev`, `libsqlite3-dev`, `libelf-dev`, `zlib1g-dev` but omits `libssl-dev` needed by `-lcrypto` headers; Fedora/RHEL commands in legacy docs also omit OpenSSL development package | `Makefile:199-205`, `Makefile:301-310`, `scripts/install.sh:186-199`, `scripts/install.sh:224-270`, `docs/deployment/Installation.md:51-57` |
| Package managers | apt installs `dhcpcd5`, `ethtool`, `iproute2`, `git`; dnf installs `dhcp-client`, `ethtool`, `iproute`, `git`; yum installs `dhclient`, `ethtool`, `iproute`, `git`; `libxdp-dev` is installed only when available on apt | `scripts/install.sh:180-270` |
| bpftool | Uses existing binary; apt tries `linux-tools-$(uname -r)` and `linux-tools-common`; last resort builds from kernel headers | `scripts/install.sh:272-306`, `scripts/gen_vmlinux.sh:12-18` |
| Python | Not installed by installer; required by `test-qinq-cli` smoke test and doc generation scripts | `Makefile:620-624`, `Makefile:662-663` |
| NIC tools | `ethtool` and `ip` used by init, loader, veth setup, and management namespace setup; missing tools produce warnings | `scripts/rswitch-init.sh:47-79`, `user/loader/rswitch_loader.c:3199-3218`, `scripts/install.sh:195-199` |

### 5.2 Build, install, and SDK procedures

```bash
make vmlinux                 # generate bpf/include/vmlinux.h from BTF
make                         # build loader, tools, daemons, BPF objects
sudo make install            # install to /opt/rswitch
sudo make install-sdk        # install headers, pkg-config, templates to /usr/local
sudo bash scripts/install.sh # full dependency, build, install, unit, profile, start flow
sudo bash scripts/install.sh --fhs -i ens34,ens35 -m eth0
```

| Command or flow | Behavior | Evidence |
|---|---|---|
| `make vmlinux` | Generates `bpf/include/vmlinux.h` only when missing; target depends on BTF dump | `Makefile:127-131` |
| `make` | Builds all binaries and `build/bpf/*.bpf.o`; notes AF_XDP requires libxdp | `Makefile:92-121` |
| `make install` | Requires `all`; copies named binaries, optional binaries if built, BPF objects, selected scripts, profiles, systemd templates, web; does not copy units into `/etc/systemd/system` or enable them; printed `rswitch-install` command has no in-tree script | `Makefile:673-725` |
| `make install-sdk` | Installs 11 headers plus optional `vmlinux.h`, `rswitch.pc`, templates, and `Makefile.module`; `RSWITCH_VERSION` defaults to `2.0.0` in this target | `Makefile:740-772` |
| `make uninstall` | Stops only `rswitch-mgmtd` and `rswitch`, disables four units, deletes four unit files, removes prefix; leaves mgmt-sshd and killswitch units and CLI symlinks | `Makefile:727-738` |
| `scripts/uninstall.sh` | Stops/disables six units, detaches XDP from all interfaces, deletes namespace and veths, removes `rs_*` and `rswitch_*` pins, removes four unit files, CLI symlinks, prefix, `/run/rswitch`; leaves `/var/log/rswitch` and `/etc/rswitch/killswitch.key` | `scripts/uninstall.sh:39-93` |
| Installer-generated uninstaller | Stops/disables all six units, removes six unit files, removes `10-rswitch-*.network`, strips `denyinterfaces` lines, restarts DHCP and networkd, removes prefix and runtime files | `scripts/install.sh:727-826` |
| Installer permissions | Sets no global `umask`; marks scripts executable, creates killswitch key with mode 600; hardening modes in legacy guide are operator-applied, not installer defaults | `scripts/install.sh:376`, `scripts/install.sh:632`, `scripts/install.sh:824`, `Makefile:718`, `docs/deployment/Security_Hardening.md:50-63` |
| Issue #13 DHCP guard | `denyinterfaces` includes switch ports, `veth_voq_in`, `veth_voq_out`, `mgmt-br`, `mgmt-ext`; management NIC is denied only when not a switch port and another DHCP manager is active | `scripts/install.sh:646-673` |
| systemd-networkd suppression | Writes `/etc/systemd/network/10-rswitch-<iface>.network` with `Unmanaged=yes`, `DHCP=no`, `LinkLocalAddressing=no`, `IPv6AcceptRA=no`, restarts networkd | `scripts/install.sh:675-693` |

### 5.3 Profiles and deployment scenarios

| Profile | Pipeline and features | Use case and notes | Evidence |
|---|---|---|---|
| `dumb.yaml` | Ingress `lastcall`; egress `egress_final`; no VLAN, no MAC learning, no management | Hub/flooding baseline; fastest minimal pipeline | `etc/profiles/dumb.yaml:12-32` |
| `l2-unmanaged.yaml` | Ingress `l2learn`, `lastcall`; egress `egress_final`; no VLAN enforcement, no management | Plug-and-play L2 learning switch | `etc/profiles/l2-unmanaged.yaml:12-40` |
| `l2-simple-managed.yaml` | Ingress `vlan`, `dhcp_snoop`, `l2learn`, `lastcall`; egress `egress_vlan`, `egress_final`; management enabled 8080, namespace `rswitch-mgmt`, DHCP, auth `admin`/`rswitch`; DHCP snooping enabled | Installer default managed L2 switch | `etc/profiles/l2-simple-managed.yaml:15-64` |
| `l3-full.yaml` | Ingress `vlan`, `dhcp_snoop`, `acl`, `mirror`, `route`, `l2learn`, `lastcall`; egress `egress_qos`, `egress_vlan`, `egress_final`; management enabled; DHCP snooping enabled | Production L2/L3 routing, ACL, mirroring; no `voqd_config` | `etc/profiles/l3-full.yaml:19-82` |
| `l2-qinq.yaml` | Ingress `vlan`, `qinq`, `acl`, `l2learn`, `lastcall`; egress `egress_vlan`, `egress_qinq`, `egress_final`; port defaults `vlan_mode: qinq`, S-VLAN 200, C-VLAN 10-199 | Carrier QinQ profile; sixth active profile omitted by installer chooser and by stale 5-profile lists | `etc/profiles/l2-qinq.yaml:28-66`, `scripts/install.sh:466-486` |
| `all.yaml` | Ingress `killswitch`, `vlan`, `dhcp_snoop`, `arp_learn`, `acl`, `mirror`, `route`, `l2learn`, `afxdp_redirect`, `lastcall`; egress `egress_qos`, `egress_vlan`, `egress_final`; VOQd enabled active; management enabled; DHCP snooping enabled | Development and full feature validation only; also exercises veth egress | `etc/profiles/all.yaml:13-98` |
| Archived profiles | 21 files under `etc/profiles/archive/` | Legacy scenarios including QoS, QinQ, lab, and older L2/L3 profiles; not active defaults | `etc/profiles/archive/` |

`--ifaces` is always required and accepts interface names or numeric ifindex values up to 64 entries. When a profile has explicit `ports:`, loader configures those entries; otherwise `port_defaults` applies to every `--ifaces` interface; with neither section loader chooses ACCESS on default VLAN or OFF from `settings.vlan_enforcement` (`user/loader/rswitch_loader.c:1693-1877`, `user/loader/rswitch_loader.c:3915-3942`, `user/loader/rswitch_loader.c:4100-4110`).

### 5.4 NIC configuration and XDP modes

| Topic | Contract | Evidence |
|---|---|---|
| Main attach mode selection | Core loader uses `XDP_FLAGS_UPDATE_IF_NOEXIST` only and lets the kernel choose the mode; it queries actual per-interface mode after attach and logs `native` or `generic/SKB` (issue #24 effective-mode logging) | `user/loader/rswitch_loader.c:162-164`, `user/loader/rswitch_loader.c:3460-3490`, `user/loader/rswitch_loader.c:3163-3189` |
| Aux hook fallback | Auxiliary XDP `auto` mode explicitly tries `XDP_FLAGS_DRV_MODE`, then fallback `XDP_FLAGS_SKB_MODE` on `EOPNOTSUPP`; aux attach logs effective mode | `user/loader/aux_hooks.c:84-99`, `user/loader/aux_hooks.c:170-182` |
| Veth egress fallback | `veth_voq_out` attach tries DRV mode then SKB mode, printing which succeeded | `user/loader/rswitch_loader.c:2904-2919` |
| Effective mode observation | Manifest records per-interface mode and ingress aggregate `generic` if any interface is generic; use `bpftool net show dev <iface>` or `ip -d link show <iface>` for verification | `user/loader/rswitch_loader.c:3281-3331`, `user/loader/rswitch_loader.c:3401-3418`, `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:362-374` |
| Mixed mode hazard | Ingress and redirect/egress endpoints must have same effective mode; native ingress to generic/SKB egress (or inverse) breaks cross-port devmap delivery and changes `pkt_type` and `CHECKSUM_PARTIAL` semantics; `mgmt-br` is attached with the queried mode of physical port 0 | `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:382`, `user/loader/rswitch_loader.c:3163-3189` |
| Driver caveats | `igc` / Intel I226-V has field report #112 of native ingress/reply black hole, status not confirmed fixed; mitigation is generic/SKB per port or driver tuning; `vmxnet3`, `e1000e`, `virtio_net` did not reproduce; `veth` requires peer XDP program | `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:354-360`, `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:380` |
| veth peer requirement | Native devmap redirect to veth requires NAPI active on peer; minimal XDP_PASS program is attached to `mgmt0`; absent it devmap frames are silently released and only `xdp:xdp_devmap_xmit` and `tx_dropped` show evidence | `user/loader/rswitch_loader.c:2998-3046`, `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:384` |
| Offload settings | Loader sets promiscuous mode and disables RX VLAN offload on each interface; init disables `rxvlan`, `txvlan`, `gro`, `gso`, `tso`, `lro`, `rx-vlan-filter`; mgmt and veth pairs disable TX checksum, SG, TSO | `user/loader/rswitch_loader.c:3199-3218`, `scripts/rswitch-init.sh:58-78`, `user/loader/rswitch_loader.c:2990-2996`, `scripts/setup_veth_egress.sh:250-257` |
| Queue isolation | `setup_nic_queues.sh` requires 4+ combined queues, pins queue 0 IRQ to AF_XDP CPU, and is called per switch port during `rswitch-init.sh prepare` with rotating CPU IDs starting at 1 | `scripts/setup_nic_queues.sh:8-17`, `scripts/setup_nic_queues.sh:61-118`, `scripts/rswitch-init.sh:302-311` |

### 5.5 VOQd configuration and flags

| Setting or flag | Default | Runtime behavior | Evidence |
|---|---|---|---|
| `voqd_config.enabled` | false | Loader starts VOQd as child only when profile enabled; failure logs warning and keeps fast path | `user/loader/profile_parser.c:154-155`, `user/loader/rswitch_loader.c:4266-4271` |
| `voqd_config.mode` | `bypass` | `bypass` no interception, `shadow` observe via ringbuf, `active` redirect matched priorities through AF_XDP; CLI `-m` | `user/loader/profile_parser.c:155-156`, `user/voqd/voqd.c:307-318`, `user/voqd/voqd.c:406-412` |
| `prio_mask` | `0x0C` in profile, `0x00` in standalone default | Priority interception bitmask; loader passes `-P 0x%x` | `user/loader/profile_parser.c:157`, `user/voqd/voqd.c:268-269`, `user/loader/rswitch_loader.c:3546-3556` |
| `num_ports` | 0 means use `num_interfaces` | Loader passes `-p`; standalone default 4 | `user/loader/profile_parser.c:156`, `user/loader/rswitch_loader.c:3546-3551`, `user/voqd/voqd.c:267` |
| Software queues | disabled, depth 1024 | `-q`, `-Q <depth>`; loader emits `-q -Q <depth>` when enabled and depth differs from 1024 | `user/loader/profile_parser.c:170-171`, `user/loader/rswitch_loader.c:3538-3544`, `user/voqd/voqd.c:338-347` |
| Scheduler and stats | scheduler enabled, interval 10s | `-s -S 10` passed when `enable_scheduler`; standalone `-s` starts legacy scheduler only when AF_XDP disabled; log `/tmp/rswitch-voqd.log` | `user/loader/profile_parser.c:167`, `user/loader/rswitch_loader.c:3553-3554`, `user/voqd/voqd.c:505-517`, `user/loader/rswitch_loader.c:3573-3577` |
| Zero copy | false | `-z`; requires driver and exclusive queue support; loader passes when profile true | `user/loader/profile_parser.c:159`, `user/loader/rswitch_loader.c:3555`, `user/voqd/voqd.c:335-337` |
| Data-plane tuning | hardcoded rx 2048, tx 2048, frame 2048, batch 256, poll 100ms, busy_poll false, cpu_affinity 0 | Profile fields exist and are parsed, but loader does not pass them to VOQd and VOQd CLI exposes no flags for them; current effective values are hardcoded in `voqd_init` | `user/loader/profile_parser.c:159-166`, `user/loader/rswitch_loader.c:3546-3556`, `user/voqd/voqd.c:414-429` |
| veth egress | profile default `use_veth_egress=true`, `veth_in_ifname=veth_voq_in` | Init and loader create/attach veth pair only when VOQd enabled, `use_veth_egress` true, and an `afxdp_redirect` module is in the pipeline | `user/loader/profile_parser.c:168-169`, `scripts/rswitch-init.sh:172-244`, `user/loader/rswitch_loader.c:2739-2763`, `user/loader/rswitch_loader.c:2814-2922` |
| State and degradation | `voqd_state_map` | VOQd checks expected vs XDP-written mode, logs auto-failover and failover counters; help text states auto-failover on heartbeat timeout 5s and degradation on sustained overload; exit sets BYPASS | `user/voqd/state_ctrl.c:79-124`, `user/voqd/state_ctrl.c:314-343`, `user/voqd/voqd.c:369-372`, `user/voqd/voqd.c:564-565` |

### 5.6 Security hardening

| Area | Implemented current behavior | Operator action and evidence |
|---|---|---|
| Privileges and capabilities | Installer requires root; service units run as root without capability bounding or user drop; capabilities are documented only as future | Keep access restricted; apply systemd hardening only after testing; `scripts/install.sh:92-95`, `etc/systemd/rswitch.service:10-21`, `docs/deployment/Security_Hardening.md:209-230` |
| Locked memory and file limits | Loader calls `setrlimit(RLIMIT_MEMLOCK, infinity)`; unit sets `LimitMEMLOCK=infinity`, `LimitNOFILE=65535`; legacy template uses 65536 | Set equivalent limits for manual runs; `user/loader/rswitch_loader.c:256-270`, `etc/systemd/rswitch.service:20-21`, `docs/deployment/Systemd_Integration.md:30-32` |
| Kernel sysctls | Recommended hardening: disable unprivileged BPF, JIT harden 2, disable kernel IP forwarding, rp_filter, redirects | Apply `/etc/sysctl.d/99-rswitch.conf`; `docs/deployment/Security_Hardening.md:21-48` |
| Management auth | Default config auth disabled and empty password; shipped managed profiles enable auth with `admin`/`rswitch`; startup converts plaintext to per-process salted HMAC-SHA256 when OpenSSL is present, otherwise fallback non-cryptographic mixer; compare uses timing-safe loop | Change profile password before production; `user/mgmt/mgmtd.c:375-475`, `user/mgmt/mgmtd.c:1029-1055`, `user/mgmt/mgmtd.c:1529-1551`, `etc/profiles/l2-simple-managed.yaml:50-59` |
| TLS | mgmtd listens plain HTTP on `http://0.0.0.0:<port>`; no TLS CLI option or config field | Terminate TLS in reverse proxy or isolate management network; `user/mgmt/mgmtd.c:6586-6596`, `user/mgmt/mgmtd.c:6797`, `docs/deployment/Security_Hardening.md:150-169` |
| CORS | `cors_origin` field exists and empty value omits CORS header; profile parser does not parse a `cors_origin` key and CLI exposes no option, so current in-tree deployment cannot set it from profile | Treat legacy `cors_origin` YAML example as stale; `user/mgmt/mgmtd.c:1128-1139`, `user/mgmt/mgmtd.c:1550`, `user/loader/profile_parser.c:1490-1527` |
| Network exposure | Portal binds 8080 inside management namespace; Prometheus exporter default 9417 binds `INADDR_ANY`; no exporter unit is installed by installer | Firewall and bind monitoring exporter only where needed; `user/mgmt/mgmtd.c:6797`, `user/exporter/prometheus_exporter.h:8`, `user/exporter/prometheus_exporter.c:1018-1030`, `scripts/install.sh:705-710` |
| Secrets and killswitch | Installer generates two 64-hex keys with `/dev/urandom`, writes `/etc/rswitch/killswitch.key` mode 600; watcher reads exact two-line format and writes config map; trigger script sends UDP to port 19999 | Protect key file and trigger port; `scripts/install.sh:623-639`, `user/killswitch/rs_killswitch_watchdog.c:73-116`, `scripts/rswitch-killswitch-trigger.sh:7-10`, `scripts/rswitch-killswitch-trigger.sh:57-92` |
| Artifact provenance | Installer clones `RSWITCH_BRANCH` default `dev` and builds locally; no signature or checksum verification of fetched source or binaries | Pin a reviewed commit or tag with `RSWITCH_SRC`; `scripts/install.sh:31-34`, `scripts/install.sh:321-329` |
| Pin cleanup | Loader unpins managed prefixes on clean shutdown; `unload.sh` removes explicit map list; uninstallers differ in unit and DHCP cleanup coverage | Verify no stale pins after crash; `user/loader/rswitch_loader.c:3712-3784`, `user/loader/rswitch_loader.c:3787-3912`, `scripts/unload.sh:25-44`, `Makefile:727-738`, `scripts/uninstall.sh:39-93` |

### 5.7 Performance tuning

| Knob | Current default or constraint | Operational guidance | Evidence |
|---|---|---|---|
| Module set | Profile selects modules; dumb and l2-unmanaged are smallest active pipelines | Remove unnecessary modules before tuning rings or queues | `etc/profiles/dumb.yaml:16-20`, `etc/profiles/l2-unmanaged.yaml:16-21` |
| NIC queues and IRQ affinity | `setup_nic_queues.sh` requires 4+ queues and pins queue 0 IRQ to selected CPU | Match combined queues to cores and avoid CPU 0 for control; `ethtool -L`, `ethtool -G` documented | `scripts/setup_nic_queues.sh:8-17`, `scripts/setup_nic_queues.sh:61-118`, `docs/operations/Performance_Tuning.md:29-72` |
| CPU isolation and NUMA | Not automated; operator GRUB/taskset/numactl | Isolate VOQd and NIC IRQs, keep NIC and CPU on same NUMA node | `docs/operations/Performance_Tuning.md:94-127` |
| Ring and batch tuning | Effective VOQd values are hardcoded 2048/2048/2048/256/100ms; profile fields are parsed but not passed | Treat profile ring/batch/poll tuning as not implemented until loader forwards fields; standalone CLI has no such flags | `user/voqd/voqd.c:414-429`, `user/loader/rswitch_loader.c:3546-3556`, `docs/operations/Performance_Tuning.md:163-180` |
| Offloads | Loader and init disable VLAN/GRO/GSO/TSO/LRO; veth disables checksum/SG/TSO | Keep VLAN split/RX offloads off; optional GRO/LRO off for latency | `user/loader/rswitch_loader.c:3199-3218`, `scripts/rswitch-init.sh:67-71`, `scripts/setup_veth_egress.sh:250-251` |
| Huge pages and memlock | Memlock unlimited in unit and loader; huge pages not automated | Optional hugepages and busy poll sysctls documented, verify kernel support | `user/loader/rswitch_loader.c:256-270`, `docs/operations/Performance_Tuning.md:129-151`, `scripts/setup_nic_queues.sh:143-148` |
| Priority mask | Profile default `0x0C`; standalone default `0x00` | Intercept only queued priorities to keep AF_XDP load low | `user/loader/profile_parser.c:157`, `user/voqd/voqd.c:268-269`, `docs/operations/Performance_Tuning.md:199-215` |

## 6. Lifecycle and Failure Handling

### 6.1 Day-2 operations

| Task | Procedure | Evidence |
|---|---|---|
| Start and status | `systemctl start rswitch`; `systemctl status rswitch rswitch-mgmtd`; `rswitch-init.sh status` shows loader PID, VOQd process, BPF maps, interface XDP status, veth pair | `scripts/rswitch-init.sh:405-450`, `scripts/install.sh:841-893` |
| Stop | `systemctl stop rswitch`; init script sends SIGTERM then SIGKILL, stops VOQd, unloads BPF, destroys veth; loader cleanup detaches XDP, removes manifest and pins, removes management veth | `scripts/rswitch-init.sh:360-390`, `user/loader/rswitch_loader.c:3787-3912`, `etc/systemd/rswitch.service:16` |
| Logs | `journalctl -u rswitch`, `journalctl -u rswitch-mgmtd`, `journalctl -u rswitch-mgmt-sshd`, `journalctl -u rswitch-killswitch`, `journalctl -u rswitch-watchdog`; init writes `/var/log/rswitch/rswitch.log`; VOQd writes `/tmp/rswitch-voqd.log` | `scripts/rswitch-init.sh:11-12`, `user/loader/rswitch_loader.c:3573-3577`, `etc/systemd/rswitch-watchdog.service:8-13` |
| Health checks | `rswitchctl health` runs the shared health checker; `show-pipeline` and `show-stats` inspect maps; `scripts/voqd_check.sh` checks VOQd process, `xsks_map`, `voqd_state_map`, log stats | `user/ctl/rswitchctl.c:1813-1847`, `user/ctl/rswitchctl.c:2211-2227`, `scripts/voqd_check.sh:9-109` |
| Manifest and metadata | Read `/run/rswitch/pipeline_manifest.json` for slots, stages, program IDs, per-interface mode; dump `/sys/fs/bpf/rs_meta` for ABI and capability mask | `user/loader/rswitch_loader.c:3305-3448`, `user/loader/rswitch_loader.c:974-1010` |
| Map and pin inspection | `bpftool prog list`, `bpftool map show`, `bpftool map dump pinned /sys/fs/bpf/rs_progs`, `voqd_state_map`, `rs_meta`; `scripts/verify_pin_paths.sh` checks required core and optional maps | `scripts/verify_pin_paths.sh:24-138`, `scripts/voqd_check.sh:30-57` |
| Hot reload | `scripts/hot-reload.sh reload <module>` finds `rs_progs`, loads new module, verifies stage and atomically updates program array; dry-run `-n`; verify stages; does not rewrite manifest | `scripts/hot-reload.sh:66-87`, `scripts/hot-reload.sh:152-169`, `user/reload/hot_reload.c:312-330`, `user/reload/hot_reload.c:740-770` |
| Upgrade | Stop service, build new tree, copy build and profiles, start, verify health and pipeline; lifecycle state persists under `/var/lib/rswitch` and is restored before pipeline build | `docs/operations/Operations_Guide.md:174-198`, `user/lifecycle/lifecycle.c:764-827`, `user/loader/rswitch_loader.c:4200` |
| Rollback | Stop service, restore previous binaries and profiles from backup, restart, verify pipeline and stats; do not back up ephemeral pins | `docs/operations/Operations_Guide.md:211-225`, `docs/operations/Operations_Guide.md:127-140` |
| Uninstall and teardown | Use generated `<prefix>/uninstall.sh` or `scripts/uninstall.sh`; confirm XDP detach, namespace and veth deletion, unit removal, pin cleanup; `scripts/unload.sh` performs manual detach and pin removal | `scripts/uninstall.sh:39-93`, `scripts/install.sh:727-826`, `scripts/unload.sh:12-46` |

### 6.2 Failure and recovery paths

| Failure or event | Behavior | Recovery | Evidence |
|---|---|---|---|
| Loader signal or normal stop | SIGINT, SIGTERM, SIGHUP set shutdown flag; loader sends `STOPPING=1`, saves lifecycle state, runs cleanup | Service stop or restart; verify pins and namespace removed | `user/loader/rswitch_loader.c:250-254`, `user/loader/rswitch_loader.c:4127-4130`, `user/loader/rswitch_loader.c:4285-4316` |
| Startup failure | Attach or module failure calls cleanup and exits nonzero; systemd `Restart=on-failure` after 5s; after `StartLimitBurst=3` in 60s `OnFailure=rswitch-failsafe.service` | Failsafe bridge provides L2 connectivity and DHCP; inspect journal and loader log | `etc/systemd/rswitch.service:6-19`, `user/loader/rswitch_loader.c:4156-4249`, `scripts/rswitch-failsafe.sh:39-99` |
| Failsafe activation | Failsafe unit conflicts with rswitch, removes XDP, creates `rswitch-br`, enslaves interfaces, starts `dhcpcd` on bridge | Diagnose `rswitch`, stop failsafe before restart; failsafe teardown removes bridge and releases DHCP | `etc/systemd/rswitch-failsafe.service:1-12`, `scripts/rswitch-failsafe.sh:101-152` |
| Watchdog health failure | `rswitch-watchdog -i 10 -r` checks dispatcher/egress programs, required maps, VOQd process, counter progress, module staleness; recovery attempts loader with `RSWITCH_WATCHDOG_IFACES` and mode default `dumb`, restarts `rswitch-voqd`; map failure requires manual action | Enable watchdog when profile-based recovery is acceptable; note relative `./build` paths and no working directory in unit | `user/watchdog/watchdog.c:306-438`, `user/watchdog/watchdog.c:481-557`, `user/watchdog/watchdog.c:568-600`, `etc/systemd/rswitch-watchdog.service:1-16` |
| systemd watchdog ping | Watchdog sends `READY=1` at startup and `WATCHDOG=1` when half of `WATCHDOG_USEC` elapsed; unit `WatchdogSec=30` | Keep watchdog running under systemd; missing pings let systemd restart unit | `user/watchdog/watchdog.c:675-712`, `user/watchdog/watchdog.c:813-839`, `etc/systemd/rswitch-watchdog.service:8-12` |
| VOQd process exit | Loader checks child every 10s, logs death, clears enabled state and continues XDP fast path; VOQd itself sets BYPASS on exit | Restart loader or launch VOQd manually; inspect `/tmp/rswitch-voqd.log` and `voqd_state_map` | `user/loader/rswitch_loader.c:4297-4311`, `user/voqd/voqd.c:564-565`, `scripts/voqd_check.sh:9-27` |
| VOQd degradation | XDP or heartbeat state changes are detected by VOQd; state transitions and failover count logged; mode can fall to BYPASS | Verify `voqd_state_map` mode and `failover_count`; reduce load or restore VOQd | `user/voqd/state_ctrl.c:314-343`, `docs/deployment/VOQd_Setup.md:282-301` |
| Management failure | Loader logs management veth setup failure and continues without management plane; mgmtd wrapper falls back to self-managed namespace; namespace absent after timeout | Check `ip netns`, `mgmt0`, DHCP, XDP_PASS, offloads, journal units | `user/loader/rswitch_loader.c:4259-4262`, `scripts/rswitch-mgmtd-start.sh:149-178`, `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:399-416` |
| Missing profile preset | With no `--profile`, loader tries `./etc/profiles/<mode>.yaml`; on failure sets `use_profile=0` and loads legacy all modules; explicit `--profile` failure exits 1 | Always pass explicit profile path in production | `user/loader/rswitch_loader.c:4058-4092`, `user/loader/rswitch_loader.c:163-164` |
| Hot reload through systemd | `ExecReload` calls `rswitch-init.sh reload`, which invokes `hot-reload.sh` with no arguments; script prints usage and exits nonzero | Use `scripts/hot-reload.sh reload <module>` directly; treat systemd reload as broken in current tree | `etc/systemd/rswitch.service:17`, `scripts/rswitch-init.sh:392-403`, `scripts/hot-reload.sh:20-50` |

## 7. Observability

| Signal or command | Content | Evidence |
|---|---|---|
| `sd_notify` lifecycle | `STATUS=Loading BPF pipeline...`, `READY=1` with status, `STOPPING=1`; compiled under `HAVE_SYSTEMD` | `user/loader/rswitch_loader.c:143-150`, `user/loader/rswitch_loader.c:4143`, `user/loader/rswitch_loader.c:4273`, `user/loader/rswitch_loader.c:4292` |
| Loader stdout and log | Loader prints profile, interfaces, module stages, map FDs, attach mode, virtual interface summary, VOQd command, manifest path; init redirects background loader output to `/var/log/rswitch/rswitch.log` | `scripts/rswitch-init.sh:21-23`, `scripts/rswitch-init.sh:338-345`, `user/loader/rswitch_loader.c:4264-4279` |
| Manifest | `/run/rswitch/pipeline_manifest.json`: schema 1, generated timestamp, ingress slots with stage/program ID/xdp mode, egress slots, interface mode table | `user/loader/rswitch_loader.c:3353-3445` |
| `rswitchctl health` | Exit code matches overall health: 0 healthy, 1 degraded, 2 critical; prints BPF, map, VOQd, counter, uptime, detail lines; JSON option | `user/ctl/rswitchctl.c:1813-1847`, `user/watchdog/watchdog.c:568-600`, `user/watchdog/watchdog.c:626-670` |
| VOQd check script | Process presence, CPU and memory, threads, `xsks_map` entry count, `voqd_state_map` dump, log statistics, error count | `scripts/voqd_check.sh:9-109` |
| Pin checker | Core map presence, optional map hint, legacy `/sys/fs/bpf/rswitch` warning, `rs_` map count | `scripts/verify_pin_paths.sh:24-138` |
| Prometheus exporter | Default port 9417, binds all addresses; exposes port/module/queue/uptime metrics; no unit installed by default | `user/exporter/prometheus_exporter.h:8`, `user/exporter/prometheus_exporter.c:106-131`, `user/exporter/prometheus_exporter.c:1018-1030` |
| Lifecycle state logs | Save and restore log MAC, route, ACL, VOQd counts; state directory `/var/lib/rswitch/` | `user/lifecycle/lifecycle.c:764-827`, `user/loader/rswitch_loader.c:3975-3981` |

## 8. Tests

| Test | Scope | Command or location | Expected result |
|---|---|---|---|
| Build and BPF unit tests | Unit and BPF test binaries | `make test`; `sudo ./test/unit/run_tests.sh` | Builds test binaries; runner requires root, stops active rswitch services, clears `/sys/fs/bpf/*`, runs each module test, restarts services; all pass |
| QinQ e2e redirect | Root plus veth, unshared network namespace | `make test-qinq-e2e`; `test/integration/run_qinq_e2e.sh` | Builds harness, egress object, shim; requires root to unshare netns and attach XDP; all assertions pass; not part of `make test` |
| QinQ CLI smoke | Root plus bpftool and python3, private mount/net namespace and private bpffs | `make test-qinq-cli` | Runs `rsvlanctl` QinQ smoke without touching real `/sys/fs/bpf` |
| Integration suite | Loader, profiles, pipeline, hot reload, VLAN, ACL, route scripts | `make integration-test`; `test/integration/run_all.sh` | Runs seven shell suites and fails if any suite fails |
| Installer profile tests | Profile chooser and YAML presence | `test/integration/test_install.sh` | Checks five chooser profiles exist and chooser mappings; does not include `l2-qinq` |
| Deployment smoke | Lab host with test NICs | `rswitch_loader --profile etc/profiles/dumb.yaml --ifaces <if1,if2>`; `bpftool prog list`; `bpftool map show`; `rswitchctl show-pipeline`; `verify_pin_paths.sh` | Loader attaches and prints mode; core pins exist; pipeline and stats readable |
| Manifest and metadata check | Runtime discovery | `cat /run/rswitch/pipeline_manifest.json`; `bpftool map dump pinned /sys/fs/bpf/rs_meta`; `ip -d link show <iface>` | Manifest lists expected modules and modes; `rs_meta` matches ABI 2.3 capabilities; effective XDP mode matches target |
| Performance benchmarks | BPF test-run benchmarks | `make benchmark`; `test/benchmark/run_all.sh` | Legacy `make test-perf` target does not exist in current Makefile |

## 9. Known Limitations

- `map_pin_namespace` isolates only non-`rs_` module maps. Core `rs_*` maps, dispatcher-owned maps, and QinQ `rs_qinq_*` maps remain flat under `/sys/fs/bpf`; two loaders on one host collide on these pins. Use namespaces only for non-`rs_` projects or isolate instances per host or network namespace; cleanup removes managed names in the namespace directory (`user/loader/rswitch_loader.c:1269-1321`, `user/loader/rswitch_loader.c:3712-3784`, `user/loader/rswitch_loader.c:1310-1321`).
- `verify_pin_paths.sh` checks only flat `/sys/fs/bpf` paths, so optional non-`rs_` maps moved into `/sys/fs/bpf/<namespace>/` are not verified by that script (`scripts/verify_pin_paths.sh:24-89`).
- VOQd profile tuning keys `rx_ring_size`, `tx_ring_size`, `frame_size`, `batch_size`, `poll_timeout_ms`, `busy_poll`, and `cpu_affinity` are parsed but not forwarded; effective values come from `voqd_init` constants (`user/loader/profile_parser.c:159-166`, `user/loader/rswitch_loader.c:3546-3556`, `user/voqd/voqd.c:414-429`).
- The systemd template profile default `default.yaml` does not exist in `etc/profiles/`; `install.sh` substitutes the chosen profile, but direct use of the template fails unless profile and interfaces are overridden (`etc/systemd/rswitch.service:22-24`, `scripts/install.sh:497-521`).
- `rswitch-init.sh reload` passes no arguments to `hot-reload.sh`, so `systemctl reload rswitch` fails usage; module reload requires `hot-reload.sh reload <module>` (`scripts/rswitch-init.sh:392-403`, `scripts/hot-reload.sh:20-50`).
- `install.sh` enables `rswitch`, `rswitch-mgmtd`, `rswitch-mgmt-sshd`, `rswitch-killswitch` but not `rswitch-watchdog` or `rswitch-failsafe`; watchdog recovery uses relative `./build` paths and mode default `dumb`, so profile-based recovery is not guaranteed from arbitrary systemd working directories (`scripts/install.sh:705-710`, `user/watchdog/watchdog.c:481-519`).
- The installer apt package list omits `libssl-dev` and Fedora/RHEL lists lack OpenSSL development package, while `rswitch-mgmtd` links `-lcrypto`; install may fail on minimal hosts despite legacy Installation commands showing `libssl-dev` (`scripts/install.sh:186-199`, `scripts/install.sh:224-270`, `Makefile:301-310`).
- No image, binary, or source signature verification exists in `install.sh`; it clones default branch `dev` unless overridden and builds locally (`scripts/install.sh:31-34`, `scripts/install.sh:321-329`).
- Lab scripts `rswitch_start.sh` and `rswitch_diag.sh` hardcode `/home/jzzn/dev/rswitch`, `enp3s0` to `enp5s0`, and `rc-local.service`; they are not portable deployment tools (`scripts/rswitch_start.sh:13-15`, `scripts/rswitch_diag.sh:36`, `scripts/rswitch_diag.sh:67`).
- `scripts/load.sh --mode` is labeled XDP mode but passes loader `--mode`, which selects profile presets; XDP mode cannot be selected by this loader CLI (`scripts/load.sh:23`, `scripts/load.sh:47-50`, `scripts/load.sh:103`, `user/loader/rswitch_loader.c:3949-3956`).

### Stale legacy claims corrected by source

| Legacy claim | Current source reality | Evidence |
|---|---|---|
| `Systemd_Integration.md` says service uses `Type=forking`, `sd_notify` is planned, watchdog is not implemented | Unit uses `Type=notify`; loader sends `READY=1` and `STOPPING=1`; separate watchdog unit uses `Type=notify` and `WatchdogSec=30`, watchdog sends `READY=1` and `WATCHDOG=1` | `docs/deployment/Systemd_Integration.md:166-176`, `docs/deployment/Systemd_Integration.md:263-296`, `etc/systemd/rswitch.service:11`, `user/loader/rswitch_loader.c:4273`, `etc/systemd/rswitch-watchdog.service:8-10`, `user/watchdog/watchdog.c:816-838` |
| `Systemd_Integration.md` presents a `Type=simple` service and `rswitch-nic.service` | Installed unit is generated from `rswitch-init.sh` flow with `Type=notify`, failsafe pre-stop, management and killswitch `Wants`; no `rswitch-nic.service` is installed by installer | `docs/deployment/Systemd_Integration.md:17-40`, `etc/systemd/rswitch.service:1-27`, `scripts/install.sh:497-525` |
| `Operations_Guide.md` calls `systemctl status ... rswitch-voqd` and checks `expected_voqd_mode` | No `rswitch-voqd.service` exists; VOQd is a loader child, logs to `/tmp/rswitch-voqd.log`; state is in `voqd_state_map` | `docs/operations/Operations_Guide.md:11`, `docs/operations/Operations_Guide.md:53-59`, `user/loader/rswitch_loader.c:3563-3606` |
| `Security_Hardening.md` says SHA-256 hashing, `constant_time_compare`, `explicit_bzero`, configurable `cors_origin`, localhost-only 9417, `rswitch-voqd` journal | Code uses salted HMAC-SHA256 with OpenSSL else fallback, `timing_safe_compare`, no `explicit_bzero` found; no profile parser key for `cors_origin`; exporter binds `INADDR_ANY`; VOQd has no unit | `docs/deployment/Security_Hardening.md:92-102`, `docs/deployment/Security_Hardening.md:104-117`, `docs/deployment/Security_Hardening.md:239-270`, `user/mgmt/mgmtd.c:375-475`, `user/mgmt/mgmtd.c:1128-1139`, `user/loader/profile_parser.c:1490-1527`, `user/exporter/prometheus_exporter.c:1018-1030` |
| `VOQd_Setup.md` implies full YAML ring/CPU tuning and a `-q` software queue option with profile fields forwarded | Loader forwards only `-i`, `-p`, `-m`, `-P`, `-s -S 10`, `-z`, `-q/-Q`; data-plane tuning is hardcoded in `voqd_init` | `docs/deployment/VOQd_Setup.md:71-85`, `docs/deployment/VOQd_Setup.md:185-230`, `user/loader/rswitch_loader.c:3532-3556`, `user/voqd/voqd.c:414-429` |
| `Physical_Machine_Native_XDP_Deployment.md` names `rswitch-killswitch-watchdog.service` | Actual unit is `rswitch-killswitch.service` | `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:148-162`, `etc/systemd/rswitch-killswitch.service:1-16`, `scripts/install.sh:606-621` |
| Legacy profile counts say 5 active profiles or 18 YAML profiles | Active directory has 6 profiles including `l2-qinq.yaml`; archive has 21 files; installer chooser still offers only 5 | `etc/profiles/l2-qinq.yaml:28-66`, `etc/profiles/archive/`, `scripts/install.sh:466-486`, `docs/spec/SUPERSEDED_MAP.md:29` |
| README suggests `scripts/unpin_maps.sh`, `scripts/voqd_check.sh` plus manual `pkill`, and `test-perf` in tuning guide | `unpin_maps.sh` does not exist, loader unpins on cleanup; `voqd_check.sh` exists; `make test-perf` target does not exist, use `make benchmark` | `README.md:263-277`, `scripts/voqd_check.sh:9-109`, `user/loader/rswitch_loader.c:3787-3912`, `docs/operations/Performance_Tuning.md:282-286`, `Makefile:658-660` |
| `Performance_Tuning.md` documents `--xdp-mode skb` | Loader has no `--xdp-mode` flag; `--mode` is profile preset and `scripts/load.sh` misuse does not set XDP mode | `docs/operations/Performance_Tuning.md:11-25`, `user/loader/rswitch_loader.c:3947-3956`, `scripts/load.sh:23` |
| `Installation.md` says installer chooser always has 5 profiles and README limitation table calls some parsed profile features planned | QinQ `l2-qinq.yaml` is active but not offered; per-module `config:` and optional module mappings are implemented by parser and loader | `docs/deployment/Installation.md:178-187`, `etc/profiles/l2-qinq.yaml:28-66`, `user/loader/profile_parser.c:504-672`, `user/loader/rswitch_loader.c:2132-2182` |

## 10. References

- Superseded legacy documents for this area (see `docs/spec/SUPERSEDED_MAP.md`): `docs/deployment/Installation.md`, `docs/deployment/NIC_Configuration.md`, `docs/deployment/Systemd_Integration.md`, `docs/deployment/VOQd_Setup.md`, `docs/deployment/Security_Hardening.md`, `docs/operations/Operations_Guide.md`, `docs/operations/Performance_Tuning.md`, `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md`.
- Build and install sources: `Makefile`, `scripts/install.sh`, `scripts/uninstall.sh`, `scripts/build.sh`, `scripts/load.sh`, `scripts/unload.sh`, `scripts/hot-reload.sh`, `scripts/rswitch-init.sh`, `scripts/setup_veth_egress.sh`, `scripts/rswitch-mgmtd-start.sh`, `scripts/rswitch_start.sh`, `scripts/verify_pin_paths.sh`, `scripts/setup_nic_queues.sh`, `scripts/rswitch-failsafe.sh`, `scripts/rswitch-dev-deploy.sh`, `scripts/rswitch-killswitch-trigger.sh`.
- Service and configuration sources: `etc/systemd/*.service`, `etc/profiles/*.yaml`, `etc/profiles/archive/`.
- Runtime sources: `user/loader/rswitch_loader.c`, `user/loader/profile_parser.c`, `user/loader/aux_hooks.c`, `user/mgmt/mgmtd.c`, `user/mgmt/mgmt_iface.c`, `user/voqd/voqd.c`, `user/voqd/state_ctrl.c`, `user/watchdog/watchdog.c`, `user/killswitch/rs_killswitch_watchdog.c`, `user/exporter/prometheus_exporter.c`, `user/lifecycle/lifecycle.c`, `user/reload/hot_reload.c`.
- Related specifications: [03. ABI and Module Interface](03-ABI-AND-MODULE-INTERFACE.md), [04. Control Plane Maps and Lifecycle](04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md), [06. Configuration and Profile Schema](06-CONFIGURATION-AND-PROFILE-SCHEMA.md), [07. Management, Observability, and Tools](07-MANAGEMENT-OBSERVABILITY-TOOLS.md), [09. Testing and Verification](09-TESTING-AND-VERIFICATION.md), [10. Troubleshooting and Known Issues](10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md), [11. QinQ Module](11-QINQ-MODULE.md), [12. Aux XDP Hooks and Extensions](12-AUX-XDP-HOOKS-AND-EXTENSIONS.md).
- Source maintenance notes: `docs/development/MAP_PINNING.md`, `docs/development/Platform_Architecture.md`, `docs/deployment/Management_Portal.md`, `README.md`.
