# 10. Troubleshooting and Known Issues (`2.2.0`)

> **Authoritative baseline**: `VERSION = 2.2.0` (`f25a15d`)
> **Source scope**: `user/loader/rswitch_loader.c`, `user/loader/profile_parser.c`, `user/reload/hot_reload.c`, `user/voqd/voqd.c`, `user/voqd/state_ctrl.c`, `bpf/core/afxdp_common.h`, `bpf/core/dispatcher.bpf.c`, `bpf/core/egress.bpf.c`, `bpf/modules/*.bpf.c`, `bpf/modules/qinq_map.h`, `user/killswitch/rs_killswitch_watchdog.c`, `user/mgmt/mgmtd.c`, `user/tools/rsdiag.c`, `sdk/include/rswitch_abi.h`, `sdk/include/rswitch_helpers.h`, `sdk/include/rswitch_killswitch.h`, `scripts/*.sh`, `etc/systemd/*.service`, `Makefile`, `test/unit/*`, `test/integration/*`, `docs/development/DEGRADATION.md`, `docs/development/Dev_Safety_Mechanism.md`, `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md`
>
> **Single source of truth**: repository source (`file:line`); legacy documents are tracked in `docs/spec/SUPERSEDED_MAP.md`.

---

**Evidence convention**: cite source inline as `path/to/file.c:123` or `path/to/file.c:123-145`. Every behavior statement must trace to the current tree; if code and legacy docs disagree, source code and this spec win.

## 1. Overview

This document is the operator and developer recovery guide for the `2.2.0` tree. It maps symptoms to likely causes, diagnostic commands, source evidence, and fixes across build, loader startup, XDP attach and mode selection, drop and tail-call inspection, pin lifecycle, hot reload, profile inheritance, VOQd degradation, management authentication, systemd and watchdog behavior, and the developer killswitch. It also lists current limitations and corrects stale claims in legacy documentation.

The legacy file named in task notes as `docs/troubleshooting/Troubleshooting.md` does not exist. The authoritative legacy troubleshooting document is `docs/usage/Troubleshooting.md` (`docs/spec/SUPERSEDED_MAP.md:47`, `docs/spec/SUPERSEDED_MAP.md:59`).

| Triage principle | Rule | Evidence |
|---|---|---|
| Source wins | When legacy prose conflicts with `file:line`, use source and this spec | `docs/spec/SUPERSEDED_MAP.md:59-61` |
| Verify effective state | Attach success is not mode correctness; check `bpftool net` and `ip -d link` | `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:362-374` |
| Stop competing loaders | Flat `rs_*` pins and global cleanup are shared across loaders | `user/loader/rswitch_loader.c:1287-1294`, `user/loader/rswitch_loader.c:3712-3784` |
| Preserve evidence before cleanup | Read `rs_meta`, manifest, drop stats, and logs before `unload.sh` or `rm` | `user/loader/rswitch_loader.c:1025-1061`, `user/loader/rswitch_loader.c:3305-3448`, `user/tools/rsdiag.c:562-576` |
| Warn before destructive tests | Unit runner stops services and clears `/sys/fs/bpf/*` | `test/unit/run_tests.sh:19-30`, `test/unit/run_tests.sh:55-58` |

## 2. Architecture

The diagnostic flow separates build-time, load-time, attach-time, and runtime failures. Each domain has a primary evidence source so an operator can avoid treating a driver or pin issue as a forwarding bug.

```mermaid
flowchart LR
    A["Symptom"] --> B{"Failure domain"}
    B -->|build| C["make / vmlinux / compiler guards"]
    B -->|startup| D["loader logs / discovery / ABI / profile"]
    B -->|attach| E["bpftool net / ip -d link / xdp_devmap_xmit"]
    B -->|datapath| F["drop stats / manifest / rsdiag"]
    B -->|runtime services| G["systemctl / journald / mgmtd / killswitch"]
    C --> H["Fix and rebuild"]
    D --> H
    E --> H
    F --> H
    G --> H
```

| Failure domain | First evidence | Key source |
|---|---|---|
| Build and ABI layout | Compiler error, deprecation warning, `_Static_assert` | `Makefile:126-146`, `sdk/include/rswitch_abi.h:119`, `sdk/include/rswitch_abi.h:336-339` |
| Profile and module selection | Loader stdout and `--verbose` discovery lines | `user/loader/rswitch_loader.c:601-697`, `user/loader/rswitch_loader.c:4058-4098` |
| ABI negotiation | `ABI REJECT` or `ABI accept` log lines | `user/loader/rswitch_loader.c:377-399` |
| Stage and dependency validation | `Stage conflict`, `requires`, `Dependency cycle` | `user/loader/rswitch_loader.c:522-543`, `user/loader/rswitch_loader.c:727-789` |
| XDP attach and mode | Loader attach line, `bpftool net show dev`, `ip -d link show` | `user/loader/rswitch_loader.c:3460-3493`, `user/loader/rswitch_loader.c:3281-3288` |
| Tail calls and drops | `rs_drop_stats_map`, `rsdiag dump --view reason`, manifest | `sdk/include/rswitch_helpers.h:486-536`, `user/tools/rsdiag.c:837-924` |
| Runtime services | `systemctl status`, `journalctl -u <unit>`, `voqd_state_map` | `etc/systemd/rswitch.service:1-27`, `user/voqd/state_ctrl.c:315-344` |

## 3. Interfaces

### 3.1 Operator and diagnostic surfaces

| Interface | Direction | Contract | Evidence |
|---|---|---|---|
| `rswitch_loader` CLI | Operator to loader | `-i/--ifaces`, `-m/--mode`, `-p/--profile`, `--pin-namespace`, `-v`, `-h`; `--ifaces` required | `user/loader/rswitch_loader.c:4013-4052`, `user/loader/rswitch_loader.c:4100-4110` |
| `rswitch_loader` verbose discovery | Loader to stdout | Prints profile, discovered modules, stages, dependencies, and loaded modules | `user/loader/rswitch_loader.c:647-677`, `user/loader/rswitch_loader.c:4058-4068` |
| `hot_reload` CLI | Operator to reload tool | `reload`, `unload`, `list`, `verify`; options `-p`, `--pin-namespace`, `-n/--dry-run`, `-v` | `user/reload/hot_reload.c:1084-1117`, `user/reload/hot_reload.c:1119-1283` |
| `scripts/hot-reload.sh` | Operator wrapper | Finds `rs_progs` FD using `bpftool`, then invokes `build/hot_reload` | `scripts/hot-reload.sh:65-87`, `scripts/hot-reload.sh:152-169` |
| `rsdiag` | Operator to diagnostic tool | `start` selects programs, `status`, `dump --view matrix`, `dump --view reason`, `dump --view diff`, `dump --diag-live` | `user/tools/rsdiag.c:562-576`, `user/tools/rsdiag.c:1158-1174` |
| `rsdiag` drop reason view | Tool to `rs_drop_stats_map` | Aggregates per-CPU drop counts by reason, stage, and module; `--top N` limits rows | `user/tools/rsdiag.c:837-924` |
| `/run/rswitch/pipeline_manifest.json` | Loader to tools | Atomic JSON manifest with schema version, ingress, egress, and interfaces | `user/loader/rswitch_loader.c:3305-3448` |
| `/sys/fs/bpf/rs_meta` | Loader to tools | Single-entry `rs_abi_meta` map with ABI version and capability bits | `sdk/include/rswitch_abi.h:111-119`, `user/loader/rswitch_loader.c:974-1010` |
| `scripts/unload.sh` | Operator cleanup | Detaches XDP from interfaces, removes listed pins, removes legacy `qinq_config_map` | `scripts/unload.sh:14-44` |
| `scripts/verify_pin_paths.sh` | Operator verification | Checks core maps, optional maps, stale `/sys/fs/bpf/rswitch` directory, `bpftool` count | `scripts/verify_pin_paths.sh:25-52`, `scripts/verify_pin_paths.sh:95-137` |
| `systemctl` units | Operator to services | `rswitch.service`, `rswitch-mgmtd.service`, `rswitch-mgmt-sshd.service`, `rswitch-killswitch.service`, `rswitch-watchdog.service` | `etc/systemd/rswitch.service:1-27`, `etc/systemd/rswitch-killswitch.service:1-16` |
| Management API | Client to mgmtd | `/api/auth/login`, `/api/auth/logout`, session cookie `rs_session`; other APIs require auth when enabled | `user/mgmt/mgmtd.c:6403-6415`, `user/mgmt/mgmtd.c:900-979` |
| Killswitch trigger script | Operator to device | Sends one raw 32-byte key as UDP payload to port 19999 by default | `scripts/rswitch-killswitch-trigger.sh:44-102` |
| `scripts/rswitch_diag.sh` | Operator convenience | Startup diag script, but hardcodes `enp3s0` to `enp5s0` and `rc-local.service` | `scripts/rswitch_diag.sh:33-44`, `scripts/rswitch_diag.sh:65-71`, `scripts/rswitch_diag.sh:102-105` |

### 3.2 Error and boundary interfaces

| Interface | Direction | Contract | Evidence |
|---|---|---|---|
| `rs_record_drop(ctx, rctx, reason)` | Module call | Sets `drop_reason` and `action = XDP_DROP`; increments `rs_drop_stats_map` and `rs_obs_stats_map` unless `RS_NO_OBS_MAPS` | `sdk/include/rswitch_helpers.h:486-536` |
| `RS_IS_PIPELINE_ACTIVE()` | Module call | Zero-key lookup on `rs_ctx_map`; false when pipeline is absent or uninitialized | `sdk/include/rswitch_helpers.h:344-353` |
| `RS_TAIL_CALL_NEXT` / `RS_TAIL_CALL_EGRESS` | Module call | Guard `call_depth < 32`; ingress advances `next_prog_id`; egress looks up next slot in `rs_prog_chain` | `sdk/include/rswitch_helpers.h:355-382` |
| `RS_TAIL_CALL_NEXT_OR_DROP` / `RS_TAIL_CALL_EGRESS_OR_DROP` | Module call | On tail-call fallthrough records `RS_DROP_TAILCALL_FAIL` and returns `XDP_DROP` | `sdk/include/rswitch_helpers.h:538-558` |
| Dispatcher tail-call fallback | Core XDP ingress | No pipeline passes with `XDP_PASS`; failed first tail call records `RS_DROP_TAILCALL_FAIL` and returns `XDP_DROP` | `bpf/core/dispatcher.bpf.c:255-285` |
| Egress core fallback | Core XDP egress | Missing egress chain or failed egress tail call returns `XDP_PASS` | `bpf/core/egress.bpf.c:135-161` |
| QinQ owner binding | Loader pre-load | `egress_qinq` binds `rs_qinq_*` maps to pinned ingress instances; missing pin fails module load | `user/loader/rswitch_loader.c:1239-1267`, `user/loader/rswitch_loader.c:1423-1429` |
| Hot-reload ABI gate | Reload pre-swap | Rejects major mismatch and newer minor before loading object | `user/reload/hot_reload.c:199-224` |
| Killswitch state latch | BPF to watchdog | Monotonic action latch, no packet drop, always continues pipeline | `bpf/modules/killswitch.bpf.c:59-69`, `bpf/modules/killswitch.bpf.c:115-117` |

## 4. Data Structures

| Structure / field | Type / size | Meaning | Evidence |
|---|---|---|---|
| `rs_ctx.error` | `__u32` | Internal error code, zero means none; also set by modules and dispatcher | `sdk/include/rswitch_abi.h:323-325` |
| `rs_ctx.drop_reason` | `__u32` | Last recorded drop reason; `0` means none | `sdk/include/rswitch_abi.h:324-325`, `sdk/include/rswitch_abi.h:384-443` |
| `rs_ctx.action` | `__u8` | Current XDP action value | `sdk/include/rswitch_abi.h:319` |
| `rs_ctx.next_prog_id`, `rs_ctx.call_depth` | `__u32` each | Tail-call slot and depth counter, limit `32` | `sdk/include/rswitch_abi.h:327-329`, `sdk/include/rswitch_helpers.h:359-365` |
| `rs_drop_stats_key` | `__u32 ifindex`, `rxq`, `pipeline_id`, `profile_id`, `stage_id`, `module_id`, `reason` | Drop accounting key; the `reason` field carries `enum rs_drop_reason` | `sdk/include/rswitch_obs.h:75-84` |
| `rs_drop_stats_val` | `__u64 packets` | Per-CPU drop count value | `sdk/include/rswitch_obs.h:86-88` |
| `enum rs_drop_reason` | `0-255` ranges | `RS_DROP_TAILCALL_FAIL = 97`, `RS_DROP_UNHANDLED = 101`, user range `128-255` | `sdk/include/rswitch_abi.h:384-443` |
| `rs_abi_meta` | 48 bytes | `abi_major`, `abi_minor`, `capabilities`, `reserved`, `version[32]` | `sdk/include/rswitch_abi.h:111-119` |
| `voqd_state` | 48 bytes aligned | `running`, `prio_mask`, `mode`, `last_heartbeat_ns`, `failover_count`, `overload_drops`, `flags` | `bpf/core/afxdp_common.h:53-63` |
| `voqd_mode` | enum | `BYPASS = 0`, `SHADOW = 1`, `ACTIVE = 2` | `bpf/core/afxdp_common.h:65-70` |
| `rs_killswitch_state` | 24 bytes | `action`, `trigger_ifindex`, `trigger_ts`, `trigger_count`, `pad` | `sdk/include/rswitch_killswitch.h:41-47` |
| `rs_killswitch_cfg` | 72 bytes | `udp_port`, `stop_key[32]`, `reboot_key[32]`, `enabled`, `pad[5]` | `sdk/include/rswitch_killswitch.h:54-60` |
| `rs_profile_module_entry` | source/config mapping | `name`, `stage_override`, `optional`, `condition`, `config[16]` | `user/loader/profile_parser.h:139-146`, `user/loader/profile_parser.h:29-32` |
| `struct rs_qinq_config.pad` | `__u16` | Alignment padding; written zero, never repurposed | `sdk/include/rswitch_abi.h:252-257`, `docs/development/ABI_POLICY.md:85-87` |

## 5. Configuration

| Key / field | Default | Values / constraints | Evidence |
|---|---|---|---|
| `settings.map_pin_namespace` | empty (flat `/sys/fs/bpf`) | Non-empty, below 64 chars, `[A-Za-z0-9_-]`; CLI `--pin-namespace` overrides profile | `user/loader/profile_parser.c:104-122`, `user/loader/profile_parser.c:284-288`, `user/loader/rswitch_loader.c:4094-4098` |
| `ingress:` / `egress:` module entry `optional`, `condition`, `stage`, `config` | `optional=0`, `stage_override=-1`, empty config | Conditions: `debug_mode`/`debug`, `stats_enabled`, `ringbuf_enabled`, `mac_learning`, `vlan_enforcement`; config pairs written to `rs_module_config_map` | `user/loader/profile_parser.c:594-654`, `user/loader/rswitch_loader.c:491-520`, `user/loader/rswitch_loader.c:2132-2182` |
| `extends` | empty | Parent path; depth above 3 returns `-ELOOP`; relative path resolved from child directory | `user/loader/profile_parser.c:35`, `user/loader/profile_parser.c:419-465` |
| `voqd_config.mode` | `0` (`BYPASS`) | `0=BYPASS`, `1=SHADOW`, `2=ACTIVE`; active enables AF_XDP | `user/loader/profile_parser.c:153-171`, `user/voqd/voqd.c:307-317`, `user/voqd/voqd.c:406-412` |
| `voqd_config.prio_mask` | `0x0C` | Bitmask of priorities intercepted by `afxdp_redirect` | `user/loader/profile_parser.c:157`, `bpf/modules/afxdp_redirect.bpf.c:295-299` |
| `voqd_config.enable_sw_queues`, `sw_queue_depth` | `0`, `1024` | Software queue simulation; `-q` and `-Q` passed to VOQd | `user/loader/profile_parser.c:168-171`, `user/loader/rswitch_loader.c:3538-3544` |
| `management.auth_enabled` | `0` | Boolean; CLI `-u` or `-P` also enables auth | `user/loader/profile_parser.c:179`, `user/loader/profile_parser.c:1515-1527`, `user/mgmt/mgmtd.c:6786-6793` |
| `management.auth_password` | empty | Plain text in profile, hashed at runtime; `auth_password[0]` empty rejects login | `user/loader/profile_parser.c:179`, `user/mgmt/mgmtd.c:461-474`, `user/mgmt/mgmtd.c:1035-1038` |
| `management.session_timeout`, `rate_limit_max_fails`, `rate_limit_lockout_sec` | `3600`, `5`, `300` | Session expiry seconds; login failures before lockout; lockout seconds | `user/loader/profile_parser.c:180-182`, `user/mgmt/mgmtd.c:883-898`, `user/mgmt/mgmtd.c:1068-1075` |
| Killswitch UDP port and key path | `19999`, `/etc/rswitch/killswitch.key` | Configurable in watchdog CLI; key file is two 64-character hex lines | `sdk/include/rswitch_killswitch.h:18-33`, `user/killswitch/rs_killswitch_watchdog.c:73-116`, `user/killswitch/rs_killswitch_watchdog.c:214-230` |
| VOQd heartbeat timeout and overload threshold | `5s`, `1000` | Heartbeat timeout constants in `bpf/core/afxdp_common.h`; overload counter triggers BYPASS | `bpf/core/afxdp_common.h:77-79` |
| Service resource limits | `LimitMEMLOCK=infinity`, `LimitNOFILE=65535` | Set on `rswitch.service`; loader also raises `RLIMIT_MEMLOCK` to infinity | `etc/systemd/rswitch.service:18-24`, `user/loader/rswitch_loader.c:256-270` |

## 6. Lifecycle and Failure Handling

### 6.1 Build failures

| Symptom | Likely cause | Diagnostic / evidence | Fix / mitigation |
|---|---|---|---|
| `make` fails on missing library or header | Missing clang/LLVM, libbpf headers, libxdp, libsystemd, sqlite3, or OpenSSL | Makefile hardcodes include/lib paths under `/usr/local/bpf` and `../external/libbpf/src`; links `-lsystemd`, `-lsqlite3`, `-lcrypto` | `Makefile:15-23`, `Makefile:200-205`, `Makefile:300-310` | Install build dependencies and `pkg-config` packages; initialize submodules |
| `bpftool not found` or `/sys/kernel/btf/vmlinux not found` during `make vmlinux` | `bpftool` not installed or kernel lacks BTF | `Makefile:6` and `scripts/gen_vmlinux.sh:12-26` check both | Install `linux-tools-$(uname -r)` or pass `BPFTOOL=...`; use a kernel with `CONFIG_DEBUG_INFO_BTF=y` |
| `typedef redefinition with different types` | Module includes system headers that conflict with `vmlinux.h` | Legacy `docs/usage/Troubleshooting.md:241-245` is stale and recommends deprecated `rswitch_bpf.h` | Include `rswitch_module.h` only; do not include `<linux/if_ether.h>` and similar headers in BPF code |
| Deprecation warnings for `uapi.h`, `rswitch_bpf.h`, `map_defs.h`, or `module_abi.h` | Legacy header included | Each emits `#warning` and points to `rswitch_module.h` or `rswitch_maps.h` | `sdk/include/uapi.h:11`, `sdk/include/rswitch_bpf.h:5`, `sdk/include/map_defs.h:12`, `sdk/include/module_abi.h:14` | Replace with `#include <rswitch_module.h>` and, if maps are needed, `#include <rswitch_maps.h>` |
| `_Static_assert` failure in `rs_abi_meta`, `rs_ctx`, or QinQ profile asserts | ABI layout or reserved partition was edited, or module and loader headers are mismatched | Guards: `sizeof(rs_abi_meta) == 48`, `rs_ctx` reserved tail checks, QinQ direction and cap checks | `sdk/include/rswitch_abi.h:119`, `sdk/include/rswitch_abi.h:336-339`, `user/loader/profile_parser.c:37-41` | Do not repurpose `pad[]` or `reserved[]`; rebuild from the matching tree and verify SDK headers |
| Loader build fails with missing `-lsystemd` | `libsystemd-dev` not installed; loader compiles with `-DHAVE_SYSTEMD` | `Makefile:202-205` | Install `libsystemd-dev` or adjust build intentionally; do not silently drop notify support in production |
| `make` fails linking VOQd with `xsk.h` or `-lxdp` | `libxdp` unavailable; VOQd compiles `-DHAVE_LIBBPF_XSK` and links `LIBXDP_LIBS` | `Makefile:21-23`, `Makefile:216-225`, fallback stub at `user/voqd/afxdp_socket.c:415-428` | Install `libxdp-dev`; without it VOQd only supports SHADOW/metadata mode |

### 6.2 Loader startup failures

| Symptom | Likely cause | Diagnostic / evidence | Fix / mitigation |
|---|---|---|---|
| `Failed to load profile: <path>` | Missing file, parser error, invalid Q inQ syntax, or line over 1023 data chars | Parser uses 1024-byte `fgets` buffer; explicit `--profile` failure returns exit 1; parser frees partial profile on error | `user/loader/profile_parser.c:31`, `user/loader/profile_parser.c:1725-1812`, `user/loader/rswitch_loader.c:4058-4064` | Run with `-v`; use 2-space indentation, no tabs, quoted translation pairs, and verify `--profile` path |
| Legacy symptom `Failed to load profile: voqd_config not found` | Stale legacy message; `voqd_config` is optional and defaults apply | `parse_voqd_config` is only invoked if the top-level key exists; defaults are set by `profile_init` | `docs/usage/Troubleshooting.md:142-149`, `user/loader/profile_parser.c:153-171`, `user/loader/profile_parser.c:1781-1783` | Do not add `voqd_config` just to satisfy a parser error; inspect the actual error line |
| `ABI REJECT: module ... requires ABI ...; rebuild (major mismatch)` | Module compiled against a different ABI major, including legacy bare value `1` decoded as `1.0` | Loader rejects major mismatch and refuses pipeline when module is referenced, is `egress_final`, or profile-less mode | `user/loader/rswitch_loader.c:377-388`, `user/loader/rswitch_loader.c:680-697` | Rebuild everything with matching SDK headers: `make clean && make`; re-run `make install-sdk` for external modules |
| `ABI REJECT` for newer minor | Module built against a newer minor than platform | Rule: `mod_minor > plat_minor` rejected; older minor accepted with DEBUG note | `user/loader/rswitch_loader.c:390-399` | Rebuild module against platform headers or upgrade loader |
| `Module X requires Y, which is not loaded` | Dependency declared in `.rodata.moddep` but provider absent from selected profile | Dependency validation rejects missing dependency, empty dependency, self dependency, too many dependencies, and cycles | `user/loader/rswitch_loader.c:721-750`, `user/loader/rswitch_loader.c:787` | Add provider to profile; ensure provider stage is earlier than dependent; loader warns if stage order is wrong |
| `Dependency cycle detected across discovered modules` | Circular `.rodata.moddep` graph | Kahn topological check compares `topo_count` with module count | `user/loader/rswitch_loader.c:768-789` | Remove one dependency or split modules; check `RS_DEPENDS_ON` declarations |
| `Invalid ingress stage` or `Invalid egress stage` | Compiled or overridden stage outside valid ranges | Ingress valid `10-99` or `200-299`; egress valid `100-199` or `400-499` | `user/loader/rswitch_loader.c:522-543` | Fix `RS_DECLARE_MODULE` stage or profile `stage:` override |
| `Stage conflict: modules A and B both use stage N` | Two selected modules share the same hook and effective stage | Discovery checks conflicts only within same hook | `user/loader/rswitch_loader.c:629-637` | Remove one module or assign distinct stage; note `lldp` and `lacp` both declare stage `11` and conflict if co-loaded |
| `egress_qinq requires the qinq ingress module in the profile (map not pinned)` | `egress_qinq` selected without ingress `qinq`, or owner pin missing | Loader binds QinQ maps before egress object load and aborts on missing pin | `user/loader/rswitch_loader.c:1239-1267`, `user/loader/rswitch_loader.c:1423-1429`, `user/loader/rswitch_loader.c:1379-1382` | Add `qinq` to ingress list; loader loads in stage order so owner `qinq` stage 21 loads before `egress_qinq` stage 185 |
| `profile enables vlan_mode qinq but the 'qinq' module is not loaded` | Profile has QinQ ports but `qinq` absent, or a pinned object predates ABI 2.2 and lacks TPID/xlate maps | `configure_qinq` opens config/TPID/xlate/untag maps and fails naming the missing map | `user/loader/rswitch_loader.c:2023-2190` | Load current `qinq.bpf.o`; rebuild; include `qinq` in profile |
| `profile uses QinQ 2.3 features but ... rs_qinq_untag_map ...` | Profile sets `untagged_c_vlan` but `rs_qinq_untag_map` is absent, or a loaded QinQ module is ABI minor < 3 | `configure_qinq` opens `rs_qinq_untag_map`; loader gates 2.3 features on module ABI minor >= 3 | `user/loader/rswitch_loader.c:2092-2125`, `user/loader/rswitch_loader.c:2158-2190` | Rebuild/load current `qinq.bpf.o` (ABI 2.3) and include `qinq` in the profile |
| S-VLAN translation does not match the port s_vlan | `s_vlan_translate_in` entry `to` != `s_vlan`, or `s_vlan_translate_out` entry `from` != `s_vlan` | Loader validates endpoints and rejects the profile | `user/loader/rswitch_loader.c:1989-1998` | Set ingress S `to` and egress S `from` to the port `s_vlan` |
| `untagged_c_vlan %d is outside the C-VLAN range %d-%d` | `untagged_c_vlan` outside `[c_vlan_start, c_vlan_end]` | `configure_qinq` validation rejects | `user/loader/rswitch_loader.c:1916-1919` | Pick an untagged C-VLAN inside the configured range or widen the range |
| `ABI REJECT` for QinQ module minor < 3 with 2.3 features | Profile uses untagged provisioning or S translation but loaded `qinq`/`egress_qinq` module was built with minor < 3 | Loader gates on loaded module ABI minor | `user/loader/rswitch_loader.c:2098-2125` | Rebuild modules with current headers (ABI 2.3) |
| `Failed to load module X` | BPF verifier rejection, missing BTF field, bad map reuse, or invalid program section | `load_modules` logs error and closes object; note it then continues and can return success with module missing | `user/loader/rswitch_loader.c:1394-1400`, `user/loader/rswitch_loader.c:1469-1476`, `user/loader/rswitch_loader.c:1486-1491` | Use `-v`, inspect dmesg and verifier output; verify manifest contains expected modules; never assume loader exit 0 means all profile modules loaded |
| `-i/--ifaces required` or `No valid interfaces specified` | Missing or invalid interface list; max 64 entries | Interface parser accepts names or numeric ifindex; count limit enforced | `user/loader/rswitch_loader.c:4100-4110`, `user/loader/rswitch_loader.c:3915-3942` | Pass existing interface names or numeric ifindex values; separate with commas |
| `Failed to increase RLIMIT_MEMLOCK limit` | Process cannot raise memlock limit; insufficient privilege or hard limit | Loader calls `setrlimit(RLIMIT_MEMLOCK, infinity)` during startup | `user/loader/rswitch_loader.c:256-270`, `user/loader/rswitch_loader.c:4135-4137` | Run as root, raise hard limit, or use systemd `LimitMEMLOCK=infinity` |
| `VOQd binary not found` or `Failed to start VOQd, continuing with fast-path only` | `rswitch-voqd` not built or failed startup; loader treats start failure as warning | Loader checks executable and forks VOQd; `start_voqd` failure is non-fatal | `user/loader/rswitch_loader.c:3504-3511`, `user/loader/rswitch_loader.c:4266-4270` | Build with `make`, inspect `/tmp/rswitch-voqd.log`, verify `voqd_config.enabled` and interfaces |

### 6.3 XDP attach, mode selection, and physical-machine data path

| Symptom | Likely cause | Diagnostic / evidence | Fix / mitigation |
|---|---|---|---|
| `Failed to attach XDP to <iface> (ifindex=...)` | Interface missing, down, already has XDP program, or privilege/driver error | Loader attaches with `DEFAULT_XDP_FLAGS = XDP_FLAGS_UPDATE_IF_NOEXIST`; failure is fatal in `attach_xdp` | `user/loader/rswitch_loader.c:163`, `user/loader/rswitch_loader.c:3460-3489` | Ensure interface exists and is up; detach stale program; check `bpftool net show dev <iface>` and `dmesg` |
| Attach reports success but traffic does not use native XDP | Default attach flags let kernel choose mode; driver may support only generic or may have fallen back | Loader logs effective mode via `bpf_xdp_query`; `query_xdp_mode` returns `generic` when `skb_prog_id > 0`; manifest records mode | `user/loader/rswitch_loader.c:3479-3488`, `user/loader/rswitch_loader.c:3281-3288`, `user/loader/rswitch_loader.c:3321-3331` | Verify per interface with `bpftool net show dev <iface>` and `ip -d link show <iface>`; check driver native support |
| Confusion about native-first fallback | Main dispatcher path uses default flags, not explicit DRV then SKB retry; explicit EOPNOTSUPP fallback exists in auxiliary hook attach | Aux hook `AUTO` tries `DRV_MODE`, then `SKB_MODE` on `-EOPNOTSUPP`; loader mgmt-br copies physical port mode | `user/loader/aux_hooks.c:84-100`, `user/loader/rswitch_loader.c:3163-3189` | Use observed mode; fix configuration to match ingress and egress; do not assume attach success implies native |
| Intel `igc` / I226-V native-mode ingress or reply black hole | Field report: native `XDP_TX` / redirect path may silently drop on I226-V; status is not confirmed fixed | Field report `jz_sniff_rn#112`; same logic does not reproduce on `vmxnet3`, `e1000e`, or `virtio_net` | `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:356`, `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:380` | Mitigate with generic/SKB mode for that port or driver tuning; trace `xdp:xdp_devmap_xmit`, `tx_dropped`, and per-program counters; do not claim fixed without validation |
| Cross-port delivery fails after mixed modes | Native ingress redirect to generic egress or reverse; `pkt_type` and `CHECKSUM_PARTIAL` semantics change | Physical deployment note states mixed mode breaks devmap delivery | `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:382` | Keep ingress and redirect target egress on the same effective mode; verify all ports including `mgmt-br` |
| `mgmt0` receives no packets under native XDP | veth peer NAPI not active; devmap redirect into veth silently drops | Loader attaches minimal `XDP_PASS` program to `mgmt0` to activate NAPI; logs failure if it cannot | `user/loader/rswitch_loader.c:2998-3046` | Verify `xdp_pass` is attached in namespace; restart loader; check `bpftool prog list | grep xdp_pass` |
| SSH or portal TCP handshake fails while SYN is visible | TX checksum, scatter-gather, or TSO offload left on for mgmt veth or redirected veth path | Loader turns off `tx`, `sg`, `tso` on `mgmt0` and `mgmt-br`; init script disables offloads on switch ports | `user/loader/rswitch_loader.c:2990-2996`, `scripts/rswitch-init.sh:67-71`, `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:386-393` | Run `ethtool -K <iface> tx off sg off tso off` on both ends; verify with `ethtool -k`; check `TcpInCsumErrors` |
| Management namespace missing after start | Loader failed `setup_mgmt_veth`; loader only warns and continues | `setup_mgmt_veth` failure returns nonzero and main logs warning | `user/loader/rswitch_loader.c:2927-3052`, `user/loader/rswitch_loader.c:4260-4262` | Check loader log for namespace/veth creation errors; verify `management.enabled` and `use_namespace`; ensure `ip netns` available |

### 6.4 Tail calls, drop reasons, and pipeline inspection

| Symptom | Likely cause | Diagnostic / evidence | Fix / mitigation |
|---|---|---|---|
| Packet drops with no obvious module | Need stage and reason attribution | `rs_record_drop` increments `rs_drop_stats_map`; `rsdiag dump --view reason --stage S --module M --top N` prints top reasons | `sdk/include/rswitch_helpers.h:486-536`, `user/tools/rsdiag.c:837-924` | Run `sudo ./build/rsdiag start --all` then `sudo ./build/rsdiag dump --view reason`; inspect manifest slots |
| Drop reason shown as `UNHANDLED` or raw `reason_101` | `RS_DROP_UNHANDLED = 101`; no matching handler or explicit unhandled path | `rs_drop_reason` defines `101`; `rsdiag` maps it to `UNHANDLED` | `sdk/include/rswitch_abi.h:430-436`, `user/tools/rsdiag.c:193-213` | Find module that sets `drop_reason`; check profile stage chain; decide whether a later stage should handle packet |
| Drop reason `TAILCALL_FAIL` on ingress | First program slot missing, `prog_chain` mismatch, or tail-call target absent | Dispatcher records `RS_DROP_TAILCALL_FAIL` and returns `XDP_DROP` when first tail call fails; `RS_TAIL_CALL_NEXT_OR_DROP` also records it | `bpf/core/dispatcher.bpf.c:275-285`, `sdk/include/rswitch_helpers.h:538-547` | Inspect `/run/rswitch/pipeline_manifest.json`; check `rs_progs` slots and `rs_prog_chain`; rebuild pipeline with loader |
| Egress tail call fails but packet still leaves | Egress core fail-open fallback returns `XDP_PASS`; module plain macro may also return `XDP_PASS` | Egress core returns `XDP_PASS` when no chain or tail call fails; egress modules such as `egress_qinq` return `XDP_PASS` after plain `RS_TAIL_CALL_EGRESS` | `bpf/core/egress.bpf.c:135-161`, `bpf/modules/egress_qinq.bpf.c:289-290`, `bpf/modules/egress_vlan.bpf.c:318-321` | Inspect egress slots and `rs_prog_chain[0]`; use manifest; do not assume egress failure drops |
| Ingress module tail call fails but packet drops | Plain macro followed by module return `XDP_DROP` | `vlan` returns `XDP_DROP` after `RS_TAIL_CALL_NEXT`; fail-closed macros record reason before return | `bpf/modules/vlan.bpf.c:346-354`, `sdk/include/rswitch_helpers.h:543-558` | Check missing next module or stage gap; use fail-closed macros for security-sensitive modules |
| Pipeline module absent from manifest | Module failed load and was skipped; loader continued | `load_modules` closes object and `continue`s on open/load/program errors; `build_prog_array` skips modules with no object | `user/loader/rswitch_loader.c:1394-1400`, `user/loader/rswitch_loader.c:1469-1476`, `user/loader/rswitch_loader.c:1486-1491`, `user/loader/rswitch_loader.c:1505-1516` | Search full loader log for `Failed to load module`; fix verifier issue; restart even if exit code is `0` |
| ABI capabilities unclear at runtime | Need loader ABI and feature bits | `publish_abi_meta` writes `rs_abi_meta`; `RS_CAPS_IMPLEMENTED` sets bits for user stages, manifest, namespace, aux hooks, obs opt-out, fail-closed tail calls, QinQ TPID, CVID/SVID xlate, inner PCP/DEI, untagged provisioning, routed rebuild | `user/loader/rswitch_loader.c:974-1010`, `sdk/include/rswitch_abi.h:76-102` | `sudo bpftool map dump pinned /sys/fs/bpf/rs_meta`; compare with expected `2.3` and caps `0xfff` |
| Manifest missing or stale | Loader write failed with warning, or manifest removed by cleanup; hot reload does not rewrite manifest | Manifest written atomically after attach; failure only warns; cleanup removes it; loader does not rewrite on hot reload | `user/loader/rswitch_loader.c:3305-3448`, `user/loader/rswitch_loader.c:3450-3458`, `user/loader/rswitch_loader.c:4251-4253` | Check `/run/rswitch/pipeline_manifest.json`; restart loader after profile changes; hot reload updates only `rs_progs` entries |

### 6.5 Map pinning, cleanup, and migration

| Symptom | Likely cause | Diagnostic / evidence | Fix / mitigation |
|---|---|---|---|
| Stale maps or namespace collisions between two rSwitch loaders | All core `rs_*` maps pin flat under `/sys/fs/bpf`; namespace only applies to non-`rs_` module maps | `apply_module_map_pin_namespace` skips names beginning `rs_`; `open_pinned_module_map` uses namespace only for non-`rs_` names | `user/loader/rswitch_loader.c:1195-1210`, `user/loader/rswitch_loader.c:1287-1294` | Stop competing loader before starting another; use separate netns or required isolation; do not run two loaders against same flat pins |
| `Map not found` for a module map | Loader wrote profile config before pin existed or module was skipped; or pin lives in namespace | `configure_qinq` and other config writers open pinned maps after module load; namespace lookup tries `<ns>/<map>` then flat | `user/loader/rswitch_loader.c:1195-1210`, `user/loader/rswitch_loader.c:2023-2050` | Inspect loader log, verify module loaded, check `ls /sys/fs/bpf` and namespace directory; rebuild current modules |
| Pins remain after clean loader exit | Loader cleanup allowlist is incomplete for several module prefixes | Managed prefixes include `rs_`, `acl_`, `afxdp_`, `qos_`, `voq_`, `voqd_`, `arp_`, `route_`, `mirror_`, `iface_`, `egress_`, `ingress_`, `veth_egress_`, `xsks_map`, `qdepth_map`; `dhcp_`, `sg_`, `ct_`, `lacp_`, `lldp_`, `stp_`, `flow_`, `nat_`, `tunnel_`, `sflow_`, `rl_` are not matched | `user/loader/rswitch_loader.c:3712-3729`, `user/loader/rswitch_loader.c:3731-3784` | Use `scripts/unload.sh` explicit list or remove named stale pins manually after stopping loader; do not delete unrelated pins blindly |
| Legacy `qinq_config_map` pin remains | Older build used unprefixed name; loader cleanup only matches `rs_` and managed prefixes; only `scripts/unload.sh` removes legacy one-level path | `scripts/unload.sh` removes `/sys/fs/bpf/qinq_config_map` and `/sys/fs/bpf/*/qinq_config_map`; loader does not | `scripts/unload.sh:37-44`, `user/loader/rswitch_loader.c:3712-3729` | Run `sudo ./scripts/unload.sh` or remove legacy pin manually; restart with current `qinq` module |
| `verify_pin_paths.sh` reports missing core maps | Loader not running, maps not pinned, or namespace mismatch | Script fails if any core map missing; optional maps are informational; flags stale `/sys/fs/bpf/rswitch` directory | `scripts/verify_pin_paths.sh:25-52`, `scripts/verify_pin_paths.sh:81-102`, `scripts/verify_pin_paths.sh:130-137` | Start loader first; check `ls /sys/fs/bpf`; remove stale `/sys/fs/bpf/rswitch` only after confirming no old build uses it |

### 6.6 Hot reload failures and rollback

| Symptom | Likely cause | Diagnostic / evidence | Fix / mitigation |
|---|---|---|---|
| `Failed to get rs_progs map` or `Make sure rSwitch is running and maps are pinned` | Loader not running, map unpinned, or wrong namespace | `ensure_rs_progs_fd` opens `/sys/fs/bpf/rs_progs` or uses `-p/--prog-fd`; wrapper finds FD with `bpftool` | `user/reload/hot_reload.c:115-140`, `scripts/hot-reload.sh:65-87` | Start loader; pass `-p <fd>` or use `scripts/hot-reload.sh` |
| `Module X is not currently loaded in rs_progs` | Module not in current pipeline; hot-add is not supported | `find_module_slot` scans `rs_progs` slots `0..255` by program name; reload requires existing slot | `user/reload/hot_reload.c:459-493`, `user/reload/hot_reload.c:801-813`, `docs/development/Hot_Reload.md:52-54` | Reload full pipeline through `rswitch_loader`; do not expect hot-add |
| `Module name mismatch` or `Hook mismatch` | New `.bpf.o` declares different name or hook than slot being replaced | Verification compares descriptor name and expected hook derived from slot (`slot >= 128` means egress) | `user/reload/hot_reload.c:453-457`, `user/reload/hot_reload.c:670-680` | Rebuild correct object and pass matching name; do not swap ingress into egress slot |
| `ABI REJECT` during reload | Module compiled for different ABI major or newer minor | Reload enforces same major/minor rules before load; emits message naming rebuild | `user/reload/hot_reload.c:199-224` | Rebuild module against current SDK; retry |
| `Verifier rejected <path>` | New code fails BPF verifier; swap is aborted and old program remains | Verification loads object before swap; old program still active on failure; dry-run stops before swap | `user/reload/hot_reload.c:653-732`, `user/reload/hot_reload.c:801-835` | Inspect verifier output; fix bounds, null checks, loops, and CO-RE access; use `--dry-run` before applying |
| `Swap verification failed` or `Failed to update rs_progs` | Update failed or readback did not match expected prog ID; tool restores old FD on mismatch but ignores restore return | Atomic swap updates `rs_progs[slot]`, reads back, and attempts `bpf_map_update_elem` with old FD; no post-swap rollback after successful swap | `user/reload/hot_reload.c:734-769`, `docs/development/Hot_Reload.md:123-133` | Check concurrent reload/loader activity; re-run previous known-good module; full loader restart if restore failed |
| Reload succeeds but stage semantics differ from doc | `Hot_Reload.md` claims declared stage must match slot, but verify function does not compare `desc.stage` to slot; it only checks name and hook | Verification inspects name, hook, ABI; slot remains unchanged, so new program runs in old slot | `docs/development/Hot_Reload.md:57`, `user/reload/hot_reload.c:653-680` | Treat slot as fixed pipeline position; validate stage expectations manually; rebuild with expected stage |
| Reload cannot find object | Hot reload hardcodes `BUILD_DIR "./build/bpf"` relative to current working directory | Path is `./build/bpf/<module>.bpf.o` | `user/reload/hot_reload.c:58-59`, `user/reload/hot_reload.c:801-816` | Run from repository root where `./build/bpf` contains rebuilt object, or integrate tool with explicit path in future |

### 6.7 Profile inheritance and merge surprises

| Symptom | Likely cause | Diagnostic / evidence | Fix / mitigation |
|---|---|---|---|
| Child profile unexpectedly inherits parent settings | Scalar child value equal to built-in default is treated as unset and replaced by parent value | `profile_merge` compares child scalars against `profile_defaults()` for settings, VOQd, management, and hooks | `user/loader/profile_parser.c:262-363`, `user/loader/profile_parser.c:222-237` | Set a non-default explicit value or avoid `extends` when you need a default value to override parent |
| Module list is replaced or missing | Module lists are inherited only when child list count is zero; no element append | Separate `ingress_count == 0` and `egress_count == 0` checks copy entire parent list | `user/loader/profile_parser.c:238-260` | List full desired ingress and egress lists in child; understand list replacement |
| `ports:` child does not inherit parent `port_defaults` or translations | `port_defaults` and `dhcp_snooping` have no merge branch; translations inherit only when port list is inherited | Translation merge requires `inherit_ports` and child `xlate_count == 0`; ports inherit only when child `port_count == 0` | `user/loader/profile_parser.c:365-394`, `user/loader/profile_parser.c:222-417` | Define `port_defaults` in child; define translations on child `ports:` items when child defines ports |
| `extends` chain fails with `Profile inheritance depth exceeded` or `-ELOOP` | Depth above `MAX_INHERIT_DEPTH` (3) or cyclic parent chain | Recursive load increments depth and returns `-ELOOP`; relative parent resolved from child directory | `user/loader/profile_parser.c:35`, `user/loader/profile_parser.c:419-465`, `user/loader/profile_parser.c:458-495` | Flatten inheritance, fix parent path, or remove cycle |
| Silent ignore of unknown YAML keys | Parser supports a small YAML subset and ignores unrecognized keys | Top-level parser recognizes only known keys and `parse_key_value` ignores malformed lines; `modules:` and `optional_modules:` are not parsed | `user/loader/profile_parser.c:5-16`, `user/loader/profile_parser.c:1744-1802` | Use `ingress:`/`egress:` mappings with `optional`, `condition`, `stage`, and `config`; verify with `-v` and `profile_print` |

### 6.8 VOQd modes and degradation

| Symptom | Likely cause | Diagnostic / evidence | Fix / mitigation |
|---|---|---|---|
| VOQd exits or `VOQd process exited prematurely` | Missing binary, missing `-i` in ACTIVE mode, ringbuf consumer init failure, or startup crash | Loader reports binary missing and logs `/tmp/rswitch-voqd.log`; ACTIVE requires interfaces; AF_XDP socket add failure is only a warning and continues | `user/loader/rswitch_loader.c:3504-3511`, `user/loader/rswitch_loader.c:3570-3595`, `user/voqd/voqd.c:451-468`, `user/voqd/voqd.c:472-489` | Build all binaries, pass interfaces, inspect `/tmp/rswitch-voqd.log`; use `-q` software queues or SHADOW mode if AF_XDP unavailable |
| VOQd running but not intercepting traffic | Mode is BYPASS, priority mask excludes traffic, or VOQd not running flag cleared | `afxdp_redirect` reads `voqd_state_map`; BYPASS skips all processing; priority mask checked against `rs_ctx->prio` or DSCP | `bpf/modules/afxdp_redirect.bpf.c:262-299`, `user/voqd/state_ctrl.c:79-124` | Dump `voqd_state_map`; set `voqd_config.mode: active` and `prio_mask`; verify `running=1`; inspect profile stage includes `afxdp_redirect` |
| VOQd auto-degrades to BYPASS after heartbeat loss | XDP-side auto-failover triggers when `last_heartbeat_ns` age exceeds `5s` and `VOQD_FLAG_AUTO_FAILOVER` is set | `afxdp_redirect` sets `running=0`, `mode=BYPASS`, increments `failover_count`; heartbeat interval is `1000ms` | `bpf/modules/afxdp_redirect.bpf.c:236-260`, `user/voqd/state_ctrl.h:16-17`, `bpf/core/afxdp_common.h:77-79` | Check VOQd process and log; restart VOQd; inspect `failover_count`; ensure CPU scheduling and event loop are healthy |
| VOQd auto-degrades after sustained overload | Ringbuf reserve failures exceed `VOQD_OVERLOAD_THRESHOLD` (`1000`) with degrade flag set | SHADOW and ACTIVE paths increment `overload_drops` on ringbuf reserve failure; degrade condition sets BYPASS and increments failover count | `bpf/modules/afxdp_redirect.bpf.c:306-331`, `bpf/modules/afxdp_redirect.bpf.c:341-369`, `bpf/core/afxdp_common.h:77-79` | Increase ringbuf capacity or reduce intercepted priority mask; inspect `overload_drops`; restart VOQd to reset mode |
| VOQd reports degradation in stats | `state_ctrl_check_degradation` detects BPF mode differs from local mode and logs warning | Stats print calls check, shows `failover_count`, `overload_drops`, and `[DEGRADED]` | `user/voqd/state_ctrl.c:315-344`, `user/voqd/voqd.c:155-173` | Use `scripts/voqd_check.sh` and `bpftool map dump pinned /sys/fs/bpf/voqd_state_map`; correlate with heartbeat and overload counters |
| VOQd exit leaves kernel in ACTIVE mode | Process cleanup explicitly sets BYPASS on normal exit, but abrupt kill or crash leaves map state to XDP timeout path | `voqd_cleanup` calls `state_ctrl_set_mode(..., BYPASS, 0)`; crash relies on XDP heartbeat timeout | `user/voqd/voqd.c:546-565`, `bpf/modules/afxdp_redirect.bpf.c:239-259` | Gracefully stop VOQd; verify map mode; let XDP timeout or restart BYPASS loader; avoid `SIGKILL` if possible |

### 6.9 Degradation policy matrix

| Signaling path | Behavior | Evidence |
|---|---|---|
| Module not in pipeline (`rs_ctx_map` lookup returns NULL) | Default pattern is `XDP_PASS`; security modules may drop and must document reason | `docs/development/DEGRADATION.md:12-19`, `docs/development/DEGRADATION.md:47-69`, `sdk/include/rswitch_helpers.h:338-353` |
| Missing next stage or failed tail call | Plain macro continues after `bpf_tail_call`; module chooses final return (`XDP_PASS` or `XDP_DROP`); fail-closed macro records `RS_DROP_TAILCALL_FAIL` and returns `XDP_DROP` | `docs/development/DEGRADATION.md:71-82`, `sdk/include/rswitch_helpers.h:355-382`, `sdk/include/rswitch_helpers.h:538-558` |
| Empty or missing config map | Pattern is pass-through after tail-call attempt; modules should handle NULL explicitly | `docs/development/DEGRADATION.md:84-95` |
| Ingress dispatcher entry failure | No pipeline passes; failed first tail call returns `XDP_DROP` with drop reason | `bpf/core/dispatcher.bpf.c:255-285` |
| Egress devmap entry failure | Missing egress pipeline or failed egress tail call returns `XDP_PASS` (fail-open) | `bpf/core/egress.bpf.c:135-161` |
| Observability opt-out or drop accounting | `RS_NO_OBS_MAPS` compiles out observability updates; otherwise `RS_RECORD_DROP` updates both drop and obs maps | `sdk/include/rswitch_helpers.h:486-536`, `sdk/include/rswitch_abi.h:80`, `docs/development/ABI_POLICY.md:69` |
| AF_XDP failure or availability | No `libxdp`/`xsk.h` yields compile stub; SHADOW and metadata mode remain usable; ACTIVE requires working AF_XDP or degrades on timeout/overload | `user/voqd/afxdp_socket.c:415-428`, `user/voqd/voqd.c:406-412`, `bpf/modules/afxdp_redirect.bpf.c:236-369` |
| Loader fallback behavior | Dispatcher/egress load failure aborts; module load failure logs and continues; attach failure aborts; manifest failure warns; aux hook failures skip hook; VOQd/mgmt failures warn and continue | `user/loader/rswitch_loader.c:4156-4171`, `user/loader/rswitch_loader.c:1469-1476`, `user/loader/rswitch_loader.c:4246-4272`, `user/loader/aux_hooks.c:125-176` |
| Systemd service failure | `rswitch.service` has `OnFailure=rswitch-failsafe.service` and `StartLimitBurst=3`; failsafe creates L2 bridge with DHCP | `etc/systemd/rswitch.service:6-8`, `scripts/rswitch-failsafe.sh:39-99` |
| Dev bootstrap failure | `rswitch-dev-deploy.sh` exits nonzero without starting rswitch, leaving normal Ubuntu access | `scripts/rswitch-dev-deploy.sh:79-109`, `etc/systemd/rswitch-dev-deploy.service:1-19` |

### 6.10 Management portal and authentication

| Symptom | Likely cause | Diagnostic / evidence | Fix / mitigation |
|---|---|---|---|
| Portal unreachable on `:8080` | `management.enabled` false, namespace absent, mgmtd not started, listener bind failed, or XDP path to `mgmt0` broken | `rswitch-mgmtd-start.sh` skips when disabled, waits namespace and starts `dhcpcd`, falls back to self-managed namespace; mgmtd enters namespace and listens `0.0.0.0:<port>` | `scripts/rswitch-mgmtd-start.sh:138-178`, `user/mgmt/mgmtd.c:6809-6867` | Check `systemctl status rswitch-mgmtd`, `ip netns list`, `ip netns exec rswitch-mgmt ip addr`, `ss -tlnp`; verify mgmt port mode and offloads |
| Portal reachable locally but not from network | Wrong namespace, DHCP client absent, `mgmt-br` not registered in VLAN or devmap, or mixed mode | Loader registers `mgmt-br` in port config, devmap, and VLAN; startup script starts DHCP; management portal doc lists caveats | `user/loader/rswitch_loader.c:3054-3189`, `scripts/rswitch-mgmtd-start.sh:162-167`, `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:380-393` | Verify DHCP lease and route; verify `mgmt0` XDP_PASS; disable TX checksum/SG/TSO on both veth ends; check same XDP mode |
| API returns `401 authentication required` | `auth_enabled` true and no valid `rs_session` cookie; password may be unset | `check_auth` accepts unauthenticated only when auth disabled; login endpoint expects JSON `username` and `password`; missing password yields `no password configured` | `user/mgmt/mgmtd.c:930-979`, `user/mgmt/mgmtd.c:1000-1077` | Login with `POST /api/auth/login` and cookie jar; configure `management.auth_user` and `management.auth_password`; do not rely on empty password |
| Login returns `429 too many authentication failures` | Rate limit lockout active; default threshold is 5 failures and lockout is 300 seconds | `failed_attempts` increments; lockout applied after `max_fails`; `retry_after` returned | `user/mgmt/mgmtd.c:1022-1027`, `user/mgmt/mgmtd.c:1068-1075`, `user/loader/profile_parser.c:181-182` | Wait for lockout or restart mgmtd; fix credentials; tune profile rate limit keys if appropriate |
| Auth appears disabled despite profile setting | CLI `-u`/`-P` overrides or malformed profile prevents profile load; `auth_enabled` default is false | Mgmt defaults `auth_enabled = 0`, empty password; CLI auth values enable auth; profile file parse failure exits | `user/mgmt/mgmtd.c:1529-1549`, `user/mgmt/mgmtd.c:6649-6659`, `user/mgmt/mgmtd.c:6786-6795` | Inspect mgmtd startup log and profile; ensure `-f` path valid; verify password hashed at startup |

### 6.11 systemd, watchdog, permissions, and memlock

| Symptom | Likely cause | Diagnostic / evidence | Fix / mitigation |
|---|---|---|---|
| `rswitch.service` stays activating or fails notify | Loader never sends `READY=1`, or systemd unit started with missing binary/profile/namespace | Unit uses `Type=notify`; loader sends status, READY, STOPPING via `sd_notify`; notify is compiled only with `HAVE_SYSTEMD` | `etc/systemd/rswitch.service:10-17`, `user/loader/rswitch_loader.c:143-148`, `user/loader/rswitch_loader.c:4143`, `user/loader/rswitch_loader.c:4273`, `user/loader/rswitch_loader.c:4292` | Check `journalctl -u rswitch`; verify `libsystemd-dev` at build, `--profile` path, and loader start script |
| Service repeatedly restarts and then triggers failsafe | Startup failure reaches `StartLimitBurst=3`; `OnFailure=rswitch-failsafe.service` builds bridge | Unit sets `Restart=on-failure`, `RestartSec=5`, start limit 3 per 60s, OnFailure failsafe | `etc/systemd/rswitch.service:6-19`, `scripts/rswitch-failsafe.sh:39-99` | Read journal for root cause; stop failsafe before retrying `rswitch`; check `rswitch-failsafe.sh teardown` |
| Watchdog service fails to notify systemd | `rswitch-watchdog` binary not built or `WATCHDOG_USEC` handling fails; it sends READY and periodic `WATCHDOG=1` | `rswitch-watchdog.service` uses `Type=notify`, `WatchdogSec=30`; binary pings when `WATCHDOG_USEC` set | `etc/systemd/rswitch-watchdog.service:7-13`, `user/watchdog/watchdog.c:813-839` | Build `rswitch-watchdog`; check journal; verify systemd unit dependencies; note `rswitch-watchdog` is not listed in `rswitch.service` Wants |
| Killswitch service fails or loops | Malformed `/etc/rswitch/killswitch.key`; watchdog exits on key error; pinned maps missing before loader | Watchdog validates two 64-hex-char lines; exits on read or map error; unit restarts every 3s | `user/killswitch/rs_killswitch_watchdog.c:73-116`, `user/killswitch/rs_killswitch_watchdog.c:276-304`, `etc/systemd/rswitch-killswitch.service:4-13` | Write correct two-line hex key; start `rswitch.service` first; inspect `journalctl -u rswitch-killswitch` |
| `mgmt` namespace service not ready | `rswitch-mgmt-sshd.service` waits up to 30s for namespace and expects `/run/sshd`; `BindsTo=rswitch.service` | Unit creates `/run/sshd`, polls netns, runs sshd in namespace; mgmtd unit binds to rswitch | `etc/systemd/rswitch-mgmt-sshd.service:1-12`, `etc/systemd/rswitch-mgmtd.service:1-17` | Start loader first; inspect namespace and journal; ensure `/run/sshd` exists; verify units enabled |
| Permission or memlock errors | Loader, tests, scripts require root or compatible limits | Loader raises memlock to infinity; scripts check `EUID -ne 0`; unit sets LimitMEMLOCK; no capability drop in unit | `user/loader/rswitch_loader.c:256-270`, `scripts/unload.sh:6-10`, `scripts/verify_pin_paths.sh:17-22`, `test/unit/run_tests.sh:7-10`, `etc/systemd/rswitch.service:20-24` | Run with root or configured capabilities and limits; use `LimitMEMLOCK=infinity`; do not run BPF tools unprivileged |

### 6.12 Developer safety and killswitch semantics

| Symptom | Likely cause | Diagnostic / evidence | Fix / mitigation |
|---|---|---|---|
| Device unreachable after starting dev build | Boot grace period expired and build started; management plane not ready; killswitch not active or misconfigured | Dev deploy waits `GRACE_PERIOD` (default 60s), fetches/checks out/pulls/rebuilds, starts rswitch only on build success and `AUTO_START=true`; failures exit leaving normal Ubuntu | `scripts/rswitch-dev-deploy.sh:8-12`, `scripts/rswitch-dev-deploy.sh:46-109`, `etc/systemd/rswitch-dev-deploy.service:1-19` | Keep console or out-of-band access; set conservative grace period; use standard `rswitch.service` and failsafe for production |
| Killswitch trigger packet has no effect | Module not in active profile, cfg map `enabled == 0`, watchdog not running, wrong UDP port, non-UDP packet, or key mismatch | Module checks UDP protocol, cfg enabled, UDP port, then 32-byte payload against stop and reboot keys; cfg written only by watchdog at startup | `bpf/modules/killswitch.bpf.c:78-113`, `user/killswitch/rs_killswitch_watchdog.c:134-158`, `user/killswitch/rs_killswitch_watchdog.c:298-304` | Include `killswitch` in ingress profile, start `rswitch-killswitch.service`, verify cfg map and port; send to unicast target reachable on XDP-attached interface |
| Killswitch key file rejected | Key file is not two lines of 64 hex characters | Watchdog reads stop key from first line and reboot key from second line; emits `invalid stop/reboot key format (expected 64 hex chars)` | `user/killswitch/rs_killswitch_watchdog.c:73-116` | Generate two keys with `openssl rand -hex 32`, one per line; legacy `key=value` and single-line formats fail |
| Killswitch trigger script sends unexpected action | Action byte not present; trigger script selects key by line number and sends raw key bytes | Script reads line `1` for `stop` and line `2` for `reboot`, decodes hex, sends UDP payload to port 19999; module compares payload to stop or reboot key | `scripts/rswitch-killswitch-trigger.sh:44-102`, `bpf/modules/killswitch.bpf.c:97-113` | Use script action argument correctly; verify target IP is unicast; do not assume an in-payload action byte |
| Killswitch action map stays set or repeats | Watchdog polls every 500ms, executes command, then resets action map to `NONE`; reboot path is irreversible | `handle_action` runs `systemctl stop rswitch` then failsafe setup for STOP; `systemctl reboot` for REBOOT; resets map always | `user/killswitch/rs_killswitch_watchdog.c:182-212`, `user/killswitch/rs_killswitch_watchdog.c:311-328` | Inspect `rs_killswitch_map`; restart watchdog if stopped; fix key/port; use `--dry-run` for validation |
| Killswitch disappears when rSwitch crashes | Killswitch runs only inside the XDP pipeline; no libxdp pre-dispatch chain is implemented | Legacy doc notes current design depends on running pipeline; future libxdp survivability is a separate project | `docs/development/Dev_Safety_Mechanism.md:194-203`, `bpf/modules/killswitch.bpf.c:1-11` | Rely on boot grace period, failsafe bridge, and out-of-band access; do not claim crash survivability |
| Dev safety doc contradicts source | Stale doc says stage 5, one-line key, action byte, source filtering, and `RS_FLAG_MAY_DROP`; source is stage 10, two-line keys, payload key-only, no source filter, and `RS_FLAG_NEED_L2L3_PARSE` only | Source module declares `RS_STAGE_KILLSWITCH` at stage 10 and flags `RS_FLAG_NEED_L2L3_PARSE`; key file reader expects two lines; no source filter logic | `docs/development/Dev_Safety_Mechanism.md:8`, `docs/development/Dev_Safety_Mechanism.md:89-103`, `docs/development/Dev_Safety_Mechanism.md:138-142`, `bpf/modules/killswitch.bpf.c:23-29`, `bpf/modules/killswitch.bpf.c:78-117` | Follow source semantics in this section; treat legacy wording as superseded |

## 7. Observability

| Signal | Command / location | Interpretation | Evidence |
|---|---|---|---|
| Loader structured log | `journalctl -u rswitch -n 200` or loader stdout | `ABI REJECT`, `Failed to load module`, `Failed to attach`, `VOQd process exited prematurely`, `Failed to load profile` identify failure stage | `user/loader/rswitch_loader.c:384-392`, `user/loader/rswitch_loader.c:1471-1472`, `user/loader/rswitch_loader.c:3478-3480`, `user/loader/rswitch_loader.c:3595-3600` |
| Pipeline manifest | `cat /run/rswitch/pipeline_manifest.json` | Lists ingress and egress slots, names, stages, program IDs, and interface `xdp_mode`; absent module or slot gap explains tail-call failures | `user/loader/rswitch_loader.c:3305-3448` |
| Runtime ABI metadata | `sudo bpftool map dump pinned /sys/fs/bpf/rs_meta` | Confirms loader ABI `2.3` and capability mask `0xfff`; mismatch points to stale loader or missing map | `sdk/include/rswitch_abi.h:76-96`, `sdk/include/rswitch_abi.h:111-119`, `user/loader/rswitch_loader.c:982-1010` |
| Drop statistics | `sudo ./build/rsdiag start --all`; `sudo ./build/rsdiag dump --view reason --stage S --module M --top N` | Shows top drop reasons with stage and module; `UNHANDLED` corresponds to `RS_DROP_UNHANDLED = 101` | `user/tools/rsdiag.c:562-576`, `user/tools/rsdiag.c:837-924`, `sdk/include/rswitch_abi.h:430-436` |
| Stage hit matrix and diff | `rsdiag dump --view matrix --pipeline P --profile R`; `rsdiag dump --view diff --old-profile X --new-profile Y` | Shows which stages see traffic and compares profiles; missing hits narrow the failing stage | `user/tools/rsdiag.c:562-576`, `user/tools/rsdiag.c:804-835`, `user/tools/rsdiag.c:1136-1174` |
| Live diagnostics | `sudo ./build/rsdiag dump --diag-live` after `rsdiag start ...` | Streams ringbuf events with tag, stage, module, action, and reason | `user/tools/rsdiag.c:546-560`, `user/tools/rsdiag.c:1146-1147` |
| XDP mode and counters | `sudo bpftool net show dev <iface>`; `sudo ip -d link show <iface>`; `xdp:xdp_devmap_xmit` tracepoint; `tx_dropped` | Distinguishes generic, native, and offload; tracepoints and `tx_dropped` expose driver-level drops | `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:362-393` |
| Map pin inventory | `ls /sys/fs/bpf | grep rs_`; `sudo ./scripts/verify_pin_paths.sh`; `sudo bpftool map list | grep rs_` | Missing core maps cause startup failures; optional QinQ maps absent when module not loaded | `scripts/verify_pin_paths.sh:24-52`, `scripts/verify_pin_paths.sh:105-120` |
| VOQd state | `sudo bpftool map dump pinned /sys/fs/bpf/voqd_state_map`; `sudo ./scripts/voqd_check.sh`; `/tmp/rswitch-voqd.log` | Shows mode (`0=BYPASS`, `1=SHADOW`, `2=ACTIVE`), heartbeat, `failover_count`, `overload_drops` | `user/voqd/state_ctrl.c:79-124`, `bpf/core/afxdp_common.h:53-79`, `scripts/voqd_check.sh:9-57` |
| Management logs | `journalctl -u rswitch-mgmtd -n 100`; `journalctl -u rswitch-mgmt-sshd -n 100` | Shows namespace enter, `Failed to listen`, auth setup, DHCP, web root fallback | `user/mgmt/mgmtd.c:6809-6867`, `scripts/rswitch-mgmtd-start.sh:138-178` |
| Killswitch maps and logs | `sudo bpftool map dump pinned /sys/fs/bpf/rs_killswitch_map`; `sudo bpftool map dump pinned /sys/fs/bpf/rs_killswitch_cfg`; `journalctl -u rswitch-killswitch` | State action and trigger count; config keys are not printable as text, but enabled and port fields show config written; watchdog log reports action execution | `bpf/modules/killswitch.bpf.c:31-45`, `sdk/include/rswitch_killswitch.h:41-60`, `user/killswitch/rs_killswitch_watchdog.c:311-328` |

## 8. Tests

| Test | Scope | Command / location | Expected result |
|---|---|---|---|
| Unit test binaries build | Unit | `make test` | Builds test binaries and prints instruction to run `sudo ./test/unit/run_tests.sh` | `Makefile:633-635` |
| BPF unit test runner | Unit, destructive | `sudo ./test/unit/run_tests.sh` | Stops rswitch services, clears `/sys/fs/bpf/*` before each test, runs dispatcher, ACL, VLAN, STP, rate limiter, source guard, conntrack, ARP, L2Learn, route, mirror, QinQ, egress_qinq, and profile parser tests | `test/unit/run_tests.sh:16-58`, `test/unit/run_tests.sh:55-100` |
| Profile parser tests | Unit | Built as `test_profile_parser`; invoked from `run_tests.sh` or directly | Exercises parser, inheritance, validation; runner wipes pins between tests | `Makefile:626-633`, `test/unit/run_tests.sh:7-30` |
| QinQ ingress unit tests | Unit | `sudo ./build/test_qinq build/bpf/qinq.bpf.o` | Covers double-tag validation, push behavior, TPID, ingress/egress translation, PCP/DEI carry-through | `test/unit/test_qinq.c:1455-1459`, `test/unit/test_qinq.c:1722-1726`, `test/unit/test_qinq.c:2004-2007` |
| Egress QinQ object shape | Unit load | `sudo ./build/test_egress_qinq build/bpf/egress_qinq.bpf.o` | Checks maps and object load because `xdp/devmap` cannot run under `BPF_PROG_TEST_RUN` on dev kernel | `test/unit/test_egress_qinq.c:127-134`, `docs/development/QinQ_Module.md:91` |
| Egress QinQ data plane | Integration, root + netns + veth | `make test-qinq-e2e` | Runs in unshared netns; creates veth and attaches XDP; does not touch real NIC or `/sys/fs/bpf`; expects 0 all assertions | `Makefile:596-618`, `test/integration/run_qinq_e2e.sh:1-31` |
| rsvlanctl QinQ CLI smoke | Integration, root + private netns/mount + bpffs | `make test-qinq-cli` | Re-execs under `unshare -m -n`, mounts private bpffs, creates veth, checks QinQ map changes; needs root, bpftool, python3 | `Makefile:620-624`, `test/integration/test_rsvlanctl_qinq.sh:7-19`, `test/integration/test_rsvlanctl_qinq.sh:143-155` |
| Integration suite | Integration, environment dependent | `sudo bash ./test/integration/run_all.sh` | Runs loader, profile, pipeline, hot-reload, VLAN, ACL, and route scripts; scripts may skip when loader maps are absent | `test/integration/run_all.sh:1-35`, `test/integration/test_acl_rules.sh:75`, `test/integration/test_route_forwarding.sh:74` |
| BPF program test harnesses | Unit via `BPF_PROG_TEST_RUN` | `make test-bpf` | Runs ACL, dispatcher, VLAN, and route harnesses as root with JUnit output | `Makefile:506-528`, `Makefile:637-640` |
| Fuzzing | Fuzz | `make fuzz` | Builds fuzz modules target; requires root and environment support | `Makefile:90`, `Makefile:530-535` |

Warnings for test execution:

- `test/unit/run_tests.sh` stops `rswitch-mgmtd` and `rswitch` when `rswitch` is active, and `cleanup_bpf()` runs `rm -f /sys/fs/bpf/*` before every test (`test/unit/run_tests.sh:19-30`, `test/unit/run_tests.sh:55-58`). It restarts services on exit but cannot restore maps deleted by tests (`test/unit/run_tests.sh:32-44`). Do not run it on a production device; use a test VM or isolated environment.
- Many unit tests load objects with `LIBBPF_PIN_BY_NAME`; `rs_test_open` does not clear pin paths (`test/unit/rs_test_runner.c:48-69`), which is why the runner wipes `/sys/fs/bpf/*`. The QinQ tests explicitly clear pin paths for their object (`test/unit/test_qinq.c:254-273`).
- `make test-qinq-e2e` requires root and a kernel with netns and veth support; it unshares its own netns and leaves no pins (`test/integration/run_qinq_e2e.sh:2-18`). `make test-qinq-cli` requires root, `bpftool`, and `python3`, and also uses a private netns and private bpffs (`Makefile:620-624`, `test/integration/test_rsvlanctl_qinq.sh:143-155`).
- `make test-qinq-e2e` is not part of `make test` because `xdp/devmap` programs cannot run under `BPF_PROG_TEST_RUN` on the development kernel (`Makefile:596-599`, `docs/development/QinQ_Module.md:91`).

## 9. Known Limitations

- **QinQ untagged provisioning is opt-in.** Ports without `untagged_c_vlan` still drop untagged/priority-tag frames as Case C; when enabled, untagged frames get the configured C-VLAN (priority-tag PCP/DEI preserved) plus S-tag (`bpf/modules/qinq.bpf.c`, `sdk/include/rswitch_qinq_uapi.h`).
- **Inner PCP/DEI are not preserved across true tag stripping.** Route/NAT rewrite L2/L3 and keep wire tags, so inner PCP/DEI and outer DEI survive; if wire tags are absent (stripped by an external module), egress rebuilds C+S from `egress_vlan ?: ingress_vlan` and config with PCP = `ctx->prio & 7` and DEI = 0. No multi-S-tag stack is supported.
- **QinQ S-VLAN is not table-driven.** The service VLAN is per-port `s_vlan`; no S-VLAN to S-VLAN mapping table exists (`docs/development/QinQ_Module.md:178`).
- **QinQ translation entries are not validated against range or VLAN membership at load time.** Profile parser checks syntax, duplicates, and cap only; ingress admission check rejects unknown internal VID at runtime (`docs/development/QinQ_Module.md:179`, `bpf/modules/qinq.bpf.c:320-321`).
- **QinQ test coverage and e2e counts are current.** `test_qinq` has 53 cases, `test_profile_parser` 39/39, e2e 36 vectors / 685 assertions, and `test_rsvlanctl_qinq.sh` 175 assertions; legacy notes claiming missing QinQ coverage are superseded (`docs/development/QinQ_Module.md`, `docs/spec/en/11-QINQ-MODULE.md`).
- **Stage constant drift.** `RS_STAGE_KILLSWITCH` and `RS_STAGE_PREPROCESS` both equal `10`; `lldp` and `lacp` both declare stage `11` and conflict if co-loaded; legacy constants do not cover `conntrack` stage `32`, `qos_classify` stage `25`, `qinq` stage `21`, or egress stages (`sdk/include/rswitch_abi.h:208-217`, `bpf/modules/killswitch.bpf.c:17-29`, `bpf/modules/lldp.bpf.c:6`, `bpf/modules/lacp.bpf.c:6`, `bpf/modules/qinq.bpf.c:7`).
- **Remaining stale documentation.** `docs/testing/Test_Cases.md:1343-1349` still says 5 profiles; `docs/backlog/product-backlog.md:17-21` still lists QinQ TPID/inner PCP-DEI as missing; `docs/marketplace/modules.json` still reports ABI 1.0. `Documentation_Index.md` and `SUPERSEDED_MAP.md` now say 6 profiles.
- **README Known Limitations is stale.** `README.md:491-492` marks stateful connection tracking and ingress QoS classification as planned, but `bpf/modules/conntrack.bpf.c:12-14` and `bpf/modules/qos_classify.bpf.c:13-15` exist and have unit tests (`Makefile:633`); they are not in the default active profiles, so integration remains incomplete. `README.md:493` says QinQ TPID/translation still planned while source implements them; `README.md:494-495` says per-module config and conditional loading are planned, but per-entry `config:`, `optional:`, and `condition:` parsing exists (`user/loader/profile_parser.c:594-654`).
- **Legacy troubleshooting and safety docs contain stale guidance.** `docs/troubleshooting/Troubleshooting.md` does not exist; authoritative legacy file is `docs/usage/Troubleshooting.md` (`docs/spec/SUPERSEDED_MAP.md:47`, `docs/spec/SUPERSEDED_MAP.md:59`). `docs/usage/Troubleshooting.md:144` describes a `voqd_config not found` error that the parser does not emit; line 245 recommends deprecated `rswitch_bpf.h`; line 176 refers to a `--xdp-mode` flag absent from loader options (`user/loader/rswitch_loader.c:4013-4052`). `docs/development/Dev_Safety_Mechanism.md:8`, `:33`, `:90`, `:103`, `:138-142` conflict with source stage 10, two-line keys, no action byte, no source filter, and `RS_FLAG_NEED_L2L3_PARSE` declaration; line `:185` says stage 10 and is consistent with source.
- **Pad policy is strict.** `rs_ctx.pad`, `rs_layers.pad`, and `rs_qinq_config.pad` remain alignment padding and must not be repurposed without a major bump; `rs_qinq_config.pad` is written zero (`sdk/include/rswitch_abi.h:252-257`, `sdk/include/rswitch_abi.h:302-304`, `docs/development/ABI_POLICY.md:145-146`, `docs/development/ABI_POLICY.md:173-186`). `rs_abi_meta.reserved` must be written zero and ignored by readers (`sdk/include/rswitch_abi.h:108-119`).
- **Loader module load failures are non-fatal.** `load_modules` logs `Failed to load module`, closes the object, and continues, returning success; a required profile module can be missing from the running pipeline without a nonzero loader exit (`user/loader/rswitch_loader.c:1394-1400`, `user/loader/rswitch_loader.c:1469-1476`, `user/loader/rswitch_loader.c:1501-1502`). Always inspect the manifest and verbose log.
- **Flat `rs_*` pins prevent multi-loader isolation.** `rs_*` maps ignore `map_pin_namespace` and always pin flat; two loaders share and can clobber each other's core maps (`user/loader/rswitch_loader.c:1200-1209`, `user/loader/rswitch_loader.c:1287-1294`). Loader cleanup also uses a prefix allowlist and leaves several module prefixes pinned; legacy `qinq_config_map` is only removed by `scripts/unload.sh` (`user/loader/rswitch_loader.c:3712-3729`, `scripts/unload.sh:37-44`).
- **Hot reload limits and doc mismatch.** No hot-add, no multi-module atomic swap, no automatic rollback after successful swap; readback mismatch attempts old FD restore but ignores its return; `Hot_Reload.md` claims stage/slot validation that `verify_module_before_swap` does not perform; module object path is hardcoded to `./build/bpf` (`user/reload/hot_reload.c:58-59`, `user/reload/hot_reload.c:653-680`, `user/reload/hot_reload.c:734-769`, `docs/development/Hot_Reload.md:52-60`).
- **Loader cleanup does not cover every module prefix.** Prefixes such as `dhcp_`, `sg_`, `ct_`, `lacp_`, `lldp_`, `stp_`, `flow_`, `nat_`, `tunnel_`, `sflow_`, and `rl_` are not in the cleanup allowlist and remain pinned after loader exit (`user/loader/rswitch_loader.c:3712-3729`, `bpf/modules/dhcp_snoop.bpf.c:83-108`).
- **Egress devmap failure is fail-open while ingress entry is fail-closed.** Dispatcher first tail-call failure records `RS_DROP_TAILCALL_FAIL` and returns `XDP_DROP`; egress core missing/failed chain returns `XDP_PASS`; module-level fallback depends on the module's plain or fail-closed macro (`bpf/core/dispatcher.bpf.c:275-285`, `bpf/core/egress.bpf.c:155-161`, `sdk/include/rswitch_helpers.h:543-558`).
- **VOQd ACTIVE depends on AF_XDP or degrades.** Without AF_XDP socket success, VOQd logs warning and continues with software queues only; no `libxdp` yields a stub that only supports SHADOW/metadata; XDP auto-failover to BYPASS after `5s` heartbeat timeout or `1000` overload drops when flags are set (`user/voqd/voqd.c:451-468`, `user/voqd/afxdp_socket.c:415-428`, `bpf/modules/afxdp_redirect.bpf.c:239-259`, `bpf/modules/afxdp_redirect.bpf.c:327-331`).
- **Killswitch is pipeline-local and not crash-surviving.** It runs only while the module is in the active ingress profile, does not drop the trigger packet, does not implement source MAC/IP filtering, and disappears if rSwitch crashes or program is replaced; libxdp pre-dispatch survivability is unimplemented (`bpf/modules/killswitch.bpf.c:115-117`, `docs/development/Dev_Safety_Mechanism.md:194-203`).
- **Management defaults are insecure unless configured.** `auth_enabled` defaults to `0`, password defaults to empty, and login returns `no password configured` if auth is enabled with empty password; profile examples ship `rswitch` as password, which operators must change (`user/loader/profile_parser.c:179`, `user/mgmt/mgmtd.c:1540-1544`, `user/mgmt/mgmtd.c:1035-1038`, `etc/profiles/all.yaml:92-94`).
- **Diagnostic helper script has stale hardcoded assumptions.** `scripts/rswitch_diag.sh` checks only `enp3s0` to `enp5s0`, looks for `rc-local.service`, and suggests a stale path `/home/jzzn/...` (`scripts/rswitch_diag.sh:33-44`, `scripts/rswitch_diag.sh:65-71`, `scripts/rswitch_diag.sh:102-105`). Use `bpftool`, manifest, `rsdiag`, and systemd units directly.
- **Legacy map name `rs_progs_egress` does not exist.** `docs/development/MAP_PINNING.md:37` lists `rs_progs_egress`, but egress uses a private `rs_progs` instance captured by FD, not a pinned map of that name (`user/loader/rswitch_loader.c:875-952`, `user/loader/rswitch_loader.c:1411-1420`).

## 10. References

- Superseded legacy documents (see `docs/spec/SUPERSEDED_MAP.md`): `docs/usage/Troubleshooting.md`, `docs/development/DEGRADATION.md`, `docs/development/Dev_Safety_Mechanism.md`, `docs/development/QinQ_Module.md`, `docs/development/Hot_Reload.md`, `docs/development/MAP_PINNING.md`, `docs/development/ABI_POLICY.md`, `docs/development/Module_Developer_Guide.md`, `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md`
- `docs/development/DEGRADATION.md`
- `docs/development/Dev_Safety_Mechanism.md`
- `docs/development/QinQ_Module.md`
- `docs/development/Hot_Reload.md`
- `docs/development/MAP_PINNING.md`
- `docs/development/ABI_POLICY.md`
- `docs/backlog/product-backlog.md`
- `docs/backlog/platform-backlog.md`
- `docs/backlog/api-backlog.md`
- `user/loader/rswitch_loader.c`
- `user/loader/profile_parser.c`
- `user/reload/hot_reload.c`
- `user/voqd/voqd.c`
- `user/voqd/state_ctrl.c`
- `user/killswitch/rs_killswitch_watchdog.c`
- `user/mgmt/mgmtd.c`
- `user/tools/rsdiag.c`
- `bpf/modules/killswitch.bpf.c`
- `bpf/modules/qinq.bpf.c`
- `bpf/modules/egress_qinq.bpf.c`
- `bpf/core/dispatcher.bpf.c`
- `bpf/core/egress.bpf.c`
- `sdk/include/rswitch_abi.h`
- `sdk/include/rswitch_helpers.h`
- `sdk/include/rswitch_killswitch.h`
- `scripts/unload.sh`
- `scripts/verify_pin_paths.sh`
- `scripts/rswitch-dev-deploy.sh`
- `scripts/rswitch-killswitch-trigger.sh`
- `scripts/rswitch-failsafe.sh`
- `etc/systemd/rswitch.service`
- `etc/systemd/rswitch-mgmtd.service`
- `etc/systemd/rswitch-mgmt-sshd.service`
- `etc/systemd/rswitch-killswitch.service`
- `etc/systemd/rswitch-watchdog.service`
