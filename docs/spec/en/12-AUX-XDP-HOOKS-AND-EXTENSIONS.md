# 12. Auxiliary XDP Hooks and Extensions (`2.2.0`)

> **Authoritative baseline**: `VERSION = 2.2.0` (`f25a15d`)
> **Source scope**: `user/loader/aux_hooks.c`, `user/loader/aux_hooks.h`, `user/loader/profile_parser.h`, `user/loader/profile_parser.c`, `user/loader/rswitch_loader.c`, `user/ctl/rswitchctl.c`, `user/registry/registry.c`, `user/registry/registry.h`, `user/mgmt/mgmtd.c`, `user/events/event_consumer.c`, `user/agent/agent.c`, `user/controller/controller.c`, `user/controller/controller.h`, `sdk/include/rswitch_abi.h`, `sdk/include/rswitch_helpers.h`, `sdk/Makefile.module`, `sdk/templates/*.bpf.c`, `docs/development/Aux_XDP_Hooks.md`, `docs/development/Distributed_State_Sync.md`, `docs/development/QinQ_Module.md`, `docs/backlog/ecosystem-backlog.md`, `docs/marketplace/*`, `test/unit/test_profile_parser.c`, `test/integration/test_profiles.sh`
>
> **Single source of truth**: repository source (`file:line`); legacy coverage is tracked in `docs/spec/SUPERSEDED_MAP.md`.

---

**Evidence convention**: cite source inline as `path/to/file.c:123` or `path/to/file.c:123-145`. Every behavior statement must trace to the current tree; if code and legacy docs disagree, source code and this spec win.

## 1. Overview

`aux_xdp_hooks` is an optional top-level YAML profile list that attaches standalone XDP programs outside the rSwitch tail-call pipeline. `profile_parser` parses up to `RS_MAX_AUX_HOOKS` (32) entries; `rswitch_loader` applies them once after `attach_xdp()` and `write_pipeline_manifest()` (`user/loader/profile_parser.c:1665-1722`, `user/loader/rswitch_loader.c:4245-4257`). Each entry supplies an interface name, a BPF object path, a program name, an attach mode (`auto`, `native`, `generic`), and an optional offload switch (`user/loader/profile_parser.h:21-27`). The loader resolves the object path, opens and loads the object, finds the program by name, attaches it, queries the real kernel mode, records the attachment in memory, and optionally runs `ethtool -K <iface> tx off sg off tso off` (`user/loader/aux_hooks.c:103-206`). Teardown detaches tracked hooks and closes their objects (`user/loader/aux_hooks.c:208-235`).

Auxiliary hooks are not pipeline modules. They have no `RS_DECLARE_MODULE` metadata, ABI negotiation, stage slot, tail-call entry, per-module `config:` entry, or pipeline manifest record (`user/loader/rswitch_loader.c:3353-3419`, `user/loader/rswitch_loader.c:545-625`). They differ from optional pipeline modules such as `qinq` and `egress_qinq`, which load into stages 21 and 185, own pinned maps, and tail-call through `prog_array` (`docs/development/QinQ_Module.md:3-14`, `docs/development/QinQ_Module.md:169-171`). Use pipeline modules for processing inside the rSwitch pipeline and `aux_xdp_hooks` for standalone programs such as veth peer `XDP_PASS` stubs, return-NAT handlers, service return hooks, or management guards (`docs/development/Aux_XDP_Hooks.md:3-5`).

This document covers the implemented hook contract and failure behavior, the implemented and proposed extension surfaces, the proposal-only distributed state sync design, ecosystem and marketplace status, and the downstream `jz_sniff_rn` integration pattern. Sections 1 through 8 describe behavior in the current tree; proposal status is marked below and in section 9.

| Surface | Status in current tree | Implementation boundary | Evidence |
|---|---|---|---|
| Auxiliary XDP hooks | Implemented (`2.2.0`) | Profile list, attach loop, teardown; no manifest or ABI metadata | `user/loader/aux_hooks.c:103-235`, `user/loader/rswitch_loader.c:4255-4257` |
| Module SDK and external pipeline modules | Implemented | Headers, templates, `Makefile.module`, ABI negotiation, user stage ranges | `sdk/docs/SDK_Quick_Start.md:10-31`, `sdk/Makefile.module:1-57`, `sdk/include/rswitch_abi.h:206-223` |
| Per-module optional, condition, config | Implemented via `name:` entry subkeys | Parsed from `ingress` and `egress`; config written to `rs_module_config_map` | `user/loader/profile_parser.h:139-146`, `user/loader/profile_parser.c:594-599`, `user/loader/rswitch_loader.c:604-617`, `user/loader/rswitch_loader.c:2132-2182` |
| Packaging and registry CLI | Implemented, local only | `.rsmod` pack/install, local index and package directory; no network registry | `user/ctl/rswitchctl.c:637-1000`, `user/registry/registry.c:507-830` |
| Management REST and CLI | Implemented core operations | Module stats, reload, config, profile apply, events; no aux hook CRUD | `user/mgmt/mgmtd.c:6437-6444`, `user/mgmt/mgmtd.c:6478-6483`, `user/mgmt/mgmtd.c:6509-6510` |
| Event bus and consumers | Implemented | `rs_event_bus` ringbuf, user event range, consumers and exporter | `sdk/include/rswitch_helpers.h:384-394`, `sdk/include/rswitch_abi.h:520-529`, `user/events/event_consumer.c:121-139` |
| Controller and agent | Implemented minimal TCP prototype | Register, heartbeat, status, config push; plaintext TCP, file output only | `user/controller/controller.h:7-19`, `user/controller/controller.c:234-300`, `user/agent/agent.c:369-378` |
| Static marketplace portal | Static documentation only | `docs/marketplace/` HTML and JSON catalog; not wired to registry | `docs/marketplace/README.md:1-9`, `docs/marketplace/index.html:188-200` |
| Plugin framework | Not present | No plugin API or plugin directory; extension paths are SDK modules and aux hooks | `sdk/docs/SDK_Quick_Start.md:3`, `docs/development/Aux_XDP_Hooks.md:3-5` |
| Distributed state sync | Design proposal only | Document defines protocol and roadmap; no implementation symbols | `docs/development/Distributed_State_Sync.md:1-6`, `docs/development/Distributed_State_Sync.md:120-165` |

## 2. Architecture

The hook path has two parts: parse-time storage in `struct rs_profile`, and startup apply and teardown in the loader. Parsing validates required fields and enum values; inheritance copies the parent hook array only when the child has no hooks of its own (`user/loader/profile_parser.c:408-416`, `user/loader/profile_parser.c:1665-1722`). At startup the loader parses the profile before module discovery, loads and attaches the main pipeline, writes the manifest, then iterates the hook list (`user/loader/rswitch_loader.c:4059-4064`, `user/loader/rswitch_loader.c:4245-4257`). Each hook is independent: a runtime failure logs a warning and advances to the next entry (`user/loader/aux_hooks.c:116-203`).

```mermaid
flowchart LR
    Y["profile YAML: aux_xdp_hooks"] --> PP["parse_aux_xdp_hooks()"]
    PP --> PR["rs_profile.aux_hooks[RS_MAX_AUX_HOOKS]"]
    PR --> LA["rswitch_loader after attach_xdp and manifest"]
    LA --> APPLY["rs_aux_hooks_apply() loop"]
    APPLY --> RES["if_nametoindex + resolve_object_path"]
    RES --> LOAD["bpf_object__open_file + bpf_object__load"]
    LOAD --> FIND["bpf_object__find_program_by_name"]
    FIND --> ATT["bpf_xdp_attach: auto / native / generic"]
    ATT --> Q["bpf_xdp_query actual mode"]
    Q --> REC["rs_aux_hooks_state.attached[]"]
    REC --> OFF["optional ethtool -K offloads"]
    LA -.-> MF["pipeline manifest: modules and interfaces only"]
    LA -.-> CLEAN["cleanup(): detach_xdp -> rs_aux_hooks_teardown -> remove manifest"]
    CLEAN --> DET["bpf_xdp_detach + bpf_object__close"]
    SDK["SDK headers, templates, .rsmod"] -.-> EXT["external .bpf.o in build/bpf -> pipeline stages"]
    MGMT["mgmtd REST + rswitchctl"] -.-> EXT
```

| Boundary | Behavior | Evidence |
|---|---|---|
| Pipeline vs auxiliary | Auxiliary programs sit outside `prog_array`, stage validation, ABI negotiation, and module config | `user/loader/rswitch_loader.c:545-625`, `user/loader/aux_hooks.c:139-176` |
| Startup order | Applied after main `attach_xdp()` and manifest write; before management veth and VOQd start | `user/loader/rswitch_loader.c:4245-4271` |
| Manifest | Manifest contains `ingress`, `egress`, and main `interfaces` only; auxiliary hooks are absent | `user/loader/rswitch_loader.c:3353-3419` |
| Map pin namespace | Auxiliary objects are opened with `bpf_object__open_file(path, NULL)` and loaded without namespace pin paths | `user/loader/aux_hooks.c:139-146`, `user/loader/rswitch_loader.c:1269-1321` |
| Teardown | Cleanup runs `detach_xdp()`, then `rs_aux_hooks_teardown()`, then manifest removal | `user/loader/rswitch_loader.c:3861-3865` |
| Hot reload | Auxiliary hooks are applied only at startup; `hot_reload` has no aux hook path | `user/loader/rswitch_loader.c:4255-4257` |
| Capability advertisement | `RS_CAP_AUX_XDP_HOOKS` is bit 3 of `RS_CAPS_IMPLEMENTED` (`0xfff`) | `sdk/include/rswitch_abi.h:79`, `sdk/include/rswitch_abi.h:87-96`, `user/loader/rswitch_loader.c:993-1008` |

## 3. Interfaces

| Interface | Direction | Contract | Evidence |
|---|---|---|---|
| `parse_aux_xdp_hooks()` | Profile file to `rs_profile` | Parses list items, strips quotes, enforces required `iface`, `object`, `program`, validates `mode` and `disable_offloads`, caps list at 32 | `user/loader/profile_parser.c:1585-1722` |
| `profile_merge()` aux branch | Parent to child profile | Copies parent hooks only when `child->aux_hook_count == 0`; replaces, never merges, when child has its own list | `user/loader/profile_parser.c:408-416` |
| `resolve_object_path()` | Hook entry to file path | Absolute, build root, build bpf directory, then relative path; readable file required | `user/loader/aux_hooks.c:17-48` |
| `disable_iface_offloads()` | Loader to child process | Forks `ethtool -K <iface> tx off sg off tso off`; warnings only on fork, wait, or non-zero exit | `user/loader/aux_hooks.c:50-82` |
| `attach_aux_program()` | Loader to kernel XDP | Native uses `XDP_FLAGS_DRV_MODE`; generic uses `XDP_FLAGS_SKB_MODE`; auto retries generic only on `-EOPNOTSUPP` | `user/loader/aux_hooks.c:84-101` |
| `rs_aux_hooks_apply()` | Loader startup call | Iterates list in order; resolves ifindex, opens/loads object, finds program, attaches, queries mode, records state, applies offload switch; returns 0 | `user/loader/aux_hooks.c:103-206` |
| `rs_aux_hooks_teardown()` | Loader cleanup call | Walks tracked attachments in reverse, detaches by ifindex with flags 0, closes object, resets count | `user/loader/aux_hooks.c:208-235` |
| `rswitchctl new-module` | CLI scaffolding | Writes module source, unit test stub, example profile; restricts stages to 10-99 and 100-199 | `user/ctl/rswitchctl.c:1518-1695` |
| `rswitchctl pack-module` | CLI packaging | Reads `.rodata.mod`, emits `metadata.json` with format version 1, tars `module.bpf.o` and optional `README.md` into `.rsmod` | `user/ctl/rswitchctl.c:637-795`, `user/ctl/rswitchctl.c:48` |
| `rswitchctl install-module` | CLI install | Extracts `.rsmod`, validates format and ABI major/minor, copies `module.bpf.o` to `./build/bpf/<name>.bpf.o` | `user/ctl/rswitchctl.c:797-945`, `user/ctl/rswitchctl.c:897-927` |
| `rswitchctl module` | CLI registry | `search`, `install`, `publish`, `info`, `update-index` operate on local index and package directory | `user/ctl/rswitchctl.c:2036-2111`, `user/registry/registry.c:507-830` |
| `mgmtd` module endpoints | REST | `GET /api/modules`, `GET /api/modules/<name>/stats`, `POST /api/modules/<name>/reload`, `PUT /api/modules/<name>/config` | `user/mgmt/mgmtd.c:6437-6444` |
| `mgmtd` profile and event endpoints | REST | Profile list/read/apply/delete and `GET /api/events` | `user/mgmt/mgmtd.c:6478-6489`, `user/mgmt/mgmtd.c:6509-6510` |
| `RS_EMIT_EVENT()` and `rs_event_bus` | BPF to user space | Ring buffer reserve, copy, submit; user event range `0x1000` to `0x7FFF` | `sdk/include/rswitch_helpers.h:384-394`, `sdk/include/rswitch_abi.h:520-529` |
| `event_consumer_init()` | User-space consumer | Opens pinned `/sys/fs/bpf/rs_event_bus` and polls it | `user/events/event_consumer.c:121-139` |
| `rswitch-controller` / `rswitch-agent` protocol | TCP control plane | Message types 1 to 8: register, heartbeat, config push, status request/response, profile push, ack, error | `user/controller/controller.h:7-19`, `user/controller/controller.c:234-300`, `user/agent/agent.c:369-378` |

## 4. Data Structures

| Structure / field | Type / size | Meaning | Evidence |
|---|---|---|---|
| `RS_MAX_AUX_HOOKS` | `32` | Maximum hooks per profile and tracking slots in loader state | `user/loader/profile_parser.h:13`, `user/loader/aux_hooks.h:16-19` |
| `enum rs_aux_xdp_mode` | `AUTO=0`, `NATIVE=1`, `GENERIC=2` | Requested attach mode | `user/loader/profile_parser.h:15-19` |
| `rs_profile_aux_hook.iface` | `char[IFNAMSIZ]` | Exact interface name; `IFNAMSIZ` is 16 on Linux | `user/loader/profile_parser.h:22` |
| `rs_profile_aux_hook.object` | `char[256]` | Object path before resolution | `user/loader/profile_parser.h:23` |
| `rs_profile_aux_hook.program` | `char[128]` | Program name looked up in the opened object | `user/loader/profile_parser.h:24` |
| `rs_profile_aux_hook.mode` | `int` | Parsed enum value, default `AUTO` | `user/loader/profile_parser.h:25`, `user/loader/profile_parser.c:1688` |
| `rs_profile_aux_hook.disable_offloads` | `int` | 0 false, 1 true; default 0 from zero initialization | `user/loader/profile_parser.h:26`, `user/loader/profile_parser.c:1686-1688` |
| `rs_profile.aux_hooks` / `aux_hook_count` | Array of 32 / `int` | Inline profile hook list and count | `user/loader/profile_parser.h:218-219` |
| `rs_aux_hook_attachment` | Struct | `ifindex`, `iface[IFNAMSIZ]`, `program[128]`, `struct bpf_object *obj` | `user/loader/aux_hooks.h:9-14` |
| `rs_aux_hooks_state` | Struct | `attached[RS_MAX_AUX_HOOKS]` and `count`; embedded in `loader_ctx` and zero initialized with the context | `user/loader/aux_hooks.h:16-19`, `user/loader/rswitch_loader.c:236`, `user/loader/rswitch_loader.c:3974` |
| `rs_profile_module_entry` | Struct | `name[64]`, `stage_override`, `optional`, `condition[64]`, up to 16 config pairs | `user/loader/profile_parser.h:139-146` |
| `rsmod_metadata` | Struct | Package metadata: name, ABI string, hook, stage, flags, description, format version 1 | `user/ctl/rswitchctl.c:48`, `user/ctl/rswitchctl.c:88-96`, `user/ctl/rswitchctl.c:696-709` |
| `rs_registry_entry` | Struct | Local registry record: name, version, ABI, author, description, stage, hook, flags, license, checksum | `user/registry/registry.h:10-21` |

## 5. Configuration

### 5.1 `aux_xdp_hooks` schema

| Key / field | Default | Values / constraints | Evidence |
|---|---|---|---|
| `aux_xdp_hooks` | absent | Optional top-level list; omitted means no change to loader behavior | `user/loader/profile_parser.c:1799-1801`, `user/loader/rswitch_loader.c:4255-4257` |
| `iface` | required | Non-empty string; truncated to `IFNAMSIZ - 1` with warning if longer; resolved by `if_nametoindex()` | `user/loader/profile_parser.c:1592-1597`, `user/loader/aux_hooks.c:125-130` |
| `object` | required | Non-empty string up to 255 chars; longer values truncate with warning | `user/loader/profile_parser.c:1598-1603`, `user/loader/profile_parser.h:23` |
| `program` | required | Non-empty string up to 127 chars; longer values truncate with warning | `user/loader/profile_parser.c:1604-1609`, `user/loader/profile_parser.h:24` |
| `mode` | `auto` | `auto`, `native`, `generic`; any other value returns `-EINVAL` and fails profile load | `user/loader/profile_parser.c:1610-1620`, `user/loader/rswitch_loader.c:4059-4064` |
| `disable_offloads` | `false` | `true`/`1`/`yes` or `false`/`0`/`no`; other values return `-EINVAL` | `user/loader/profile_parser.c:1621-1629` |
| List size | `32` | Entries after 32 log a warning and are ignored; total is not an error | `user/loader/profile_parser.c:1710-1716` |
| Required fields | none | Missing `iface`, `object`, or `program` logs an error and returns `-EINVAL` | `user/loader/profile_parser.c:1704-1708` |
| Unknown keys | ignored | `apply_aux_hook_kv()` falls through and returns 0 for unrecognized keys | `user/loader/profile_parser.c:1585-1633` |
| `extends` inheritance | parent copy | Child inherits parent list only when its own list has zero entries; a child list replaces the parent list | `user/loader/profile_parser.c:408-416` |

### 5.2 Object path resolution

`resolve_object_path()` tests paths in this order and stops at the first readable file (`user/loader/aux_hooks.c:17-48`):

1. If `object` starts with `/`, use it as-is.
2. `<build_root>/<object>`; defaults are `./build` or `$RSWITCH_HOME/build`.
3. `<build_bpf_dir>/<object>`; defaults are `./build/bpf` or `$RSWITCH_HOME/build/bpf`.
4. `<object>` relative to the current working directory.

Defaults come from static initializers and `init_paths()`, which reads `RSWITCH_HOME` (`user/loader/rswitch_loader.c:140-160`). The loader passes `g_build_root` and `g_build_dir` to `rs_aux_hooks_apply()` (`user/loader/rswitch_loader.c:4256`). No readable path yields a warning and the hook is skipped (`user/loader/aux_hooks.c:132-137`).

### 5.3 Attach mode and offloads

| Mode | Attach attempt | Fallback | Reported mode | Evidence |
|---|---|---|---|---|
| `auto` | `XDP_FLAGS_DRV_MODE` | Retry `XDP_FLAGS_SKB_MODE` only when first call returns `-EOPNOTSUPP` | `bpf_xdp_query()` with flags 0; `skb_prog_id > 0` prints `generic/SKB`, otherwise `native` | `user/loader/aux_hooks.c:84-101`, `user/loader/aux_hooks.c:178-186` |
| `native` | `XDP_FLAGS_DRV_MODE` | None | Same query after attach | `user/loader/aux_hooks.c:89-90`, `user/loader/aux_hooks.c:178-186` |
| `generic` | `XDP_FLAGS_SKB_MODE` | None | Same query after attach | `user/loader/aux_hooks.c:91-92`, `user/loader/aux_hooks.c:178-186` |

`disable_offloads: true` runs `ethtool -K <iface> tx off sg off tso off` after a successful attach (`user/loader/aux_hooks.c:200-202`, `user/loader/aux_hooks.c:59-66`). It is best effort; failure logs a warning and leaves the hook attached (`user/loader/aux_hooks.c:76-81`). Offload settings are not restored at teardown.

Example for a veth peer `XDP_PASS` program and a return-NAT hook (adapted from `docs/development/Aux_XDP_Hooks.md:62-84`):

```yaml
aux_xdp_hooks:
  - iface: jz-hp0-0p
    object: jz_svc_peer.bpf.o
    program: jz_svc_peer_pass
    mode: auto
    disable_offloads: true
  - iface: jz-nat-ret
    object: /opt/jz/bpf/nat_return.bpf.o
    program: nat_return_xdp
    mode: native
    disable_offloads: false
```

No shipped profile under `etc/profiles/` contains `aux_xdp_hooks`; the example exists in the legacy doc and in this spec.

### 5.4 Extension configuration surfaces

| Surface | Keys / behavior | Evidence |
|---|---|---|
| Pipeline module selection | `ingress:` and `egress:` lists; entries can be plain names or mappings with `name`, `stage`, `optional`, `condition`, `config` | `user/loader/profile_parser.c:539-660`, `user/loader/profile_parser.h:139-146` |
| Optional module condition | `optional: true` plus `condition:` supporting `debug_mode`, `debug`, `stats_enabled`, `ringbuf_enabled`, `mac_learning`, `vlan_enforcement`; unknown condition logs warning and loads | `user/loader/rswitch_loader.c:491-520`, `user/loader/rswitch_loader.c:604-617` |
| Per-module config | Nested `config:` map up to 16 pairs; values typed as bool, int64, or string and written to `/sys/fs/bpf/rs_module_config_map` | `user/loader/profile_parser.h:12`, `user/loader/rswitch_loader.c:2132-2182` |
| Map pin namespace | `settings.map_pin_namespace` or `--pin-namespace`; applies to non-`rs_*` module maps, not auxiliary hook objects | `user/loader/rswitch_loader.c:1269-1321`, `user/loader/rswitch_loader.c:4094-4098` |
| Top-level legacy keys | `modules:` and `optional_modules:` are not parsed and are silently ignored | `docs/spec/en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md:118` |

## 6. Lifecycle and Failure Handling

1. **Parse.** The loader loads the profile before module discovery; profile load errors return exit code 1 (`user/loader/rswitch_loader.c:4059-4064`). `parse_aux_xdp_hooks()` runs during profile parsing; missing required fields, invalid `mode`, or invalid `disable_offloads` fail profile load (`user/loader/profile_parser.c:1610-1629`, `user/loader/profile_parser.c:1704-1708`). `extends:` merges parent hooks unchanged when the child has none (`user/loader/profile_parser.c:408-416`).
2. **Module load and attach.** Pipeline modules are discovered, validated, and loaded in stage order; the dispatcher attaches through `attach_xdp()`, and the manifest is written (`user/loader/rswitch_loader.c:4245-4253`).
3. **Apply hooks.** If a profile is active and `aux_hook_count > 0`, `rs_aux_hooks_apply()` iterates entries in list order (`user/loader/rswitch_loader.c:4255-4257`). Each hook has independent error handling; the function returns 0 even when individual hooks fail (`user/loader/aux_hooks.c:116-205`).
4. **Runtime failure isolation.** Failures warn and continue with the next hook (`user/loader/aux_hooks.c:125-176`). A successful attach records state, then runs optional offload disabling (`user/loader/aux_hooks.c:188-202`).
5. **Shutdown.** `SIGINT`, `SIGTERM`, and `SIGHUP` request shutdown; the main loop sets `STOPPING` and runs `cleanup()` (`user/loader/rswitch_loader.c:4127-4130`, `user/loader/rswitch_loader.c:4288-4315`). After stopping VOQd and management veth, flushing queues, and detaching main XDP, cleanup calls `rs_aux_hooks_teardown()`, removes the manifest, closes maps and objects, and unpins maps (`user/loader/rswitch_loader.c:3788-3904`, `user/loader/rswitch_loader.c:3861-3865`).
6. **Teardown.** Attachments are detached in reverse order via `bpf_xdp_detach(ifindex, 0, NULL)`; `-ENODEV` is treated as success, other errors log a warning, each object is closed, and `count` resets to 0 (`user/loader/aux_hooks.c:208-235`).

| Failure point | Detection | Loader behavior | Evidence |
|---|---|---|---|
| Interface missing | `if_nametoindex()` returns 0 | Log warning, skip hook, continue | `user/loader/aux_hooks.c:125-130` |
| Object unreadable or missing | `resolve_object_path()` returns negative | Log warning, skip hook, continue | `user/loader/aux_hooks.c:132-137` |
| Object open or load failure | libbpf error | Log warning, close if opened, skip hook, continue | `user/loader/aux_hooks.c:139-152` |
| Program not found or invalid fd | `bpf_object__find_program_by_name()` or `bpf_program__fd()` | Log warning, close object, skip hook, continue | `user/loader/aux_hooks.c:154-168` |
| Attach failure | `bpf_xdp_attach()` non-zero | Log warning, close object, skip hook, continue | `user/loader/aux_hooks.c:170-176` |
| Query failure after attach | `bpf_xdp_query()` non-zero | Print basic attached line without mode; hook remains attached and tracked | `user/loader/aux_hooks.c:178-198` |
| Tracking table full | `state->count >= RS_MAX_AUX_HOOKS` | Log warning and close object handle; attachment is not recorded for teardown | `user/loader/aux_hooks.c:188-198` |
| `ethtool` fork, wait, or exit failure | Process status or syscall error | Log warning; hook stays attached; offload change is not retried | `user/loader/aux_hooks.c:50-82` |
| Profile syntax error | Parser returns `-EINVAL` | Profile load fails and loader exits 1 | `user/loader/profile_parser.c:1610-1629`, `user/loader/profile_parser.c:1704-1708`, `user/loader/rswitch_loader.c:4061-4064` |

**Security and privilege caveats.** The loader must run as root to load BPF objects, attach XDP, and run `ethtool`; the loader also raises `RLIMIT_MEMLOCK` (`user/loader/rswitch_loader.c:256-270`). Auxiliary hook entries are trusted operator input: `object` accepts an absolute path, the loader performs no module metadata, ABI version, or signature check on the object, and program selection is only by name (`user/loader/aux_hooks.c:26-28`, `user/loader/aux_hooks.c:139-160`). Attach uses mode flags only, without `XDP_FLAGS_UPDATE_IF_NOEXIST` or `XDP_FLAGS_REPLACE`; teardown detaches by `ifindex` with flags 0 and does not compare the current program id (`user/loader/aux_hooks.c:84-101`, `user/loader/aux_hooks.c:217-226`). A shared interface with another XDP owner is therefore not protected from replacement or teardown. `disable_iface_offloads()` calls `execvp("ethtool", ...)` in a child process, so PATH resolution and `ethtool` availability affect behavior (`user/loader/aux_hooks.c:59-66`). Objects loaded through an auxiliary hook can create maps through libbpf defaults; the loader does not apply `map_pin_namespace` and teardown does not unpin those maps (`user/loader/aux_hooks.c:139-146`, `user/loader/aux_hooks.c:208-235`).

## 7. Observability

| Signal / channel | Content | Evidence |
|---|---|---|
| Stdout at apply | `Attaching auxiliary XDP hooks (N configured)...` and one line per attached hook with program, iface, ifindex, and queried mode when available | `user/loader/aux_hooks.c:113-114`, `user/loader/aux_hooks.c:178-186` |
| Structured logs at apply | `RS_LOG_WARN` on every skipped or failed hook and offload failure; `RS_LOG_INFO` on successful offload change | `user/loader/aux_hooks.c:50-81`, `user/loader/aux_hooks.c:125-176` |
| Stdout at teardown | Header with attached count, per-hook detach line or warning, and reset of state | `user/loader/aux_hooks.c:215-234` |
| Pipeline manifest | No aux hook entry; only ingress/egress modules and main interfaces | `user/loader/rswitch_loader.c:3353-3419` |
| Runtime capability map | `rs_meta` advertises `RS_CAP_AUX_XDP_HOOKS` as part of `RS_CAPS_IMPLEMENTED` | `sdk/include/rswitch_abi.h:79`, `sdk/include/rswitch_abi.h:87-96`, `user/loader/rswitch_loader.c:993-1008` |
| Per-hook metrics and events | None; `aux_hooks.c` defines no maps, counters, or events | `user/loader/aux_hooks.c:103-235` |
| Diagnostics | Inspect attachments with kernel tools such as `bpftool prog list` or `ip link show`; internal tracking is in-memory loader state only | `user/loader/aux_hooks.h:9-19` |

Extension-related observability is implemented separately from auxiliary hooks. BPF modules emit records through `RS_EMIT_EVENT()` into the pinned `rs_event_bus` ring buffer, and user event types occupy `0x1000` through `0x7FFF` (`sdk/include/rswitch_helpers.h:384-394`, `sdk/include/rswitch_abi.h:520-529`). `rswitch-events` and `user/events/event_consumer.c` open `/sys/fs/bpf/rs_event_bus` and dispatch events to handlers (`user/events/event_consumer.c:121-139`). `mgmtd` also consumes the ring buffer and stores events in `/var/lib/rswitch/events.db`, exposed at `GET /api/events` (`user/mgmt/mgmtd.c:2088-2105`, `user/mgmt/event_db.h:7-9`, `user/mgmt/mgmtd.c:6509-6510`). `rswitch-prometheus` reads pinned stats, MAC, VLAN, QoS, and observability maps (`user/exporter/prometheus_exporter.c:28-38`). The pipeline manifest is the external discovery contract for pipeline stages, not for aux hooks (`user/loader/rswitch_loader.c:3305-3445`).

## 8. Tests

| Test | Scope | Command / location | Expected result |
|---|---|---|---|
| `test_profile_parser` | Unit, userspace | `./build/test_profile_parser`; `test/unit/test_profile_parser.c:986-1014` | Runs 39 cases covering defaults, profiles, VLAN modes, DHCP snooping, QinQ TPID/C-S translation/untagged keys, and `l2-qinq`; no case parses `aux_xdp_hooks`, `extends`, optional modules, or module `config:` |
| `test/integration/test_profiles.sh` | Integration, static profile checks | `bash test/integration/test_profiles.sh`; run by `test/integration/run_all.sh:28` | Requires root and build (`test/integration/test_profiles.sh:8-9`); validates shipped profile structure; no shipped profile contains `aux_xdp_hooks` |
| Aux hook parser and inheritance | Missing unit coverage | No test file references `aux_xdp_hooks` or `rs_aux_hooks_*` | Gap: parser, 32-entry cap, field truncation, invalid mode/boolean rejection, and `extends` copy/replace behavior are untested |
| Aux hook attach and teardown | Missing integration coverage | No test exercises `rs_aux_hooks_apply()` or `rs_aux_hooks_teardown()` | Gap: native/generic/auto fallback, queried mode, offload command, per-hook failure isolation, reverse detach order, and untouched-interface behavior are untested |
| `make test` | Build only for unit binaries | `make test` builds unit binaries including `test_profile_parser`; does not execute it | Builds tests only; parser suite runs separately (`docs/spec/en/09-TESTING-AND-VERIFICATION.md:69-71`) |

The verified test gap matches the cross-spec test inventory: `test_profile_parser` omits auxiliary hook parsing, and no auxiliary hook attach or teardown test exists in `test/` (`docs/spec/en/09-TESTING-AND-VERIFICATION.md:211`, `docs/spec/en/09-TESTING-AND-VERIFICATION.md:319`). Any change to `aux_hooks.c`, `parse_aux_xdp_hooks()`, or the `extends` merge path should add parser tests and a privileged integration test with a veth pair.

## 9. Known Limitations

- **Not a pipeline module.** Auxiliary hooks do not get `RS_DECLARE_MODULE` metadata, ABI negotiation, stage validation, tail-call slots, module config, stats, or manifest entries (`user/loader/aux_hooks.c:139-176`, `user/loader/rswitch_loader.c:3353-3419`). Programs that need pipeline context or stages must be written as modules.
- **Map pin namespace is not applied.** Auxiliary objects open with `bpf_object__open_file(path, NULL)` and load without `apply_module_map_pin_namespace()`; teardown closes objects but does not unpin any maps the object created (`user/loader/aux_hooks.c:139-146`, `user/loader/aux_hooks.c:208-235`, `user/loader/rswitch_loader.c:1269-1321`).
- **Offloads are not restored.** `disable_offloads` changes `tx`, `sg`, and `tso` through `ethtool` and never restores prior values; teardown does not call `ethtool` (`user/loader/aux_hooks.c:50-82`, `user/loader/aux_hooks.c:200-202`).
- **Interface ownership is not checked.** Attach flags and detach flags do not use `XDP_FLAGS_UPDATE_IF_NOEXIST` or verify the current program id, so teardown detaches whatever XDP program is present on a tracked ifindex (`user/loader/aux_hooks.c:84-101`, `user/loader/aux_hooks.c:217-226`).
- **No hot reload and no state persistence.** Hooks are applied only during startup; `hot_reload` has no auxiliary hook path, and loader cleanup treats them as runtime-only attachments (`user/loader/rswitch_loader.c:4255-4257`, `user/loader/aux_hooks.c:208-235`).
- **Parse errors are fatal, runtime errors are not.** Invalid `mode`, invalid `disable_offloads`, or missing required fields fail profile load and stop the loader; per-hook runtime errors only warn (`user/loader/profile_parser.c:1610-1629`, `user/loader/profile_parser.c:1704-1708`, `user/loader/rswitch_loader.c:4059-4064`).
- **List inheritance is replacement.** A child profile with any `aux_xdp_hooks` entry replaces the parent list; there is no element-wise merge (`user/loader/profile_parser.c:408-416`).
- **Field truncation and ignored keys.** Overlong `iface`, `object`, or `program` values truncate with only a warning; unknown keys inside a hook entry are silently ignored (`user/loader/profile_parser.c:1592-1609`, `user/loader/profile_parser.c:1630-1632`).
- **No test coverage.** No unit or integration test exercises auxiliary hook parsing, attach, fallback, offload, or teardown paths (`test/unit/test_profile_parser.c:986-1014`, `docs/spec/en/09-TESTING-AND-VERIFICATION.md:211`).
- **Scaffolding stage bug.** `rswitchctl new-module` rejects stages outside 10-99 (ingress) and 100-199 (egress), which excludes the ABI user stage ranges 200-299 and 400-499; the SDK Quick Start example with `--stage 210` cannot run (`user/ctl/rswitchctl.c:1539-1546`, `sdk/include/rswitch_abi.h:219-223`, `sdk/docs/SDK_Quick_Start.md:260`).
- **Packaging and registry are local.** `.rsmod` is a tar archive with format version 1, `module.bpf.o`, `metadata.json`, and optional `README.md`; install validates ABI major/minor but not signatures, and registry index/install/publish use local directories only (`user/ctl/rswitchctl.c:48`, `user/ctl/rswitchctl.c:696-760`, `user/registry/registry.c:21-22`, `user/registry/registry.c:507-590`, `user/registry/registry.c:793-830`). `REGISTRY_DEFAULT_URL` is declared but never used (`user/registry/registry.h:5`).
- **Marketplace is a static catalog.** `docs/marketplace/` is an HTML page that fetches `modules.json`; the catalog has 23 entries and all list `abi_version` `1.0` (first entry shown at `docs/marketplace/modules.json:1-18`), so it lags ABI 2.3 and does not include QinQ modules or auxiliary hook metadata (`docs/marketplace/README.md:1-9`, `docs/marketplace/index.html:188-200`).
- **No plugin framework.** There is no plugin API, plugin directory, or plugin loader in the tree; extensibility is SDK modules, profiles, management REST/CLI, event bus consumers, and auxiliary hooks.
- **Controller and agent are a prototype.** They use plaintext TCP on port 9418 with a fixed 4-byte header and message types 1 to 8; gRPC/TLS is not implemented. The agent writes pushed config and profile payloads to `/var/lib/rswitch/agent/pushed_config.yaml` and `pushed_profile.yaml` and does not apply them or restart the loader; the controller handles `MSG_CONFIG_PUSH` from agents but has no handler for `MSG_PROFILE_PUSH` (`user/controller/controller.h:7-19`, `user/controller/controller.c:372-500`, `user/agent/agent.c:31-32`, `user/agent/agent.c:369-378`).
- **Distributed state sync is not implemented.** Only `docs/development/Distributed_State_Sync.md` exists; the controller protocol has no state update or vector clock messages, and no source file implements MAC, route, ACL, or conntrack sync (`docs/development/Distributed_State_Sync.md:3`, `user/controller/controller.h:12-19`).

### 9.1 Stale documentation corrections

| Document and location | Stale or incomplete statement | Verified behavior |
|---|---|---|
| `docs/development/Aux_XDP_Hooks.md:58` | Says only interfaces not attached by hooks are untouched and lists `SIGINT`/`SIGTERM` only | Cleanup also handles `SIGHUP`; teardown detaches by ifindex with flags 0 and checks no program id, so another XDP owner on the same interface is not protected (`user/loader/rswitch_loader.c:4127-4130`, `user/loader/aux_hooks.c:217-226`) |
| `docs/development/Aux_XDP_Hooks.md:51-58` | Omits parser-versus-runtime error split, offload non-restoration, map pin namespace gap, and inherited list replacement | Parser errors abort profile load; runtime errors warn; offloads persist; namespace is not applied; child lists replace parent lists (`user/loader/profile_parser.c:408-416`, `user/loader/profile_parser.c:1610-1629`, `user/loader/rswitch_loader.c:4059-4064`, `user/loader/aux_hooks.c:139-146`, `user/loader/aux_hooks.c:200-202`) |
| `docs/development/Distributed_State_Sync.md:122-126` | Says the design reuses the controller protocol established in Eco 2.1/2.2 with `MSG_STATE_UPDATE` | Current `controller.h` defines message types `0x01` to `0x08` only; no state message or vector clock exists (`user/controller/controller.h:12-19`) |
| `docs/backlog/ecosystem-backlog.md:15`, `:69`, `:197`, `:270` | Claims no third-party module distribution, no inter-instance coordination, no Prometheus endpoint, and no graceful shutdown/persistence | `.rsmod` pack/install and local registry exist; controller/agent binaries exist; Prometheus exporter and lifecycle/watchdog/rollback/audit sources exist (`user/ctl/rswitchctl.c:1918-1938`, `user/registry/registry.c:507-830`, `user/controller/controller.c:372-500`, `user/agent/agent.c:270-400`, `user/exporter/prometheus_exporter.c:1-38`, `user/lifecycle/lifecycle.c`, `user/watchdog/watchdog.c`) |
| `README.md:344-361`, `README.md:491-495` | Marks per-module `config:` and optional module loading as planned | Entry-level `optional:`, `condition:`, and `config:` are parsed and applied; top-level `modules:` and `optional_modules:` remain unparsed (`user/loader/profile_parser.h:139-146`, `user/loader/profile_parser.c:594-599`, `user/loader/rswitch_loader.c:604-617`, `user/loader/rswitch_loader.c:2132-2182`) |
| `sdk/docs/SDK_Quick_Start.md:260`, `:448` | Uses `new-module --stage 210` and says per-module `config:` is planned | `new-module` rejects stage 210; per-module config is implemented (`user/ctl/rswitchctl.c:1539-1546`, `user/loader/rswitch_loader.c:2132-2182`) |
| `docs/development/QinQ_Module.md:180` | Says non-default TPID, translation, PCP/DEI, parser keys, and `rsvlanctl` commands have no tests | Tests now cover these paths (`docs/spec/en/09-TESTING-AND-VERIFICATION.md:209-210`, `docs/spec/en/09-TESTING-AND-VERIFICATION.md:338`) |

## 10. References

- Legacy documents (see `docs/spec/SUPERSEDED_MAP.md`): `docs/development/Aux_XDP_Hooks.md`, `docs/development/Distributed_State_Sync.md`, `docs/backlog/ecosystem-backlog.md`, `docs/development/QinQ_Module.md`, `docs/development/ABI_POLICY.md`, `docs/development/MAP_PINNING.md`, `sdk/docs/SDK_Quick_Start.md`.
- Related specs: `docs/spec/en/03-ABI-AND-MODULE-INTERFACE.md`, `docs/spec/en/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md`, `docs/spec/en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md`, `docs/spec/en/11-QINQ-MODULE.md`.
- Auxiliary hook source: `user/loader/aux_hooks.c`, `user/loader/aux_hooks.h`, `user/loader/profile_parser.c`, `user/loader/profile_parser.h`, `user/loader/rswitch_loader.c`.
- Extension source: `sdk/include/rswitch_abi.h`, `sdk/include/rswitch_helpers.h`, `sdk/Makefile.module`, `sdk/templates/`, `user/ctl/rswitchctl.c`, `user/registry/registry.c`, `user/registry/registry.h`, `user/mgmt/mgmtd.c`, `user/events/event_consumer.c`, `user/exporter/prometheus_exporter.c`, `user/controller/controller.c`, `user/agent/agent.c`.
- Marketplace and ecosystem: `docs/marketplace/README.md`, `docs/marketplace/modules.json`, `docs/marketplace/index.html`, `docs/backlog/ecosystem-backlog.md`, `docs/backlog/api-backlog.md`.
- Downstream integration and ABI references: `docs/development/ABI_POLICY.md:164-186`, `sdk/include/rswitch_abi.h:447-465`, `sdk/docs/SDK_Quick_Start.md:910-949`.
