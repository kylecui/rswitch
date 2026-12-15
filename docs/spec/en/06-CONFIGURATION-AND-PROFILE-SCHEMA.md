# 06. Configuration and Profile Schema (`2.2.0`)

> **Authoritative baseline**: `VERSION = 2.2.0` (`f25a15d`)
> **Source scope**: `user/loader/profile_parser.h`, `user/loader/profile_parser.c`, `user/loader/rswitch_loader.c`, `user/loader/aux_hooks.c`, `etc/profiles/*.yaml`, `etc/profiles/archive/`, `test/unit/test_profile_parser.c`
>
> **Single source of truth**: repository source (`file:line`); legacy documents are tracked in `docs/spec/SUPERSEDED_MAP.md`.

---

**Evidence convention**: cite source inline as `path/to/file.c:123` or `path/to/file.c:123-145`. Every behavior statement must trace to the current tree; if code and legacy docs disagree, source code and this spec win.

## 1. Overview

A profile is one YAML file read by a hand-written line parser in `profile_parser.c`. It selects ingress and egress modules, sets global defaults, describes ports and VLANs, configures QinQ, VOQd, management, DHCP snooping, auxiliary XDP hooks, and the map pin namespace. The loader resolves the file, merges an optional `extends` parent chain, validates module stages and dependencies, loads the selected BPF objects, writes the profile-derived map entries, attaches XDP, and finally applies auxiliary hooks and starts optional services. The parser is a deliberately small YAML subset, not a general YAML implementation, and unrecognized keys are silently ignored.

| Aspect | Current state | Evidence |
|---|---|---|
| Parser entry points | `profile_load`, `profile_load_with_inheritance`, `profile_validate_pin_namespace` | `user/loader/profile_parser.h:223-235` |
| YAML subset | key: value, `- item`, comments, limited 2-level nesting; no anchors/aliases/multiline strings | `user/loader/profile_parser.c:5-16` |
| Max line length | 1024-byte `fgets` buffer, so 1023 data characters per line | `user/loader/profile_parser.c:31`, `user/loader/profile_parser.c:1728` |
| Inheritance | `extends:` with parent path resolution and depth limit 3 | `user/loader/profile_parser.c:35`, `user/loader/profile_parser.c:458-501` |
| Active profiles | 6 active profiles plus 21 archived files | `etc/profiles/*.yaml`, `etc/profiles/archive/` |
| Module entry fields | string or mapping with `name`, `stage`, `optional`, `condition`, `config` | `user/loader/profile_parser.c:504-672`, `user/loader/profile_parser.h:139-146` |
| Per-module config | Written to `rs_module_config_map` | `user/loader/rswitch_loader.c:2132-2182` |

## 2. Architecture

```mermaid
flowchart LR
    CLI["rswitch_loader CLI"] --> RESOLVE["profile path / mode resolution"]
    RESOLVE --> LOAD["profile_load_with_inheritance"]
    LOAD --> PARSE["profile_load (line parser)"]
    PARSE --> PARENT["resolve_parent_path + recursive load"]
    PARENT --> MERGE["profile_merge (child wins non-defaults)"]
    MERGE --> DISC["discover_modules + stage/optional/condition checks"]
    DISC --> MAPS["write_module_configs, configure_ports, configure_qinq, initialize_vlan_map"]
    MAPS --> ATTACH["XDP attach + manifest"]
    ATTACH --> HOOKS["rs_aux_hooks_apply, setup_mgmt_veth, start_voqd"]
```

### 2.1 Profile resolution and loading lifecycle

| Step | Behavior | Evidence |
|---|---|---|
| CLI parsing | `-p/--profile <path>`, `-m/--mode <mode>`, `-i/--ifaces <list>`, `--pin-namespace <ns>`, `-v`, `-h` | `user/loader/rswitch_loader.c:4013-4052` |
| Profile selection | `--profile` loads explicit path with inheritance; otherwise mode (default `dumb`) loads `./etc/profiles/<mode>.yaml` and falls back to legacy all-modules if missing | `user/loader/rswitch_loader.c:163-164`, `user/loader/rswitch_loader.c:4032-4035`, `user/loader/rswitch_loader.c:4059-4092` |
| Inheritance | Recursive load starts at depth 0; depth above `MAX_INHERIT_DEPTH` (3) returns `-ELOOP` (also how cycles fail) | `user/loader/profile_parser.c:35`, `user/loader/profile_parser.c:458-501` |
| Parent path | Absolute `extends` used as-is; relative value resolved against child file directory | `user/loader/profile_parser.c:419-456` |
| Parse failure | `profile_load` frees partial profile and returns negative error; explicit `--profile` failure makes loader exit 1 | `user/loader/profile_parser.c:1808-1811`, `user/loader/rswitch_loader.c:4060-4064` |
| Interfaces | `-i/--ifaces` required; names or numeric ifindex values, max 64 | `user/loader/rswitch_loader.c:4100-4110`, `user/loader/rswitch_loader.c:3915-3942` |
| Pin namespace override | `--pin-namespace` validated first; profile `settings.map_pin_namespace` copied only when CLI value is empty | `user/loader/rswitch_loader.c:4036-4043`, `user/loader/rswitch_loader.c:4094-4098` |

### 2.2 Merge and precedence semantics

| Item | Rule | Evidence |
|---|---|---|
| Scalar metadata | `name`, `description`, `version` copied from parent only when child string is empty | `user/loader/profile_parser.c:229-236` |
| Scalar settings / VOQd / management | A child value equal to the built-in default is treated as unset and replaced by the parent value | `user/loader/profile_parser.c:262-363` |
| Module lists | Inherited only when child list count is 0; no list element append | `user/loader/profile_parser.c:238-260` |
| Ports and translations | Ports inherited only when child `port_count == 0`; translations inherited only when port list inherited, child `xlate_count == 0`, and parent has entries | `user/loader/profile_parser.c:365-394` |
| VLANs / auxiliary hooks | VLANs inherited when child `vlan_count == 0`; hooks inherited when child `aux_hook_count == 0`, capped at 32 | `user/loader/profile_parser.c:396-416` |
| Not merged | `port_defaults` / `has_port_defaults` and `dhcp_snooping` have no merge branch | `user/loader/profile_parser.c:222-417` |
| Runtime port precedence | If `ports:` is non-empty, loader uses only explicit ports; `port_defaults` applies only when `port_count == 0` | `user/loader/rswitch_loader.c:1693-1766`, `user/loader/rswitch_loader.c:1768-1822` |
| Runtime fallback | With neither section, loader uses `settings.vlan_enforcement` to choose ACCESS(default_vlan) or OFF, and `settings.mac_learning` | `user/loader/rswitch_loader.c:1824-1877` |

## 3. Interfaces

| Interface | Direction | Contract | Evidence |
|---|---|---|---|
| `profile_load` / `profile_load_with_inheritance` | Parser call | Open file, `profile_init`, parse top-level sections; recursive variant parses `extends` and merges parent | `user/loader/profile_parser.c:1725-1812`, `user/loader/profile_parser.c:458-501` |
| `profile_init` / `profile_free` / `profile_validate_pin_namespace` | Parser call | Initialize defaults; release heap arrays; validate namespace (`[A-Za-z0-9_-]`, non-empty, length below 64) | `user/loader/profile_parser.c:137-215`, `user/loader/profile_parser.c:104-122` |
| `parse_module_list` | Internal parser | Parse `ingress:`/`egress:` strings or mappings, up to 32 entries per list | `user/loader/profile_parser.c:504-672` |
| `discover_modules` | Loader call | Select profile modules; evaluate optional condition; apply stage override; reject stage range/conflicts | `user/loader/rswitch_loader.c:546-705` |
| `validate_stage_for_hook` | Loader call | Ingress 10-99 or 200-299; egress 100-199 or 400-499 | `user/loader/rswitch_loader.c:522-543` |
| `evaluate_module_condition` | Loader call | Empty true; `debug_mode`/`debug`, `stats_enabled`, `ringbuf_enabled`, `mac_learning`, `vlan_enforcement`; unknown warns and returns true | `user/loader/rswitch_loader.c:491-520` |
| `configure_ports` | Loader map writer | Write `rs_port_config_map` and `rs_ifindex_to_port_map` from ports, port_defaults, or settings fallback | `user/loader/rswitch_loader.c:1681-1878` |
| `configure_qinq` | Loader map writer | Validate QinQ ports and write config, TPID, untagged provisioning, and C/S translation maps after qinq module load; gate 2.3 features on module ABI minor >= 3 | `user/loader/rswitch_loader.c:1906-2190` |
| `write_module_configs` | Loader map writer | Write module entry `config:` pairs into `rs_module_config_map` | `user/loader/rswitch_loader.c:2132-2182` |
| `initialize_vlan_map` | Loader map writer | Write explicit `vlans:` membership bitmasks or default VLAN 1 | `user/loader/rswitch_loader.c:2189-2315` |
| `apply_module_map_pin_namespace` | Loader object hook | Re-pin non-`rs_*`, non-core, non-internal module maps under `/sys/fs/bpf/<ns>/` | `user/loader/rswitch_loader.c:1269-1321` |
| `rs_aux_hooks_apply` / `rs_aux_hooks_teardown` | Loader hook | Open, load, attach, query, optionally disable offloads; best-effort detach and close | `user/loader/aux_hooks.c:103-235` |

## 4. Data Structures

| Structure / field | Type / size | Meaning | Evidence |
|---|---|---|---|
| `struct rs_profile` metadata / module lists | names `char[64]`, desc `[256]`, version `[16]`, extends `[256]`; heap module arrays + counts | Profile metadata, inheritance parent, ingress/egress selections | `user/loader/profile_parser.h:174-186` |
| `settings` / `voqd` / `mgmt` / `dhcp_snooping` | embedded structs | Global defaults, scheduler, management, DHCP options | `user/loader/profile_parser.h:113-137`, `user/loader/profile_parser.h:72-111`, `user/loader/profile_parser.h:150-155`, `user/loader/profile_parser.h:188-198` |
| `ports` / `port_defaults` | heap `rs_profile_port[]` / embedded, `has_port_defaults` | Per-port entries and defaults | `user/loader/profile_parser.h:200-205` |
| `xlates` / `vlans` / `aux_hooks` | heap xlate/VLAN arrays; fixed hook array of 32 | Translations, VLAN definitions, standalone hooks | `user/loader/profile_parser.h:207-219`, `user/loader/profile_parser.h:13` |
| `rs_profile_module_entry` fields | `name[64]`, `stage_override`, `optional`, `condition[64]`, `config[16]` | Module selection, stage override, optional condition, key/value config | `user/loader/profile_parser.h:139-146`, `user/loader/profile_parser.h:12`, `user/loader/profile_parser.h:29-32` |
| `rs_profile_port` fields | see Section 5.4 | Port, VLAN, QinQ, QoS priority fields | `user/loader/profile_parser.h:35-60` |
| `rs_profile_vlan` | id, name[32], 16 tagged and 16 untagged port names | VLAN membership entry | `user/loader/profile_parser.h:62-70` |
| `rs_profile_xlate` | `port_idx`, `from`, `to`, `dir` | Translation keyed by `ports[]` index and direction enum | `user/loader/profile_parser.h:157-171` |
| `rs_profile_aux_hook` | `iface[IFNAMSIZ]`, `object[256]`, `program[128]`, `mode`, `disable_offloads` | Hook descriptor | `user/loader/profile_parser.h:15-27` |
| Parser buffers | `key[256]`, `value[256]` | Generic line key/value truncation boundary | `user/loader/profile_parser.c:1729`, `user/loader/profile_parser.c:1027` |

## 5. Configuration

### 5.1 Top-level keys

| Key | Type | Required/default | Meaning | Evidence |
|---|---|---|---|---|
| `name` | string (stored `char[64]`) | Conventionally required; parser does not enforce | Profile name | `user/loader/profile_parser.c:1755-1756` |
| `description` / `version` | string (`char[256]` / `char[16]`) | Optional, empty | Free text; version informational only, no schema validation | `user/loader/profile_parser.c:1757-1760` |
| `extends` | string (`char[256]`) | Optional | Parent profile path; double quotes stripped | `user/loader/profile_parser.c:1761-1769` |
| `ingress` | list | Optional; empty inherits parent | Ingress module entries | `user/loader/profile_parser.c:1770-1773` |
| `egress` | list | Optional; empty inherits parent | Egress module entries | `user/loader/profile_parser.c:1774-1777` |
| `settings` | mapping | Optional | Global defaults and `map_pin_namespace` | `user/loader/profile_parser.c:1778-1780` |
| `voqd_config` | mapping | Optional | VOQd scheduler configuration | `user/loader/profile_parser.c:1781-1783` |
| `management` | mapping | Optional | Management portal/namespace configuration | `user/loader/profile_parser.c:1784-1786` |
| `dhcp_snooping` | mapping | Optional | DHCP snooping enable, rogue drop, trusted ports | `user/loader/profile_parser.c:1787-1789`, `user/loader/profile_parser.c:1422-1469` |
| `ports` | list | Optional; max 64 entries | Per-interface configuration | `user/loader/profile_parser.c:1790-1792` |
| `port_defaults` | mapping | Optional | Defaults when no explicit `ports:` entries exist | `user/loader/profile_parser.c:1793-1795` |
| `vlans` | list | Optional; max 128 entries | VLAN definitions | `user/loader/profile_parser.c:1796-1798` |
| `aux_xdp_hooks` | list | Optional; max 32 entries | Non-pipeline XDP attachments | `user/loader/profile_parser.c:1799-1801` |
| `map_pin_namespace` | not top-level | Ignored if written at top level | Lives under `settings:` only | `user/loader/profile_parser.c:717-735`, `user/loader/profile_parser.c:1744-1802` |
| `modules` / `optional_modules` | not parsed | Silently ignored | Old/planned names; use `ingress`/`egress` mappings | `user/loader/profile_parser.c:1744-1802` |

### 5.2 Module list entries

| Entry form / field | Accepted value | Default / constraint | Behavior | Evidence |
|---|---|---|---|---|
| `- module_name` | Plain string | None | Entry name set, `stage_override = -1`, not optional | `user/loader/profile_parser.c:539-544`, `user/loader/profile_parser.c:658-660` |
| `- name: module_name` | Mapping with `name` | Name required | Same entry, then indented child keys parsed | `user/loader/profile_parser.c:550-556` |
| `stage` | Integer via `atoi` | Default -1 (ELF stage) | Overrides compiled stage; loader validates range and hook | `user/loader/profile_parser.c:594-595`, `user/loader/rswitch_loader.c:619-627` |
| `optional` | Bool (`true`/`yes`/`1` true) | Default 0 | Conditions are evaluated only when optional is true | `user/loader/profile_parser.c:596-597`, `user/loader/rswitch_loader.c:604-617` |
| `condition` | String | Empty means true | Supports `debug_mode`, `debug`, `stats_enabled`, `ringbuf_enabled`, `mac_learning`, `vlan_enforcement`; unknown logs warning and loads | `user/loader/profile_parser.c:598-599`, `user/loader/rswitch_loader.c:491-520` |
| `config` | Nested mapping | Up to 16 pairs per module entry | Written to `rs_module_config_map`; unknown/extra child keys ignored | `user/loader/profile_parser.c:602-656`, `user/loader/profile_parser.c:644-646` |
| Config typing | `true`/`false` -> bool, parseable int64 -> int, else string | Key and value stored truncated to buffers | Loader opens `/sys/fs/bpf/rs_module_config_map` and updates each pair | `user/loader/rswitch_loader.c:2132-2182` |

Module order in YAML does not control execution order; modules are sorted by effective stage, and same hook plus same stage is a fatal conflict (`user/loader/rswitch_loader.c:624-637`, `user/loader/rswitch_loader.c:824-831`). Legacy claims that stage overrides, optional modules, per-module config, or profile inheritance are unimplemented are stale (`docs/deployment/Configuration.md:77`, `docs/deployment/Configuration.md:355-363`, `docs/development/Module_Developer_Guide.md:108`, `docs/backlog/platform-backlog.md:30-115`).

### 5.3 Settings keys and defaults

| Key | Default | Values / constraints | Evidence |
|---|---|---|---|
| `mac_learning` | 0 | Bool via `true`/`yes`/`1`, anything else false | `user/loader/profile_parser.c:142`, `user/loader/profile_parser.c:697-698` |
| `mac_aging_time` | 300 | `atoi`, no range check | `user/loader/profile_parser.c:143`, `user/loader/profile_parser.c:699-700` |
| `vlan_enforcement` | 0 | Bool | `user/loader/profile_parser.c:144`, `user/loader/profile_parser.c:701-702` |
| `default_vlan` | 1 | `atoi`, no range check | `user/loader/profile_parser.c:145`, `user/loader/profile_parser.c:703-704` |
| `unknown_unicast_flood` | 1 | Bool | `user/loader/profile_parser.c:146`, `user/loader/profile_parser.c:705-706` |
| `broadcast_flood` | 1 | Bool | `user/loader/profile_parser.c:147`, `user/loader/profile_parser.c:707-708` |
| `multicast_flood` | 1 | Bool | `user/loader/profile_parser.c:148`, `user/loader/profile_parser.c:709-710` |
| `stats_enabled` | 1 | Bool | `user/loader/profile_parser.c:149`, `user/loader/profile_parser.c:711-712` |
| `ringbuf_enabled` | 0 | Bool | `user/loader/profile_parser.c:150`, `user/loader/profile_parser.c:713-714` |
| `debug` | 0 | Bool | `user/loader/profile_parser.c:151`, `user/loader/profile_parser.c:715-716` |
| `map_pin_namespace` | empty | Non-empty if set; max 63 chars; `[A-Za-z0-9_-]`; surrounding quotes stripped | `user/loader/profile_parser.c:104-122`, `user/loader/profile_parser.c:717-735` |

Unknown settings are ignored for forward compatibility (`user/loader/profile_parser.c:736`), which is why shipped profiles contain unparsed keys such as `ip_routing`, `acl_enabled`, and `notify_mac_learned` (`etc/profiles/l3-full.yaml:37-57`). Loader direct consumption is limited to `vlan_enforcement`, `default_vlan`, `mac_learning`, `stats_enabled`, and `map_pin_namespace`, plus condition evaluation (`user/loader/rswitch_loader.c:1828-1853`, `user/loader/rswitch_loader.c:2360-2363`, `user/loader/rswitch_loader.c:4094-4098`). The default `0` values in `profile_init` conflict with legacy tables that claim `true` defaults (`docs/deployment/Configuration.md:96-106`, `docs/usage/Scenario_Profiles.md:111-121`).

### 5.4 Ports and port_defaults

| Key | Type | Default | Values / constraints | Evidence |
|---|---|---|---|---|
| `interface` | string (`char[32]`) | Required for a `ports:` item; accepted but unused in `port_defaults` | Items without it are dropped and their translations rolled back | `user/loader/profile_parser.c:1068-1069`, `user/loader/profile_parser.c:1254-1260`, `user/loader/profile_parser.c:1152-1153` |
| `enabled` | bool | 1 | `true`/`yes`/`1` true | `user/loader/profile_parser.c:1041`, `user/loader/profile_parser.c:1070-1071` |
| `management` | string | `managed` (1) | Only `managed` or `unmanaged` recognized | `user/loader/profile_parser.c:1042`, `user/loader/profile_parser.c:1072-1074` |
| `vlan_mode` | string | `off` (0) | `off`, `access`, `trunk`, `hybrid`, `qinq`; unknown ignored | `user/loader/profile_parser.h:39`, `user/loader/profile_parser.c:781-789`, `user/loader/profile_parser.c:1075-1081` |
| `access_vlan` / `native_vlan` / `pvid` | int | 0 each | `atoi`; loader uses `pvid ? pvid : access_vlan` as PVID | `user/loader/profile_parser.c:1082-1087`, `user/loader/rswitch_loader.c:1719` |
| `s_vlan` | int | 0 | Parser 0..4094; loader requires 1..4094 on QinQ ports | `user/loader/profile_parser.c:857-874`, `user/loader/rswitch_loader.c:1886-1889` |
| `c_vlan_start` / `c_vlan_end` | int | 0 | Parser 0..4094; loader requires 1..4094 and start <= end | `user/loader/profile_parser.c:857-874`, `user/loader/rswitch_loader.c:1890-1900` |
| `c_vlan_range` | string | unset | `"A-B"`, A and B 1..4094, A <= B; sets start/end; invalid sets -1 | `user/loader/profile_parser.c:834-855` |
| `outer_tpid` | int/hex | 0 (means 0x88A8) | Accepts 0, 0x88A8, 0x9100, 0x9200 decimal or 0x hex; 0x8100 and others rejected | `user/loader/profile_parser.c:804-820`, `user/loader/profile_parser.c:876-900`, `user/loader/rswitch_loader.c:1934-1936` |
| `c_vlan_translate_in` | string | none | `"from:to,..."`; wire VID to internal VID; per-port only; VIDs 1..4094, from != to, no duplicate from | `user/loader/profile_parser.c:935-1019`, `user/loader/profile_parser.c:1099-1111` |
| `s_vlan_translate_in` | string | none | `"from:to,..."`; wire S-VLAN to internal S-VLAN (`s_vlan`); per-port only; kind=S; entry `to` must equal port `s_vlan` | `user/loader/profile_parser.c:962-1019`, `user/loader/rswitch_loader.c:1970-1995` |
| `s_vlan_translate_out` | string | none | Same syntax; internal S-VLAN to wire S-VLAN; per-port only; kind=S; entry `from` must equal port `s_vlan` | `user/loader/profile_parser.c:962-1019`, `user/loader/rswitch_loader.c:1970-1995` |
| `untagged_c_vlan` | int | 0 (disabled) | Accepts 0 or 1..4094 in `ports:` and `port_defaults:`; when non-zero must fall within `c_vlan_start..c_vlan_end`; enables Case U auto-provisioning via `rs_qinq_untag_map` | `user/loader/profile_parser.c:881-903`, `user/loader/rswitch_loader.c:1906-1919` |
| `untagged_pcp` | int | 0 | 0..7; inner C-tag PCP assigned to untagged (non-priority-tag) frames | `user/loader/profile_parser.c:881-903`, `user/loader/rswitch_loader.c:2047-2056` |
| `untagged_dei` | int | 0 | 0 or 1; inner C-tag DEI assigned to untagged frames | `user/loader/profile_parser.c:881-903`, `user/loader/rswitch_loader.c:2047-2056` |
| `c_vlan_translate_out` | string | none | Same syntax; internal VID to wire VID; per-port only | `user/loader/profile_parser.c:935-1019`, `user/loader/profile_parser.c:1182-1186` |
| `allowed_vlans` | int list | empty | `[...]` or comma list; count capped at 128; entries via `atoi`, no validation | `user/loader/profile_parser.c:744-767`, `user/loader/profile_parser.c:1088-1094` |
| `mac_learning` | bool | 1 | Per-port override | `user/loader/profile_parser.c:1043`, `user/loader/profile_parser.c:1095-1096` |
| `default_priority` | int | 0 | `atoi`; QoS priority, no parser range check | `user/loader/profile_parser.c:1097-1098` |

`port_defaults:` supports the same fields as `ports:` except `c_vlan_translate_in`, `c_vlan_translate_out`, `s_vlan_translate_in`, and `s_vlan_translate_out`, which return `-EINVAL` under `port_defaults:` (`user/loader/profile_parser.c:1123-1198`). Both `ports:` and `port_defaults:` accept `outer_tpid`, `untagged_c_vlan`, `untagged_pcp`, and `untagged_dei` (`user/loader/profile_parser.c:828-903`). Ordering inside a mapping still matters for scalar collisions: `c_vlan_range` and explicit `c_vlan_start`/`c_vlan_end` overwrite each other in file order (`user/loader/profile_parser.c:834-874`). The parser does not copy `port_defaults` into explicit `ports:` entries at parse time (`test/unit/test_profile_parser.c:577-602`), and the loader does not apply `port_defaults` to unlisted `--ifaces` interfaces when any `ports:` entry exists (`user/loader/rswitch_loader.c:1693-1766`).

QinQ behavior: `c_vlan_translate_in` maps the received (wire) C-VLAN to the internal C-VLAN used by `qinq`; `c_vlan_translate_out` maps the internal C-VLAN to the wire C-VLAN used by `egress_qinq`. `s_vlan_translate_in` maps the received (wire) S-VLAN to the canonical internal `s_vlan`, and `s_vlan_translate_out` maps `s_vlan` to the wire S-VLAN; no entry means identity. `untagged_c_vlan` opts a port into Case U provisioning (untagged and priority-tag VID 0 frames); the configured wire C-VLAN must be inside `c_vlan_start..c_vlan_end`, is translated wire to internal, and is checked for membership on the internal VID. The loader writes `rs_qinq_config_map`, `rs_qinq_tpid_map`, `rs_qinq_xlate_map` (kind C/S), and `rs_qinq_untag_map` (`user/loader/rswitch_loader.c:1906-2190`). The parser enforces VIDs 1..4094, `from != to`, unique `(port, dir, kind, from)`, a per-profile cap of `RS_MAX_PROFILE_XLATES` (2048), and rejects any translation key line longer than 1023 characters rather than truncating it (`user/loader/profile_parser.c:917-1011`, `user/loader/profile_parser.c:1046-1048`). Translation entries on a port whose `vlan_mode` is not `qinq` trigger a loader warning and are ignored (`user/loader/rswitch_loader.c:2000-2004`). The loader validates S translation endpoints (ingress `to == s_vlan`, egress `from == s_vlan`) and gates untagged/S-translation profiles on `qinq`/`egress_qinq` module ABI minor >= 3.

### 5.5 VLAN definitions

| Key | Type | Default / constraint | Behavior | Evidence |
|---|---|---|---|---|
| `vlan_id` | int | Items with value <= 0 are dropped; max 128 VLANs | Used as `rs_vlan_map` key; loader writes membership bitmask | `user/loader/profile_parser.c:1304-1311`, `user/loader/profile_parser.c:1559-1577`, `user/loader/rswitch_loader.c:2222-2270` |
| `name` | string | Empty | Double quotes stripped; stored `char[32]` | `user/loader/profile_parser.c:1331-1337` |
| `tagged_ports` | string list | Up to 16 names | Comma list with optional brackets; resolved via `if_nametoindex` | `user/loader/profile_parser.c:1269-1295`, `user/loader/profile_parser.c:1338-1339`, `user/loader/rswitch_loader.c:2236-2246` |
| `untagged_ports` | string list | Up to 16 names | Same parsing; set in untagged bitmask | `user/loader/profile_parser.c:1340-1341`, `user/loader/rswitch_loader.c:2249-2259` |

If `vlans:` is empty, loader creates VLAN 1 with all `--ifaces` interfaces as untagged members (`user/loader/rswitch_loader.c:2276-2314`). There is no `configure_vlans` function in the loader; this logic is `initialize_vlan_map`.

### 5.6 VOQd configuration

| Key | Default | Meaning / actual loader use | Evidence |
|---|---|---|---|
| `enabled` / `enable` | 0 | Starts `rswitch-voqd` when true; both spellings parsed | `user/loader/profile_parser.c:154`, `user/loader/profile_parser.c:1377-1378`, `user/loader/rswitch_loader.c:4266-4271` |
| `mode` | 0 (bypass) | `bypass`, `shadow`, `active`, or numeric; passed as `-m` | `user/loader/profile_parser.c:155`, `user/loader/profile_parser.c:1381-1385`, `user/loader/rswitch_loader.c:3546-3551` |
| `num_ports` | 0 | Passed as `-p`, falls back to `ctx->num_interfaces` | `user/loader/profile_parser.c:156`, `user/loader/profile_parser.c:1386-1387`, `user/loader/rswitch_loader.c:3550` |
| `prio_mask` | 0x0C | Parsed base 0; passed as `-P` | `user/loader/profile_parser.c:157`, `user/loader/profile_parser.c:1388-1389`, `user/loader/rswitch_loader.c:3552` |
| `enable_afxdp` | 0 | Parsed and inherited; not forwarded in loader command | `user/loader/profile_parser.c:158`, `user/loader/profile_parser.c:1379-1380` |
| `zero_copy` | 0 | Passed as `-z` when true | `user/loader/profile_parser.c:159`, `user/loader/rswitch_loader.c:3555` |
| `rx_ring_size` / `tx_ring_size` / `frame_size` / `batch_size` / `poll_timeout_ms` / `busy_poll` / `cpu_affinity` | 2048 / 2048 / 2048 / 256 / 100 / 0 / -1 | Parsed and inherited; not forwarded; VOQd uses own defaults | `user/loader/profile_parser.c:160-166`, `user/voqd/voqd.c:414-430` |
| `enable_scheduler` | 1 | Adds `-s -S 10` when true | `user/loader/profile_parser.c:167`, `user/loader/rswitch_loader.c:3553-3554` |
| `use_veth_egress` | 1 | Gates veth egress setup when true | `user/loader/profile_parser.c:168`, `user/loader/rswitch_loader.c:2739-2763` |
| `veth_in_ifname` | `veth_voq_in` | Parsed and inherited; not read by loader command builder | `user/loader/profile_parser.c:169`, `user/loader/profile_parser.c:1410-1411` |
| `enable_sw_queues` / `sw_queue_depth` | 0 / 1024 | Adds `-q` and optional `-Q depth` | `user/loader/profile_parser.c:170-171`, `user/loader/rswitch_loader.c:3538-3544` |

The nested `software_queues:` block shown in legacy docs is not parsed (`docs/deployment/Configuration.md:257-261`, `user/loader/profile_parser.c:1350-1420`).

### 5.7 Management configuration

| Key | Default | Meaning / consumer | Evidence |
|---|---|---|---|
| `enabled` | 0 | Gates loader mgmt veth and mgmtd profile consumption | `user/loader/profile_parser.c:173`, `user/mgmt/mgmtd.c:6661-6703` |
| `port` | 8080 | HTTP listen port copied into mgmtd config | `user/loader/profile_parser.c:174`, `user/mgmt/mgmtd.c:6662` |
| `web_root` | `/usr/share/rswitch/web` | Static root; mgmtd checks directory exists and falls back | `user/loader/profile_parser.c:175`, `user/mgmt/mgmtd.c:6664-6684` |
| `use_namespace` | 0 | Loader creates `mgmt-br`/`mgmt0` only when enabled and true | `user/loader/profile_parser.c:176`, `user/loader/rswitch_loader.c:2765-2784` |
| `namespace_name` | `rswitch-mgmt` | Netns name for mgmt veth and mgmtd | `user/loader/profile_parser.c:177`, `user/loader/rswitch_loader.c:2947-2950` |
| `iface_mode` / `static_ip` / `gateway` | 0 (dhcp) / empty / empty | `dhcp` or `static`; copied to mgmtd interface config | `user/loader/profile_parser.h:101-103`, `user/loader/profile_parser.c:1506-1508`, `user/mgmt/mgmtd.c:6697-6701` |
| `mgmt_vlan` | 0 | Loader veth access VLAN with 1 used when 0 | `user/loader/profile_parser.h:104`, `user/loader/rswitch_loader.c:2950-2952` |
| `auth_enabled` / `auth_user` / `auth_password` | 0 / empty / empty | Copied to mgmtd; plaintext password normalized to salted SHA-256 | `user/loader/profile_parser.h:105-107`, `user/loader/profile_parser.c:1515-1520`, `user/mgmt/mgmtd.c:461-476`, `user/mgmt/mgmtd.c:6686-6690` |
| `session_timeout` / `rate_limit_max_fails` / `rate_limit_lockout_sec` | 3600 / 5 / 300 | Auth/session controls; mgmtd applies positive-value fallbacks | `user/loader/profile_parser.h:108-110`, `user/loader/profile_parser.c:1521-1526`, `user/mgmt/mgmtd.c:886`, `user/mgmt/mgmtd.c:1069-1073` |

### 5.8 DHCP snooping and auxiliary hooks

| Section / key | Type | Default / constraint | Behavior | Evidence |
|---|---|---|---|---|
| `dhcp_snooping.enabled` / `drop_rogue_server` | bool | 0 each | Prepopulate maps only if enabled and module loaded; rogue flag written to `dhcp_snoop_config_map` | `user/loader/profile_parser.c:1459-1462`, `user/loader/rswitch_loader.c:1323-1329`, `user/loader/rswitch_loader.c:1355-1365`, `user/loader/rswitch_loader.c:1498-1499` |
| `dhcp_snooping.trusted_ports` | list of names | Max 16 | Parsed as `- port` lines until next key; resolved via `if_nametoindex` | `user/loader/profile_parser.c:1443-1451`, `user/loader/rswitch_loader.c:1333-1350` |
| `aux_xdp_hooks[].iface` / `object` / `program` | strings | Required; `char[16]` / `char[256]` / `char[128]` | Interface lookup, object path resolution (absolute, build root, build bpf, raw), program lookup by name | `user/loader/profile_parser.c:1592-1609`, `user/loader/profile_parser.c:1704-1708`, `user/loader/aux_hooks.c:17-48`, `user/loader/aux_hooks.c:125-160` |
| `aux_xdp_hooks[].mode` | string | `auto` | `auto`, `native`, `generic`; auto falls back to generic on `-EOPNOTSUPP` | `user/loader/profile_parser.c:1610-1620`, `user/loader/aux_hooks.c:84-101` |
| `aux_xdp_hooks[].disable_offloads` | bool | 0 | On success runs `ethtool -K <iface> tx off sg off tso off` best-effort | `user/loader/profile_parser.c:1621-1629`, `user/loader/aux_hooks.c:200-202` |
| Hook list limit | list | Max 32 | Entries beyond 32 warn and are ignored; failures are per-hook warnings | `user/loader/profile_parser.c:1710-1716`, `user/loader/aux_hooks.c:170-202` |

### 5.9 Map pin namespace

`map_pin_namespace` is a `settings:` key only (`user/loader/profile_parser.h:135-136`, `user/loader/profile_parser.c:717-735`). CLI `--pin-namespace` takes precedence (`user/loader/rswitch_loader.c:4094-4098`). During module load the loader iterates each object's maps, skips internal maps, maps without pin paths, names beginning `rs_`, and maps also owned by the dispatcher object, then sets the pin path to `/sys/fs/bpf/<namespace>/<map>` and creates the directory (`user/loader/rswitch_loader.c:1269-1321`, `user/loader/rswitch_loader.c:1462`).

### 5.10 Complete example

```yaml
name: edge-qinq
description: Edge QinQ example
version: 2.2.0
# extends: l2-qinq.yaml              # optional; relative to this file
ingress:
  - name: vlan
    stage: 20                         # loader validates 10-99 or 200-299
  - name: qinq
    optional: true
    condition: vlan_enforcement       # checked only because optional is true
    config:                           # written to rs_module_config_map
      max_ranges: 4
  - acl
  - l2learn
  - lastcall
egress:
  - egress_vlan
  - egress_qinq
  - egress_final
settings:
  mac_learning: true
  vlan_enforcement: true
  map_pin_namespace: edge01           # settings only, not top level
port_defaults:                        # used only when ports: is absent
  vlan_mode: trunk
  allowed_vlans: [1, 100]
  native_vlan: 1
  mac_learning: true
  default_priority: 1
ports:                                # any entry here bypasses port_defaults
  - interface: ens34
    vlan_mode: qinq
    s_vlan: 200
    c_vlan_range: "10-199"
    outer_tpid: 0x9100
    c_vlan_translate_in: "10:100, 11:101"
    # outer TPID / S-VLAN translation / untagged provisioning (ABI 2.3)
    # s_vlan_translate_in:  "500:300"
    # s_vlan_translate_out: "300:500"
    # untagged_c_vlan: 10
    # untagged_pcp: 0
    # untagged_dei: 0
    c_vlan_translate_out: "100:10, 101:11"
    mac_learning: true
  - interface: ens35
    vlan_mode: access
    access_vlan: 100
vlans:
  - vlan_id: 100
    name: Users
    tagged_ports: [ens34]
    untagged_ports: [ens35]
aux_xdp_hooks:
  - iface: ens36
    object: jz_svc_peer.bpf.o
    program: jz_svc_peer_pass
    mode: auto
    disable_offloads: true
voqd_config:
  enabled: false
  mode: bypass
  prio_mask: 0x0C
  enable_sw_queues: false
management:
  enabled: false
  port: 8080
  use_namespace: false
  namespace_name: rswitch-mgmt
dhcp_snooping:
  enabled: false
  drop_rogue_server: false
```

## 6. Lifecycle and Failure Handling

1. Parse CLI options and validate `--pin-namespace` (`user/loader/rswitch_loader.c:4024-4052`).
2. Load explicit profile or mode profile, applying `extends` recursion and merge; fatal on explicit profile failure (`user/loader/rswitch_loader.c:4059-4098`).
3. Discover modules, filter by profile membership, evaluate optional/condition, apply stage override, validate stage ranges and conflicts (`user/loader/rswitch_loader.c:546-705`).
4. Validate module dependency metadata and topologically check cycles (`user/loader/rswitch_loader.c:707-820`).
5. Load core programs, then modules in stage order; pin-namespace mapping is applied per object before load; DHCP snooping prepopulate runs after `dhcp_snoop` loads (`user/loader/rswitch_loader.c:1462`, `user/loader/rswitch_loader.c:1498-1499`, `user/loader/rswitch_loader.c:4156-4171`).
6. Build tail-call arrays, write module configs, configure ports, configure QinQ, initialize VLAN map, QoS, observability, devmaps (`user/loader/rswitch_loader.c:4202-4232`).
7. Attach XDP, write pipeline manifest, apply aux hooks, set up management veth, optionally start VOQd (`user/loader/rswitch_loader.c:4245-4271`).
8. On shutdown or cleanup, teardown aux hooks, detach programs, close maps, unpin maps (`user/loader/rswitch_loader.c:3612-3900`).

| Failure condition | Phase | Result | Evidence |
|---|---|---|---|
| Missing profile file (explicit) / missing mode profile | Parse / resolution | Explicit file returns `-errno` and loader exits 1; missing mode profile falls back to legacy all-modules | `user/loader/profile_parser.c:1738-1742`, `user/loader/rswitch_loader.c:4061-4063`, `user/loader/rswitch_loader.c:4078-4091` |
| `extends` depth > 3 or cycle | Inheritance | `-ELOOP`; load fails | `user/loader/profile_parser.c:462-465` |
| Invalid `settings.map_pin_namespace`, `outer_tpid`/0x8100, or aux hook value/required field | Parse | `-EINVAL` (0x8100 has a dedicated message) | `user/loader/profile_parser.c:726-731`, `user/loader/profile_parser.c:876-900`, `user/loader/profile_parser.c:1618-1629`, `user/loader/profile_parser.c:1704-1708` |
| Malformed translation, self-map, duplicate, under `port_defaults`, or line over 1023 chars | Parse | `-EINVAL` | `user/loader/profile_parser.c:943-1007`, `user/loader/profile_parser.c:1182-1186` |
| More than 2048 translations | Parse | `-E2BIG` | `user/loader/profile_parser.c:917-921` |
| Stage override outside hook range or stage conflict / dependency missing or cycle | Discovery / validation | Loader fails and exits 1 | `user/loader/rswitch_loader.c:522-543`, `user/loader/rswitch_loader.c:624-637`, `user/loader/rswitch_loader.c:743-789`, `user/loader/rswitch_loader.c:4151-4154` |
| QinQ port invalid `s_vlan`/C range, untagged config, S translation endpoint, or missing qinq maps | QinQ config | `configure_qinq` returns -1, loader exits 1 | `user/loader/rswitch_loader.c:1881-1919`, `user/loader/rswitch_loader.c:2018-2190`, `user/loader/rswitch_loader.c:4214-4217` |
| Named port interface absent | Port/QinQ config | Warning and skip, nonfatal | `user/loader/rswitch_loader.c:1698-1703`, `user/loader/rswitch_loader.c:2085-2089` |
| Aux hook open/load/attach failure; management veth or VOQd start failure | Post-attach | Warning, continue with remaining hooks or fast path | `user/loader/aux_hooks.c:125-176`, `user/loader/rswitch_loader.c:4259-4271` |

## 7. Observability

- `-v` prints the resolved profile via `profile_print`, including ingress/egress entries, stage overrides, optional conditions, settings, ports, port defaults, VLANs, management, and DHCP snooping (`user/loader/rswitch_loader.c:4065-4069`, `user/loader/profile_parser.c:1878-1975`).
- Loader startup prints profile name/version/description, interface count, and active pin namespace (`user/loader/rswitch_loader.c:4112-4125`).
- Discovery logs skipped/unselected modules, optional load/skip decisions with condition, stage overrides, and stage conflicts (`user/loader/rswitch_loader.c:589-677`).
- Map writes print port mode, QinQ S-VLAN/C-VLAN range, outer TPID, translation counts, VLAN membership, and module config warnings (`user/loader/rswitch_loader.c:1752-1762`, `user/loader/rswitch_loader.c:2070-2104`, `user/loader/rswitch_loader.c:2268-2269`, `user/loader/rswitch_loader.c:2170-2176`).
- Aux hooks print each attach result and query actual native/SKB mode; teardown prints detach results (`user/loader/aux_hooks.c:178-186`, `user/loader/aux_hooks.c:215-226`).
- Pipeline manifest is written to `/run/rswitch/pipeline_manifest.json` after attach and removed on clean shutdown (`user/loader/rswitch_loader.c:135-136`, `user/loader/rswitch_loader.c:4251-4253`).

## 8. Tests

| Test group | Scope | Command / location | Expected result |
|---|---|---|---|
| Init, null args, defaults; shipped profiles (dumb, l2-unmanaged, l2-simple-managed, l3-full, all, l2-qinq) | Unit | `test/unit/test_profile_parser.c:132-314`, `test/unit/test_profile_parser.c:941-964` | Profiles parse; defaults, port_defaults, settings, management, QinQ defaults checked |
| port_defaults defaults, VLAN mode enum, DHCP snooping | Unit | `test/unit/test_profile_parser.c:248-261`, `test/unit/test_profile_parser.c:319-354` | Struct defaults and parsed fields match |
| QinQ outer_tpid accepted/rejected paths and per-port isolation | Unit | `test/unit/test_profile_parser.c:480-602` | 0/0x88A8/0x9100/0x9200 accepted; 0x8100/garbage rejected; default TPID not copied into ports |
| C-VLAN translation lists, quoting, rejection paths, long lines, rollback | Unit | `test/unit/test_profile_parser.c:607-935` | Valid lists parsed; malformed/self/duplicate/port_defaults rejected; >1023 line rejected; dropped item rolls back xlates |
| Suite result as of 2.3 | Unit | `./build/test_profile_parser` | 39/39 tests passed |
| Profile shape check and loader profile availability | Integration shell | `test/integration/test_profiles.sh`, `test/integration/test_loader.sh:80-85` | Heuristic checks only; does not run parser; loader tests require root and build |

The unit test file currently covers 39 cases, including QinQ `outer_tpid`, C/S translation lists, and `untagged_c_vlan`/`pcp`/`dei` parsing; it does not contain cases for `extends` merging, `aux_xdp_hooks`, module mapping fields (`stage`, `optional`, `condition`, `config`), `map_pin_namespace`, `management`, `voqd_config`, or `vlans:` parsing (`test/unit/test_profile_parser.c`). See `docs/spec/en/09-TESTING-AND-VERIFICATION.md` for the full test matrix.

## 9. Known Limitations

| Limit / characteristic | Value / behavior | Evidence |
|---|---|---|
| Line length | 1024-byte buffer, 1023 data characters; non-translation long lines split/truncate via 256-byte key/value buffers | `user/loader/profile_parser.c:31`, `user/loader/profile_parser.c:1728-1729` |
| Module list capacity | `MAX_MODULES` 32 per list in parser; loader `MAX_MODULES` 64 overall | `user/loader/profile_parser.c:32`, `user/loader/profile_parser.c:514`, `user/loader/rswitch_loader.c:132` |
| Ports / VLANs / allowed VLANs | Ports 64, VLANs 128, allowed VLANs 128; extra items ignored; 16 tagged and 16 untagged port names per VLAN; no allowed VLAN value validation | `user/loader/profile_parser.c:33-34`, `user/loader/profile_parser.c:1226`, `user/loader/profile_parser.c:1540`, `user/loader/profile_parser.c:1094`, `user/loader/profile_parser.h:52-53`, `user/loader/profile_parser.h:66-69` |
| Translation / aux hooks / module config caps | `RS_MAX_PROFILE_XLATES` 2048 (map holds 8192); `RS_MAX_AUX_HOOKS` 32; 16 config params per entry, key 32 bytes, value 64 bytes | `user/loader/profile_parser.h:158`, `user/loader/profile_parser.h:13`, `user/loader/profile_parser.h:12`, `user/loader/profile_parser.h:29-32`, `sdk/include/rswitch_qinq_uapi.h:6`, `user/loader/profile_parser.c:1710-1716` |
| Inheritance depth / schema version | 3 parent hops; exceeded depth returns `-ELOOP`; no explicit cycle table; `version` stored and printed only, never checked | `user/loader/profile_parser.c:35`, `user/loader/profile_parser.c:462-465`, `user/loader/profile_parser.c:1759-1760` |
| Unknown key handling | Unknown top-level, settings, port, hook, management, VOQd keys silently ignored | `user/loader/profile_parser.c:736`, `user/loader/profile_parser.c:1112-1116`, `user/loader/profile_parser.c:1744-1802` |
| YAML subset quirks | No anchors/aliases/multiline strings; comment stripping is quote-naive; only selected values strip quotes; `extends` strips double quotes only | `user/loader/profile_parser.c:5-16`, `user/loader/profile_parser.c:62-78`, `user/loader/profile_parser.c:1761-1769` |
| Merge gaps | `port_defaults` and `dhcp_snooping` are not inherited; lists replace rather than append; child default-valued scalars inherit parent | `user/loader/profile_parser.c:222-417` |
| Validation gaps | No range checks for `default_vlan`, `mac_aging_time`, `default_priority`, `allowed_vlans`, VLAN IDs, or port `access/native/pvid` at parse | `user/loader/profile_parser.c:699-704`, `user/loader/profile_parser.c:1082-1098`, `user/loader/profile_parser.c:1329-1330` |

| Stale document claim | Source-verified correction | Evidence |
|---|---|---|
| `Configuration.md` omits `extends`, `settings.map_pin_namespace`, `aux_xdp_hooks`, `dhcp_snooping`; lines 77, 355-363 say module sub-fields and `inherits:` are planned | All are parsed; mapping fields and `extends:` implemented; key is `extends`, not `inherits`; `map_pin_namespace` lives under `settings:` | `user/loader/profile_parser.c:550-656`, `user/loader/profile_parser.c:717-735`, `user/loader/profile_parser.c:1422-1469`, `user/loader/profile_parser.c:1585-1722`, `user/loader/profile_parser.c:1761-1769` |
| `Configuration.md:134` says interfaces in `ports:` override defaults while others still use defaults; line 257-261 shows nested `software_queues:` | Any non-empty `ports:` list bypasses `port_defaults`; actual keys are `enable_sw_queues` and `sw_queue_depth` | `user/loader/rswitch_loader.c:1693-1766`, `user/loader/profile_parser.c:1412-1416` |
| `Configuration.md:96-106` and `Scenario_Profiles.md:111-121` list wrong settings defaults and omit `multicast_flood` | Parser defaults are `mac_learning=0`, `vlan_enforcement=0`, `ringbuf_enabled=0`; `multicast_flood=1` exists | `user/loader/profile_parser.c:142-151` |
| `Scenario_Profiles.md:86` lists `qinq`/`egress_qinq` in `all.yaml`; `SUPERSEDED_MAP.md:53` and `Documentation_Index.md:33` claim 5 or 18 profiles | `all.yaml` lists neither; tree has 6 active profiles and 21 archived files | `etc/profiles/all.yaml:17-32`, `etc/profiles/*.yaml`, `etc/profiles/archive/` |
| `Intent_Engine.md:135-137` and `policy_verify.py:93-121` describe generated profiles with `modules`, `egress_modules`, `config` | Parser uses `ingress`/`egress`; top-level `modules` and `config` are ignored; per-module config is under an entry's `config:` mapping | `user/loader/profile_parser.c:550-656`, `user/loader/profile_parser.c:1744-1802` |
| `Module_Developer_Guide.md:108` says stage overrides unsupported; `platform-backlog.md:30-115` marks stage/optional/config/extends unfinished | Parser and loader implement all four | `user/loader/profile_parser.c:550-656`, `user/loader/profile_parser.c:222-496`, `user/loader/rswitch_loader.c:601-627` |
| `QinQ_Module.md` and `product-backlog.md` legacy wording may still describe pre-2.3 gaps | ABI 2.3 parser/loader prints and tests cover `outer_tpid`, C/S translations, untagged provisioning, and PCP/DEI (`f25a15d`) | `test/unit/test_profile_parser.c`, `user/loader/rswitch_loader.c:1906-2190` |

## 10. References

- Legacy configuration docs superseded by this spec: `docs/deployment/Configuration.md`, `docs/usage/Scenario_Profiles.md`, `docs/usage/Intent_Engine.md`, `docs/usage/Policy_Verification.md`, `docs/Documentation_Index.md` (see `docs/spec/SUPERSEDED_MAP.md:28-31`, `docs/spec/SUPERSEDED_MAP.md:53`)
- QinQ and aux hook legacy docs: `docs/development/QinQ_Module.md`, `docs/development/Aux_XDP_Hooks.md` (see `docs/spec/SUPERSEDED_MAP.md:50-51`)
- Backlog items: `docs/backlog/platform-backlog.md:26-130`, `docs/backlog/product-backlog.md:11-40`
- Source: `user/loader/profile_parser.h:1-237`, `user/loader/profile_parser.c:1-1975`, `user/loader/rswitch_loader.c:1-4319`, `user/loader/aux_hooks.c:1-235`
- Profiles: `etc/profiles/*.yaml`, `etc/profiles/archive/*.yaml` (21 archived files)
- Tests: `test/unit/test_profile_parser.c:1-1014`, `test/integration/test_profiles.sh:1-89`, `test/unit/test_qinq.c`, `test/integration/test_qinq_egress_redirect.c`
- Related specs: `docs/spec/en/05-MODULE-CATALOG-AND-STAGES.md`, `docs/spec/en/09-TESTING-AND-VERIFICATION.md`, `docs/spec/en/11-QINQ-MODULE.md`, `docs/spec/en/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md`
