# ABI Stability Policy (Superseded by docs/spec/en/03; see note at end)

**Applies to**: rSwitch ABI v2.0+
**Last updated**: 2026-12-15

This document defines the stability contract for rSwitch's module ABI. It governs how changes are classified, communicated, and enforced.

---

## 1. Version Semantics

rSwitch uses a two-component ABI version: **`MAJOR.MINOR`** (encoded as `(MAJOR << 16) | MINOR`).

| Version Component | When Bumped | Effect on Existing Modules |
|-------------------|-------------|---------------------------|
| **MAJOR** | Breaking changes: struct layout, removed fields, semantic changes | Loader **rejects** modules built against older major versions |
| **MINOR** | Additive changes: new flags, new error codes, new reserved-field usage | Loader **accepts** modules built against same major + older minor |

### Loader Enforcement & Explicit Negotiation

The loader (`rswitch_loader`), registry, and hot-reload daemon all enforce ABI compatibility at module discovery / load time by reading `struct rs_module_desc.abi_version` from each module's `.rodata.mod` ELF section:

```
Module ABI    Platform ABI    Result
─────────────────────────────────────
1.x           2.x             REJECTED  (major mismatch; loader refuses to proceed)
2.0           2.3             ACCEPTED  (older minor OK; debug note logged)
2.2           2.3             ACCEPTED  (older minor OK; debug note logged)
2.3           2.2             REJECTED  (module requires newer minor; loader refuses to proceed)
2.3           2.3             ACCEPTED  (exact match)
3.0           2.x             REJECTED  (major mismatch; loader refuses to proceed)
```

**Rule**: A module loads only when `mod_major == plat_major && mod_minor <= plat_minor`.

- **Major mismatch (`mod_major != plat_major`)**: Rejected with an `ERROR` log (`ABI REJECT: module <path> requires ABI <x.y>, platform is <a.b>; rebuild (major mismatch)`) and the loader refuses to proceed for any module referenced by the active profile (or any discovered module in profile-less mode). Legacy ABI v1.0 objects that stored the raw integer `1` are decoded as `1.0` and rejected on 2.x platforms.
- **Newer minor (`mod_minor > plat_minor`)**: Rejected with an `ERROR` log (`ABI REJECT: module <path> requires ABI <x.y>, platform is <x.z>; rebuild`) and the loader refuses to proceed.
- **Older or equal minor (`mod_minor <= plat_minor`)**: Accepted. When `mod_minor < plat_minor`, the loader logs a `DEBUG` compatibility note (`ABI accept: module <path> ABI <x.y> (older minor, compatible with platform <x.z>)`).

### Runtime ABI & Capability Discovery (`rs_meta`)

To let external tools, control-plane daemons, and downstream integrations probe the running platform's ABI version and implemented capabilities without linking internal headers, the dispatcher core object (`bpf/core/dispatcher.bpf.c`) defines a single-entry pinned array map **`rs_meta`**:

- **Pin path**: `/sys/fs/bpf/rs_meta` (automatically unpinned on loader shutdown)
- **Map type**: `BPF_MAP_TYPE_ARRAY`, `key = __u32 (0)`, `value = struct rs_abi_meta`, `max_entries = 1`, `LIBBPF_PIN_BY_NAME`
- **Ownership**: Defined exclusively in `bpf/core/dispatcher.bpf.c` (never in shared `map_defs.h` / `rswitch_maps.h`), so module objects do not duplicate the map. Populated by `rswitch_loader` immediately after the dispatcher object loads.

```c
/* Defined in sdk/include/rswitch_abi.h (frozen at 48 bytes for ABI v2.x) */
struct rs_abi_meta {
    __u32 abi_major;        /* RS_ABI_VERSION_MAJOR (e.g. 2) */
    __u32 abi_minor;        /* RS_ABI_VERSION_MINOR (e.g. 3) */
    __u32 capabilities;     /* Bitmask of RS_CAP_* bits */
    __u32 reserved;         /* Written as 0; readers must ignore */
    char  version[32];      /* NUL-terminated string (e.g. "rswitch 2.3") */
};
```

#### Capability Bits (`RS_CAP_*`)

Capability bits are append-only within a major ABI version; assigned bits never change meaning and new bits require a minor bump:

| Bit | Constant | Mask | Feature |
|-----|----------|------|---------|
| 0 | `RS_CAP_USER_STAGE_RANGE` | `0x01` (`1u << 0`) | User ingress (`200–299`) and egress (`400–499`) stage ranges |
| 1 | `RS_CAP_PIPELINE_MANIFEST` | `0x02` (`1u << 1`) | Loader writes `/run/rswitch/pipeline_manifest.json` |
| 2 | `RS_CAP_MAP_PIN_NAMESPACE` | `0x04` (`1u << 2`) | `--pin-namespace` / `settings.map_pin_namespace` map isolation |
| 3 | `RS_CAP_AUX_XDP_HOOKS` | `0x08` (`1u << 3`) | Profile `aux_xdp_hooks` auxiliary XDP attachments |
| 4 | `RS_CAP_OBS_OPT_OUT` | `0x10` (`1u << 4`) | Build-time `RS_NO_OBS_MAPS` observability opt-out |
| 5 | `RS_CAP_FAILCLOSED_TAILCALL` | `0x20` (`1u << 5`) | Fail-closed `RS_TAIL_CALL_NEXT_OR_DROP` / `RS_TAIL_CALL_EGRESS_OR_DROP` macros |
| 6 | `RS_CAP_QINQ_TPID` | `0x40` (`1u << 6`) | Per-port QinQ outer TPID via `rs_qinq_tpid_map` (default `0x88A8`, selectable `0x9100` / `0x9200`) |
| 7 | `RS_CAP_QINQ_CVID_XLATE` | `0x80` (`1u << 7`) | Per-port QinQ customer C-VLAN translation, ingress and egress, via `rs_qinq_xlate_map` |
| 8 | `RS_CAP_QINQ_INNER_PCP_DEI` | `0x100` (`1u << 8`) | Egress QinQ keeps the inner C-tag PCP/DEI and the outer DEI of the received frame |
| 9 | `RS_CAP_QINQ_SVID_XLATE` | `0x200` (`1u << 9`) | Per-port QinQ S-VLAN translation, ingress and egress, through `rs_qinq_xlate_map` entries with `kind = RS_QINQ_XLATE_S` |
| 10 | `RS_CAP_QINQ_UNTAG_PROVISION` | `0x400` (`1u << 10`) | Opt-in admission of untagged and VID-0 priority-tagged frames on a QinQ port as a configured C-VLAN (`rs_qinq_untag_map`) |
| 11 | `RS_CAP_QINQ_ROUTED_REBUILD` | `0x800` (`1u << 11`) | Egress rebuilds the C+S stack from `rs_ctx` when no tag is left on the wire (routed / stripped frames), with header offsets derived from the tags actually popped |

On ABI v2.3, `RS_CAPS_IMPLEMENTED` sets bits 0–11 (`0xfff`). Inspect at runtime with:

```bash
sudo bpftool map dump pinned /sys/fs/bpf/rs_meta
```

#### Additive QinQ maps (ABI v2.2)

The QinQ capabilities are backed by two new pinned maps owned by the `qinq` ingress module: `rs_qinq_tpid_map` (`ifindex` → `struct rs_qinq_tpid_cfg`) and `rs_qinq_xlate_map` (`struct rs_qinq_xlate_key` → `struct rs_qinq_xlate_val`). Both key and value types live in the shared header `sdk/include/rswitch_qinq_uapi.h`. The addition is purely additive:

- No existing struct changes size or field offsets: `rs_ctx`, `rs_layers`, `rs_qinq_config` and `rs_abi_meta` are untouched.
- No `pad` or `reserved` field is repurposed. `struct rs_qinq_config.pad` keeps its meaning (padding, write 0).
- Absent entries keep the pre-2.2 behaviour: a port without a TPID entry uses `0x88A8`, and a C-VLAN without a translation entry is forwarded unchanged.

See [QinQ Optional Modules](QinQ_Module.md) for the data-path behaviour.

#### Additive QinQ map and enum value (ABI v2.3)

ABI 2.3 adds one pinned map and one enum value, both defined in the same shared header:

- `rs_qinq_untag_map` (`ifindex` → `struct rs_qinq_untag_cfg { c_vlan, pcp, dei, reserved }`), created and pinned by the `qinq` ingress module only. `egress_qinq` does not declare it, so it is not part of the shared-map binding. A missing entry, or `c_vlan == 0`, keeps the pre-2.3 behaviour (untagged and priority-tagged frames are dropped).
- `RS_QINQ_XLATE_S = 1` appended to `enum rs_qinq_xlate_kind` (`RS_QINQ_XLATE_C` stays `0`). Existing entries carry `kind = 0` and keep their meaning; a `kind = S` entry is only consulted for the outer S-VLAN.

Again purely additive: no struct changes size or field offsets (`rs_ctx`, `rs_layers`, `rs_qinq_config`, `rs_abi_meta`, `struct rs_qinq_xlate_key`/`_val` are untouched), no `pad` or `reserved` field is repurposed, and no `rs_ctx.reserved` byte is allocated. The routed-frame rebuild takes its C-VLAN from the existing `egress_vlan` / `ingress_vlan` fields and its PCP from `prio`.

---

## 2. Stability Tiers

Every public API element is annotated with one of three stability tiers:

### RS_API_STABLE

**Guarantee**: No breaking changes within the same major version. If a stable API must change, the major version is bumped.

**Includes**:
- `struct rs_ctx` layout and field semantics
- `struct rs_layers` layout and field semantics
- `struct rs_module_desc` layout
- `struct rs_abi_meta` layout and `RS_CAP_*` capability bit definitions (`/sys/fs/bpf/rs_meta`)
- `RS_DECLARE_MODULE()` macro signature
- `RS_DEPENDS_ON()` macro signature
- `RS_GET_CTX()`, `RS_TAIL_CALL_NEXT()`, `RS_TAIL_CALL_EGRESS()`, `RS_EMIT_EVENT()`
- All `RS_FLAG_*` constants (existing bits never change meaning)
- All `RS_HOOK_*` constants
- `RS_STAGE_USER_INGRESS_MIN/MAX`, `RS_STAGE_USER_EGRESS_MIN/MAX`
- `RS_EVENT_USER_BASE`, `RS_EVENT_USER_MAX`
- All `RS_ERROR_*` and `RS_DROP_*` constants

### RS_API_EXPERIMENTAL

**Guarantee**: May change between minor versions. Will be promoted to STABLE or removed within 2 minor releases.

**Current experimental APIs**:
- `struct rs_module_deps` (dependency declaration format)
- Module configuration map interface (`rs_get_module_config`)

**Migration**: When an experimental API changes, the changelog will include migration instructions.

### RS_API_INTERNAL

**Guarantee**: None. May change at any commit. Do not use in external modules.

**Includes**:
- Internal map layouts (ring buffer metadata, prog chain internals)
- Dispatcher stage assignment logic
- Loader ELF parsing internals

---

## 3. Struct Layout Rules

### rs_ctx (Per-Packet Context)

The `rs_ctx` struct is the primary ABI surface between modules. The following rules apply:

1. **No field reordering**: Fields maintain their offset within a major version
2. **No field removal**: Fields may be deprecated but not removed within a major version
3. **No type changes**: A field's type and size never change within a major version
4. **Reserved area**: `reserved[16]` (64 bytes) at the end of `rs_ctx` is available for future minor-version additions. New fields are allocated from `reserved[]` — the total struct size does not change within a major version
5. **Padding**: Explicit `pad[]` fields exist for alignment; they must not be repurposed without a major bump

### rs_module_desc (Module Metadata)

1. **Format is frozen** within a major version (field offsets, sizes, section name `.rodata.mod`)
2. `reserved[4]` at end is available for future minor-version extensions
3. `name` max length (32) and `description` max length (64) are stable

### Adding New Fields (Minor Bump)

When a new field is needed:
1. Allocate from the `reserved[]` area (no struct size change)
2. Bump `RS_ABI_VERSION_MINOR`
3. Old modules (same major, older minor) continue to work — they simply don't read/write the new field
4. New modules that need the field set `RS_ABI_VERSION_MINOR` to the version that introduced it

---

## 4. Reserved Byte Allocation Registry

The `rs_ctx.reserved[16]` field provides 64 bytes (indexes 0-15, each `__u32` = 4 bytes) for future minor-version additions without changing the struct size.

### Allocation Rules

1. `reserved[0..11]` (bytes 0–47, 48 bytes) is partitioned as **USER / downstream scratch** (`RS_CTX_USER_SCRATCH_WORDS = 12`). Downstream projects may use this region freely without conflicting with rSwitch core.
2. `reserved[12..15]` (bytes 48–63, 16 bytes) is partitioned as **CORE** (`RS_CTX_RESERVED_CORE_BASE = 12`), reserved for rSwitch core observability and pipeline metadata.
3. Each new core allocation requires a **minor version bump**.
4. Allocations are **permanent** within a major version — once assigned, a byte range is never repurposed.
5. Downstream modules **MUST NOT** write to CORE reserved bytes (`reserved[12..15]`, bytes 48–63).

### Current Allocations (ABI v2.1)

| Index | Byte Range | Owner | Field Name | Added In | Purpose | Status |
|-------|------------|-------|------------|----------|---------|--------|
| 0–11 | 0–47 | USER | — | 2.1 | Downstream / user scratch space (e.g., `jz_sniff_rn` uses bytes 0–7) | User Scratch |
| 12 | 48–51 | CORE | `RS_CTX_PIPELINE_ID` | 2.1 | Current pipeline ID | Allocated |
| 13 | 52–55 | CORE | `RS_CTX_PROFILE_ID` | 2.1 | Active profile ID | Allocated |
| 14 | 56–59 | CORE | `RS_CTX_OBS_BURST_USED` | 2.1 | L1 observability per-packet burst counter | Allocated |
| 15 | 60–63 | CORE | `RS_CTX_OBS_FLOW_HASH` | 2.1 | Flow hash for deterministic observability sampling | Allocated |

> **ABI v2.1 migration note for downstreams**: Core observability slots were moved to `reserved[12..15]` (bytes 48–63) so downstream projects using low reserved offsets (such as `jz_sniff_rn` on bytes 0–7) remain compatible with no migration required. Struct `rs_ctx` size and all field offsets are unchanged.

### Allocation Process

To allocate a reserved byte for a new field:

1. Choose the next unallocated index (starting from 0)
2. Define an accessor macro in `rswitch_abi.h` (e.g., `#define RS_CTX_GET_FOO(ctx) ((ctx)->reserved[0])`)
3. Bump `RS_ABI_VERSION_MINOR`
4. Update this table with the field name, version, and purpose
5. Document in the [ABI Version History](#7-abi-version-history) and CHANGELOG

---

## 5. Flag and Constant Stability

### RS_FLAG_* Capability Flags

| Rule | Detail |
|------|--------|
| Existing bits never change meaning | `RS_FLAG_MAY_DROP` is always bit 4 |
| New flags use the next available bit | Currently bits 0-6 are assigned |
| Adding a new flag is a **minor** bump | Existing modules that don't set the flag are unaffected |
| The loader never rejects modules for missing optional flags | Flags are informational / declarative |

### RS_EVENT_* Event Types

| Range | Owner | Stability |
|-------|-------|-----------|
| `0x0000-0x0FFF` | Core rSwitch | STABLE within major version |
| `0x1000-0x7FFF` | User modules | STABLE range boundary; internal allocation is user's responsibility |
| `0x8000-0xFEFF` | Reserved | Do not use |
| `0xFF00-0xFFFF` | Core errors | STABLE within major version |

### RS_STAGE_* Stage Ranges

| Range | Owner | Stability |
|-------|-------|-----------|
| 10-99 | Core ingress | STABLE |
| 100-199 | Core egress | STABLE |
| 200-299 | User ingress | STABLE |
| 400-499 | User egress | STABLE |
| 300-399 | Reserved | Do not use |

---

## 6. Deprecation Process

When a STABLE API needs to change:

1. **Announce**: Add `RS_DEPRECATED("Use X instead, removed in ABI vN+1")` annotation
2. **Grace period**: Deprecated API remains functional for at least 1 major version
3. **Document**: Changelog and migration guide published alongside the deprecation
4. **Remove**: Deprecated API removed in the next major version

Example timeline:
```
ABI 2.0  — RS_FLAG_FOO introduced (STABLE)
ABI 2.3  — RS_FLAG_FOO deprecated, RS_FLAG_BAR replaces it
ABI 3.0  — RS_FLAG_FOO removed, RS_FLAG_BAR is now the only option
```

---

## 7. ABI Version History

| Version | Date | Changes |
|---------|------|---------|
| **2.3** | 2026-12 | Added capability bits 9–11: `RS_CAP_QINQ_SVID_XLATE` (per-port S-VLAN translation through `rs_qinq_xlate_map` entries with `kind = RS_QINQ_XLATE_S`), `RS_CAP_QINQ_UNTAG_PROVISION` (opt-in admission of untagged / VID-0 priority-tagged frames through the ingress-only `rs_qinq_untag_map`), `RS_CAP_QINQ_ROUTED_REBUILD` (egress C+S rebuild from `rs_ctx` when no wire tag is left, offsets derived from the tags actually popped); `RS_CAPS_IMPLEMENTED` = `0xfff`. `rswitch_qinq_uapi.h` gains `RS_QINQ_XLATE_S = 1` and `struct rs_qinq_untag_cfg`. No struct layout change, no new `rs_ctx.reserved` allocation, no pad/reserved field repurposed |
| **2.2** | 2026-12 | Added capability bits 6–8: `RS_CAP_QINQ_TPID` (per-port QinQ outer TPID `0x88A8`/`0x9100`/`0x9200`), `RS_CAP_QINQ_CVID_XLATE` (per-port C-VLAN translation, ingress and egress), `RS_CAP_QINQ_INNER_PCP_DEI` (egress carries the inner C-tag PCP/DEI); `RS_CAPS_IMPLEMENTED` = `0x1ff`. Additive QinQ maps `rs_qinq_tpid_map` and `rs_qinq_xlate_map` with shared UAPI header `rswitch_qinq_uapi.h`. Core parser now recognises `0x9100`/`0x9200` as VLAN TPIDs. No struct layout change and no new `rs_ctx.reserved` allocation; no pad/reserved field repurposed |
| **2.1** | 2026-04 | Partitioned `rs_ctx.reserved[16]`: `reserved[0..11]` (bytes 0–47) for USER/downstream scratch, `reserved[12..15]` (bytes 48–63) for CORE observability (`RS_CTX_PIPELINE_ID`, `RS_CTX_PROFILE_ID`, `RS_CTX_OBS_BURST_USED`, `RS_CTX_OBS_FLOW_HASH`); added `RS_DROP_UNHANDLED = 101`; added compile-time `rs_ctx` layout assertions; added runtime ABI/capability discovery map `rs_meta` (`/sys/fs/bpf/rs_meta`, `struct rs_abi_meta`, `RS_CAP_*` bits) and explicit load-time ABI version negotiation in `rswitch_loader` |
| **2.0** | 2026-03 | `rs_ctx.reserved` expanded 16→64 bytes; `RS_FLAG_MAY_REDIRECT` added; user stage ranges (200-299, 400-499); user event range (0x1000-0x7FFF); major bump from 1.0 |
| **1.0** | 2025-12 | Initial ABI: `rs_ctx` with 16-byte reserved area, 6 capability flags, core stage ranges only |

---

## 8. For Module Developers

### Checking ABI Compatibility

```c
#include "rswitch_module.h"

// RS_DECLARE_MODULE automatically embeds RS_ABI_VERSION in .rodata.mod
// The loader checks this at load time — no manual version check needed.
```

### Building Against a Specific ABI

The ABI version is set at compile time by the SDK headers. To target a specific ABI:

```bash
# Check installed SDK version
pkg-config --modversion rswitch
# Output: 2.0.0

# The module's ABI version matches the SDK headers it was compiled against
```

### When Your Module Stops Loading

If the loader rejects your module with "ABI major mismatch":
1. Recompile against the current SDK headers (`sudo make install-sdk` to update)
2. Review the [ABI Version History](#7-abi-version-history) for breaking changes
3. Update your code if any APIs were removed or changed

---

## 9. References

- [SDK Quick Start](../../sdk/docs/SDK_Quick_Start.md) — Getting started with module development
- [Module Developer Guide](Module_Developer_Guide.md) — Complete module authoring patterns
- [API Reference](API_Reference.md) — Full API documentation
- [ABI Migration v1→v2](ABI_Migration_v1_to_v2.md) — Step-by-step upgrade guide from ABI v1.0 to v2.0
- Header: [`rswitch_abi.h`](../../sdk/include/rswitch_abi.h) — Canonical ABI definitions

---
> **Superseded / 已取代**: This legacy document is retained for historical reference only. / 本历史文档仅作参考，不再作为权威基线。
> **Authoritative baseline / 权威基线**: [03 EN](../spec/en/03-ABI-AND-MODULE-INTERFACE.md) · [03 中文](../spec/zh-CN/03-ABI-AND-MODULE-INTERFACE.md)
> **Mapping / 映射**: [`docs/spec/SUPERSEDED_MAP.md`](../spec/SUPERSEDED_MAP.md)
