# rSwitch Technical Specification Suite (`2.2.0`)

> **Authoritative baseline**: `VERSION = 2.2.0` | Git HEAD `f25a15d`
>
> **Code-First SSOT principle**: This directory (`docs/spec/en/`) is the English authoritative specification curated from the repository source. When legacy docs conflict with the current tree, this spec and its inline `file:line` evidence take precedence; legacy coverage is tracked in [SUPERSEDED_MAP.md](../SUPERSEDED_MAP.md).
>
> **Languages**: [English](README.md) · [简体中文](../zh-CN/README.md) · [Suite hub](../README.md)

---

## 1. Document Suite Index

All 12 content docs are currently **Available**; links target the spec files in this tree and the parallel zh-CN tree.

| # | English title | 中文标题 | Documents | Purpose | State |
|---|---|---|---|---|---|
| 01 | [Overall Architecture](01-OVERALL-ARCHITECTURE.md) | [总体架构](../zh-CN/01-OVERALL-ARCHITECTURE.md) | [en/01-OVERALL-ARCHITECTURE.md](01-OVERALL-ARCHITECTURE.md) · [zh-CN/01-OVERALL-ARCHITECTURE.md](../zh-CN/01-OVERALL-ARCHITECTURE.md) | System layers, component boundaries, invariants, and deployment overview. | Available |
| 02 | [Data Plane and XDP Pipeline](02-DATA-PLANE-XDP-PIPELINE.md) | [数据平面与 XDP 流水线](../zh-CN/02-DATA-PLANE-XDP-PIPELINE.md) | [en/02-DATA-PLANE-XDP-PIPELINE.md](02-DATA-PLANE-XDP-PIPELINE.md) · [zh-CN/02-DATA-PLANE-XDP-PIPELINE.md](../zh-CN/02-DATA-PLANE-XDP-PIPELINE.md) | Ingress and egress pipelines, dispatcher, stage ordering, packet paths, and failure handling. | Available |
| 03 | [ABI and Module Interface](03-ABI-AND-MODULE-INTERFACE.md) | [ABI 与模块接口](../zh-CN/03-ABI-AND-MODULE-INTERFACE.md) | [en/03-ABI-AND-MODULE-INTERFACE.md](03-ABI-AND-MODULE-INTERFACE.md) · [zh-CN/03-ABI-AND-MODULE-INTERFACE.md](../zh-CN/03-ABI-AND-MODULE-INTERFACE.md) | ABI versioning, `rs_ctx` layout, module metadata, capability flags, and stability rules. | Available |
| 04 | [Control Plane Maps and Lifecycle](04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md) | [控制平面 Map 与生命周期](../zh-CN/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md) | [en/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md](04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md) · [zh-CN/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md](../zh-CN/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md) | Pinned BPF maps, map lifecycle, hot reload, state sync, and pinning conventions. | Available |
| 05 | [Module Catalog and Stages](05-MODULE-CATALOG-AND-STAGES.md) | [模块目录与 Stage 编排](../zh-CN/05-MODULE-CATALOG-AND-STAGES.md) | [en/05-MODULE-CATALOG-AND-STAGES.md](05-MODULE-CATALOG-AND-STAGES.md) · [zh-CN/05-MODULE-CATALOG-AND-STAGES.md](../zh-CN/05-MODULE-CATALOG-AND-STAGES.md) | Complete module catalog: stages, flags, dependencies, configuration, and egress behavior. | Available |
| 06 | [Configuration and Profile Schema](06-CONFIGURATION-AND-PROFILE-SCHEMA.md) | [配置与 Profile Schema](../zh-CN/06-CONFIGURATION-AND-PROFILE-SCHEMA.md) | [en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md](06-CONFIGURATION-AND-PROFILE-SCHEMA.md) · [zh-CN/06-CONFIGURATION-AND-PROFILE-SCHEMA.md](../zh-CN/06-CONFIGURATION-AND-PROFILE-SCHEMA.md) | YAML profile schema: top-level keys, `extends`, port defaults, map namespace, aux hooks, and validation. | Available |
| 07 | [Management, Observability, and Tools](07-MANAGEMENT-OBSERVABILITY-TOOLS.md) | [管理、可观测性与工具](../zh-CN/07-MANAGEMENT-OBSERVABILITY-TOOLS.md) | [en/07-MANAGEMENT-OBSERVABILITY-TOOLS.md](07-MANAGEMENT-OBSERVABILITY-TOOLS.md) · [zh-CN/07-MANAGEMENT-OBSERVABILITY-TOOLS.md](../zh-CN/07-MANAGEMENT-OBSERVABILITY-TOOLS.md) | CLI and management tools, portal, REST/event bus, metrics, logs, and observability stack. | Available |
| 08 | [Deployment and Operations](08-DEPLOYMENT-AND-OPERATIONS.md) | [部署与运维](../zh-CN/08-DEPLOYMENT-AND-OPERATIONS.md) | [en/08-DEPLOYMENT-AND-OPERATIONS.md](08-DEPLOYMENT-AND-OPERATIONS.md) · [zh-CN/08-DEPLOYMENT-AND-OPERATIONS.md](../zh-CN/08-DEPLOYMENT-AND-OPERATIONS.md) | Installation, NIC setup, systemd, VOQd, hardening, operations, tuning, and physical-machine XDP. | Available |
| 09 | [Testing and Verification](09-TESTING-AND-VERIFICATION.md) | [测试与验证](../zh-CN/09-TESTING-AND-VERIFICATION.md) | [en/09-TESTING-AND-VERIFICATION.md](09-TESTING-AND-VERIFICATION.md) · [zh-CN/09-TESTING-AND-VERIFICATION.md](../zh-CN/09-TESTING-AND-VERIFICATION.md) | Unit, integration, and performance tests, CI matrix, benchmarks, and acceptance criteria. | Available |
| 10 | [Troubleshooting and Known Issues](10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md) | [故障排查与已知问题](../zh-CN/10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md) | [en/10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md](10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md) · [zh-CN/10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md](../zh-CN/10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md) | Diagnostics, degradation, dev safety mechanisms, failure modes, and known issues. | Available |
| 11 | [QinQ Module](11-QINQ-MODULE.md) | [QinQ 模块](../zh-CN/11-QINQ-MODULE.md) | [en/11-QINQ-MODULE.md](11-QINQ-MODULE.md) · [zh-CN/11-QINQ-MODULE.md](../zh-CN/11-QINQ-MODULE.md) | QinQ architecture, tag handling, stage behavior, configuration, limits, and tests. | Available |
| 12 | [Aux XDP Hooks and Extensions](12-AUX-XDP-HOOKS-AND-EXTENSIONS.md) | [Aux XDP Hook 与扩展机制](../zh-CN/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md) | [en/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md](12-AUX-XDP-HOOKS-AND-EXTENSIONS.md) · [zh-CN/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md](../zh-CN/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md) | Aux XDP hook model, extension points, ecosystem extensibility, and related backlog items. | Available |

---

## 2. Reading Paths

| Role | Recommended path | Outcome |
|---|---|---|
| Operator | `08` -> `06` -> `07` -> `10` -> `09` | Deploy, configure, observe, and troubleshoot a running switch. |
| Module developer | `01` -> `02` -> `03` -> `05` -> `11` -> `12` | Build modules against the ABI, stage model, and pipeline contracts. |
| Integrator / distro | `01` -> `03` -> `04` -> `06` -> `08` -> `12` | Understand integration boundaries, packaging, profiles, and extension hooks. |

---

## 3. Maintenance Discipline

1. **Code-first SSOT**: Source code is the final authority. When legacy docs conflict with source, update the spec with inline `file:line` evidence and supersede the legacy doc rather than preserving stale prose.
2. **Update spec and code together**: Any change to ABI, stages, maps, profile schema, module catalog, CLI, systemd units, or deployment behavior must update the corresponding spec docs in both `en/` and `zh-CN/` in the same change.
3. **Inline evidence**: Cite `path/to/file:line` or `path/to/file:line-line` for behavioral claims. Remove unsupported claims or label them as proposals.
4. **Supersession**: Legacy documents listed in [SUPERSEDED_MAP.md](../SUPERSEDED_MAP.md) receive "Superseded by" banners later. The spec, not the legacy doc, is the current contract.
5. **No per-doc history**: Spec docs use H1 plus blockquote metadata only, with no YAML frontmatter and no per-doc Status/Version-history section. Maintenance notes live in this README, the suite hub, and `CHANGELOG.md`.
6. **Bilingual parity**: `en/` and `zh-CN/` keep the same structure, numbering, tables, Mermaid diagrams, and citations. Technical terms and identifiers stay in English in `zh-CN/`.

---

## 4. Related Scaffolding

- [Copy-paste template](../_TEMPLATE.en.md)
- [Superseded map](../SUPERSEDED_MAP.md)
- [Suite hub](../README.md)
- [简体中文 specification suite](../zh-CN/README.md)
