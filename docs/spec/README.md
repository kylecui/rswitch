# rSwitch Technical Specification Suite（`2.2.0`）

> **Authoritative baseline**: `VERSION = 2.2.0` | Git HEAD `607fb40`
>
> **权威基线**：`VERSION = 2.2.0` | Git HEAD `607fb40`
>
> **Code-First SSOT / 源码优先唯一数据源**：The repository source is the only authority. This specification suite is curated from the current tree; when legacy documents conflict with source, the cited `file:line` evidence in this suite wins. Legacy coverage is tracked in [SUPERSEDED_MAP.md](SUPERSEDED_MAP.md).
>
> **Language trees / 语言分卷**：[English](en/README.md) · [简体中文](zh-CN/README.md)

---

## 1. Language Trees / 语言分卷

| Tree | Entry point | Scope | 说明 |
|---|---|---|---|
| English | [en/README.md](en/README.md) | English specification, docs `en/NN-*.md` | 英文规范与阅读路径 |
| 简体中文 | [zh-CN/README.md](zh-CN/README.md) | Simplified Chinese specification, docs `zh-CN/NN-*.md` | 中文规范与阅读路径，技术术语和标识符保留英文 |

Both trees share the same document numbers, section structure, tables, Mermaid diagrams, and `file:line` evidence. Do not translate identifiers, paths, or ABI names.

两套分卷保持相同的编号、章节结构、表格、Mermaid 图和 `file:line` 证据；标识符、路径与 ABI 名称不翻译。

---

## 2. Document Suite Index / 文档体系目录

All 12 content documents are **Available / 已就绪** against the `2.2.0` baseline (`607fb40`). Legacy documents listed in [SUPERSEDED_MAP.md](SUPERSEDED_MAP.md) now carry a Superseded marker.

12 篇正文文档均已 **Available / 已就绪**，基线为 `2.2.0`（`607fb40`）。[SUPERSEDED_MAP.md](SUPERSEDED_MAP.md) 中列出的历史文档已标注 Superseded 标记。

| # | English title | 中文标题 | Documents / 文档 | Purpose / 用途 | State / 状态 |
|---|---|---|---|---|---|
| 01 | Overall Architecture | 总体架构 | [en/01-OVERALL-ARCHITECTURE.md](en/01-OVERALL-ARCHITECTURE.md) · [zh-CN/01-OVERALL-ARCHITECTURE.md](zh-CN/01-OVERALL-ARCHITECTURE.md) | System layers, component boundaries, invariants, and deployment overview.<br>总体分层、组件边界、架构不变量与部署概览。 | Available / 已就绪 |
| 02 | Data Plane and XDP Pipeline | 数据平面与 XDP 流水线 | [en/02-DATA-PLANE-XDP-PIPELINE.md](en/02-DATA-PLANE-XDP-PIPELINE.md) · [zh-CN/02-DATA-PLANE-XDP-PIPELINE.md](zh-CN/02-DATA-PLANE-XDP-PIPELINE.md) | Ingress and egress pipelines, dispatcher, stage ordering, packet paths, and failure handling.<br>入向与出向流水线、dispatcher、Stage 顺序、报文路径与失败处理。 | Available / 已就绪 |
| 03 | ABI and Module Interface | ABI 与模块接口 | [en/03-ABI-AND-MODULE-INTERFACE.md](en/03-ABI-AND-MODULE-INTERFACE.md) · [zh-CN/03-ABI-AND-MODULE-INTERFACE.md](zh-CN/03-ABI-AND-MODULE-INTERFACE.md) | ABI versioning, `rs_ctx` layout, module metadata, capability flags, and stability rules.<br>ABI 版本语义、`rs_ctx` 布局、模块元数据、能力标志与稳定性规则。 | Available / 已就绪 |
| 04 | Control Plane Maps and Lifecycle | 控制平面 Map 与生命周期 | [en/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md](en/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md) · [zh-CN/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md](zh-CN/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md) | Pinned BPF maps, map lifecycle, hot reload, state sync, and pinning conventions.<br>常驻 BPF Map、生命周期、热重载、状态同步与 pin 约定。 | Available / 已就绪 |
| 05 | Module Catalog and Stages | 模块目录与 Stage 编排 | [en/05-MODULE-CATALOG-AND-STAGES.md](en/05-MODULE-CATALOG-AND-STAGES.md) · [zh-CN/05-MODULE-CATALOG-AND-STAGES.md](zh-CN/05-MODULE-CATALOG-AND-STAGES.md) | Complete module catalog: stages, flags, dependencies, configuration, and egress behavior.<br>完整模块目录：Stage、标志、依赖、配置与出向行为。 | Available / 已就绪 |
| 06 | Configuration and Profile Schema | 配置与 Profile Schema | [en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md](en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md) · [zh-CN/06-CONFIGURATION-AND-PROFILE-SCHEMA.md](zh-CN/06-CONFIGURATION-AND-PROFILE-SCHEMA.md) | YAML profile schema: top-level keys, `extends`, port defaults, map namespace, aux hooks, and validation.<br>YAML Profile Schema：顶层键、`extends`、端口默认值、Map 命名空间、Aux Hook 与校验。 | Available / 已就绪 |
| 07 | Management, Observability, and Tools | 管理、可观测性与工具 | [en/07-MANAGEMENT-OBSERVABILITY-TOOLS.md](en/07-MANAGEMENT-OBSERVABILITY-TOOLS.md) · [zh-CN/07-MANAGEMENT-OBSERVABILITY-TOOLS.md](zh-CN/07-MANAGEMENT-OBSERVABILITY-TOOLS.md) | CLI and management tools, portal, REST/event bus, metrics, logs, and observability stack.<br>CLI 与管理工具、Portal、REST/事件总线、指标、日志与可观测性栈。 | Available / 已就绪 |
| 08 | Deployment and Operations | 部署与运维 | [en/08-DEPLOYMENT-AND-OPERATIONS.md](en/08-DEPLOYMENT-AND-OPERATIONS.md) · [zh-CN/08-DEPLOYMENT-AND-OPERATIONS.md](zh-CN/08-DEPLOYMENT-AND-OPERATIONS.md) | Installation, NIC setup, systemd, VOQd, hardening, operations, tuning, and physical-machine XDP.<br>安装、NIC 配置、systemd、VOQd、安全加固、运维、调优与物理机 XDP。 | Available / 已就绪 |
| 09 | Testing and Verification | 测试与验证 | [en/09-TESTING-AND-VERIFICATION.md](en/09-TESTING-AND-VERIFICATION.md) · [zh-CN/09-TESTING-AND-VERIFICATION.md](zh-CN/09-TESTING-AND-VERIFICATION.md) | Unit, integration, and performance tests, CI matrix, benchmarks, and acceptance criteria.<br>单元、集成与性能测试、CI 矩阵、基准测试与验收标准。 | Available / 已就绪 |
| 10 | Troubleshooting and Known Issues | 故障排查与已知问题 | [en/10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md](en/10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md) · [zh-CN/10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md](zh-CN/10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md) | Diagnostics, degradation, dev safety mechanisms, failure modes, and known issues.<br>诊断、降级机制、开发安全机制、失败模式与已知问题。 | Available / 已就绪 |
| 11 | QinQ Module | QinQ 模块 | [en/11-QINQ-MODULE.md](en/11-QINQ-MODULE.md) · [zh-CN/11-QINQ-MODULE.md](zh-CN/11-QINQ-MODULE.md) | QinQ architecture, tag handling, stage behavior, configuration, limits, and tests.<br>QinQ 架构、标签处理、Stage 行为、配置、限制与测试。 | Available / 已就绪 |
| 12 | Aux XDP Hooks and Extensions | Aux XDP Hook 与扩展机制 | [en/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md](en/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md) · [zh-CN/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md](zh-CN/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md) | Aux XDP hook model, extension points, ecosystem extensibility, and related backlog items.<br>Aux XDP Hook 模型、扩展点、生态扩展能力与相关 Backlog。 | Available / 已就绪 |

---

## 3. Reading Paths / 阅读路径

| Role / 角色 | Path / 路径 | Outcome / 收益 |
|---|---|---|
| Operator / 运维人员 | `08` -> `06` -> `07` -> `10` -> `09` | Deploy, configure, observe, and troubleshoot a running switch.<br>完成部署、配置、观测与故障排查。 |
| Module developer / 模块开发者 | `01` -> `02` -> `03` -> `05` -> `11` -> `12` | Build modules against the ABI, stage model, and pipeline contracts.<br>按 ABI、Stage 模型与流水线契约开发模块。 |
| Integrator / distro / 集成与发行版维护者 | `01` -> `03` -> `04` -> `06` -> `08` -> `12` | Understand integration boundaries, packaging, profiles, and extension hooks.<br>理解集成边界、打包、Profile 与扩展 Hook。 |

---

## 4. Maintenance Discipline / 维护纪律

1. **Code-first SSOT / 源码优先唯一数据源**: Source code is the final authority. When legacy docs conflict with source, update the spec with `file:line` evidence and add a superseded banner later; do not let legacy prose override source behavior.
2. **Update spec and code together / 规范与代码同改**: Any change to ABI, stages, maps, profile schema, module catalog, CLI, systemd units, or deployment behavior must update the corresponding docs in both `en/` and `zh-CN/` in the same change.
3. **Inline evidence / 行内证据**: Cite `path/to/file:line` or `path/to/file:line-line` for behavioral claims. If a claim cannot be traced, remove it or mark it as a proposal.
4. **Supersession / 取代规则**: Legacy documents listed in [SUPERSEDED_MAP.md](SUPERSEDED_MAP.md) will receive "Superseded by" banners later. The spec, not the legacy doc, is the current contract.
5. **No frontmatter, no per-doc history / 无 Frontmatter、无逐篇版本史**: Spec docs use H1 plus blockquote metadata only. Maintenance notes live in this hub, the tree READMEs, and `CHANGELOG.md`.
6. **Bilingual parity / 双语对齐**: `en/` and `zh-CN/` keep identical structure, numbering, tables, Mermaid diagrams, and citations.

---

## 5. Scaffolding / 脚手架

- [English template](_TEMPLATE.en.md)
- [中文模板](_TEMPLATE.zh-CN.md)
- [Superseded map / 历史文档取代映射](SUPERSEDED_MAP.md)
- [English suite README](en/README.md)
- [中文规范 README](zh-CN/README.md)
