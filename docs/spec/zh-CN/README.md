# rSwitch 技术规范体系（`2.2.0`）

> **权威基线**：`VERSION = 2.2.0` | Git HEAD `607fb40`
>
> **编写原则（Code-First SSOT）**：本目录（`docs/spec/zh-CN/`）是基于仓库源码逐行核对整理的中文权威规范。当历史文档与当前源码树冲突时，以本规范及行内 `file:line` 证据为准；历史文档覆盖关系见 [SUPERSEDED_MAP.md](../SUPERSEDED_MAP.md)。
>
> **语言分卷**：[English](../en/README.md) · [简体中文](README.md) · [规范总入口](../README.md)

---

## 1. 文档体系目录（Document Suite Index）

12 篇正文文档当前均为 **已就绪（Available）**；链接指向本分卷与 `en/` 分卷中计划创建的对应文件。

| # | English title | 中文标题 | 文档 | 用途 | 状态 |
|---|---|---|---|---|---|
| 01 | [Overall Architecture](../en/01-OVERALL-ARCHITECTURE.md) | [总体架构](01-OVERALL-ARCHITECTURE.md) | [en/01-OVERALL-ARCHITECTURE.md](../en/01-OVERALL-ARCHITECTURE.md) · [zh-CN/01-OVERALL-ARCHITECTURE.md](01-OVERALL-ARCHITECTURE.md) | 总体分层、组件边界、架构不变量与部署概览。 | 已就绪 |
| 02 | [Data Plane and XDP Pipeline](../en/02-DATA-PLANE-XDP-PIPELINE.md) | [数据平面与 XDP 流水线](02-DATA-PLANE-XDP-PIPELINE.md) | [en/02-DATA-PLANE-XDP-PIPELINE.md](../en/02-DATA-PLANE-XDP-PIPELINE.md) · [zh-CN/02-DATA-PLANE-XDP-PIPELINE.md](02-DATA-PLANE-XDP-PIPELINE.md) | 入向与出向流水线、dispatcher、Stage 顺序、报文路径与失败处理。 | 已就绪 |
| 03 | [ABI and Module Interface](../en/03-ABI-AND-MODULE-INTERFACE.md) | [ABI 与模块接口](03-ABI-AND-MODULE-INTERFACE.md) | [en/03-ABI-AND-MODULE-INTERFACE.md](../en/03-ABI-AND-MODULE-INTERFACE.md) · [zh-CN/03-ABI-AND-MODULE-INTERFACE.md](03-ABI-AND-MODULE-INTERFACE.md) | ABI 版本语义、`rs_ctx` 布局、模块元数据、能力标志与稳定性规则。 | 已就绪 |
| 04 | [Control Plane Maps and Lifecycle](../en/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md) | [控制平面 Map 与生命周期](04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md) | [en/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md](../en/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md) · [zh-CN/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md](04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md) | 常驻 BPF Map、生命周期、热重载、状态同步与 pin 约定。 | 已就绪 |
| 05 | [Module Catalog and Stages](../en/05-MODULE-CATALOG-AND-STAGES.md) | [模块目录与 Stage 编排](05-MODULE-CATALOG-AND-STAGES.md) | [en/05-MODULE-CATALOG-AND-STAGES.md](../en/05-MODULE-CATALOG-AND-STAGES.md) · [zh-CN/05-MODULE-CATALOG-AND-STAGES.md](05-MODULE-CATALOG-AND-STAGES.md) | 完整模块目录：Stage、标志、依赖、配置与出向行为。 | 已就绪 |
| 06 | [Configuration and Profile Schema](../en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md) | [配置与 Profile Schema](06-CONFIGURATION-AND-PROFILE-SCHEMA.md) | [en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md](../en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md) · [zh-CN/06-CONFIGURATION-AND-PROFILE-SCHEMA.md](06-CONFIGURATION-AND-PROFILE-SCHEMA.md) | YAML Profile Schema：顶层键、`extends`、端口默认值、Map 命名空间、Aux Hook 与校验。 | 已就绪 |
| 07 | [Management, Observability, and Tools](../en/07-MANAGEMENT-OBSERVABILITY-TOOLS.md) | [管理、可观测性与工具](07-MANAGEMENT-OBSERVABILITY-TOOLS.md) | [en/07-MANAGEMENT-OBSERVABILITY-TOOLS.md](../en/07-MANAGEMENT-OBSERVABILITY-TOOLS.md) · [zh-CN/07-MANAGEMENT-OBSERVABILITY-TOOLS.md](07-MANAGEMENT-OBSERVABILITY-TOOLS.md) | CLI 与管理工具、Portal、REST/事件总线、指标、日志与可观测性栈。 | 已就绪 |
| 08 | [Deployment and Operations](../en/08-DEPLOYMENT-AND-OPERATIONS.md) | [部署与运维](08-DEPLOYMENT-AND-OPERATIONS.md) | [en/08-DEPLOYMENT-AND-OPERATIONS.md](../en/08-DEPLOYMENT-AND-OPERATIONS.md) · [zh-CN/08-DEPLOYMENT-AND-OPERATIONS.md](08-DEPLOYMENT-AND-OPERATIONS.md) | 安装、NIC 配置、systemd、VOQd、安全加固、运维、调优与物理机 XDP。 | 已就绪 |
| 09 | [Testing and Verification](../en/09-TESTING-AND-VERIFICATION.md) | [测试与验证](09-TESTING-AND-VERIFICATION.md) | [en/09-TESTING-AND-VERIFICATION.md](../en/09-TESTING-AND-VERIFICATION.md) · [zh-CN/09-TESTING-AND-VERIFICATION.md](09-TESTING-AND-VERIFICATION.md) | 单元、集成与性能测试、CI 矩阵、基准测试与验收标准。 | 已就绪 |
| 10 | [Troubleshooting and Known Issues](../en/10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md) | [故障排查与已知问题](10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md) | [en/10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md](../en/10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md) · [zh-CN/10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md](10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md) | 诊断、降级机制、开发安全机制、失败模式与已知问题。 | 已就绪 |
| 11 | [QinQ Module](../en/11-QINQ-MODULE.md) | [QinQ 模块](11-QINQ-MODULE.md) | [en/11-QINQ-MODULE.md](../en/11-QINQ-MODULE.md) · [zh-CN/11-QINQ-MODULE.md](11-QINQ-MODULE.md) | QinQ 架构、标签处理、Stage 行为、配置、限制与测试。 | 已就绪 |
| 12 | [Aux XDP Hooks and Extensions](../en/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md) | [Aux XDP Hook 与扩展机制](12-AUX-XDP-HOOKS-AND-EXTENSIONS.md) | [en/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md](../en/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md) · [zh-CN/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md](12-AUX-XDP-HOOKS-AND-EXTENSIONS.md) | Aux XDP Hook 模型、扩展点、生态扩展能力与相关 Backlog。 | 已就绪 |

---

## 2. 阅读路径（Reading Paths）

| 角色 | 推荐路径 | 收益 |
|---|---|---|
| 运维人员（Operator） | `08` -> `06` -> `07` -> `10` -> `09` | 完成部署、配置、观测与故障排查。 |
| 模块开发者（Module developer） | `01` -> `02` -> `03` -> `05` -> `11` -> `12` | 按 ABI、Stage 模型与流水线契约开发模块。 |
| 集成与发行版维护者（Integrator / distro） | `01` -> `03` -> `04` -> `06` -> `08` -> `12` | 理解集成边界、打包、Profile 与扩展 Hook。 |

---

## 3. 维护纪律（Maintenance Discipline）

1. **Code-First SSOT / 源码优先唯一数据源**：源码是最终权威。当历史文档与源码冲突时，以本规范及行内 `file:line` 证据为准，并在后续为历史文档添加"Superseded by"横幅，禁止让旧文档覆盖源码现实。
2. **规范与代码同改**：任何涉及 ABI、Stage、Map、Profile Schema、模块目录、CLI、systemd 单元或部署行为的变更，必须在同一次变更中同步更新 `en/` 与 `zh-CN/` 对应文档。
3. **行内证据**：行为结论必须标注 `path/to/file:line` 或 `path/to/file:line-line`；无法追溯的内容应删除或明确标为提案。
4. **取代规则**：[SUPERSEDED_MAP.md](../SUPERSEDED_MAP.md) 中登记的历史文档后续添加"Superseded by"横幅；现行契约以新规范为准。
5. **无 Frontmatter、无逐篇版本史**：正文文档只使用 H1 与 blockquote 元数据头，不使用 YAML frontmatter，也不设逐篇 Status/Version-history 章节；维护说明集中在 README、规范总入口与 `CHANGELOG.md`。
6. **双语对齐**：`en/` 与 `zh-CN/` 保持相同的结构、编号、表格、Mermaid 图与引用；中文文档中的技术术语、标识符与路径保留英文。

---

## 4. 相关脚手架

- [复制粘贴模板](../_TEMPLATE.zh-CN.md)
- [历史文档取代映射](../SUPERSEDED_MAP.md)
- [规范总入口](../README.md)
- [English specification suite](../en/README.md)
