# Superseded Documents Map / 历史文档取代映射（`2.2.0`）

> **Authoritative baseline**: `VERSION = 2.2.0` | Git HEAD `607fb40`
>
> **权威基线**：`VERSION = 2.2.0` | Git HEAD `607fb40`
>
> **Purpose / 用途**: Track legacy documents that the new specification suite will supersede so "Superseded by" banners can be added later. Existing docs are not modified by this scaffold.
>
> **Link convention / 链接约定**: `[NN]` links to the planned English doc `en/NN-*.md`; the zh-CN tree mirrors the same filenames at `zh-CN/NN-*.md`. Legacy doc paths are relative to `docs/spec/`.

---

## 1. Legacy to Spec Mapping / 历史文档到新规范映射

| Legacy document（既有文档） | Superseded by（取代文档） | Staleness / drift to fix (EN) | 需修复的过时内容（中文） |
|---|---|---|---|
| [development/Platform_Architecture.md](../development/Platform_Architecture.md) | [01], [02] | Claims ABI v1.0 (`RS_ABI_VERSION = 0x00010000`) and "27 BPF modules total"; current tree is ABI v2.2 with a different module set. Replace with current architecture and module inventory. | 仍声称 ABI v1.0（`RS_ABI_VERSION = 0x00010000`）与“27 BPF modules total”；当前源码树为 ABI v2.2，模块集合已变化。新规范按当前源码重写架构与模块清单。 |
| [development/Architecture.md](../development/Architecture.md) | [01], [02] | Legacy single-pipeline narrative; reconcile stage ranges, ABI version, and module list with the current dual-pipeline source. | 旧版单流水线叙述；需按当前双流水线源码校正 Stage 范围、ABI 版本与模块清单。 |
| [concepts/Reconfigurable_Architecture.md](../concepts/Reconfigurable_Architecture.md) | [01], [02] | Conceptual reconfigurability description predates current hot-reload, stage, and profile mechanics; verify against loader and pipeline source. | 可重构性概念描述早于当前热重载、Stage 与 Profile 机制；需对照 loader 与流水线源码核验。 |
| [development/ABI_POLICY.md](../development/ABI_POLICY.md) | [03] | Reconcile with ABI v2.2 (reserved partition, `RS_DROP_UNHANDLED`, `rs_meta`, QinQ capability bits) and current capability flags. | 需与 ABI v2.2（reserved 分区、`RS_DROP_UNHANDLED`、`rs_meta`、QinQ 能力位）及当前能力标志对齐。 |
| [development/API_Reference.md](../development/API_Reference.md) | [03] | Consolidate macros, structs, maps, and helpers into a code-verified ABI reference; verify v2.1 fields and version macros. | 将宏、结构体、Map 与 helper 合并为源码核验后的 ABI 参考，核验 v2.1 字段与版本宏。 |
| [development/API_Reference_Generated.md](../development/API_Reference_Generated.md) | [03] | Generated reference still states ABI 1.0 (`RS_ABI_VERSION_MAJOR: 1`); regenerate or replace with current ABI v2.x definitions. | 生成文档仍写 ABI 1.0（`RS_ABI_VERSION_MAJOR: 1`）；需按当前 ABI v2.x 重新生成或替换。 |
| [development/Module_Developer_Guide.md](../development/Module_Developer_Guide.md) | [03], [05] | Says the runtime pipeline manifest is "being added" (issue #29); it is implemented at `/run/rswitch/pipeline_manifest.json`. Update module and stage references. | 仍称运行时 pipeline manifest “being added”（issue #29）；当前已实现 `/run/rswitch/pipeline_manifest.json`。同时更新模块与 Stage 引用。 |
| [sdk/docs/Module_Development_Spec.md](../../sdk/docs/Module_Development_Spec.md) | [03], [05] | Verify SDK module declaration, stage ranges, flags, and config contracts against current ABI headers; remove stale SDK assumptions. | 对照当前 ABI 头文件核验 SDK 模块声明、Stage 范围、标志与配置契约，移除过时 SDK 假设。 |
| [development/MAP_PINNING.md](../development/MAP_PINNING.md) | [04] | Consolidate pin path conventions, `map_pin_namespace`, and core vs user-module naming into the lifecycle spec; verify all paths against loader source. | 将 pin 路径约定、`map_pin_namespace`、core 与 user module 命名合并进生命周期规范，并对照 loader 源码核验全部路径。 |
| [development/Hot_Reload.md](../development/Hot_Reload.md) | [04] | Reconcile atomic `prog_array` replacement, slot semantics, and failure recovery with current loader and pipeline manifest behavior. | 按当前 loader 与 pipeline manifest 行为核对原子 `prog_array` 替换、slot 语义与失败恢复。 |
| [development/Distributed_State_Sync.md](../development/Distributed_State_Sync.md) | [04], [12] | Verify state sync and pinning lifecycle details plus extension hooks against current source; remove design-only or outdated flows. | 对照当前源码核验状态同步、pin 生命周期与扩展 Hook 细节，移除仅设计态或过时流程。 |
| [deployment/Configuration.md](../deployment/Configuration.md) | [06] | Omits `extends`, `map_pin_namespace`, and `aux_xdp_hooks`; still says module sub-fields are planned. Document the full current profile schema and validation rules. | 遗漏 `extends`、`map_pin_namespace` 与 `aux_xdp_hooks`，仍声称模块子字段为 planned；新规范需完整记录当前 Profile Schema 与校验规则。 |
| [usage/Scenario_Profiles.md](../usage/Scenario_Profiles.md) | [06] | Reconcile the documented profile catalog with the 6 active profiles (`dumb`, `l2-unmanaged`, `l2-simple-managed`, `l3-full`, `l2-qinq`, `all`) and archived legacy profiles. | 文档中的 Profile 目录需与 6 个活跃 Profile（`dumb`、`l2-unmanaged`、`l2-simple-managed`、`l3-full`、`l2-qinq`、`all`）及归档旧 Profile 对齐。 |
| [usage/Intent_Engine.md](../usage/Intent_Engine.md) | [06] | Verify whether described intent translation behavior maps to implemented schema fields and loader support; separate implemented behavior from proposals. | 核验所述 intent 转换行为是否对应当前 Schema 字段与 loader 支持，区分已实现行为与提案。 |
| [usage/Policy_Verification.md](../usage/Policy_Verification.md) | [06] | Align policy checks with current profile schema, constraints, and validation code; drop unsupported checks. | 将策略检查与当前 Profile Schema、约束及校验代码对齐，移除无实现支持的检查项。 |
| [deployment/Management_Portal.md](../deployment/Management_Portal.md) | [07] | Reconcile portal routes, auth model, and deployment layout with current portal and CLI source. | 按当前 Portal 与 CLI 源码核对 Portal 路由、认证模型与部署布局。 |
| [usage/Management_Portal_Guide.md](../usage/Management_Portal_Guide.md) | [07] | Consolidate operator procedures and verify each view and action against current UI and management API behavior. | 合并运维操作流程，并对照当前 UI 与管理 API 行为逐项核验视图与动作。 |
| [development/OBSERVABILITY.md](../development/OBSERVABILITY.md) | [07] | Verify metrics, event types, logs, and tooling against current event-bus and stats source. | 对照当前事件总线与统计源码核验指标、事件类型、日志与工具。 |
| [usage/CLI_Reference.md](../usage/CLI_Reference.md) | [07] | Regenerate command, flag, output, and exit-code coverage from current CLI source; remove stale or missing commands. | 按当前 CLI 源码重新核对命令、参数、输出与退出码覆盖，移除过时或缺失命令。 |
| [paperwork/Event_Bus_Architecture.md](../paperwork/Event_Bus_Architecture.md) | [07] | Reconcile event schema, ring buffer sizing, and producer/consumer paths with current source; mark design-only parts. | 按当前源码核对事件 Schema、环形缓冲大小与生产/消费路径，标注仅设计态部分。 |
| [deployment/Installation.md](../deployment/Installation.md) | [08] | Verify dependencies, install profiles, FHS layout, and profile chooser behavior against `install.sh` and current build. | 对照 `install.sh` 与当前构建核对依赖、安装 Profile、FHS 布局与 Profile 选择器行为。 |
| [deployment/NIC_Configuration.md](../deployment/NIC_Configuration.md) | [08] | Verify supported drivers, XDP modes, queue setup, and offload constraints against current scripts and loader. | 对照当前脚本与 loader 核验支持的驱动、XDP 模式、队列配置与 offload 约束。 |
| [deployment/Systemd_Integration.md](../deployment/Systemd_Integration.md) | [08] | Says `sd_notify` is planned and watchdog integration is not implemented; `sd_notify` READY/STOPPING shipped in 2.1 and units use `Type=notify`. Verify remaining watchdog status separately. | 仍称 `sd_notify` 为 planned、watchdog 未实现；2.1 已实现 `sd_notify` READY/STOPPING 且单元使用 `Type=notify`。需单独核验 watchdog 现状。 |
| [deployment/VOQd_Setup.md](../deployment/VOQd_Setup.md) | [08] | Reconcile VOQd modes, AF_XDP setup, software queues, and CLI flags with current `rswitch-voqd` source. | 按当前 `rswitch-voqd` 源码核对 VOQd 模式、AF_XDP 配置、软件队列与 CLI 参数。 |
| [deployment/Security_Hardening.md](../deployment/Security_Hardening.md) | [08] | Verify capability drops, permissions, pin paths, and service hardening against current service units and loader requirements. | 对照当前服务单元与 loader 需求核验能力裁剪、权限、pin 路径与加固配置。 |
| [operations/Operations_Guide.md](../operations/Operations_Guide.md) | [08] | Consolidate operational procedures and verify commands, service names, and cleanup paths against current tree. | 合并运维流程，并对照当前源码树核验命令、服务名与清理路径。 |
| [operations/Performance_Tuning.md](../operations/Performance_Tuning.md) | [08] | Verify tuning knobs, queue sizing, and measured claims against current code and benchmark scripts. | 对照当前代码与基准脚本核验调优参数、队列大小与性能声明。 |
| [zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md](../zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md) | [08] | Keep the physical-machine deployment runbook, but reconcile commands, interface expectations, and troubleshooting links with the current tree. | 保留物理机部署手册，但需对照当前源码树校正命令、网卡预期与排错链接。 |
| [testing/Test_Cases.md](../testing/Test_Cases.md) | [09] | Says 5 profiles / 25 modules and lists outdated module names; reconcile the inventory with the current module catalog and test layout. | 写有 5 profiles / 25 modules 且列出过时模块名；需按当前模块目录与测试布局校正清单。 |
| [development/Performance_Testing.md](../development/Performance_Testing.md) | [09] | Verify benchmark commands, CI job names, thresholds, and test tools against current `test/` and CI files. | 对照当前 `test/` 与 CI 文件核验基准命令、CI job 名称、阈值与测试工具。 |
| [usage/Troubleshooting.md](../usage/Troubleshooting.md) | [10] | Path correction: the request listed `troubleshooting/Troubleshooting.md`, which does not exist; the authoritative file is `docs/usage/Troubleshooting.md`. Consolidate diagnostics and verify fixes against current source. | 路径更正：任务列出的 `troubleshooting/Troubleshooting.md` 不存在，实际文件为 `docs/usage/Troubleshooting.md`。合并诊断内容并对照当前源码核验修复方案。 |
| [development/DEGRADATION.md](../development/DEGRADATION.md) | [10] | Reconcile degradation tiers, triggers, and recovery steps with current loader and VOQd behavior. | 按当前 loader 与 VOQd 行为核对降级层级、触发条件与恢复步骤。 |
| [development/Dev_Safety_Mechanism.md](../development/Dev_Safety_Mechanism.md) | [10] | Verify safety guards, dev-mode limits, and failure behavior against current loader source. | 对照当前 loader 源码核验安全保护、开发模式限制与失败行为。 |
| [development/QinQ_Module.md](../development/QinQ_Module.md) | [11] | Per-port TPID, C-VLAN translation, and inner PCP/DEI carry-through shipped in 2.2 (`fcc2054`); only untagged auto-provisioning and an S-VLAN mapping table remain planned. | per-port TPID、C-VLAN 翻译与内层 PCP/DEI 透传已在 2.2（`fcc2054`）落地；仅 untagged 自动开通与 S-VLAN 映射表仍为 planned。 |
| [development/Aux_XDP_Hooks.md](../development/Aux_XDP_Hooks.md) | [12] | Verify hook config keys, load and attach behavior, and failure paths against current loader source; separate implemented hooks from proposals. | 对照当前 loader 源码核验 Hook 配置键、加载/挂载行为与失败路径，区分已实现 Hook 与提案。 |
| [backlog/ecosystem-backlog.md](../backlog/ecosystem-backlog.md) | [12] | Use as extension-input tracking only; move implemented items into spec behavior and keep unimplemented ideas clearly marked. | 仅作为扩展需求输入；将已实现条目迁入规范行为描述，未实现想法明确标注。 |
| [Documentation_Index.md](../Documentation_Index.md) | [README](README.md), [05], [06] | Index says "18 YAML profiles" although the active set is 6; also needs links to the new `docs/spec/` suite and current profile and module inventories. | 索引写有“18 YAML profiles”，而当前活跃集合为 6 个；还需补充 `docs/spec/` 新规范入口及当前 Profile 与模块清单链接。 |

---

## 2. Notes / 说明

- `docs/troubleshooting/Troubleshooting.md` was listed in the task but does not exist. The verified authoritative file is `docs/usage/Troubleshooting.md`, mapped to `[10]` above.
- Legacy documents listed above now carry a Superseded marker: the H1 is annotated in place and a footer links to the spec docs. Line counts are unchanged so `file:line` citations in the spec remain valid.
- Rows without a specific audit finding still require a source-level pass when migrating, because consolidation into `file:line`-backed spec text is the acceptance bar.

---

## 3. Spec Doc Reference Links / 新规范文档引用

[01]: en/01-OVERALL-ARCHITECTURE.md
[02]: en/02-DATA-PLANE-XDP-PIPELINE.md
[03]: en/03-ABI-AND-MODULE-INTERFACE.md
[04]: en/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md
[05]: en/05-MODULE-CATALOG-AND-STAGES.md
[06]: en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md
[07]: en/07-MANAGEMENT-OBSERVABILITY-TOOLS.md
[08]: en/08-DEPLOYMENT-AND-OPERATIONS.md
[09]: en/09-TESTING-AND-VERIFICATION.md
[10]: en/10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md
[11]: en/11-QINQ-MODULE.md
[12]: en/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md
