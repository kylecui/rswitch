# 12. Aux XDP Hook 与扩展机制（`2.2.0`）

> **权威基线**：`VERSION = 2.2.0`（`f25a15d`）
> **主要源码边界**：`user/loader/aux_hooks.c`、`user/loader/aux_hooks.h`、`user/loader/profile_parser.h`、`user/loader/profile_parser.c`、`user/loader/rswitch_loader.c`、`user/ctl/rswitchctl.c`、`user/registry/registry.c`、`user/registry/registry.h`、`user/mgmt/mgmtd.c`、`user/events/event_consumer.c`、`user/agent/agent.c`、`user/controller/controller.c`、`user/controller/controller.h`、`sdk/include/rswitch_abi.h`、`sdk/include/rswitch_helpers.h`、`sdk/Makefile.module`、`sdk/templates/*.bpf.c`、`docs/development/Aux_XDP_Hooks.md`、`docs/development/Distributed_State_Sync.md`、`docs/development/QinQ_Module.md`、`docs/backlog/ecosystem-backlog.md`、`docs/marketplace/*`、`test/unit/test_profile_parser.c`、`test/integration/test_profiles.sh`
>
> **唯一数据源**：当前仓库源码（`file:line`）；历史文档映射见 `docs/spec/SUPERSEDED_MAP.md`。

---

**证据约定**：源码引用使用行内 `path/to/file.c:123` 或区间 `path/to/file.c:123-145`。每条行为结论都必须可追溯到当前源码树；若代码与历史文档冲突，以源码与本规范为准。

## 1. 概述

`aux_xdp_hooks` 是 YAML profile 中可选的顶层列表，用于在 rSwitch tail-call 流水线之外挂载独立 XDP 程序。`profile_parser` 最多解析 `RS_MAX_AUX_HOOKS`（32）项；`rswitch_loader` 在 `attach_xdp()` 和 `write_pipeline_manifest()` 之后执行一次挂载（`user/loader/profile_parser.c:1665-1722`、`user/loader/rswitch_loader.c:4245-4257`）。每项提供接口名、BPF object 路径、program 名、挂载模式（`auto`、`native`、`generic`）和可选 offload 开关（`user/loader/profile_parser.h:21-27`）。Loader 解析 object 路径，打开并加载 object，按名称查找 program，执行挂载，查询内核实际模式，把 attachment 记录到内存，并按需执行 `ethtool -K <iface> tx off sg off tso off`（`user/loader/aux_hooks.c:103-206`）。Teardown 负责 detach 已跟踪的 hook 并关闭对应 object（`user/loader/aux_hooks.c:208-235`）。

Aux hook 不是流水线模块。它们没有 `RS_DECLARE_MODULE` 元数据、ABI 协商、stage 槽位、tail-call 入口、每模块 `config:` 配置项，也没有 pipeline manifest 记录（`user/loader/rswitch_loader.c:3353-3419`、`user/loader/rswitch_loader.c:545-625`）。它们也不同于 `qinq`、`egress_qinq` 这类可选流水线模块：后者加载到 stage 21 和 185，拥有 pinned Map，并通过 `prog_array` 执行 tail-call（`docs/development/QinQ_Module.md:3-14`、`docs/development/QinQ_Module.md:169-171`）。流水线内处理使用流水线模块，veth peer `XDP_PASS` stub、return-NAT handler、service return hook 或 management guard 等独立程序使用 `aux_xdp_hooks`（`docs/development/Aux_XDP_Hooks.md:3-5`）。

本规范覆盖已实现的 hook 契约与失败处理、已实现与提案态的扩展面、仅停留在提案阶段的 distributed state sync 设计、生态与 marketplace 现状，以及下游 `jz_sniff_rn` 集成模式。第 1 至第 8 节描述当前源码树行为；提案状态在下表和受限项中明确标注。

| 扩展面 | 当前源码树状态 | 实现边界 | 证据 |
|---|---|---|---|
| Auxiliary XDP hooks | 已实现（`2.2.0`） | profile 列表、attach 循环、teardown；无 manifest 或 ABI 元数据 | `user/loader/aux_hooks.c:103-235`、`user/loader/rswitch_loader.c:4255-4257` |
| Module SDK 与外部流水线模块 | 已实现 | 头文件、模板、`Makefile.module`、ABI 协商、用户 stage 范围 | `sdk/docs/SDK_Quick_Start.md:10-31`、`sdk/Makefile.module:1-57`、`sdk/include/rswitch_abi.h:206-223` |
| 每模块 optional、condition、config | 通过 `name:` 条目的子键实现 | 从 `ingress`、`egress` 解析；配置写入 `rs_module_config_map` | `user/loader/profile_parser.h:139-146`、`user/loader/profile_parser.c:594-599`、`user/loader/rswitch_loader.c:604-617`、`user/loader/rswitch_loader.c:2132-2182` |
| 打包与 registry CLI | 已实现，仅本地 | `.rsmod` pack/install、本地索引和 package 目录；无网络 registry | `user/ctl/rswitchctl.c:637-1000`、`user/registry/registry.c:507-830` |
| 管理 REST 与 CLI | 已实现核心操作 | 模块统计、reload、config、profile apply、事件；无 aux hook CRUD | `user/mgmt/mgmtd.c:6437-6444`、`user/mgmt/mgmtd.c:6478-6483`、`user/mgmt/mgmtd.c:6509-6510` |
| 事件总线与消费者 | 已实现 | `rs_event_bus` ringbuf、用户事件范围、消费者与 exporter | `sdk/include/rswitch_helpers.h:384-394`、`sdk/include/rswitch_abi.h:520-529`、`user/events/event_consumer.c:121-139` |
| Controller 与 agent | 已实现最小 TCP 原型 | register、heartbeat、status、config push；明文 TCP，仅写文件 | `user/controller/controller.h:7-19`、`user/controller/controller.c:234-300`、`user/agent/agent.c:369-378` |
| 静态 marketplace portal | 仅静态文档 | `docs/marketplace/` 的 HTML 与 JSON 目录；未接入 registry | `docs/marketplace/README.md:1-9`、`docs/marketplace/index.html:188-200` |
| 插件框架 | 不存在 | 源码树中没有插件 API 或插件目录；扩展路径是 SDK 模块与 aux hook | `sdk/docs/SDK_Quick_Start.md:3`、`docs/development/Aux_XDP_Hooks.md:3-5` |
| Distributed state sync | 仅设计提案 | 文档定义协议与路线图；没有实现符号 | `docs/development/Distributed_State_Sync.md:1-6`、`docs/development/Distributed_State_Sync.md:120-165` |

## 2. 架构

Hook 路径分为两部分：解析期写入 `struct rs_profile`，以及 loader 启动期的 apply 与 teardown。Parser 校验必需字段和枚举值；仅当子 profile 自身没有 hook 时，继承逻辑才复制父 profile 的 hook 数组（`user/loader/profile_parser.c:408-416`、`user/loader/profile_parser.c:1665-1722`）。Loader 在模块发现之前加载 profile，在完成主流水线加载与挂载后写入 manifest，再遍历 hook 列表（`user/loader/rswitch_loader.c:4059-4064`、`user/loader/rswitch_loader.c:4245-4257`）。每个 hook 相互隔离：运行时失败只记录 warning 并继续处理下一项（`user/loader/aux_hooks.c:116-203`）。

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

| 边界 | 行为 | 证据 |
|---|---|---|
| 流水线与 aux | Aux program 位于 `prog_array`、stage 校验、ABI 协商和模块配置之外 | `user/loader/rswitch_loader.c:545-625`、`user/loader/aux_hooks.c:139-176` |
| 启动顺序 | 在主导通 `attach_xdp()` 和 manifest 写入之后执行，早于 management veth 与 VOQd 启动 | `user/loader/rswitch_loader.c:4245-4271` |
| Manifest | Manifest 只包含 `ingress`、`egress` 和主 `interfaces`；不包含 aux hook | `user/loader/rswitch_loader.c:3353-3419` |
| Map pin namespace | Aux object 通过 `bpf_object__open_file(path, NULL)` 打开，加载时未设置 namespace pin 路径 | `user/loader/aux_hooks.c:139-146`、`user/loader/rswitch_loader.c:1269-1321` |
| Teardown | Cleanup 依次执行 `detach_xdp()`、`rs_aux_hooks_teardown()`、移除 manifest | `user/loader/rswitch_loader.c:3861-3865` |
| Hot reload | Aux hook 仅在启动时应用一次；`hot_reload` 没有 aux hook 路径 | `user/loader/rswitch_loader.c:4255-4257` |
| Capability 公布 | `RS_CAP_AUX_XDP_HOOKS` 是 `RS_CAPS_IMPLEMENTED`（`0xfff`）的 bit 3 | `sdk/include/rswitch_abi.h:79`、`sdk/include/rswitch_abi.h:87-96`、`user/loader/rswitch_loader.c:993-1008` |

## 3. 接口

| 接口 | 方向 | 契约 | 证据 |
|---|---|---|---|
| `parse_aux_xdp_hooks()` | Profile 文件到 `rs_profile` | 解析列表项、去除引号、强制 `iface`、`object`、`program` 必填，校验 `mode` 与 `disable_offloads`，列表上限 32 | `user/loader/profile_parser.c:1585-1722` |
| `profile_merge()` aux 分支 | 父 profile 到子 profile | 仅在 `child->aux_hook_count == 0` 时复制父 hook；子列表存在时替换而非合并 | `user/loader/profile_parser.c:408-416` |
| `resolve_object_path()` | Hook 条目到文件路径 | 依次尝试绝对路径、build root、build bpf 目录、相对路径；要求文件可读 | `user/loader/aux_hooks.c:17-48` |
| `disable_iface_offloads()` | Loader 到子进程 | fork 执行 `ethtool -K <iface> tx off sg off tso off`；fork、wait 或非零退出只告警 | `user/loader/aux_hooks.c:50-82` |
| `attach_aux_program()` | Loader 到内核 XDP | native 使用 `XDP_FLAGS_DRV_MODE`；generic 使用 `XDP_FLAGS_SKB_MODE`；auto 仅在 `-EOPNOTSUPP` 时重试 generic | `user/loader/aux_hooks.c:84-101` |
| `rs_aux_hooks_apply()` | Loader 启动调用 | 按序遍历列表；解析 ifindex、打开/加载 object、查找 program、挂载、查询模式、记录状态、按需关闭 offload；固定返回 0 | `user/loader/aux_hooks.c:103-206` |
| `rs_aux_hooks_teardown()` | Loader cleanup 调用 | 逆序遍历已跟踪 attachment，按 ifindex flags 0 detach，关闭 object，清零 count | `user/loader/aux_hooks.c:208-235` |
| `rswitchctl new-module` | CLI 脚手架 | 生成模块源码、单测桩、示例 profile；stage 仅允许 10-99 与 100-199 | `user/ctl/rswitchctl.c:1518-1695` |
| `rswitchctl pack-module` | CLI 打包 | 读取 `.rodata.mod`，生成 format version 1 的 `metadata.json`，把 `module.bpf.o` 与可选 `README.md` 打成 `.rsmod` | `user/ctl/rswitchctl.c:637-795`、`user/ctl/rswitchctl.c:48` |
| `rswitchctl install-module` | CLI 安装 | 解包 `.rsmod`，校验格式与 ABI major/minor，把 `module.bpf.o` 复制到 `./build/bpf/<name>.bpf.o` | `user/ctl/rswitchctl.c:797-945`、`user/ctl/rswitchctl.c:897-927` |
| `rswitchctl module` | CLI registry | `search`、`install`、`publish`、`info`、`update-index` 操作本地索引与 package 目录 | `user/ctl/rswitchctl.c:2036-2111`、`user/registry/registry.c:507-830` |
| `mgmtd` 模块端点 | REST | `GET /api/modules`、`GET /api/modules/<name>/stats`、`POST /api/modules/<name>/reload`、`PUT /api/modules/<name>/config` | `user/mgmt/mgmtd.c:6437-6444` |
| `mgmtd` profile 与事件端点 | REST | Profile list/read/apply/delete 与 `GET /api/events` | `user/mgmt/mgmtd.c:6478-6489`、`user/mgmt/mgmtd.c:6509-6510` |
| `RS_EMIT_EVENT()` 与 `rs_event_bus` | BPF 到用户态 | Ring buffer reserve、copy、submit；用户事件范围 `0x1000` 至 `0x7FFF` | `sdk/include/rswitch_helpers.h:384-394`、`sdk/include/rswitch_abi.h:520-529` |
| `event_consumer_init()` | 用户态消费者 | 打开 pinned `/sys/fs/bpf/rs_event_bus` 并轮询 | `user/events/event_consumer.c:121-139` |
| `rswitch-controller` / `rswitch-agent` 协议 | TCP 控制面 | 消息类型 1 至 8：register、heartbeat、config push、status request/response、profile push、ack、error | `user/controller/controller.h:7-19`、`user/controller/controller.c:234-300`、`user/agent/agent.c:369-378` |

## 4. 数据结构

| 结构 / 字段 | 类型 / 大小 | 含义 | 证据 |
|---|---|---|---|
| `RS_MAX_AUX_HOOKS` | `32` | 每 profile 最大 hook 数与 loader 状态跟踪槽位数 | `user/loader/profile_parser.h:13`、`user/loader/aux_hooks.h:16-19` |
| `enum rs_aux_xdp_mode` | `AUTO=0`、`NATIVE=1`、`GENERIC=2` | 请求的挂载模式 | `user/loader/profile_parser.h:15-19` |
| `rs_profile_aux_hook.iface` | `char[IFNAMSIZ]` | 精确接口名；Linux 上 `IFNAMSIZ` 为 16 | `user/loader/profile_parser.h:22` |
| `rs_profile_aux_hook.object` | `char[256]` | 解析前的 object 路径 | `user/loader/profile_parser.h:23` |
| `rs_profile_aux_hook.program` | `char[128]` | 在已打开 object 中查找的 program 名 | `user/loader/profile_parser.h:24` |
| `rs_profile_aux_hook.mode` | `int` | 解析后的枚举值，默认 `AUTO` | `user/loader/profile_parser.h:25`、`user/loader/profile_parser.c:1688` |
| `rs_profile_aux_hook.disable_offloads` | `int` | 0 为 false，1 为 true；零初始化默认 0 | `user/loader/profile_parser.h:26`、`user/loader/profile_parser.c:1686-1688` |
| `rs_profile.aux_hooks` / `aux_hook_count` | 32 元素数组 / `int` | 内联 profile hook 列表及数量 | `user/loader/profile_parser.h:218-219` |
| `rs_aux_hook_attachment` | Struct | `ifindex`、`iface[IFNAMSIZ]`、`program[128]`、`struct bpf_object *obj` | `user/loader/aux_hooks.h:9-14` |
| `rs_aux_hooks_state` | Struct | `attached[RS_MAX_AUX_HOOKS]` 与 `count`；嵌入 `loader_ctx` 并随上下文零初始化 | `user/loader/aux_hooks.h:16-19`、`user/loader/rswitch_loader.c:236`、`user/loader/rswitch_loader.c:3974` |
| `rs_profile_module_entry` | Struct | `name[64]`、`stage_override`、`optional`、`condition[64]`、最多 16 对 config | `user/loader/profile_parser.h:139-146` |
| `rsmod_metadata` | Struct | Package 元数据：name、ABI 字符串、hook、stage、flags、description、format version 1 | `user/ctl/rswitchctl.c:48`、`user/ctl/rswitchctl.c:88-96`、`user/ctl/rswitchctl.c:696-709` |
| `rs_registry_entry` | Struct | 本地 registry 记录：name、version、ABI、author、description、stage、hook、flags、license、checksum | `user/registry/registry.h:10-21` |

## 5. 配置

### 5.1 `aux_xdp_hooks` schema

| 键 / 字段 | 默认值 | 取值 / 约束 | 证据 |
|---|---|---|---|
| `aux_xdp_hooks` | 缺省 | 可选顶层列表；省略时 loader 行为不变 | `user/loader/profile_parser.c:1799-1801`、`user/loader/rswitch_loader.c:4255-4257` |
| `iface` | 必填 | 非空字符串；超过 `IFNAMSIZ - 1` 时截断并告警；通过 `if_nametoindex()` 解析 | `user/loader/profile_parser.c:1592-1597`、`user/loader/aux_hooks.c:125-130` |
| `object` | 必填 | 非空字符串，最多 255 字符；更长值截断并告警 | `user/loader/profile_parser.c:1598-1603`、`user/loader/profile_parser.h:23` |
| `program` | 必填 | 非空字符串，最多 127 字符；更长值截断并告警 | `user/loader/profile_parser.c:1604-1609`、`user/loader/profile_parser.h:24` |
| `mode` | `auto` | `auto`、`native`、`generic`；其他值返回 `-EINVAL` 并导致 profile 加载失败 | `user/loader/profile_parser.c:1610-1620`、`user/loader/rswitch_loader.c:4059-4064` |
| `disable_offloads` | `false` | `true`/`1`/`yes` 或 `false`/`0`/`no`；其他值返回 `-EINVAL` | `user/loader/profile_parser.c:1621-1629` |
| 列表大小 | `32` | 超过 32 的条目记录 warning 后忽略；不是致命错误 | `user/loader/profile_parser.c:1710-1716` |
| 必填字段 | 无 | 缺少 `iface`、`object` 或 `program` 时记录 error 并返回 `-EINVAL` | `user/loader/profile_parser.c:1704-1708` |
| 未知键 | 忽略 | `apply_aux_hook_kv()` 对不认识的键直接返回 0 | `user/loader/profile_parser.c:1585-1633` |
| `extends` 继承 | 复制父列表 | 仅当子列表为空时继承父列表；子列表存在时替换父列表 | `user/loader/profile_parser.c:408-416` |

### 5.2 Object 路径解析

`resolve_object_path()` 按以下顺序检查路径，并在找到第一个可读文件时停止（`user/loader/aux_hooks.c:17-48`）：

1. `object` 以 `/` 开头时直接使用。
2. `<build_root>/<object>`；默认值为 `./build` 或 `$RSWITCH_HOME/build`。
3. `<build_bpf_dir>/<object>`；默认值为 `./build/bpf` 或 `$RSWITCH_HOME/build/bpf`。
4. 相对当前工作目录的 `<object>`。

默认值来自静态初始化与读取 `RSWITCH_HOME` 的 `init_paths()`（`user/loader/rswitch_loader.c:140-160`）。Loader 把 `g_build_root` 和 `g_build_dir` 传入 `rs_aux_hooks_apply()`（`user/loader/rswitch_loader.c:4256`）。找不到可读路径时记录 warning 并跳过该 hook（`user/loader/aux_hooks.c:132-137`）。

### 5.3 挂载模式与 offload

| 模式 | 挂载尝试 | 回退 | 上报模式 | 证据 |
|---|---|---|---|---|
| `auto` | `XDP_FLAGS_DRV_MODE` | 仅当首次调用返回 `-EOPNOTSUPP` 时重试 `XDP_FLAGS_SKB_MODE` | `bpf_xdp_query()` 使用 flags 0；`skb_prog_id > 0` 打印 `generic/SKB`，否则打印 `native` | `user/loader/aux_hooks.c:84-101`、`user/loader/aux_hooks.c:178-186` |
| `native` | `XDP_FLAGS_DRV_MODE` | 无 | 挂载后同样查询 | `user/loader/aux_hooks.c:89-90`、`user/loader/aux_hooks.c:178-186` |
| `generic` | `XDP_FLAGS_SKB_MODE` | 无 | 挂载后同样查询 | `user/loader/aux_hooks.c:91-92`、`user/loader/aux_hooks.c:178-186` |

`disable_offloads: true` 在挂载成功后执行 `ethtool -K <iface> tx off sg off tso off`（`user/loader/aux_hooks.c:200-202`、`user/loader/aux_hooks.c:59-66`）。这是 best-effort 操作；失败时记录 warning，hook 保持已挂载状态（`user/loader/aux_hooks.c:76-81`）。Teardown 不会恢复原来的 offload 配置。

veth peer `XDP_PASS` 程序与 return-NAT hook 的示例（改编自 `docs/development/Aux_XDP_Hooks.md:62-84`）：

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

`etc/profiles/` 下没有随仓库发布的 profile 使用 `aux_xdp_hooks`；该示例只存在于历史文档和本规范中。

### 5.4 扩展配置面

| 配置面 | 键 / 行为 | 证据 |
|---|---|---|
| 流水线模块选择 | `ingress:` 与 `egress:` 列表；条目可以是纯名称，也可以是包含 `name`、`stage`、`optional`、`condition`、`config` 的映射 | `user/loader/profile_parser.c:539-660`、`user/loader/profile_parser.h:139-146` |
| 可选模块条件 | `optional: true` 加 `condition:`，支持 `debug_mode`、`debug`、`stats_enabled`、`ringbuf_enabled`、`mac_learning`、`vlan_enforcement`；未知条件告警后仍加载 | `user/loader/rswitch_loader.c:491-520`、`user/loader/rswitch_loader.c:604-617` |
| 每模块配置 | 嵌套 `config:` 映射最多 16 对；值按 bool、int64 或 string 类型写入 `/sys/fs/bpf/rs_module_config_map` | `user/loader/profile_parser.h:12`、`user/loader/rswitch_loader.c:2132-2182` |
| Map pin namespace | `settings.map_pin_namespace` 或 `--pin-namespace`；作用于非 `rs_*` 模块 Map，不作用于 aux hook object | `user/loader/rswitch_loader.c:1269-1321`、`user/loader/rswitch_loader.c:4094-4098` |
| 顶层旧键 | `modules:` 与 `optional_modules:` 不被解析，静默忽略 | `docs/spec/en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md:118` |

## 6. 生命周期与失败处理

1. **解析。** Loader 在模块发现前加载 profile；profile 加载错误返回退出码 1（`user/loader/rswitch_loader.c:4059-4064`）。`parse_aux_xdp_hooks()` 在 profile 解析期间运行；缺少必填字段、非法 `mode` 或非法 `disable_offloads` 都会使 profile 加载失败（`user/loader/profile_parser.c:1610-1629`、`user/loader/profile_parser.c:1704-1708`）。当子 profile 没有自身 hook 时，`extends:` 原样合并父 hook（`user/loader/profile_parser.c:408-416`）。
2. **模块加载与挂载。** 流水线模块按 stage 顺序发现、校验并加载；dispatcher 通过 `attach_xdp()` 挂载，随后写入 manifest（`user/loader/rswitch_loader.c:4245-4253`）。
3. **应用 hook。** 当 profile 生效且 `aux_hook_count > 0` 时，`rs_aux_hooks_apply()` 按列表顺序遍历条目（`user/loader/rswitch_loader.c:4255-4257`）。每个 hook 独立处理错误；即使单个 hook 失败，函数仍返回 0（`user/loader/aux_hooks.c:116-205`）。
4. **运行时失败隔离。** 失败时记录 warning 并继续下一项（`user/loader/aux_hooks.c:125-176`）。挂载成功后记录状态，再执行可选的 offload 关闭（`user/loader/aux_hooks.c:188-202`）。
5. **关闭。** `SIGINT`、`SIGTERM` 和 `SIGHUP` 请求关闭；主循环设置 `STOPPING` 并执行 `cleanup()`（`user/loader/rswitch_loader.c:4127-4130`、`user/loader/rswitch_loader.c:4288-4315`）。在停止 VOQd 与 management veth、flush 队列、detach 主 XDP 之后，cleanup 调用 `rs_aux_hooks_teardown()`，移除 manifest，关闭 Map 与 object，并执行 unpin（`user/loader/rswitch_loader.c:3788-3904`、`user/loader/rswitch_loader.c:3861-3865`）。
6. **Teardown。** Attachment 按逆序通过 `bpf_xdp_detach(ifindex, 0, NULL)` detach；`-ENODEV` 视为成功，其他错误记录 warning，随后关闭每个 object 并把 `count` 归零（`user/loader/aux_hooks.c:208-235`）。

| 失败点 | 检测方式 | Loader 行为 | 证据 |
|---|---|---|---|
| 接口不存在 | `if_nametoindex()` 返回 0 | 记录 warning，跳过该 hook，继续 | `user/loader/aux_hooks.c:125-130` |
| Object 不可读或缺失 | `resolve_object_path()` 返回负值 | 记录 warning，跳过该 hook，继续 | `user/loader/aux_hooks.c:132-137` |
| Object 打开或加载失败 | libbpf 错误 | 记录 warning，已打开时关闭，跳过该 hook，继续 | `user/loader/aux_hooks.c:139-152` |
| Program 未找到或 fd 非法 | `bpf_object__find_program_by_name()` 或 `bpf_program__fd()` 失败 | 记录 warning，关闭 object，跳过该 hook，继续 | `user/loader/aux_hooks.c:154-168` |
| 挂载失败 | `bpf_xdp_attach()` 返回非零 | 记录 warning，关闭 object，跳过该 hook，继续 | `user/loader/aux_hooks.c:170-176` |
| 挂载后查询失败 | `bpf_xdp_query()` 返回非零 | 打印不带模式的基础已挂载行；hook 保持挂载并被跟踪 | `user/loader/aux_hooks.c:178-198` |
| 跟踪表已满 | `state->count >= RS_MAX_AUX_HOOKS` | 记录 warning 并关闭 object handle；该 attachment 不会进入 teardown 列表 | `user/loader/aux_hooks.c:188-198` |
| `ethtool` fork、wait 或退出失败 | 进程状态或系统调用错误 | 记录 warning；hook 保持挂载；不重试 offload 修改 | `user/loader/aux_hooks.c:50-82` |
| Profile 语法错误 | Parser 返回 `-EINVAL` | Profile 加载失败，loader 退出 1 | `user/loader/profile_parser.c:1610-1629`、`user/loader/profile_parser.c:1704-1708`、`user/loader/rswitch_loader.c:4061-4064` |

**安全与权限注意事项。** Loader 需要以 root 运行才能加载 BPF object、挂载 XDP 并执行 `ethtool`；loader 还会提高 `RLIMIT_MEMLOCK`（`user/loader/rswitch_loader.c:256-270`）。Aux hook 条目属于可信运维输入：`object` 允许绝对路径，loader 不校验 object 的模块元数据、ABI 版本或签名，program 仅按名称选择（`user/loader/aux_hooks.c:26-28`、`user/loader/aux_hooks.c:139-160`）。挂载仅传模式 flags，未使用 `XDP_FLAGS_UPDATE_IF_NOEXIST` 或 `XDP_FLAGS_REPLACE`；teardown 按 `ifindex` 以 flags 0 detach，不比较当前 program id（`user/loader/aux_hooks.c:84-101`、`user/loader/aux_hooks.c:217-226`）。因此，与其他 XDP owner 共享的接口不会受到替换或 teardown 保护。`disable_iface_offloads()` 在子进程中调用 `execvp("ethtool", ...)`，PATH 解析和 `ethtool` 可用性会影响行为（`user/loader/aux_hooks.c:59-66`）。通过 aux hook 加载的 object 可以按 libbpf 默认行为创建 Map；loader 不应用 `map_pin_namespace`，teardown 也不会 unpin 这些 Map（`user/loader/aux_hooks.c:139-146`、`user/loader/aux_hooks.c:208-235`）。

## 7. 可观测性

| 信号 / 通道 | 内容 | 证据 |
|---|---|---|
| Apply 标准输出 | `Attaching auxiliary XDP hooks (N configured)...`；每个已挂载 hook 打印 program、iface、ifindex，查询成功时附加模式 | `user/loader/aux_hooks.c:113-114`、`user/loader/aux_hooks.c:178-186` |
| Apply 结构化日志 | 每个跳过或失败的 hook 及 offload 失败使用 `RS_LOG_WARN`；offload 成功使用 `RS_LOG_INFO` | `user/loader/aux_hooks.c:50-81`、`user/loader/aux_hooks.c:125-176` |
| Teardown 标准输出 | 已挂载数量标题、逐 hook detach 行或 warning、状态计数清零 | `user/loader/aux_hooks.c:215-234` |
| Pipeline manifest | 不包含 aux hook；只有 ingress/egress 模块和主接口 | `user/loader/rswitch_loader.c:3353-3419` |
| 运行时 capability Map | `rs_meta` 通过 `RS_CAPS_IMPLEMENTED` 公布 `RS_CAP_AUX_XDP_HOOKS` | `sdk/include/rswitch_abi.h:79`、`sdk/include/rswitch_abi.h:87-96`、`user/loader/rswitch_loader.c:993-1008` |
| 每 hook 指标与事件 | 无；`aux_hooks.c` 不定义 Map、计数器或事件 | `user/loader/aux_hooks.c:103-235` |
| 诊断 | 使用 `bpftool prog list` 或 `ip link show` 等内核工具查看挂载；内部跟踪只保存在 loader 内存状态 | `user/loader/aux_hooks.h:9-19` |

扩展相关的可观测性与 aux hook 分离实现。BPF 模块通过 `RS_EMIT_EVENT()` 把记录写入 pinned `rs_event_bus` ring buffer，用户事件类型占用 `0x1000` 至 `0x7FFF`（`sdk/include/rswitch_helpers.h:384-394`、`sdk/include/rswitch_abi.h:520-529`）。`rswitch-events` 与 `user/events/event_consumer.c` 打开 `/sys/fs/bpf/rs_event_bus` 并把事件分发给 handler（`user/events/event_consumer.c:121-139`）。`mgmtd` 也消费该 ring buffer，把事件保存到 `/var/lib/rswitch/events.db`，并通过 `GET /api/events` 暴露（`user/mgmt/mgmtd.c:2088-2105`、`user/mgmt/event_db.h:7-9`、`user/mgmt/mgmtd.c:6509-6510`）。`rswitch-prometheus` 读取 pinned 的 stats、MAC、VLAN、QoS 与 observability Map（`user/exporter/prometheus_exporter.c:28-38`）。Pipeline manifest 是流水线 stage 的外部发现契约，不覆盖 aux hook（`user/loader/rswitch_loader.c:3305-3445`）。

## 8. 测试

| 测试 | 范围 | 命令 / 位置 | 预期结果 |
|---|---|---|---|
| `test_profile_parser` | 单元，用户态 | `./build/test_profile_parser`；`test/unit/test_profile_parser.c:986-1014` | 运行 39 个用例，覆盖 defaults、profiles、VLAN 模式、DHCP snooping、QinQ TPID/C-S 翻译/untagged 键与 `l2-qinq`；没有解析 `aux_xdp_hooks`、`extends`、optional 模块或模块 `config:` 的用例 |
| `test/integration/test_profiles.sh` | 集成，静态 profile 检查 | `bash test/integration/test_profiles.sh`；由 `test/integration/run_all.sh:28` 调用 | 需要 root 与已构建产物（`test/integration/test_profiles.sh:8-9`）；校验发布 profile 结构；没有发布 profile 使用 `aux_xdp_hooks` |
| Aux hook parser 与继承 | 缺少单元覆盖 | 没有测试文件引用 `aux_xdp_hooks` 或 `rs_aux_hooks_*` | 缺口：parser、32 项上限、字段截断、非法 mode/boolean 拒绝以及 `extends` 复制/替换行为均未测试 |
| Aux hook 挂载与 teardown | 缺少集成覆盖 | 没有测试执行 `rs_aux_hooks_apply()` 或 `rs_aux_hooks_teardown()` | 缺口：native/generic/auto 回退、实际模式查询、offload 命令、逐 hook 失败隔离、逆序 detach 与未挂载接口行为均未测试 |
| `make test` | 仅构建单元测试二进制 | `make test` 构建包含 `test_profile_parser` 的单元测试二进制，但不执行 | 只构建测试；parser 用例需单独运行（`docs/spec/en/09-TESTING-AND-VERIFICATION.md:69-71`） |

已核实的测试缺口与跨规范测试清单一致：`test_profile_parser` 未覆盖 aux hook 解析，`test/` 中也不存在 aux hook 挂载或 teardown 测试（`docs/spec/en/09-TESTING-AND-VERIFICATION.md:211`、`docs/spec/en/09-TESTING-AND-VERIFICATION.md:319`）。修改 `aux_hooks.c`、`parse_aux_xdp_hooks()` 或 `extends` 合并路径时，应补充 parser 测试以及带 veth pair 的特权集成测试。

## 9. 已知限制

- **不是流水线模块。** Aux hook 没有 `RS_DECLARE_MODULE` 元数据、ABI 协商、stage 校验、tail-call 槽位、模块配置、统计或 manifest 记录（`user/loader/aux_hooks.c:139-176`、`user/loader/rswitch_loader.c:3353-3419`）。需要流水线上下文或 stage 的程序必须写成模块。
- **未应用 Map pin namespace。** Aux object 通过 `bpf_object__open_file(path, NULL)` 打开，加载时未调用 `apply_module_map_pin_namespace()`；teardown 关闭 object 但不 unpin object 创建的 Map（`user/loader/aux_hooks.c:139-146`、`user/loader/aux_hooks.c:208-235`、`user/loader/rswitch_loader.c:1269-1321`）。
- **Offload 不恢复。** `disable_offloads` 通过 `ethtool` 修改 `tx`、`sg`、`tso`，从不恢复原值；teardown 不调用 `ethtool`（`user/loader/aux_hooks.c:50-82`、`user/loader/aux_hooks.c:200-202`）。
- **不检查接口所有权。** 挂载与 detach flags 均未使用 `XDP_FLAGS_UPDATE_IF_NOEXIST`，也不校验当前 program id，因此 teardown 会 detach 已跟踪 ifindex 上的任意 XDP program（`user/loader/aux_hooks.c:84-101`、`user/loader/aux_hooks.c:217-226`）。
- **不支持热重载与状态持久化。** Hook 只在启动时应用；`hot_reload` 没有 aux hook 路径，loader cleanup 把它们视为运行时挂载（`user/loader/rswitch_loader.c:4255-4257`、`user/loader/aux_hooks.c:208-235`）。
- **解析错误致命，运行时错误不致命。** 非法 `mode`、非法 `disable_offloads` 或缺少必填字段会让 profile 加载失败并终止 loader；单个 hook 的运行时错误只告警（`user/loader/profile_parser.c:1610-1629`、`user/loader/profile_parser.c:1704-1708`、`user/loader/rswitch_loader.c:4059-4064`）。
- **列表继承是替换。** 子 profile 只要定义了任意 `aux_xdp_hooks` 条目就会替换父列表，没有逐项合并（`user/loader/profile_parser.c:408-416`）。
- **字段截断与未知键忽略。** 过长的 `iface`、`object` 或 `program` 会截断且只告警；hook 条目内未知键静默忽略（`user/loader/profile_parser.c:1592-1609`、`user/loader/profile_parser.c:1630-1632`）。
- **没有测试覆盖。** 没有单元或集成测试覆盖 aux hook 解析、挂载、回退、offload 或 teardown 路径（`test/unit/test_profile_parser.c:986-1014`、`docs/spec/en/09-TESTING-AND-VERIFICATION.md:211`）。
- **脚手架 stage 限制缺陷。** `rswitchctl new-module` 拒绝 10-99（ingress）和 100-199（egress）之外的 stage，排除了 ABI 用户 stage 范围 200-299 与 400-499；SDK Quick Start 中 `--stage 210` 示例无法运行（`user/ctl/rswitchctl.c:1539-1546`、`sdk/include/rswitch_abi.h:219-223`、`sdk/docs/SDK_Quick_Start.md:260`）。
- **打包与 registry 仅本地。** `.rsmod` 是 format version 1 的 tar 包，包含 `module.bpf.o`、`metadata.json` 和可选 `README.md`；install 校验 ABI major/minor 但不校验签名，registry index/install/publish 只使用本地目录（`user/ctl/rswitchctl.c:48`、`user/ctl/rswitchctl.c:696-760`、`user/registry/registry.c:21-22`、`user/registry/registry.c:507-590`、`user/registry/registry.c:793-830`）。`REGISTRY_DEFAULT_URL` 只有声明，没有被使用（`user/registry/registry.h:5`）。
- **Marketplace 是静态目录。** `docs/marketplace/` 是抓取 `modules.json` 的 HTML 页面；目录共有 23 项，全部 `abi_version` 为 `1.0`（首项见 `docs/marketplace/modules.json:1-18`），因此落后于 ABI 2.3，也没有 QinQ 模块或 aux hook 元数据（`docs/marketplace/README.md:1-9`、`docs/marketplace/index.html:188-200`）。
- **没有插件框架。** 源码树中没有插件 API、插件目录或插件 loader；扩展能力来自 SDK 模块、profile、管理 REST/CLI、事件总线消费者与 aux hook。
- **Controller 与 agent 是原型。** 它们使用端口 9418 上的明文 TCP、固定 4 字节头和消息类型 1 至 8；未实现 gRPC/TLS。Agent 把下发的 config 与 profile 写入 `/var/lib/rswitch/agent/pushed_config.yaml` 和 `pushed_profile.yaml`，不应用也不重启 loader；controller 处理来自 agent 的 `MSG_CONFIG_PUSH`，但没有处理 `MSG_PROFILE_PUSH` 的分支（`user/controller/controller.h:7-19`、`user/controller/controller.c:372-500`、`user/agent/agent.c:31-32`、`user/agent/agent.c:369-378`）。
- **Distributed state sync 未实现。** 只有 `docs/development/Distributed_State_Sync.md`；controller 协议没有 state update 或 vector clock 消息，也没有源码实现 MAC、route、ACL 或 conntrack 同步（`docs/development/Distributed_State_Sync.md:3`、`user/controller/controller.h:12-19`）。

### 9.1 历史文档过时内容更正

| 文档与位置 | 过时或不完整的表述 | 已验证行为 |
|---|---|---|
| `docs/development/Aux_XDP_Hooks.md:58` | 称未由 hook 挂载的接口不会被触碰，且只列出 `SIGINT`/`SIGTERM` | Cleanup 也处理 `SIGHUP`；teardown 按 ifindex 以 flags 0 detach 且不校验 program id，因此同一接口上的其他 XDP owner 不受保护（`user/loader/rswitch_loader.c:4127-4130`、`user/loader/aux_hooks.c:217-226`） |
| `docs/development/Aux_XDP_Hooks.md:51-58` | 未说明解析期与运行时错误差异、offload 不恢复、map pin namespace 缺口以及继承列表替换 | Parser 错误中止 profile 加载；运行时错误告警；offload 保持修改；不应用 namespace；子列表替换父列表（`user/loader/profile_parser.c:408-416`、`user/loader/profile_parser.c:1610-1629`、`user/loader/rswitch_loader.c:4059-4064`、`user/loader/aux_hooks.c:139-146`、`user/loader/aux_hooks.c:200-202`） |
| `docs/development/Distributed_State_Sync.md:122-126` | 称该设计复用 Eco 2.1/2.2 已建立的 controller 协议，并使用 `MSG_STATE_UPDATE` | 当前 `controller.h` 只定义消息类型 `0x01` 至 `0x08`；没有 state 消息或 vector clock（`user/controller/controller.h:12-19`） |
| `docs/backlog/ecosystem-backlog.md:15`、`:69`、`:197`、`:270` | 称没有第三方模块分发、没有实例间协调、没有 Prometheus 端点、没有优雅关闭与持久化 | `.rsmod` pack/install 与本地 registry 已存在；controller/agent 二进制已存在；Prometheus exporter 与 lifecycle/watchdog/rollback/audit 源码已存在（`user/ctl/rswitchctl.c:1918-1938`、`user/registry/registry.c:507-830`、`user/controller/controller.c:372-500`、`user/agent/agent.c:270-400`、`user/exporter/prometheus_exporter.c:1-38`、`user/lifecycle/lifecycle.c`、`user/watchdog/watchdog.c`） |
| `README.md:344-361`、`README.md:491-495` | 把每模块 `config:` 与可选模块加载标为 planned | 条目级 `optional:`、`condition:`、`config:` 已解析并生效；顶层 `modules:` 与 `optional_modules:` 仍未解析（`user/loader/profile_parser.h:139-146`、`user/loader/profile_parser.c:594-599`、`user/loader/rswitch_loader.c:604-617`、`user/loader/rswitch_loader.c:2132-2182`） |
| `sdk/docs/SDK_Quick_Start.md:260`、`:448` | 使用 `new-module --stage 210`，并称每模块 `config:` 仍为 planned | `new-module` 拒绝 stage 210；每模块 config 已实现（`user/ctl/rswitchctl.c:1539-1546`、`user/loader/rswitch_loader.c:2132-2182`） |
| `docs/development/QinQ_Module.md:180` | 称非默认 TPID、translation、PCP/DEI、parser 键和 `rsvlanctl` 命令没有测试 | 当前测试已覆盖这些路径（`docs/spec/en/09-TESTING-AND-VERIFICATION.md:209-210`、`docs/spec/en/09-TESTING-AND-VERIFICATION.md:338`） |

## 10. 参考

- 历史文档（见 `docs/spec/SUPERSEDED_MAP.md`）：`docs/development/Aux_XDP_Hooks.md`、`docs/development/Distributed_State_Sync.md`、`docs/backlog/ecosystem-backlog.md`、`docs/development/QinQ_Module.md`、`docs/development/ABI_POLICY.md`、`docs/development/MAP_PINNING.md`、`sdk/docs/SDK_Quick_Start.md`。
- 相关规范：`docs/spec/en/03-ABI-AND-MODULE-INTERFACE.md`、`docs/spec/en/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md`、`docs/spec/en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md`、`docs/spec/en/11-QINQ-MODULE.md`。
- Aux hook 源码：`user/loader/aux_hooks.c`、`user/loader/aux_hooks.h`、`user/loader/profile_parser.c`、`user/loader/profile_parser.h`、`user/loader/rswitch_loader.c`。
- 扩展源码：`sdk/include/rswitch_abi.h`、`sdk/include/rswitch_helpers.h`、`sdk/Makefile.module`、`sdk/templates/`、`user/ctl/rswitchctl.c`、`user/registry/registry.c`、`user/registry/registry.h`、`user/mgmt/mgmtd.c`、`user/events/event_consumer.c`、`user/exporter/prometheus_exporter.c`、`user/controller/controller.c`、`user/agent/agent.c`。
- Marketplace 与生态：`docs/marketplace/README.md`、`docs/marketplace/modules.json`、`docs/marketplace/index.html`、`docs/backlog/ecosystem-backlog.md`、`docs/backlog/api-backlog.md`。
- 下游集成与 ABI 参考：`docs/development/ABI_POLICY.md:164-186`、`sdk/include/rswitch_abi.h:447-465`、`sdk/docs/SDK_Quick_Start.md:910-949`。
