# 03. ABI 与模块接口（`2.2.0`）

> **权威基线**：`VERSION = 2.2.0`（`f25a15d`）
> **主要源码边界**：`sdk/include/rswitch_abi.h`、`sdk/include/rswitch_qinq_uapi.h`、`sdk/include/rswitch_module.h`、`sdk/include/rswitch_helpers.h`、`sdk/include/rswitch_maps.h`、`sdk/include/map_defs.h`、`sdk/include/rswitch_obs.h`、`bpf/core/dispatcher.bpf.c`、`bpf/modules/qinq.bpf.c`、`bpf/modules/egress_qinq.bpf.c`、`bpf/modules/qinq_map.h`、`user/loader/rswitch_loader.c`、`user/reload/hot_reload.c`、`sdk/Makefile.module`、`Makefile`
>
> **唯一数据源**：ABI 2.3 类型与常量以 `sdk/include/rswitch_abi.h` 为准；QinQ UAPI 类型以 `sdk/include/rswitch_qinq_uapi.h` 为准；运行时 ABI 与能力发现以 `/sys/fs/bpf/rs_meta` 为准

---

**证据约定**：源码引用使用行内 `path/to/file.c:123` 或区间 `path/to/file.c:123-145`。每条行为结论都必须可追溯到当前源码树；若代码与历史文档冲突，以源码与本规范为准。

## 1. 概述

rSwitch 模块是编译后的 eBPF 对象，通过 `RS_DECLARE_MODULE` 在 `.rodata.mod` 中声明自身，通过 `rs_ctx_map` 共享每 CPU 的 `struct rs_ctx`，并通过 BPF tail call 将报文交给下一 Stage。本文定义 ABI 2.3 版本契约、加载期协商规则、`rs_ctx` 与 `rs_layers` 布局、模块元数据、Hook 与 Stage 范围、能力标志、共享 Map 与模块自有 Map、QinQ UAPI 类型、SDK 打包方式与升级规则。ABI 2.3 是在 2.2 之上的增量 Minor 版本：结构体大小与字段偏移不变，`rs_ctx.reserved[16]` 保持 2.1 分区，新增能力位 9-11 以及 `rs_qinq_untag_map` / `kind=S` QinQ UAPI；ABI 2.2（在 2.1 之上）新增了位 6-8 与 `rswitch_qinq_uapi.h`。

## 2. 架构

编译期头文件定义类型与描述符。运行期由 loader 发现模块对象，读取 `.rodata.mod` 与 `.rodata.moddep`，协商编译期 ABI 版本，加载持有 pinned `rs_meta` Map 的 dispatcher core，发布平台 ABI 元数据，然后按 Stage 顺序加载模块并绑定共享 pinned Map 实例。

```mermaid
flowchart LR
    A["Module source + sdk/include headers"] --> B[".rodata.mod / .rodata.moddep ELF sections"]
    B --> C["rswitch_loader discovery + ABI negotiation"]
    C --> D["Core dispatcher load + rs_meta publish"]
    D --> E["Module load + shared map binding"]
    E --> F["rs_ctx_map tail-call pipeline"]
    F --> G["Drop / redirect / next-stage result"]
```

## 3. 接口
### 3.1 ABI 版本语义与加载期协商

| 接口 / 规则 | 方向 | 契约 | 证据 |
|---|---|---|---|
| `RS_ABI_VERSION` 编码 | 编译期 | `((MAJOR << 16) \| MINOR)`；MAJOR 2、MINOR 3 得到 `0x00020003` | `sdk/include/rswitch_abi.h:56-64` |
| 语义化版本规则 | 契约 | MAJOR 破坏结构布局、偏移或稳定类型语义；MINOR 通过 `reserved[]` 增加字段、新标志、能力位、错误与 Drop 值、新类型或 Map；无编码的 PATCH 分量 | `sdk/include/rswitch_abi.h:56-64`, `docs/development/ABI_POLICY.md:10-17`, `sdk/include/rswitch_abi.h:73-74` |
| Loader major 规则 | 加载 | `mod_major != plat_major` 拒绝 | `user/loader/rswitch_loader.c:383-388` |
| Loader minor 规则 | 加载 | `mod_minor > plat_minor` 拒绝；`mod_minor < plat_minor` 接受并输出 DEBUG 注释 | `user/loader/rswitch_loader.c:390-399` |
| 旧版 v1 解码 | 加载 | 描述符裸值 `1` 解码为 ABI 1.0，随后在 2.x 平台被拒绝 | `user/loader/rswitch_loader.c:377-381` |
| 拒绝处理 | 加载 | profile 引用的模块、`egress_final` 或 profile-less 模式下的任一模块被拒绝时中止发现；未被引用的陈旧对象仅 WARN 忽略 | `user/loader/rswitch_loader.c:680-697` |
| Hot-reload 检查 | 重载 | 交换模块前重复执行相同的 major 与 minor 规则 | `user/reload/hot_reload.c:199-224` |

ABI 2.3 协商矩阵（定性结论，来自 `user/loader/rswitch_loader.c:370-401`）：

| 模块 ABI | 平台 ABI | 结果 |
|---|---|---|
| 1.0 | 2.3 | REJECT（major 不匹配） |
| 2.0 | 2.3 | ACCEPT（旧 Minor，DEBUG 注释） |
| 2.1 | 2.3 | ACCEPT（旧 Minor，DEBUG 注释） |
| 2.2 | 2.3 | ACCEPT（旧 Minor，DEBUG 注释） |
| 2.3 | 2.3 | ACCEPT |
| 2.3 | 2.2 | REJECT（模块要求更新 Minor） |
| 3.0 | 2.3 | REJECT（major 不匹配） |

稳定性标注与契约层级：

| 层级 | 保证 | 主要 ABI 覆盖 | 证据 |
|---|---|---|---|
| `RS_API_STABLE` | 同一 major 内无破坏性变更 | `rs_ctx`、`rs_layers`、`rs_module_desc`、`rs_abi_meta`、`RS_CAP_*`、`RS_DECLARE_MODULE`、`RS_DEPENDS_ON`、pipeline 宏、`RS_FLAG_*`、`RS_HOOK_*`、`RS_ERROR_*`、`RS_DROP_*` | `sdk/include/rswitch_abi.h:38-40`, `sdk/include/rswitch_abi.h:141-170`, `docs/development/ABI_POLICY.md:93-113` |
| `RS_API_EXPERIMENTAL` | Minor 之间可能变化 | `struct rs_module_deps`、模块配置 Map 接口 | `sdk/include/rswitch_abi.h:42-44`, `sdk/include/rswitch_abi.h:154-157`, `docs/development/ABI_POLICY.md:115-123` |
| `RS_API_INTERNAL` | 任意提交可能变化，模块不得使用 | 内部 Map 与 loader 内部实现 | `sdk/include/rswitch_abi.h:46-48`, `docs/development/ABI_POLICY.md:125-132` |

编译期布局守卫：

| 守卫 | 检查的不变量 | 证据 |
|---|---|---|
| `rs_abi_meta` 大小 | `sizeof(struct rs_abi_meta) == 48` | `sdk/include/rswitch_abi.h:119` |
| `rs_ctx` reserved 尾部 | `sizeof(rs_ctx) == offsetof(rs_ctx, reserved) + 64` | `sdk/include/rswitch_abi.h:336-337` |
| Core reserved 尾部 | `offsetof(rs_ctx, reserved[12]) + 16 == sizeof(rs_ctx)` | `sdk/include/rswitch_abi.h:338-339` |

### 3.2 模块声明、Hook、Stage 与标志

| 接口 | 方向 | 契约 | 证据 |
|---|---|---|---|
| `RS_DECLARE_MODULE(name, hook, stage, flags, desc)` | 编译期 | 在 `.rodata.mod` 节生成 const `struct rs_module_desc __rs_module`，其中 `abi_version = RS_ABI_VERSION` | `sdk/include/rswitch_abi.h:161-170` |
| `RS_DEPENDS_ON(...)` | 编译期 | 在 `.rodata.moddep` 生成 `struct rs_module_deps`；最多 4 个依赖，每个 31 字符加 NUL | `sdk/include/rswitch_abi.h:151-204` |
| `enum rs_hook_point` | 声明 | `SEC("xdp")` 使用 `RS_HOOK_XDP_INGRESS = 0`；`SEC("xdp/devmap")` 使用 `RS_HOOK_XDP_EGRESS = 1`；另有 `RS_HOOK_MAX` | `sdk/include/rswitch_abi.h:123-127`, `sdk/templates/simple_module.bpf.c:36`, `sdk/templates/egress_module.bpf.c:17` |
| Core Stage 常量 | 声明 | Ingress 常量：10 killswitch/preprocess、20 vlan、30 acl、40 route、50 qos、70 mirror、80 learn、90 lastcall；头部注释保留 ingress 10-99 与 egress 100-199 | `sdk/include/rswitch_abi.h:208-217` |
| 用户 Stage 范围 | 声明 | 外部模块必须使用 ingress 200-299 与 egress 400-499；300-399 保留；当前 QinQ 模块使用 21 与 185 | `sdk/include/rswitch_abi.h:219-223`, `bpf/modules/qinq.bpf.c:38-44`, `bpf/modules/egress_qinq.bpf.c:13-19`, `docs/development/ABI_POLICY.md:220-228` |
| 入口契约 | 运行期 | Ingress 入口位于 `SEC("xdp")`，egress 入口位于 `SEC("xdp/devmap")`；用 `RS_GET_CTX()` 获取上下文并检查 NULL，处理后用与 Hook 匹配的 tail-call 宏继续，返回兜底 XDP 动作 | `sdk/templates/simple_module.bpf.c:36-75`, `sdk/templates/egress_module.bpf.c:17-39` |
| `RS_GET_CTX()` | 调用 | 以 key `RS_ONLYKEY`（0）查询每 CPU 的 `rs_ctx_map`；返回 `struct rs_ctx *` 或 NULL | `sdk/include/rswitch_helpers.h:339-342`, `sdk/include/rswitch_abi.h:227` |
| `RS_IS_PIPELINE_ACTIVE()` | 调用 | 仅当 `rs_ctx_map` 查询成功时返回 true，用于独立运行时优雅降级 | `sdk/include/rswitch_helpers.h:350-353` |
| `RS_TAIL_CALL_NEXT` | Ingress 调用 | 检查 `call_depth < 32`，递增 `call_depth` 与 `next_prog_id`，随后对 `rs_progs` 调用 `bpf_tail_call` | `sdk/include/rswitch_helpers.h:359-365` |
| `RS_TAIL_CALL_EGRESS` | Egress 调用 | 检查 `call_depth < 32`，递增深度，从 `rs_prog_chain` 查下一槽位，写入 `next_prog_id` 后 tail call | `sdk/include/rswitch_helpers.h:372-382` |
| `RS_TAIL_CALL_NEXT_OR_DROP` | Ingress 调用 | 执行 `RS_TAIL_CALL_NEXT`；若 tail call 落空则记录 `RS_DROP_TAILCALL_FAIL` 并返回 `XDP_DROP` | `sdk/include/rswitch_helpers.h:543-547` |
| `RS_TAIL_CALL_EGRESS_OR_DROP` | Egress 调用 | 执行 `RS_TAIL_CALL_EGRESS`；若 tail call 落空则记录 `RS_TAILCALL_FAIL` 并返回 `XDP_DROP` | `sdk/include/rswitch_helpers.h:554-558` |

模块标志（均为 `RS_API_STABLE`，位 0-6；loader 将其视为声明性信息，不会因缺少标志拒绝模块，`docs/development/ABI_POLICY.md:202-209`）：

| 位 | 标志 | 含义 | 证据 |
|---|---|---|---|
| 0 | `RS_FLAG_NEED_L2L3_PARSE` | 需要已解析的 L2/L3 报文头 | `sdk/include/rswitch_abi.h:131` |
| 1 | `RS_FLAG_NEED_VLAN_INFO` | 需要 VLAN 信息 | `sdk/include/rswitch_abi.h:132` |
| 2 | `RS_FLAG_NEED_FLOW_INFO` | 需要 5 元组流信息 | `sdk/include/rswitch_abi.h:133` |
| 3 | `RS_FLAG_MODIFIES_PACKET` | 可能修改报文数据 | `sdk/include/rswitch_abi.h:134` |
| 4 | `RS_FLAG_MAY_DROP` | 可能丢弃报文 | `sdk/include/rswitch_abi.h:135` |
| 5 | `RS_FLAG_CREATES_EVENTS` | 产生 ringbuf 事件 | `sdk/include/rswitch_abi.h:136` |
| 6 | `RS_FLAG_MAY_REDIRECT` | 可能重定向报文 | `sdk/include/rswitch_abi.h:137` |

Drop 与可观测性 helper 接口：

| 接口 | 方向 | 契约 | 证据 |
|---|---|---|---|
| `RS_RECORD_DROP(ctx, rctx, reason)` | 调用 | 写入 `drop_reason` 与 `action = XDP_DROP`；除非定义 `RS_NO_OBS_MAPS`，更新 `rs_drop_stats_map` 与 `rs_obs_stats_map` | `sdk/include/rswitch_helpers.h:486-536` |
| `RS_OBS_STAGE_HIT` / `RS_OBS_FINAL_ACTION` | 调用 | 更新 stage-hit Map 与直方图；最终动作还记录包数、字节数与报文长度直方图 | `sdk/include/rswitch_helpers.h:455-484`, `sdk/include/rswitch_helpers.h:560-594` |
| `RS_EMIT_EVENT` / `RS_EMIT_SAMPLED_EVENT` | 调用 | 在 `rs_event_bus` 提交原始 ringbuf 记录；采样版本先应用 L1 gate、采样与 burst 限制 | `sdk/include/rswitch_helpers.h:385-394`, `sdk/include/rswitch_helpers.h:682-731` |

### 3.3 模块自有 Map 与共享 Map

| 模式 | 契约 | 证据 |
|---|---|---|
| 共享 pipeline Map | `rswitch_module.h` 提供 ABI 与 helpers，不实例化 Map 定义；pipeline 宏依赖 `rs_ctx_map`、`rs_progs`、`rs_prog_chain`、`rs_event_bus` 的 `extern` 声明，加载时解析到 pinned 实例 | `sdk/include/rswitch_module.h:5-17`, `sdk/include/rswitch_helpers.h:261-293` |
| 按需共享数据 Map | `rswitch_maps.h` 仅在直接包含时实例化共享 Map 定义；`rswitch_common.h` 为兼容伞形头文件 | `sdk/include/rswitch_maps.h:1-21`, `sdk/include/rswitch_common.h:1-24` |
| `RS_DEFINE_PIPELINE_MAPS` | 定义该宏且尚未包含 `rswitch_maps.h` 时，`rswitch_helpers.h` 引入 `rswitch_maps.h`，生成具体 pipeline Map 定义而非 extern | `sdk/include/rswitch_helpers.h:257-259` |
| `RS_NO_OBS_MAPS` | 编译期关闭可观测性 Map 定义并将 helper 主体编译为空操作；由能力位 `RS_CAP_OBS_OPT_OUT` 声明 | `sdk/include/rswitch_helpers.h:295-335`, `sdk/include/rswitch_helpers.h:406-413`, `sdk/include/rswitch_maps.h:270-320`, `sdk/include/rswitch_abi.h:80` |
| 单一 Owner Map | `LIBBPF_PIN_BY_NAME` 将 Map pin 到 `/sys/fs/bpf/<map_name>`；由一个对象定义 Map，其他对象使用 `extern` 声明或 loader 的 `bpf_map__reuse_fd` 绑定 | `sdk/include/rswitch_helpers.h:158-165`, `sdk/include/rswitch_maps.h:216-231`, `user/loader/rswitch_loader.c:1239-1267` |
| Core 扁平 pin 名 | Core `rs_*` Map 扁平 pin 在 `/sys/fs/bpf/` 下；loader 读取 `/sys/fs/bpf/rs_ctx_map`、`rs_progs`、`rs_prog_chain`、`rs_port_config_map`、`rs_stats_map`、`rs_event_bus` 等名称 | `sdk/include/rswitch_helpers.h:165`, `user/loader/rswitch_loader.c:1020-1061` |
| 命名空间模块 Map | 设置 `--pin-namespace` 或 `settings.map_pin_namespace` 时，非 `rs_*` 模块 Map pin 到 `/sys/fs/bpf/<namespace>/`；`rs_*` Map 与 dispatcher Map 保持扁平路径 | `user/loader/rswitch_loader.c:1269-1321`, `user/loader/rswitch_loader.c:1195-1210` |
| `RS_MAC_TABLE_OWNER` | Owner 模块定义 `rs_mac_table` 并跳过 extern 与 MAC helpers；其他模块获得 extern 声明 | `sdk/include/rswitch_maps.h:216-231`, `sdk/include/rswitch_maps.h:349-373` |
| QinQ Map | `qinq` ingress 持有 `rs_qinq_config_map`、`rs_qinq_tpid_map`、`rs_qinq_xlate_map` 以及仅 ingress 使用的 `rs_qinq_untag_map`；`egress_qinq` 在加载前绑定三个共享 pinned 实例，Owner 缺失时加载失败 | `bpf/modules/qinq_map.h:11-54`, `user/loader/rswitch_loader.c:1216-1267`, `user/loader/rswitch_loader.c:2018-2051` |
| 旧版 Map 头文件 | `map_defs.h`、`rswitch_bpf.h`、`module_abi.h` 输出弃用警告并转发到当前头文件 | `sdk/include/map_defs.h:12-23`, `sdk/include/rswitch_bpf.h:5-30`, `sdk/include/module_abi.h:14-16` |

QinQ UAPI 头文件摘要（完整数据面行为见文档 11）：

| 类型 / 常量 | 布局 / 取值 | 用途 | 证据 |
|---|---|---|---|
| `RS_QINQ_TPID_DEFAULT` | `0x88A8u` | 无表项或 `outer_tpid == 0` 时的默认外层 TPID | `sdk/include/rswitch_qinq_uapi.h:3`, `bpf/modules/qinq.bpf.c:49-53` |
| `RS_QINQ_TPID_9100` / `RS_QINQ_TPID_9200` | `0x9100u` / `0x9200u` | 可接受的备选外层 TPID | `sdk/include/rswitch_qinq_uapi.h:4-5` |
| `RS_MAX_QINQ_XLATES` | `8192` | `rs_qinq_xlate_map` 最大表项数 | `sdk/include/rswitch_qinq_uapi.h:6`, `bpf/modules/qinq_map.h:32-38` |
| `struct rs_qinq_tpid_cfg` | 4 字节：`outer_tpid` u16、`reserved` u16 | 以 ifindex 为 key 的 `rs_qinq_tpid_map` value | `sdk/include/rswitch_qinq_uapi.h:7`, `user/loader/rswitch_loader.c:2030-2039` |
| `enum rs_qinq_xlate_dir` | ingress 0、egress 1 | `rs_qinq_xlate_map` key 中的翻译方向 | `sdk/include/rswitch_qinq_uapi.h:8`, `bpf/modules/egress_qinq.bpf.c:41-47` |
| `enum rs_qinq_xlate_kind` | `RS_QINQ_XLATE_C = 0`、`RS_QINQ_XLATE_S = 1` | C-VLAN 或 S-VLAN 翻译类型 | `sdk/include/rswitch_qinq_uapi.h:9` |
| `struct rs_qinq_xlate_key` | 8 字节：ifindex u32、vid u16、dir u8、kind u8 | 翻译查询 key | `sdk/include/rswitch_qinq_uapi.h:10` |
| `struct rs_qinq_xlate_val` | 4 字节：new_vid u16、reserved u16 | 翻译结果 | `sdk/include/rswitch_qinq_uapi.h:11` |
| `struct rs_qinq_untag_cfg` | 6 字节：c_vlan u16、pcp u8、dei u8、reserved u16 | 可选的 untagged/priority-tag 开通配置（c_vlan 为 0 表示关闭） | `sdk/include/rswitch_qinq_uapi.h:14` |
| `rs_qinq_untag_map` | pinned HASH，ifindex -> `struct rs_qinq_untag_cfg` | 仅入向使用的 QinQ Map（不绑定进 `egress_qinq`） | `bpf/modules/qinq_map.h:44-53` |

## 4. 数据结构
### 4.1 `struct rs_ctx` 与 `struct rs_layers`（ABI 2.3）

`sizeof(struct rs_ctx) == 144`；下表偏移由当前头文件计算得出，并与头文件注释及断言一致。结构体定义证据为 `sdk/include/rswitch_abi.h:296-333`；reserved 访问宏位于 `sdk/include/rswitch_abi.h:449-465`。

| 字段 | 偏移 | 大小 | 类型 | 含义 | 证据 |
|---|---|---|---|---|---|
| `ifindex` | 0 | 4 | `__u32` | 入向接口索引 | `sdk/include/rswitch_abi.h:298` |
| `timestamp` | 4 | 4 | `__u32` | 报文到达时间戳 | `sdk/include/rswitch_abi.h:299` |
| `parsed` | 8 | 1 | `__u8` | 0 未解析，1 已解析 L2/L3 | `sdk/include/rswitch_abi.h:302` |
| `modified` | 9 | 1 | `__u8` | 0 未修改，1 报文已修改 | `sdk/include/rswitch_abi.h:303` |
| `pad` | 10 | 2 | `__u8[2]` | 对齐填充；无 major 升级不得复用 | `sdk/include/rswitch_abi.h:304`, `docs/development/ABI_POLICY.md:145-146` |
| `layers` | 12 | 36 | `struct rs_layers` | 解析后的分层元数据 | `sdk/include/rswitch_abi.h:305` |
| `ingress_vlan` | 48 | 2 | `__u16` | Ingress 确定的 VLAN ID | `sdk/include/rswitch_abi.h:308` |
| `egress_vlan` | 50 | 2 | `__u16` | Egress 使用的 VLAN ID | `sdk/include/rswitch_abi.h:309` |
| `prio` | 52 | 1 | `__u8` | 优先级 0-7 | `sdk/include/rswitch_abi.h:312` |
| `dscp` | 53 | 1 | `__u8` | DSCP 值 | `sdk/include/rswitch_abi.h:313` |
| `ecn` | 54 | 1 | `__u8` | ECN 位 | `sdk/include/rswitch_abi.h:314` |
| `traffic_class` | 55 | 1 | `__u8` | 用户定义流量类别 | `sdk/include/rswitch_abi.h:315` |
| `egress_ifindex` | 56 | 4 | `__u32` | 目标出向接口 | `sdk/include/rswitch_abi.h:318` |
| `action` | 60 | 1 | `__u8` | XDP 动作值 | `sdk/include/rswitch_abi.h:319` |
| `mirror` | 61 | 1 | `__u8` | 0 不镜像，1 需要镜像 | `sdk/include/rswitch_abi.h:320` |
| `mirror_port` | 62 | 2 | `__u16` | 镜像目的端口 | `sdk/include/rswitch_abi.h:321` |
| `error` | 64 | 4 | `__u32` | 错误码，0 表示无错误 | `sdk/include/rswitch_abi.h:324` |
| `drop_reason` | 68 | 4 | `__u32` | Drop 原因值 | `sdk/include/rswitch_abi.h:325` |
| `next_prog_id` | 72 | 4 | `__u32` | 下一 tail-call 程序槽位 | `sdk/include/rswitch_abi.h:328` |
| `call_depth` | 76 | 4 | `__u32` | 当前 tail-call 深度，上限 32 | `sdk/include/rswitch_abi.h:329` |
| `reserved` | 80 | 64 | `__u32[16]` | Reserved 分区，见下文 | `sdk/include/rswitch_abi.h:332` |

`struct rs_layers` 为 36 字节，定义于 `sdk/include/rswitch_abi.h:270-292`：

| 字段 | 偏移 | 大小 | 类型 | 含义 | 证据 |
|---|---|---|---|---|---|
| `eth_proto` | 0 | 2 | `__u16` | 以太网协议 | `sdk/include/rswitch_abi.h:271` |
| `vlan_ids` | 2 | 4 | `__u16[2]` | VLAN ID，外层到内层 | `sdk/include/rswitch_abi.h:272` |
| `vlan_depth` | 6 | 1 | `__u8` | VLAN 标签数量，0-2 | `sdk/include/rswitch_abi.h:274` |
| `ip_proto` | 7 | 1 | `__u8` | IP 协议 | `sdk/include/rswitch_abi.h:275` |
| `pad` | 8 | 2 | `__u8[2]` | 对齐填充 | `sdk/include/rswitch_abi.h:276` |
| `saddr` | 12 | 4 | `__be32` | IPv4 源地址 | `sdk/include/rswitch_abi.h:279` |
| `daddr` | 16 | 4 | `__be32` | IPv4 目的地址 | `sdk/include/rswitch_abi.h:280` |
| `sport` | 20 | 2 | `__be16` | L4 源端口 | `sdk/include/rswitch_abi.h:283` |
| `dport` | 22 | 2 | `__be16` | L4 目的端口 | `sdk/include/rswitch_abi.h:284` |
| `l2_offset` | 24 | 2 | `__u16` | 以太网头偏移 | `sdk/include/rswitch_abi.h:287` |
| `l3_offset` | 26 | 2 | `__u16` | IP 头偏移 | `sdk/include/rswitch_abi.h:288` |
| `l4_offset` | 28 | 2 | `__u16` | TCP/UDP 头偏移 | `sdk/include/rswitch_abi.h:289` |
| `payload_offset` | 30 | 2 | `__u16` | 载荷偏移 | `sdk/include/rswitch_abi.h:290` |
| `payload_len` | 32 | 4 | `__u32` | 载荷长度 | `sdk/include/rswitch_abi.h:291` |

`rs_ctx.reserved[16]` 分区（结构体绝对字节 80-143，相对字节 0-63）：

| 索引 | 相对字节 | Owner | 宏 / 用途 | 引入版本 | 证据 |
|---|---|---|---|---|---|
| `reserved[0..11]` | 0-47 | USER | 下游 scratch，12 个字；例如 `jz_sniff_rn` 使用字节 0-7 | 2.1 | `sdk/include/rswitch_abi.h:451-452`, `sdk/include/rswitch_abi.h:459`, `docs/development/ABI_POLICY.md:168-186` |
| `reserved[12]` | 48-51 | CORE | `RS_CTX_PIPELINE_ID(rctx)` 当前 pipeline ID | 2.1 | `sdk/include/rswitch_abi.h:454`, `sdk/include/rswitch_abi.h:462` |
| `reserved[13]` | 52-55 | CORE | `RS_CTX_PROFILE_ID(rctx)` 当前 profile ID | 2.1 | `sdk/include/rswitch_abi.h:455`, `sdk/include/rswitch_abi.h:463` |
| `reserved[14]` | 56-59 | CORE | `RS_CTX_OBS_BURST_USED(rctx)` L1 每报单 burst 计数 | 2.1 | `sdk/include/rswitch_abi.h:456`, `sdk/include/rswitch_abi.h:464` |
| `reserved[15]` | 60-63 | CORE | `RS_CTX_OBS_FLOW_HASH(rctx)` 可观测性采样 flow hash | 2.1 | `sdk/include/rswitch_abi.h:457`, `sdk/include/rswitch_abi.h:465` |

下游模块可使用 `reserved[0..11]`，不得写入 `reserved[12..15]`。既有 `pad[]` 字段（`rs_ctx.pad`、`rs_layers.pad`、`rs_qinq_config.pad` 及 reserved 字段）无 major 升级不得复用，`docs/development/ABI_POLICY.md:140-160`、`docs/development/ABI_POLICY.md:173-186`。

### 4.2 `struct rs_abi_meta` 与 pinned `rs_meta` Map

| 字段 | 偏移 | 大小 | 类型 | 含义 | 证据 |
|---|---|---|---|---|---|
| `abi_major` | 0 | 4 | `__u32` | 运行中 loader 的 `RS_ABI_VERSION_MAJOR` | `sdk/include/rswitch_abi.h:112` |
| `abi_minor` | 4 | 4 | `__u32` | 运行中 loader 的 `RS_ABI_VERSION_MINOR` | `sdk/include/rswitch_abi.h:113` |
| `capabilities` | 8 | 4 | `__u32` | `RS_CAP_*` 位按位或 | `sdk/include/rswitch_abi.h:114` |
| `reserved` | 12 | 4 | `__u32` | 写入 0，读取方必须忽略 | `sdk/include/rswitch_abi.h:115` |
| `version` | 16 | 32 | `char[32]` | NUL 结尾字符串，例如 `rswitch 2.2` | `sdk/include/rswitch_abi.h:116`, `sdk/include/rswitch_abi.h:98` |

`rs_meta` Map 契约：`BPF_MAP_TYPE_ARRAY`、`max_entries = 1`、key 为 `__u32` 0、value 为 `struct rs_abi_meta`、`LIBBPF_PIN_BY_NAME`，仅在 dispatcher core 中定义（`bpf/core/dispatcher.bpf.c:39-45`），pin 在 `/sys/fs/bpf/rs_meta`，由 `rswitch_loader` 在 `publish_abi_meta()` 中于 dispatcher 加载之后、模块加载之前写入。Loader 设置 `capabilities = RS_CAPS_IMPLEMENTED`、`reserved = 0`，版本字符串为 `rswitch %u.%u`；Map 缺失或写入失败只记录警告，因为数据面不读取 `rs_meta`。证据：`user/loader/rswitch_loader.c:60-61`、`user/loader/rswitch_loader.c:974-1010`、`user/loader/rswitch_loader.c:4156-4162`。

| 位 | 掩码 | 常量 | 特性 | 证据 |
|---|---|---|---|---|
| 0 | `0x001` | `RS_CAP_USER_STAGE_RANGE` | 用户 ingress 200-299 与 egress 400-499 Stage 范围 | `sdk/include/rswitch_abi.h:76` |
| 1 | `0x002` | `RS_CAP_PIPELINE_MANIFEST` | Loader 发布 `/run/rswitch/pipeline_manifest.json` | `sdk/include/rswitch_abi.h:77`, `user/loader/rswitch_loader.c:3305-3445` |
| 2 | `0x004` | `RS_CAP_MAP_PIN_NAMESPACE` | `--pin-namespace` / `settings.map_pin_namespace` Map 隔离 | `sdk/include/rswitch_abi.h:78` |
| 3 | `0x008` | `RS_CAP_AUX_XDP_HOOKS` | Profile `aux_xdp_hooks` 挂载 | `sdk/include/rswitch_abi.h:79` |
| 4 | `0x010` | `RS_CAP_OBS_OPT_OUT` | 编译期 `RS_NO_OBS_MAPS` 关闭可观测性 | `sdk/include/rswitch_abi.h:80` |
| 5 | `0x020` | `RS_CAP_FAILCLOSED_TAILCALL` | `RS_TAIL_CALL_NEXT_OR_DROP` 与 `RS_TAIL_CALL_EGRESS_OR_DROP` | `sdk/include/rswitch_abi.h:81` |
| 6 | `0x040` | `RS_CAP_QINQ_TPID` | 通过 `rs_qinq_tpid_map` 配置每端口 QinQ 外层 TPID，取值 `0x88A8`、`0x9100`、`0x9200` | `sdk/include/rswitch_abi.h:82` |
| 7 | `0x080` | `RS_CAP_QINQ_CVID_XLATE` | 通过 `rs_qinq_xlate_map` 实现每端口入向与出向 QinQ C-VLAN 翻译 | `sdk/include/rswitch_abi.h:83` |
| 9 | `0x200` | `RS_CAP_QINQ_SVID_XLATE` | 通过 `rs_qinq_xlate_map`（`kind=S`）实现按端口 QinQ S-VLAN 双向翻译 | `sdk/include/rswitch_abi.h:85` |
| 10 | `0x400` | `RS_CAP_QINQ_UNTAG_PROVISION` | 通过 `rs_qinq_untag_map` 实现可选的 untagged 与 priority-tag 自动开通 | `sdk/include/rswitch_abi.h:86` |
| 11 | `0x800` | `RS_CAP_QINQ_ROUTED_REBUILD` | 无线上标签时由 `rs_ctx` 重建 egress C+S | `sdk/include/rswitch_abi.h:87` |
| 8 | `0x100` | `RS_CAP_QINQ_INNER_PCP_DEI` | Egress 保留内层 C-tag PCP/DEI 与收到的外层 DEI | `sdk/include/rswitch_abi.h:84` |

ABI 2.3 下 `RS_CAPS_IMPLEMENTED` 设置位 0-11，值为 `0xfff`，`sdk/include/rswitch_abi.h:87-96`。

### 4.3 `struct rs_module_desc` 与 `struct rs_module_deps`

| 结构 / 字段 | 偏移 | 大小 | 类型 | 含义 | 证据 |
|---|---|---|---|---|---|
| `rs_module_desc` | 0 | 128 | aligned 8 | `.rodata.mod` 载荷；偏移由头文件计算 | `sdk/include/rswitch_abi.h:141-149` |
| `abi_version` | 0 | 4 | `__u32` | 编译时必须等于 `RS_ABI_VERSION` | `sdk/include/rswitch_abi.h:142` |
| `hook` | 4 | 4 | `__u32` | `enum rs_hook_point` | `sdk/include/rswitch_abi.h:143` |
| `stage` | 8 | 4 | `__u32` | Pipeline Stage，数值越小越早执行 | `sdk/include/rswitch_abi.h:144` |
| `flags` | 12 | 4 | `__u32` | `RS_FLAG_*` 按位或 | `sdk/include/rswitch_abi.h:145` |
| `name` | 16 | 32 | `char[32]` | 模块名，NUL 结尾 | `sdk/include/rswitch_abi.h:146` |
| `description` | 48 | 64 | `char[64]` | 人类可读描述 | `sdk/include/rswitch_abi.h:147` |
| `reserved` | 112 | 16 | `__u32[4]` | 保留用于 Minor 扩展 | `sdk/include/rswitch_abi.h:148` |
| `rs_module_deps` | 0 | 136 | aligned 8，实验性 | `.rodata.moddep` 载荷；偏移 0 为 `dep_count` u32，偏移 4 为 `deps` `char[4][32]`；loader 将 `dep_count` 截断到 `RS_MAX_DEPS` | `sdk/include/rswitch_abi.h:154-157`, `sdk/include/rswitch_abi.h:151`, `user/loader/rswitch_loader.c:437-438` |

模块描述符格式在同一 major 内冻结：偏移、`.rodata.mod` 节名以及 name 与 description 长度稳定；`reserved[4]` 保留用于 Minor 扩展，`docs/development/ABI_POLICY.md:148-152`。Loader 从 `.rodata.mod` 拷贝描述符，强制补 NUL 终止符，并在接受前完成 ABI 协商，`user/loader/rswitch_loader.c:321-347`。

### 4.4 `enum rs_drop_reason`

`sdk/include/rswitch_abi.h:384-443` 的 `enum rs_drop_reason` 是权威分类。`sdk/include/uapi.h:138-153` 与 `bpf/core/uapi.h:138-153` 中的旧宏是其中子集的弃用数值别名；`rswitch_abi.h` 在定义枚举前显式 `#undef` 这些旧宏（`sdk/include/rswitch_abi.h:367-382`）。`docs/development/API_Reference.md:290-301` 中的 0-7 取值已过时，与枚举不一致。

| 类别 | 范围 | 重要取值 | 证据 |
|---|---|---|---|
| 无 Drop | 0 | `RS_DROP_NONE = 0` | `sdk/include/rswitch_abi.h:386` |
| 解析错误 | 1-15 | `RS_DROP_PARSE_ETH = 1`、`RS_DROP_PARSE_VLAN_TAG = 2`、`RS_DROP_PARSE_IP = 3`、`RS_DROP_PARSE_IP6 = 4`、`RS_DROP_PARSE_L4 = 5`、`RS_DROP_PARSE_ARP = 6`、`RS_DROP_PARSE_TRUNCATED = 7` | `sdk/include/rswitch_abi.h:389-395` |
| VLAN | 16-31 | `RS_DROP_VLAN_FILTER = 16`、`RS_DROP_VLAN_NO_MEMBER = 17`、`RS_DROP_VLAN_NATIVE_MISMATCH = 18`、`RS_DROP_VLAN_DEPTH_EXCEEDED = 19` | `sdk/include/rswitch_abi.h:398-401` |
| ACL / 安全 | 32-47 | `RS_DROP_ACL_DENY = 32`、`RS_DROP_ACL_RATE_LIMIT = 33`、`RS_DROP_ACL_PORT_SECURITY = 34`、`RS_DROP_ACL_MAC_LIMIT = 35`、`RS_DROP_ACL_BLOCK = 36` | `sdk/include/rswitch_abi.h:404-408` |
| 路由 / 转发 | 48-63 | `RS_DROP_NO_ROUTE = 48`、`RS_DROP_TTL_EXCEEDED = 49`、`RS_DROP_BLACKHOLE = 50`、`RS_DROP_NO_FWD_ENTRY = 51`、`RS_DROP_FIB_LOOKUP_FAIL = 52` | `sdk/include/rswitch_abi.h:411-415` |
| QoS / 调度 | 64-79 | `RS_DROP_QUEUE_FULL = 64`、`RS_DROP_RATE_EXCEEDED = 65`、`RS_DROP_RATE_LIMIT = 65` 别名、`RS_DROP_CONGESTION = 66`、`RS_DROP_WRED = 67` | `sdk/include/rswitch_abi.h:418-422` |
| 镜像 / 重定向 | 80-95 | `RS_DROP_MIRROR_TARGET_DOWN = 80`、`RS_DROP_REDIRECT_FAIL = 81`、`RS_DROP_DEVMAP_FULL = 82`、`RS_DROP_REDIRECT_LOOP = 83` | `sdk/include/rswitch_abi.h:425-428` |
| 内部 / 框架 | 96-111 | `RS_DROP_MAP_ERROR = 96`、`RS_DROP_TAILCALL_FAIL = 97`、`RS_DROP_CTX_ERROR = 98`、`RS_DROP_INTERNAL = 99`、`RS_DROP_PROG_NOT_FOUND = 100`、`RS_DROP_UNHANDLED = 101` | `sdk/include/rswitch_abi.h:431-436` |
| 用户自定义 | 128-255 | `RS_DROP_USER_BASE = 128`、`RS_DROP_USER_MAX = 255`；`RS_DROP_REASON_MAX = 256` | `sdk/include/rswitch_abi.h:439-445` |

`RS_RECORD_DROP` 与 `RS_TAIL_CALL_*_OR_DROP` 通过 `rs_record_drop(struct xdp_md *, struct rs_ctx *, __u16)` 传入原因，因此写入的 `drop_reason` 值需适配 16 位，`sdk/include/rswitch_helpers.h:486-491`、`sdk/include/rswitch_helpers.h:543-558`。用户工具在 `user/tools/rsdiag.c:193-212` 中映射包括 `UNHANDLED` 与 `REDIRECT_FAIL` 在内的权威名称。

## 5. 配置

| 键 / 字段 | 默认值 | 取值 / 约束 | 证据 |
|---|---|---|---|
| `settings.map_pin_namespace` | 空 | 非空 `[A-Za-z0-9_-]`；子配置缺失时通过 `extends` 继承；CLI `--pin-namespace` 覆盖 profile 值 | `user/loader/profile_parser.c:104`, `user/loader/profile_parser.c:284-288`, `user/loader/profile_parser.c:717-735`, `user/loader/rswitch_loader.c:4037-4042`, `user/loader/rswitch_loader.c:4094-4097` |
| `--pin-namespace <ns>` | 无 | 将非 `rs_*` 模块 Map pin 到 `/sys/fs/bpf/<ns>/`；`rs_*` Map 与 dispatcher Map 保持扁平路径 | `user/loader/rswitch_loader.c:3952`, `user/loader/rswitch_loader.c:1269-1321` |
| `RS_NO_OBS_MAPS` | 未定义 | 编译宏关闭可观测性 Map 实例并将 helper 主体变为空操作；平台通过 `RS_CAP_OBS_OPT_OUT` 声明 | `sdk/include/rswitch_helpers.h:295-335`, `sdk/include/rswitch_helpers.h:406-413`, `sdk/include/rswitch_helpers.h:530-532`, `sdk/include/rswitch_maps.h:270-320`, `sdk/include/rswitch_abi.h:80` |
| `RS_DEFINE_PIPELINE_MAPS` | 未定义 | 编译宏在未直接包含 `rswitch_maps.h` 时通过该头文件生成具体 pipeline Map 定义 | `sdk/include/rswitch_helpers.h:257-259` |
| `RS_MAC_TABLE_OWNER` | 未定义 | Owner 模块定义 `rs_mac_table` 并跳过 extern 声明与 MAC helpers | `sdk/include/rswitch_maps.h:216-231`, `sdk/include/rswitch_maps.h:349-373` |
| `outer_tpid`（profile 键） | `0x88A8` / 0 | 十进制或 `0x` 十六进制；允许 `0x88A8`、`0x9100`、`0x9200`；0 或省略表示 `0x88A8`；`0x8100` 与其他值解析失败 | `docs/development/QinQ_Module.md:114`, `user/loader/profile_parser.c:817` |
| `c_vlan_translate_in` / `c_vlan_translate_out`、`s_vlan_translate_in` / `s_vlan_translate_out` | 空，恒等翻译 | 仅限 `ports:` 的每端口配置；十进制 VID 1-4094；`from != to`；同一 `(port, dir, kind)` 下 `from` 唯一；每 profile 最多 2048 条；`c_*` 为 kind C、`s_*` 为 kind S 写入 `rs_qinq_xlate_map`；S 入向项的 `to` 必须等于端口 `s_vlan`，S 出向项的 `from` 必须等于端口 `s_vlan` | `docs/development/QinQ_Module.md:115-125`, `user/loader/profile_parser.c:37-41`, `user/loader/rswitch_loader.c:1950-2010` |
| `RS_ABI_VERSION_MAJOR` / `MINOR` | 2 / 3 | 编译期常量，由 `RS_DECLARE_MODULE` 嵌入每个模块描述符 | `sdk/include/rswitch_abi.h:56-64`, `sdk/include/rswitch_abi.h:161-170` |

## 6. 生命周期与失败处理
### 6.1 构建与 SDK 打包

推荐 SDK 入口为 `rswitch_module.h`，它包含 `rswitch_helpers.h` 与 `rswitch_obs.h`，不实例化共享 Map，`sdk/include/rswitch_module.h:5-18`。需要共享 Map 定义的模块显式包含 `rswitch_maps.h`；`rswitch_common.h` 仍为兼容伞形头文件，`sdk/include/rswitch_maps.h:1-21`、`sdk/include/rswitch_common.h:1-24`。

| 打包项 | 安装 / 构建行为 | 证据 |
|---|---|---|
| `make install-sdk` | 将 `rswitch_module.h`、`rswitch_abi.h`、`rswitch_qinq_uapi.h`、`rswitch_obs.h`、`rswitch_helpers.h`、`rswitch_maps.h`、`rswitch_common.h`、`rswitch_bpf.h`、`module_abi.h`、`uapi.h`、`map_defs.h` 以及可选 `vmlinux.h` 安装到 `/usr/local/include/rswitch/` | `Makefile:734-754` |
| pkg-config 文件 | `sdk/rswitch.pc.in` 展开 `prefix`、`includedir=${prefix}/include/rswitch` 与版本；安装到 `/usr/local/lib/pkgconfig/rswitch.pc`；默认 `RSWITCH_VERSION ?= 2.0.0`，可用变量覆盖 | `sdk/rswitch.pc.in:1-9`, `Makefile:738`, `Makefile:755-757` |
| 模板与构建规则 | 将 `sdk/templates/*.bpf.c` 与 `sdk/Makefile.module` 安装到 `/usr/local/share/rswitch/` | `Makefile:758-766` |
| `sdk/Makefile.module` | 用法 `make -f Makefile.module MODULE=my_module`；优先使用 `pkg-config --cflags rswitch`，回退到 `SDK_DIR/include`；clang BPF 编译参数为 `-g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -Wall -Werror -D__BPF__`；`verify` 用 `llvm-readelf` 导出 `.rodata.mod` | `sdk/Makefile.module:1-57` |
| SDK 模板 | `simple_module.bpf.c` 为 ingress，`stateful_module.bpf.c` 为带私有 Map 的 ingress，`egress_module.bpf.c` 为通过 `SEC("xdp/devmap")` 的 egress | `sdk/templates/simple_module.bpf.c:1-76`, `sdk/templates/stateful_module.bpf.c:1-84`, `sdk/templates/egress_module.bpf.c:1-40` |

### 6.2 加载、发布与拒绝生命周期

1. `rswitch_loader` 创建 `/sys/fs/bpf`，发现模块对象，读取 `.rodata.mod` 与 `.rodata.moddep`，执行 ABI 协商并校验依赖（`user/loader/rswitch_loader.c:4139-4154`、`user/loader/rswitch_loader.c:305-354`、`user/loader/rswitch_loader.c:707-718`）。
2. Dispatcher core 以 `pin_root_path = /sys/fs/bpf` 加载，使 `rs_meta` 与共享 `rs_*` Map 自动 pin；egress core 不带 `pin_root_path` 加载，除自身 `rs_progs` 外手工复用兼容 Map；随后 `publish_abi_meta()` 写入 `rs_meta[0]`，失败非致命（`user/loader/rswitch_loader.c:843-939`、`user/loader/rswitch_loader.c:982-1010`、`user/loader/rswitch_loader.c:4162`）。
3. 模块按 Stage 顺序加载。Ingress 对象带 `/sys/fs/bpf` pin root 加载并复用共享 Map；egress 对象不带 `pin_root_path`，复用 core/egress Map，将 QinQ Map 绑定到 ingress Owner，缺少所需 QinQ pin 时加载失败；模块 Map 在 `bpf_object__load` 之前设置命名空间 pin 路径（`user/loader/rswitch_loader.c:1269-1469`、`user/loader/rswitch_loader.c:2018-2051`）。
4. 加载完成后，loader 写入 profile 的 QinQ config、TPID 与翻译项；QinQ profile 缺少对应 pin 时以具体 Map 名报错失败（`user/loader/rswitch_loader.c:1975-2051`）。
5. 退出时 loader 删除 pipeline manifest，并去掉 `/sys/fs/bpf` 与命名空间目录中的 Map pin（`user/loader/rswitch_loader.c:3450-3456`、`user/loader/rswitch_loader.c:3774-3780`、`user/loader/rswitch_loader.c:3865`）。

失败行为汇总：

| 失败场景 | 行为 | 证据 |
|---|---|---|
| Profile 需要的模块 ABI 被拒绝 | 发现阶段中止并拒绝加载 pipeline | `user/loader/rswitch_loader.c:680-694` |
| 未被引用的陈旧模块 ABI 被拒绝 | 记录 WARN 并继续 | `user/loader/rswitch_loader.c:695-696` |
| Hot-reload ABI 被拒绝 | 交换前中止重载 | `user/reload/hot_reload.c:208-224` |
| `rs_meta` 缺失或写入失败 | WARN，数据面继续运行 | `user/loader/rswitch_loader.c:988-1005` |
| QinQ profile 缺少 ingress Owner 或当前版本 Map | 加载失败并报告具体 Map | `user/loader/rswitch_loader.c:2023-2050` |
| 仅有 `egress_qinq` 而无 `qinq` | 加载失败，提示 `egress_qinq requires the qinq ingress module in the profile` | `user/loader/rswitch_loader.c:1248-1254` |
| 使用 `_OR_DROP` 且 tail call 落空 | 记录 `RS_DROP_TAILCALL_FAIL` 并返回 `XDP_DROP` | `sdk/include/rswitch_helpers.h:543-558` |

### 6.3 版本兼容与迁移

| 迁移 | ABI 变更 | 兼容与迁移说明 | 证据 |
|---|---|---|---|
| 1.0 到 2.0 | Major 升级；`rs_ctx.reserved` 从 4 字扩展为 16 字（16 字节到 64 字节）；用户 Stage 与事件范围；`RS_FLAG_MAY_REDIRECT`；`RS_DEPENDS_ON`；统一 SDK 头文件 | 所有 v1 对象必须重新编译；loader 将旧裸值 `1` 解码为 1.0 并在 2.x 拒绝；迁移文档覆盖 include 与头文件变化 | `docs/development/ABI_Migration_v1_to_v2.md:1-50`, `docs/development/ABI_POLICY.md:254-257`, `user/loader/rswitch_loader.c:377-388` |
| 2.0 到 2.1 | 划分 `rs_ctx.reserved[16]`：user 字节 0-47、core 字节 48-63；四个 core 访问宏；新增 `RS_DROP_UNHANDLED = 101`；新增 `rs_ctx` 布局断言、`rs_meta` Map 与加载期协商 | 结构体大小与所有字段偏移不变；使用低 reserved 字节（例如 `jz_sniff_rn` 使用字节 0-7）的下游无需迁移；core 元数据写入 `reserved[12..15]` | `docs/development/ABI_POLICY.md:255`, `sdk/include/rswitch_abi.h:447-465`, `sdk/include/rswitch_abi.h:336-339`, `docs/development/ABI_POLICY.md:176-186` |
| 2.1 到 2.2 | 新增位 6-8 能力位：QinQ TPID、C-VLAN 翻译、内层 PCP/DEI（`RS_CAPS_IMPLEMENTED = 0x1ff`）；新增 `rswitch_qinq_uapi.h`；新增增量 QinQ Map；core parser 识别 `0x9100` 与 `0x9200` | 无结构体布局变化，无新增 reserved 分配，无 pad 复用；缺失 TPID 或翻译项时保持 2.2 之前默认行为；绑定 core 解析结果的下游在所有端口上都会将 `0x9100` 与 `0x9200` 解析为 VLAN 标签 | `docs/development/ABI_POLICY.md:81-89`, `sdk/include/rswitch_abi.h:76-96`, `bpf/include/parsing_helpers.h:156-162` |
| 2.2 到 2.3 | 新增位 9-11 能力位：QinQ S-VLAN 翻译、untagged 开通、routed/stripped 重建（`RS_CAPS_IMPLEMENTED = 0xfff`）；新增 `rs_qinq_untag_map`；新增 `RS_QINQ_XLATE_S` 类型 | 无结构体布局变化，无新增 reserved 分配，无 pad 复用；缺失新配置时保持 2.3 之前行为 | `docs/development/ABI_POLICY.md:81-92`, `sdk/include/rswitch_abi.h:76-102`, `sdk/include/rswitch_qinq_uapi.h:1-14` |

下游说明：`jz_sniff_rn` 是绑定 core 解析 ABI 的生产下游，并使用 `rs_ctx` reserved 字节 0-7 保存自身状态，`sdk/docs/SDK_Quick_Start.md:920-949`、`docs/development/ABI_POLICY.md:180-186`。自 ABI 2.3 起，共享 `parse_ethhdr_vlan()` 将 `0x8100`、`0x88A8`、`0x9100`、`0x9200` 均视为 VLAN TPID，因此此类下游会看到 `0x9100` 与 `0x9200` 帧被解析进 `layers.vlan_ids`、`layers.vlan_depth` 并相应移动 L3 偏移，`bpf/include/parsing_helpers.h:156-162`、`bpf/include/rswitch_parsing.h:57`、`docs/development/QinQ_Module.md:58`。

## 7. 可观测性

| 可观测面 | 行为 | 证据 |
|---|---|---|
| 能力发现 | `rs_meta[0]` 暴露 ABI major、minor、能力掩码与版本字符串；直接从 `/sys/fs/bpf/rs_meta` 读取；loader 发布后输出 `ABI meta: ... caps=0x...` | `bpf/core/dispatcher.bpf.c:31-45`, `user/loader/rswitch_loader.c:982-1010`, `docs/development/ABI_POLICY.md:75-79` |
| Core 上下文元数据 | `rs_ctx` core reserved 字保存 pipeline ID、profile ID、L1 burst 计数与 flow hash；helper key 包含 pipeline 与 profile ID | `sdk/include/rswitch_abi.h:447-465`, `sdk/include/rswitch_helpers.h:428-436`, `sdk/include/rswitch_helpers.h:494-502`, `sdk/include/rswitch_helpers.h:681-695` |
| Drop 计数 | `rs_record_drop` 写入 `drop_reason` 与 `action`，按原因递增 `rs_drop_stats_map`，并递增 `rs_obs_stats_map` 的 drop 动作计数 | `sdk/include/rswitch_helpers.h:486-533`, `sdk/include/rswitch_obs.h:75-88` |
| L0 统计 | `RS_OBS_STAGE_HIT`、`RS_OBS_FINAL_ACTION` 与直方图 helper 更新 stage-hit、观测统计与直方图 Map；`RS_NO_OBS_MAPS` 同时关闭 Map 实例与更新逻辑 | `sdk/include/rswitch_helpers.h:424-484`, `sdk/include/rswitch_helpers.h:560-594`, `sdk/include/rswitch_maps.h:270-320` |
| L1 采样事件 | `RS_EMIT_SAMPLED_EVENT` 执行 level、event gate mask、按模块采样倍率、burst 限制，并写入 `rs_event_bus` | `sdk/include/rswitch_helpers.h:598-731`, `sdk/include/rswitch_obs.h:25-49` |
| 用户侧 Drop 命名 | `rsdiag` 与 telemetry 按权威枚举值分支，包括 `RS_DROP_UNHANDLED` 与 `RS_DROP_REDIRECT_FAIL` | `user/tools/rsdiag.c:193-212` |

## 8. 测试

| 测试 | 范围 | 命令 / 位置 | 预期结果 |
|---|---|---|---|
| 编译期布局守卫 | 编译 / 单元 | `make vmlinux && make` 会包含 `rswitch_abi.h` | `rs_abi_meta == 48` 与 `rs_ctx` reserved 断言编译通过；布局变化会阻断构建（`sdk/include/rswitch_abi.h:119`, `sdk/include/rswitch_abi.h:336-339`） |
| QinQ ingress 单元 | 单元，`BPF_PROG_TEST_RUN` | `sudo ./build/test_qinq build/bpf/qinq.bpf.o`；`test/unit/run_tests.sh:95` | 覆盖 ingress 默认 TPID 与恒等翻译路径、包括 `RS_DROP_VLAN_FILTER = 16` 的 Drop 原因、标签压入与元数据（`test/unit/test_qinq.c:27`, `docs/development/QinQ_Module.md:78-89`） |
| `egress_qinq` 加载与 Map 形态 | 单元 | `test/unit/test_egress_qinq.c`，通过 `test/unit/run_tests.sh:98-99` 运行 | 对象以 `XDP_DEVMAP` 类型加载且 Map 形态符合预期；开发内核不支持 devmap 的 `BPF_PROG_TEST_RUN`，不执行标签重写（`test/unit/test_egress_qinq.c:18-19`, `test/unit/test_egress_qinq.c:118-125`, `docs/development/QinQ_Module.md:91`） |
| QinQ e2e 重定向 | 集成，需 root 与 veth | `make test-qinq-e2e` | 真实 devmap 重定向标签重写；36 个向量、685 条断言覆盖 TPID、C/S 翻译、PCP/DEI 与 routed/stripped 重建（`Makefile:616-618`, `test/integration/run_qinq_e2e.sh`） |
| ABI 协商与 `rs_meta` 发布 | 覆盖缺口 | 无单元测试；手工执行 `bpftool map dump pinned /sys/fs/bpf/rs_meta` | 运行时 Map 内容与 loader 发布字段一致；无自动化回归测试 |

## 9. 已知限制

- 没有 CLI 读取运行时 `rs_meta`：`rswitchctl show-abi` 仅打印编译期常量（`user/ctl/rswitchctl.c:1332-1339`），而 `sdk/docs/SDK_Quick_Start.md:829` 描述为模块兼容性检查；运行时发现需使用 `bpftool map dump pinned /sys/fs/bpf/rs_meta`（`docs/development/ABI_POLICY.md:75-79`）。
- 布局守卫只检查 `rs_ctx` 总大小、reserved 尾部位置与 `rs_abi_meta` 大小，未检查每个字段偏移（`sdk/include/rswitch_abi.h:119`、`sdk/include/rswitch_abi.h:336-339`）。显式 `pad[]` 字段与未分配 reserved 空间无 major 升级不得复用（`docs/development/ABI_POLICY.md:145-146`、`sdk/include/rswitch_abi.h:276`、`sdk/include/rswitch_abi.h:304`、`sdk/include/rswitch_abi.h:256`）。
- `hot_reload.c` 复制了 ABI 版本宏与 `struct rs_module_desc` 定义而未包含 `rswitch_abi.h`，存在漂移风险（`user/reload/hot_reload.c:51-70`）。
- `sdk/include/rswitch_qinq_uapi.h` 不包含平台类型头文件；包含前需要先通过 `vmlinux.h` 或 `<linux/types.h>` 定义 `__u16` 与 `__u32`（`sdk/include/rswitch_qinq_uapi.h:1-12`、`bpf/modules/qinq_map.h:6-9`）。
- 历史文档与源码存在偏差：`docs/development/API_Reference_Generated.md:547-551` 仍报告 ABI 1.0；`docs/development/API_Reference.md:99-107` 遗漏 `RS_FLAG_MAY_REDIRECT`；`docs/development/API_Reference.md:290-301` 列出过时的 0-7 Drop 值，`docs/development/API_Reference.md:564-570` 仅列 ABI 1；`docs/development/Module_Developer_Guide.md:535` 仍称 pipeline manifest 正在添加，而 `write_pipeline_manifest()` 已存在于 `user/loader/rswitch_loader.c:3305-3445`；`sdk/docs/SDK_Quick_Start.md:339` 仍写 ABI v2.0 `0x00020000`，`sdk/docs/SDK_Quick_Start.md:407` 将 `reserved[16]` 描述为通用未来空间而非 2.1 分区；`sdk/docs/SDK_Quick_Start.md:11-20` 遗漏 `rswitch_qinq_uapi.h` 与 `rswitch_obs.h`；`sdk/docs/Module_Development_Spec.md:75-81` 要求旧式相对 include，`sdk/docs/Module_Development_Spec.md:143-148` 遗漏 `RS_FLAG_NEED_VLAN_INFO`。
- 兼容头文件中的旧版版本宏仍报告 1.0.0（`sdk/include/rswitch_common.h:50-52`）；以 `rswitch_abi.h` 中的 ABI 版本为准。`make install-sdk` 默认将 pkg-config 版本设为 `RSWITCH_VERSION` 的 `2.0.0`，除非显式覆盖（`Makefile:738`）。
- 单元测试未覆盖 ABI 协商拒绝路径与宿主 `rs_meta` 发布；egress devmap 的 `BPF_PROG_TEST_RUN` 在部分内核不支持，改由隔离 netns 的 e2e redirect 测试覆盖。
- QinQ untagged 开通为可选项；真正剥离标签后内层 PCP/DEI 不保留（见文档 11）；翻译端点由 loader 校验（S ingress 映射到 `s_vlan`，S egress 从 `s_vlan` 映射）。

## 10. 参考

- 历史文档（见 `docs/spec/SUPERSEDED_MAP.md`）：`docs/development/ABI_POLICY.md`、`docs/development/API_Reference.md`、`docs/development/API_Reference_Generated.md`、`docs/development/Module_Developer_Guide.md`、`docs/development/QinQ_Module.md`、`docs/development/ABI_Migration_v1_to_v2.md`、`sdk/docs/Module_Development_Spec.md`、`sdk/docs/SDK_Quick_Start.md`、`sdk/docs/SDK_Migration_Guide.md`。
- 源码头文件与 UAPI：`sdk/include/rswitch_abi.h`、`sdk/include/rswitch_qinq_uapi.h`、`sdk/include/rswitch_module.h`、`sdk/include/rswitch_helpers.h`、`sdk/include/rswitch_maps.h`、`sdk/include/rswitch_obs.h`、`sdk/include/map_defs.h`、`sdk/include/uapi.h`。
- Core、模块与 loader：`bpf/core/dispatcher.bpf.c`、`bpf/modules/qinq.bpf.c`、`bpf/modules/egress_qinq.bpf.c`、`bpf/modules/qinq_map.h`、`bpf/include/parsing_helpers.h`、`user/loader/rswitch_loader.c`、`user/reload/hot_reload.c`、`user/ctl/rswitchctl.c`。
- 打包：`sdk/Makefile.module`、`sdk/rswitch.pc.in`、`sdk/templates/`、`Makefile`。
- 相关规范文档：[01. 总体架构](01-OVERALL-ARCHITECTURE.md)、[02. 数据平面与 XDP 流水线](02-DATA-PLANE-XDP-PIPELINE.md)、[04. 控制平面 Map 与生命周期](04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md)、[05. 模块目录与 Stage 编排](05-MODULE-CATALOG-AND-STAGES.md)、[06. 配置与 Profile Schema](06-CONFIGURATION-AND-PROFILE-SCHEMA.md)、[11. QinQ 模块](11-QINQ-MODULE.md)、[12. Aux XDP Hook 与扩展机制](12-AUX-XDP-HOOKS-AND-EXTENSIONS.md)。
