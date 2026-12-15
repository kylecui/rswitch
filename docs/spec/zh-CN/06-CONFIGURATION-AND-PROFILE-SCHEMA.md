# 06. 配置与 Profile Schema（`2.2.0`）

> **权威基线**：`VERSION = 2.2.0`（`f25a15d`）
> **主要源码边界**：`user/loader/profile_parser.h`、`user/loader/profile_parser.c`、`user/loader/rswitch_loader.c`、`user/loader/aux_hooks.c`、`etc/profiles/*.yaml`、`etc/profiles/archive/`、`test/unit/test_profile_parser.c`
>
> **唯一数据源**：当前仓库源码（`file:line`）；历史文档映射见 `docs/spec/SUPERSEDED_MAP.md`。

---

**证据约定**：源码引用使用行内 `path/to/file.c:123` 或区间 `path/to/file.c:123-145`。每条行为结论都必须可追溯到当前源码树；若代码与历史文档冲突，以源码与本规范为准。

## 1. 概述

一个 profile 是一个 YAML 文件，由 `profile_parser.c` 中的手写逐行解析器读取。它选择入向和出向模块，设置全局默认值，描述端口和 VLAN，配置 QinQ、VOQd、管理面、DHCP snooping、辅助 XDP hook 以及 Map pin 命名空间。Loader 解析文件，合并可选的 `extends` 父链，校验模块 stage 与依赖，加载选中的 BPF 对象，写入 profile 派生的 Map 条目，挂载 XDP，最后应用辅助 Hook 并启动可选服务。该解析器是有意实现的小型 YAML 子集，不是通用 YAML 实现，无法识别的键会被静默忽略。

| 项目 | 当前状态 | 证据 |
|---|---|---|
| 解析入口 | `profile_load`、`profile_load_with_inheritance`、`profile_validate_pin_namespace` | `user/loader/profile_parser.h:223-235` |
| YAML 子集 | key: value、`- item`、注释、有限的两层嵌套；不支持 anchor/alias/多行字符串 | `user/loader/profile_parser.c:5-16` |
| 最大行长 | 1024 字节 `fgets` 缓冲区，即每行 1023 个数据字符 | `user/loader/profile_parser.c:31`、`user/loader/profile_parser.c:1728` |
| 继承 | `extends:` 支持父路径解析，深度上限为 3 | `user/loader/profile_parser.c:35`、`user/loader/profile_parser.c:458-501` |
| 活跃 Profile | 6 个活跃 profile，另有 21 个归档文件 | `etc/profiles/*.yaml`、`etc/profiles/archive/` |
| 模块条目字段 | 字符串，或包含 `name`、`stage`、`optional`、`condition`、`config` 的映射 | `user/loader/profile_parser.c:504-672`、`user/loader/profile_parser.h:139-146` |
| 每模块配置 | 写入 `rs_module_config_map` | `user/loader/rswitch_loader.c:2132-2182` |

## 2. 架构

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

### 2.1 Profile 解析与加载生命周期

| 步骤 | 行为 | 证据 |
|---|---|---|
| CLI 解析 | `-p/--profile <path>`、`-m/--mode <mode>`、`-i/--ifaces <list>`、`--pin-namespace <ns>`、`-v`、`-h` | `user/loader/rswitch_loader.c:4013-4052` |
| Profile 选择 | `--profile` 按继承方式加载显式路径；否则按 mode（默认 `dumb`）加载 `./etc/profiles/<mode>.yaml`，缺失时回退到旧版加载全部模块 | `user/loader/rswitch_loader.c:163-164`、`user/loader/rswitch_loader.c:4032-4035`、`user/loader/rswitch_loader.c:4059-4092` |
| 继承 | 递归加载从深度 0 开始；深度超过 `MAX_INHERIT_DEPTH`（3）返回 `-ELOOP`，循环继承也由此失败 | `user/loader/profile_parser.c:35`、`user/loader/profile_parser.c:458-501` |
| 父路径 | `extends` 为绝对路径时直接使用；相对路径相对子文件所在目录解析 | `user/loader/profile_parser.c:419-456` |
| 解析失败 | `profile_load` 释放部分解析的 profile 并返回负错误码；显式 `--profile` 失败时 loader 退出码为 1 | `user/loader/profile_parser.c:1808-1811`、`user/loader/rswitch_loader.c:4060-4064` |
| 接口 | `-i/--ifaces` 必填；支持接口名或数字 ifindex，最多 64 个 | `user/loader/rswitch_loader.c:4100-4110`、`user/loader/rswitch_loader.c:3915-3942` |
| Pin 命名空间覆盖 | 先校验 `--pin-namespace`；仅当 CLI 值为空时才复制 profile 的 `settings.map_pin_namespace` | `user/loader/rswitch_loader.c:4036-4043`、`user/loader/rswitch_loader.c:4094-4098` |

### 2.2 合并与优先级语义

| 项目 | 规则 | 证据 |
|---|---|---|
| 标量元数据 | `name`、`description`、`version` 仅在子 profile 字符串为空时从父继承 | `user/loader/profile_parser.c:229-236` |
| 标量 settings / VOQd / management | 子值等于内置默认值时视为未设置，由父值替换 | `user/loader/profile_parser.c:262-363` |
| 模块列表 | 仅当子列表 count 为 0 时继承；不追加列表元素 | `user/loader/profile_parser.c:238-260` |
| 端口与翻译 | 仅当子 `port_count == 0` 时继承端口；仅当端口列表被继承、子 `xlate_count == 0` 且父有条目时继承翻译 | `user/loader/profile_parser.c:365-394` |
| VLAN / 辅助 Hook | 子 `vlan_count == 0` 时继承 VLAN；子 `aux_hook_count == 0` 时继承 Hook，上限 32 | `user/loader/profile_parser.c:396-416` |
| 不合并项 | `port_defaults` / `has_port_defaults` 与 `dhcp_snooping` 没有合并分支 | `user/loader/profile_parser.c:222-417` |
| 运行时端口优先级 | `ports:` 非空时 loader 只使用显式端口；仅当 `port_count == 0` 时应用 `port_defaults` | `user/loader/rswitch_loader.c:1693-1766`、`user/loader/rswitch_loader.c:1768-1822` |
| 运行时回退 | 两节都不存在时，loader 用 `settings.vlan_enforcement` 选择 ACCESS(default_vlan) 或 OFF，并使用 `settings.mac_learning` | `user/loader/rswitch_loader.c:1824-1877` |

## 3. 接口

| 接口 | 方向 | 契约 | 证据 |
|---|---|---|---|
| `profile_load` / `profile_load_with_inheritance` | Parser 调用 | 打开文件、`profile_init`、解析顶层节；递归版本解析 `extends` 并合并父项 | `user/loader/profile_parser.c:1725-1812`、`user/loader/profile_parser.c:458-501` |
| `profile_init` / `profile_free` / `profile_validate_pin_namespace` | Parser 调用 | 初始化默认值；释放堆数组；校验命名空间（`[A-Za-z0-9_-]`、非空、长度小于 64） | `user/loader/profile_parser.c:137-215`、`user/loader/profile_parser.c:104-122` |
| `parse_module_list` | 内部解析 | 解析 `ingress:`/`egress:` 字符串或映射，每列表最多 32 项 | `user/loader/profile_parser.c:504-672` |
| `discover_modules` | Loader 调用 | 选择 profile 模块；判断 optional condition；应用 stage 覆盖；拒绝越界/冲突 | `user/loader/rswitch_loader.c:546-705` |
| `validate_stage_for_hook` | Loader 调用 | 入向 10-99 或 200-299；出向 100-199 或 400-499 | `user/loader/rswitch_loader.c:522-543` |
| `evaluate_module_condition` | Loader 调用 | 空条件为真；支持 `debug_mode`/`debug`、`stats_enabled`、`ringbuf_enabled`、`mac_learning`、`vlan_enforcement`；未知条件告警并返回真 | `user/loader/rswitch_loader.c:491-520` |
| `configure_ports` | Loader Map 写入 | 按 ports、port_defaults 或 settings 回退写入 `rs_port_config_map` 与 `rs_ifindex_to_port_map` | `user/loader/rswitch_loader.c:1681-1878` |
| `configure_qinq` | Loader Map 写入 | qinq 模块加载后校验 QinQ 端口并写入 config、TPID、untagged 开通与 C/S 翻译 Map；对 2.3 特性要求模块 ABI minor >= 3 | `user/loader/rswitch_loader.c:1906-2190` |
| `write_module_configs` | Loader Map 写入 | 把模块条目 `config:` 键值对写入 `rs_module_config_map` | `user/loader/rswitch_loader.c:2132-2182` |
| `initialize_vlan_map` | Loader Map 写入 | 写入显式 `vlans:` 成员位图，或默认 VLAN 1 | `user/loader/rswitch_loader.c:2189-2315` |
| `apply_module_map_pin_namespace` | Loader 对象 Hook | 把非 `rs_*`、非核心、非内部模块 Map 改 pin 到 `/sys/fs/bpf/<ns>/` | `user/loader/rswitch_loader.c:1269-1321` |
| `rs_aux_hooks_apply` / `rs_aux_hooks_teardown` | Loader Hook | 打开、加载、挂载、查询、可选关闭 offload；尽力卸载并关闭 | `user/loader/aux_hooks.c:103-235` |

## 4. 数据结构

| 结构 / 字段 | 类型 / 大小 | 含义 | 证据 |
|---|---|---|---|
| `struct rs_profile` 元数据 / 模块列表 | 名称 `char[64]`、描述 `[256]`、版本 `[16]`、extends `[256]`；堆模块数组与计数 | Profile 元数据、继承父路径、入向/出向模块选择 | `user/loader/profile_parser.h:174-186` |
| `settings` / `voqd` / `mgmt` / `dhcp_snooping` | 内嵌结构体 | 全局默认值、调度器、管理面、DHCP 选项 | `user/loader/profile_parser.h:113-137`、`user/loader/profile_parser.h:72-111`、`user/loader/profile_parser.h:150-155`、`user/loader/profile_parser.h:188-198` |
| `ports` / `port_defaults` | 堆 `rs_profile_port[]` / 内嵌结构，`has_port_defaults` | 端口条目与默认值 | `user/loader/profile_parser.h:200-205` |
| `xlates` / `vlans` / `aux_hooks` | 堆翻译/VLAN 数组；固定 32 项 Hook 数组 | 翻译条目、VLAN 定义、独立 Hook | `user/loader/profile_parser.h:207-219`、`user/loader/profile_parser.h:13` |
| `rs_profile_module_entry` 字段 | `name[64]`、`stage_override`、`optional`、`condition[64]`、`config[16]` | 模块选择、stage 覆盖、可选条件、键值配置 | `user/loader/profile_parser.h:139-146`、`user/loader/profile_parser.h:12`、`user/loader/profile_parser.h:29-32` |
| `rs_profile_port` 字段 | 见 5.4 节 | 端口、VLAN、QinQ、QoS 优先级字段 | `user/loader/profile_parser.h:35-60` |
| `rs_profile_vlan` | id、name[32]、16 个 tagged 与 16 个 untagged 端口名 | VLAN 成员条目 | `user/loader/profile_parser.h:62-70` |
| `rs_profile_xlate` | `port_idx`、`from`、`to`、`dir` | 以 `ports[]` 索引与方向枚举为键的翻译 | `user/loader/profile_parser.h:157-171` |
| `rs_profile_aux_hook` | `iface[IFNAMSIZ]`、`object[256]`、`program[128]`、`mode`、`disable_offloads` | Hook 描述符 | `user/loader/profile_parser.h:15-27` |
| Parser 缓冲区 | `key[256]`、`value[256]` | 通用行键值截断边界 | `user/loader/profile_parser.c:1729`、`user/loader/profile_parser.c:1027` |

## 5. 配置

### 5.1 顶层键

| 键 | 类型 | 必需/默认 | 含义 | 证据 |
|---|---|---|---|---|
| `name` | string（存储为 `char[64]`） | 约定必需；parser 不强制 | Profile 名称 | `user/loader/profile_parser.c:1755-1756` |
| `description` / `version` | string（`char[256]` / `char[16]`） | 可选，空 | 自由文本；version 仅信息用途，无 Schema 校验 | `user/loader/profile_parser.c:1757-1760` |
| `extends` | string（`char[256]`） | 可选 | 父 profile 路径；去掉双引号 | `user/loader/profile_parser.c:1761-1769` |
| `ingress` | list | 可选；空则继承父 | 入向模块条目 | `user/loader/profile_parser.c:1770-1773` |
| `egress` | list | 可选；空则继承父 | 出向模块条目 | `user/loader/profile_parser.c:1774-1777` |
| `settings` | mapping | 可选 | 全局默认值与 `map_pin_namespace` | `user/loader/profile_parser.c:1778-1780` |
| `voqd_config` | mapping | 可选 | VOQd 调度器配置 | `user/loader/profile_parser.c:1781-1783` |
| `management` | mapping | 可选 | 管理 Portal/命名空间配置 | `user/loader/profile_parser.c:1784-1786` |
| `dhcp_snooping` | mapping | 可选 | DHCP snooping 启用、丢弃非法服务器、信任端口 | `user/loader/profile_parser.c:1787-1789`、`user/loader/profile_parser.c:1422-1469` |
| `ports` | list | 可选；最多 64 项 | 每接口配置 | `user/loader/profile_parser.c:1790-1792` |
| `port_defaults` | mapping | 可选 | 无显式 `ports:` 条目时的默认值 | `user/loader/profile_parser.c:1793-1795` |
| `vlans` | list | 可选；最多 128 项 | VLAN 定义 | `user/loader/profile_parser.c:1796-1798` |
| `aux_xdp_hooks` | list | 可选；最多 32 项 | 非流水线 XDP 挂载 | `user/loader/profile_parser.c:1799-1801` |
| `map_pin_namespace` | 非顶层 | 写在顶层会被忽略 | 仅存在于 `settings:` 下 | `user/loader/profile_parser.c:717-735`、`user/loader/profile_parser.c:1744-1802` |
| `modules` / `optional_modules` | 未解析 | 静默忽略 | 旧名/规划名；应使用 `ingress`/`egress` 映射 | `user/loader/profile_parser.c:1744-1802` |

### 5.2 模块列表条目

| 条目形式 / 字段 | 接受值 | 默认/约束 | 行为 | 证据 |
|---|---|---|---|---|
| `- module_name` | 纯字符串 | 无 | 设置名称，`stage_override = -1`，非 optional | `user/loader/profile_parser.c:539-544`、`user/loader/profile_parser.c:658-660` |
| `- name: module_name` | 含 `name` 的映射 | name 必需 | 同样条目，随后解析缩进子键 | `user/loader/profile_parser.c:550-556` |
| `stage` | 经 `atoi` 的整数 | 默认 -1（ELF stage） | 覆盖编译期 stage；loader 校验范围和 Hook | `user/loader/profile_parser.c:594-595`、`user/loader/rswitch_loader.c:619-627` |
| `optional` | Bool（`true`/`yes`/`1` 为真） | 默认 0 | 仅当 optional 为真时才判断 condition | `user/loader/profile_parser.c:596-597`、`user/loader/rswitch_loader.c:604-617` |
| `condition` | 字符串 | 空表示真 | 支持 `debug_mode`、`debug`、`stats_enabled`、`ringbuf_enabled`、`mac_learning`、`vlan_enforcement`；未知值告警并仍加载 | `user/loader/profile_parser.c:598-599`、`user/loader/rswitch_loader.c:491-520` |
| `config` | 嵌套映射 | 每模块条目最多 16 对 | 写入 `rs_module_config_map`；未知或超额子键忽略 | `user/loader/profile_parser.c:602-656`、`user/loader/profile_parser.c:644-646` |
| 配置类型 | `true`/`false` 为 bool，可解析 int64 为 int，否则 string | 键值按缓冲区截断 | Loader 打开 `/sys/fs/bpf/rs_module_config_map` 并逐对写入 | `user/loader/rswitch_loader.c:2132-2182` |

YAML 中的模块顺序不控制执行顺序；模块按实际生效 stage 排序，相同 Hook 且相同 stage 是致命冲突（`user/loader/rswitch_loader.c:624-637`、`user/loader/rswitch_loader.c:824-831`）。旧文档中关于 stage 覆盖、可选模块、每模块配置或 profile 继承未实现的说法已过时（`docs/deployment/Configuration.md:77`、`docs/deployment/Configuration.md:355-363`、`docs/development/Module_Developer_Guide.md:108`、`docs/backlog/platform-backlog.md:30-115`）。

### 5.3 Settings 键与默认值

| 键 | 默认值 | 取值 / 约束 | 证据 |
|---|---|---|---|
| `mac_learning` | 0 | Bool，`true`/`yes`/`1` 为真，其余为假 | `user/loader/profile_parser.c:142`、`user/loader/profile_parser.c:697-698` |
| `mac_aging_time` | 300 | `atoi`，无范围校验 | `user/loader/profile_parser.c:143`、`user/loader/profile_parser.c:699-700` |
| `vlan_enforcement` | 0 | Bool | `user/loader/profile_parser.c:144`、`user/loader/profile_parser.c:701-702` |
| `default_vlan` | 1 | `atoi`，无范围校验 | `user/loader/profile_parser.c:145`、`user/loader/profile_parser.c:703-704` |
| `unknown_unicast_flood` | 1 | Bool | `user/loader/profile_parser.c:146`、`user/loader/profile_parser.c:705-706` |
| `broadcast_flood` | 1 | Bool | `user/loader/profile_parser.c:147`、`user/loader/profile_parser.c:707-708` |
| `multicast_flood` | 1 | Bool | `user/loader/profile_parser.c:148`、`user/loader/profile_parser.c:709-710` |
| `stats_enabled` | 1 | Bool | `user/loader/profile_parser.c:149`、`user/loader/profile_parser.c:711-712` |
| `ringbuf_enabled` | 0 | Bool | `user/loader/profile_parser.c:150`、`user/loader/profile_parser.c:713-714` |
| `debug` | 0 | Bool | `user/loader/profile_parser.c:151`、`user/loader/profile_parser.c:715-716` |
| `map_pin_namespace` | 空 | 设置时非空；最多 63 字符；`[A-Za-z0-9_-]`；去掉外层引号 | `user/loader/profile_parser.c:104-122`、`user/loader/profile_parser.c:717-735` |

未知 settings 键为前向兼容而被忽略（`user/loader/profile_parser.c:736`），因此现有 profile 中会出现 `ip_routing`、`acl_enabled`、`notify_mac_learned` 等未解析键（`etc/profiles/l3-full.yaml:37-57`）。Loader 直接消费的仅为 `vlan_enforcement`、`default_vlan`、`mac_learning`、`stats_enabled`、`map_pin_namespace`，再加 condition 判断（`user/loader/rswitch_loader.c:1828-1853`、`user/loader/rswitch_loader.c:2360-2363`、`user/loader/rswitch_loader.c:4094-4098`）。`profile_init` 中的默认值 0 与旧文档声称的 `true` 默认值冲突（`docs/deployment/Configuration.md:96-106`、`docs/usage/Scenario_Profiles.md:111-121`）。

### 5.4 Ports 与 port_defaults

| 键 | 类型 | 默认值 | 取值 / 约束 | 证据 |
|---|---|---|---|---|
| `interface` | string（`char[32]`） | `ports:` 条目必需；`port_defaults` 接受但未使用 | 缺失 interface 的条目被丢弃，其翻译回滚 | `user/loader/profile_parser.c:1068-1069`、`user/loader/profile_parser.c:1254-1260`、`user/loader/profile_parser.c:1152-1153` |
| `enabled` | bool | 1 | `true`/`yes`/`1` 为真 | `user/loader/profile_parser.c:1041`、`user/loader/profile_parser.c:1070-1071` |
| `management` | string | `managed`（1） | 仅识别 `managed` 或 `unmanaged` | `user/loader/profile_parser.c:1042`、`user/loader/profile_parser.c:1072-1074` |
| `vlan_mode` | string | `off`（0） | `off`、`access`、`trunk`、`hybrid`、`qinq`；未知值忽略 | `user/loader/profile_parser.h:39`、`user/loader/profile_parser.c:781-789`、`user/loader/profile_parser.c:1075-1081` |
| `access_vlan` / `native_vlan` / `pvid` | int | 均为 0 | `atoi`；loader 用 `pvid ? pvid : access_vlan` 作为 PVID | `user/loader/profile_parser.c:1082-1087`、`user/loader/rswitch_loader.c:1719` |
| `s_vlan` | int | 0 | Parser 接受 0..4094；loader 要求 QinQ 端口为 1..4094 | `user/loader/profile_parser.c:857-874`、`user/loader/rswitch_loader.c:1886-1889` |
| `c_vlan_start` / `c_vlan_end` | int | 0 | Parser 接受 0..4094；loader 要求 1..4094 且 start <= end | `user/loader/profile_parser.c:857-874`、`user/loader/rswitch_loader.c:1890-1900` |
| `c_vlan_range` | string | 未设置 | `"A-B"`，A、B 为 1..4094，A <= B；设置 start/end；非法值设为 -1 | `user/loader/profile_parser.c:834-855` |
| `outer_tpid` | int/hex | 0（含义 0x88A8） | 接受 0、0x88A8、0x9100、0x9200，十进制或 0x 十六进制；拒绝 0x8100 与其他值 | `user/loader/profile_parser.c:804-820`、`user/loader/profile_parser.c:876-900`、`user/loader/rswitch_loader.c:1934-1936` |
| `c_vlan_translate_in` | string | 无 | `"from:to,..."`；wire VID 到 internal VID；仅限 ports；VID 1..4094，from != to，同方向 from 不重复 | `user/loader/profile_parser.c:935-1019`、`user/loader/profile_parser.c:1099-1111` |
| `s_vlan_translate_in` | string | 无 | `"from:to,..."`；wire S-VLAN 到 internal S-VLAN（`s_vlan`）；仅限 ports；kind=S；`to` 必须等于端口 `s_vlan` | `user/loader/profile_parser.c:962-1019`, `user/loader/rswitch_loader.c:1970-1995` |
| `s_vlan_translate_out` | string | 无 | 相同语法；internal S-VLAN 到 wire S-VLAN；仅限 ports；kind=S；`from` 必须等于端口 `s_vlan` | `user/loader/profile_parser.c:962-1019`, `user/loader/rswitch_loader.c:1970-1995` |
| `untagged_c_vlan` | int | 0（关闭） | 在 `ports:` 与 `port_defaults:` 接受 0 或 1..4094；非零时必须落在 `c_vlan_start..c_vlan_end`；通过 `rs_qinq_untag_map` 开启 Case U 自动开通 | `user/loader/profile_parser.c:881-903`, `user/loader/rswitch_loader.c:1906-1919` |
| `untagged_pcp` | int | 0 | 0..7；分配给 untagged（非 priority-tag）帧的内层 C-tag PCP | `user/loader/profile_parser.c:881-903`, `user/loader/rswitch_loader.c:2047-2056` |
| `untagged_dei` | int | 0 | 0 或 1；分配给 untagged 帧的内层 C-tag DEI | `user/loader/profile_parser.c:881-903`, `user/loader/rswitch_loader.c:2047-2056` |
| `c_vlan_translate_out` | string | 无 | 相同语法；internal VID 到 wire VID；仅限 ports | `user/loader/profile_parser.c:935-1019`、`user/loader/profile_parser.c:1182-1186` |
| `allowed_vlans` | int list | 空 | `[...]` 或逗号列表；计数上限 128；条目用 `atoi`，无校验 | `user/loader/profile_parser.c:744-767`、`user/loader/profile_parser.c:1088-1094` |
| `mac_learning` | bool | 1 | 每端口覆盖 | `user/loader/profile_parser.c:1043`、`user/loader/profile_parser.c:1095-1096` |
| `default_priority` | int | 0 | `atoi`；QoS 优先级，parser 无范围校验 | `user/loader/profile_parser.c:1097-1098` |

`port_defaults:` 支持与 `ports:` 相同的字段，但 `c_vlan_translate_in`、`c_vlan_translate_out`、`s_vlan_translate_in`、`s_vlan_translate_out` 在 `port_defaults:` 下返回 `-EINVAL`（`user/loader/profile_parser.c:1123-1198`）。`ports:` 与 `port_defaults:` 都接受 `outer_tpid`、`untagged_c_vlan`、`untagged_pcp`、`untagged_dei`（`user/loader/profile_parser.c:828-903`）。映射内顺序对同字段覆盖仍有影响：`c_vlan_range` 与显式 `c_vlan_start`/`c_vlan_end` 按文件顺序互相覆盖（`user/loader/profile_parser.c:834-874`）。Parser 不会把 `port_defaults` 复制进显式 `ports:` 条目（`test/unit/test_profile_parser.c:577-602`），并且存在任意 `ports:` 条目时 loader 不会对未列出的 `--ifaces` 接口应用 `port_defaults`（`user/loader/rswitch_loader.c:1693-1766`）。

QinQ 行为：`c_vlan_translate_in` 把收到的（wire）C-VLAN 映射为 `qinq` 使用的内部 C-VLAN；`c_vlan_translate_out` 把内部 C-VLAN 映射为 `egress_qinq` 使用的 wire C-VLAN。`s_vlan_translate_in` 把收到的（wire）S-VLAN 映射为规范的内部 `s_vlan`，`s_vlan_translate_out` 把 `s_vlan` 映射为 wire S-VLAN；无条目时保持恒等。`untagged_c_vlan` 使端口进入 Case U 开通（untagged 与 priority-tag VID 0 帧）；配置的 wire C-VLAN 必须落在 `c_vlan_start..c_vlan_end`，先 wire->internal 翻译，再在 internal VID 上做成员检查。Loader 写入 `rs_qinq_config_map`、`rs_qinq_tpid_map`、`rs_qinq_xlate_map`（kind C/S）与 `rs_qinq_untag_map`（`user/loader/rswitch_loader.c:1906-2190`）。Parser 强制 VID 1..4094、`from != to`、`(port, dir, kind, from)` 唯一、每 profile 上限 `RS_MAX_PROFILE_XLATES`（2048），超过 1023 字符的行直接拒绝而不截断（`user/loader/profile_parser.c:917-1011`、`user/loader/profile_parser.c:1046-1048`）。`vlan_mode` 非 `qinq` 的端口携带翻译条目时 loader 告警并忽略（`user/loader/rswitch_loader.c:2000-2004`）。Loader 校验 S 翻译端点（ingress `to == s_vlan`，egress `from == s_vlan`），并对 untagged/S 翻译 profile 要求 `qinq`/`egress_qinq` 模块 ABI minor >= 3。

### 5.5 VLAN 定义

| 键 | 类型 | 默认/约束 | 行为 | 证据 |
|---|---|---|---|---|
| `vlan_id` | int | 值 <= 0 的条目被丢弃；最多 128 个 VLAN | 作为 `rs_vlan_map` 键；loader 写入成员位图 | `user/loader/profile_parser.c:1304-1311`、`user/loader/profile_parser.c:1559-1577`、`user/loader/rswitch_loader.c:2222-2270` |
| `name` | string | 空 | 去掉双引号；存储为 `char[32]` | `user/loader/profile_parser.c:1331-1337` |
| `tagged_ports` | string list | 最多 16 个名称 | 可带方括号的逗号列表；通过 `if_nametoindex` 解析 | `user/loader/profile_parser.c:1269-1295`、`user/loader/profile_parser.c:1338-1339`、`user/loader/rswitch_loader.c:2236-2246` |
| `untagged_ports` | string list | 最多 16 个名称 | 相同解析；写入 untagged 位图 | `user/loader/profile_parser.c:1340-1341`、`user/loader/rswitch_loader.c:2249-2259` |

`vlans:` 为空时，loader 创建 VLAN 1，把全部 `--ifaces` 接口作为 untagged 成员（`user/loader/rswitch_loader.c:2276-2314`）。Loader 中没有 `configure_vlans` 函数，该逻辑名为 `initialize_vlan_map`。

### 5.6 VOQd 配置

| 键 | 默认值 | 含义 / Loader 实际使用 | 证据 |
|---|---|---|---|
| `enabled` / `enable` | 0 | 为真时启动 `rswitch-voqd`；两种拼写均解析 | `user/loader/profile_parser.c:154`、`user/loader/profile_parser.c:1377-1378`、`user/loader/rswitch_loader.c:4266-4271` |
| `mode` | 0（bypass） | `bypass`、`shadow`、`active` 或数字；以 `-m` 传入 | `user/loader/profile_parser.c:155`、`user/loader/profile_parser.c:1381-1385`、`user/loader/rswitch_loader.c:3546-3551` |
| `num_ports` | 0 | 以 `-p` 传入，回退为 `ctx->num_interfaces` | `user/loader/profile_parser.c:156`、`user/loader/profile_parser.c:1386-1387`、`user/loader/rswitch_loader.c:3550` |
| `prio_mask` | 0x0C | 按 base 0 解析；以 `-P` 传入 | `user/loader/profile_parser.c:157`、`user/loader/profile_parser.c:1388-1389`、`user/loader/rswitch_loader.c:3552` |
| `enable_afxdp` | 0 | 解析并继承；Loader 命令不转发 | `user/loader/profile_parser.c:158`、`user/loader/profile_parser.c:1379-1380` |
| `zero_copy` | 0 | 为真时加 `-z` | `user/loader/profile_parser.c:159`、`user/loader/rswitch_loader.c:3555` |
| `rx_ring_size` / `tx_ring_size` / `frame_size` / `batch_size` / `poll_timeout_ms` / `busy_poll` / `cpu_affinity` | 2048 / 2048 / 2048 / 256 / 100 / 0 / -1 | 解析并继承；不转发；VOQd 使用自身默认值 | `user/loader/profile_parser.c:160-166`、`user/voqd/voqd.c:414-430` |
| `enable_scheduler` | 1 | 为真时加 `-s -S 10` | `user/loader/profile_parser.c:167`、`user/loader/rswitch_loader.c:3553-3554` |
| `use_veth_egress` | 1 | 为真时控制 veth egress 建立 | `user/loader/profile_parser.c:168`、`user/loader/rswitch_loader.c:2739-2763` |
| `veth_in_ifname` | `veth_voq_in` | 解析并继承；Loader 命令构造未读取 | `user/loader/profile_parser.c:169`、`user/loader/profile_parser.c:1410-1411` |
| `enable_sw_queues` / `sw_queue_depth` | 0 / 1024 | 加 `-q` 与可选 `-Q depth` | `user/loader/profile_parser.c:170-171`、`user/loader/rswitch_loader.c:3538-3544` |

旧文档中的嵌套 `software_queues:` 块不会被解析（`docs/deployment/Configuration.md:257-261`、`user/loader/profile_parser.c:1350-1420`）。

### 5.7 Management 配置

| 键 | 默认值 | 含义 / 消费者 | 证据 |
|---|---|---|---|
| `enabled` | 0 | 控制 loader 管理面 veth 与 mgmtd 读取 profile | `user/loader/profile_parser.c:173`、`user/mgmt/mgmtd.c:6661-6703` |
| `port` | 8080 | HTTP 监听端口，复制到 mgmtd 配置 | `user/loader/profile_parser.c:174`、`user/mgmt/mgmtd.c:6662` |
| `web_root` | `/usr/share/rswitch/web` | 静态根目录；mgmtd 检查存在性并回退 | `user/loader/profile_parser.c:175`、`user/mgmt/mgmtd.c:6664-6684` |
| `use_namespace` | 0 | 仅当 enabled 且为真时 loader 创建 `mgmt-br`/`mgmt0` | `user/loader/profile_parser.c:176`、`user/loader/rswitch_loader.c:2765-2784` |
| `namespace_name` | `rswitch-mgmt` | 管理面 veth 与 mgmtd 使用的 netns 名 | `user/loader/profile_parser.c:177`、`user/loader/rswitch_loader.c:2947-2950` |
| `iface_mode` / `static_ip` / `gateway` | 0（dhcp） / 空 / 空 | `dhcp` 或 `static`；复制到 mgmtd 接口配置 | `user/loader/profile_parser.h:101-103`、`user/loader/profile_parser.c:1506-1508`、`user/mgmt/mgmtd.c:6697-6701` |
| `mgmt_vlan` | 0 | Loader veth access VLAN，0 时使用 1 | `user/loader/profile_parser.h:104`、`user/loader/rswitch_loader.c:2950-2952` |
| `auth_enabled` / `auth_user` / `auth_password` | 0 / 空 / 空 | 复制到 mgmtd；明文密码规范化为加盐 SHA-256 | `user/loader/profile_parser.h:105-107`、`user/loader/profile_parser.c:1515-1520`、`user/mgmt/mgmtd.c:461-476`、`user/mgmt/mgmtd.c:6686-6690` |
| `session_timeout` / `rate_limit_max_fails` / `rate_limit_lockout_sec` | 3600 / 5 / 300 | 认证/会话控制；mgmtd 对非正值使用回退默认 | `user/loader/profile_parser.h:108-110`、`user/loader/profile_parser.c:1521-1526`、`user/mgmt/mgmtd.c:886`、`user/mgmt/mgmtd.c:1069-1073` |

### 5.8 DHCP snooping 与辅助 Hook

| 节 / 键 | 类型 | 默认/约束 | 行为 | 证据 |
|---|---|---|---|---|
| `dhcp_snooping.enabled` / `drop_rogue_server` | bool | 均为 0 | 仅启用且模块已加载时预填 Map；rogue 标志写入 `dhcp_snoop_config_map` | `user/loader/profile_parser.c:1459-1462`、`user/loader/rswitch_loader.c:1323-1329`、`user/loader/rswitch_loader.c:1355-1365`、`user/loader/rswitch_loader.c:1498-1499` |
| `dhcp_snooping.trusted_ports` | 名称列表 | 最多 16 | 按 `- port` 行解析直到下一个键；通过 `if_nametoindex` 解析 | `user/loader/profile_parser.c:1443-1451`、`user/loader/rswitch_loader.c:1333-1350` |
| `aux_xdp_hooks[].iface` / `object` / `program` | string | 必需；`char[16]` / `char[256]` / `char[128]` | 接口查找、对象路径解析（绝对、build root、build bpf、原始相对路径）、按名查找程序 | `user/loader/profile_parser.c:1592-1609`、`user/loader/profile_parser.c:1704-1708`、`user/loader/aux_hooks.c:17-48`、`user/loader/aux_hooks.c:125-160` |
| `aux_xdp_hooks[].mode` | string | `auto` | `auto`、`native`、`generic`；auto 在 `-EOPNOTSUPP` 时回退 generic | `user/loader/profile_parser.c:1610-1620`、`user/loader/aux_hooks.c:84-101` |
| `aux_xdp_hooks[].disable_offloads` | bool | 0 | 成功后尽力执行 `ethtool -K <iface> tx off sg off tso off` | `user/loader/profile_parser.c:1621-1629`、`user/loader/aux_hooks.c:200-202` |
| Hook 列表上限 | list | 最多 32 | 超过 32 告警并忽略；单个 Hook 失败仅告警 | `user/loader/profile_parser.c:1710-1716`、`user/loader/aux_hooks.c:170-202` |

### 5.9 Map Pin 命名空间

`map_pin_namespace` 仅作为 `settings:` 键存在（`user/loader/profile_parser.h:135-136`、`user/loader/profile_parser.c:717-735`）。CLI `--pin-namespace` 优先（`user/loader/rswitch_loader.c:4094-4098`）。模块加载期间 loader 遍历对象 Map，跳过内部 Map、无 pin 路径的 Map、以 `rs_` 开头的名称以及与 dispatcher 对象同名的 Map，然后把 pin 路径设为 `/sys/fs/bpf/<namespace>/<map>` 并创建目录（`user/loader/rswitch_loader.c:1269-1321`、`user/loader/rswitch_loader.c:1462`）。

### 5.10 完整示例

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

## 6. 生命周期与失败处理

1. 解析 CLI 选项并校验 `--pin-namespace`（`user/loader/rswitch_loader.c:4024-4052`）。
2. 加载显式 profile 或 mode profile，应用 `extends` 递归与合并；显式 profile 失败为致命错误（`user/loader/rswitch_loader.c:4059-4098`）。
3. 发现模块，按 profile 成员过滤，判断 optional/condition，应用 stage 覆盖，校验 stage 范围与冲突（`user/loader/rswitch_loader.c:546-705`）。
4. 校验模块依赖元数据并拓扑检查环（`user/loader/rswitch_loader.c:707-820`）。
5. 先加载核心程序，再按 stage 顺序加载模块；pin 命名空间在加载前逐对象应用；`dhcp_snoop` 加载后执行 DHCP snooping 预填充（`user/loader/rswitch_loader.c:1462`、`user/loader/rswitch_loader.c:1498-1499`、`user/loader/rswitch_loader.c:4156-4171`）。
6. 构建 tail-call 数组，写模块配置，配置端口，配置 QinQ，初始化 VLAN Map、QoS、可观测性、devmap（`user/loader/rswitch_loader.c:4202-4232`）。
7. 挂载 XDP，写 pipeline manifest，应用辅助 Hook，建立管理面 veth，可选启动 VOQd（`user/loader/rswitch_loader.c:4245-4271`）。
8. 关闭或清理时卸载辅助 Hook、解绑程序、关闭 Map、取消 pin Map（`user/loader/rswitch_loader.c:3612-3900`）。

| 失败条件 | 阶段 | 结果 | 证据 |
|---|---|---|---|
| 显式 profile 文件缺失 / mode profile 缺失 | 解析 / 解析路径 | 显式文件返回 `-errno` 且 loader 退出 1；mode profile 缺失回退为旧版加载全部模块 | `user/loader/profile_parser.c:1738-1742`、`user/loader/rswitch_loader.c:4061-4063`、`user/loader/rswitch_loader.c:4078-4091` |
| `extends` 深度 > 3 或循环 | 继承 | `-ELOOP`；加载失败 | `user/loader/profile_parser.c:462-465` |
| `settings.map_pin_namespace`、`outer_tpid`/0x8100、辅助 Hook 值或必填字段非法 | 解析 | `-EINVAL`（0x8100 有专门错误消息） | `user/loader/profile_parser.c:726-731`、`user/loader/profile_parser.c:876-900`、`user/loader/profile_parser.c:1618-1629`、`user/loader/profile_parser.c:1704-1708` |
| 翻译格式错误、自映射、重复、写在 `port_defaults` 下或行超过 1023 字符 | 解析 | `-EINVAL` | `user/loader/profile_parser.c:943-1007`、`user/loader/profile_parser.c:1182-1186` |
| 翻译条目超过 2048 | 解析 | `-E2BIG` | `user/loader/profile_parser.c:917-921` |
| Stage 覆盖越界或 stage 冲突 / 依赖缺失或循环 | 发现 / 校验 | Loader 失败并退出 1 | `user/loader/rswitch_loader.c:522-543`、`user/loader/rswitch_loader.c:624-637`、`user/loader/rswitch_loader.c:743-789`、`user/loader/rswitch_loader.c:4151-4154` |
| QinQ 端口 `s_vlan`/C 范围、untagged 配置、S 翻译端点非法或缺少 qinq Map | QinQ 配置 | `configure_qinq` 返回 -1，loader 退出 1 | `user/loader/rswitch_loader.c:1881-1919`、`user/loader/rswitch_loader.c:2018-2190`、`user/loader/rswitch_loader.c:4214-4217` |
| 指定端口接口不存在 | 端口/QinQ 配置 | 告警并跳过，非致命 | `user/loader/rswitch_loader.c:1698-1703`、`user/loader/rswitch_loader.c:2085-2089` |
| 辅助 Hook 打开/加载/挂载失败；管理面 veth 或 VOQd 启动失败 | 挂载后 | 告警，继续剩余 Hook 或 fast-path | `user/loader/aux_hooks.c:125-176`、`user/loader/rswitch_loader.c:4259-4271` |

## 7. 可观测性

- `-v` 通过 `profile_print` 打印解析后的 profile，包括入向/出向条目、stage 覆盖、optional 条件、settings、端口、端口默认值、VLAN、管理面与 DHCP snooping（`user/loader/rswitch_loader.c:4065-4069`、`user/loader/profile_parser.c:1878-1975`）。
- Loader 启动打印 profile 名称/版本/描述、接口数量与当前 pin 命名空间（`user/loader/rswitch_loader.c:4112-4125`）。
- 模块发现记录未选中/跳过模块、可选加载/跳过决策及条件、stage 覆盖与 stage 冲突（`user/loader/rswitch_loader.c:589-677`）。
- Map 写入打印端口模式、QinQ S-VLAN/C-VLAN 范围、outer TPID、翻译数量、VLAN 成员关系以及模块配置告警（`user/loader/rswitch_loader.c:1752-1762`、`user/loader/rswitch_loader.c:2070-2104`、`user/loader/rswitch_loader.c:2268-2269`、`user/loader/rswitch_loader.c:2170-2176`）。
- 辅助 Hook 打印每次挂载结果并查询实际 native/SKB 模式；卸载时打印解绑结果（`user/loader/aux_hooks.c:178-186`、`user/loader/aux_hooks.c:215-226`）。
- 挂载后写 pipeline manifest 到 `/run/rswitch/pipeline_manifest.json`，干净退出时移除（`user/loader/rswitch_loader.c:135-136`、`user/loader/rswitch_loader.c:4251-4253`）。

## 8. 测试

| 测试组 | 范围 | 命令 / 位置 | 预期结果 |
|---|---|---|---|
| 初始化、空参数、默认值；现有 profile（dumb、l2-unmanaged、l2-simple-managed、l3-full、all、l2-qinq） | Unit | `test/unit/test_profile_parser.c:132-314`、`test/unit/test_profile_parser.c:941-964` | Profile 解析成功；检查默认值、port_defaults、settings、management、QinQ 默认值 |
| port_defaults 默认值、VLAN 模式枚举、DHCP snooping | Unit | `test/unit/test_profile_parser.c:248-261`、`test/unit/test_profile_parser.c:319-354` | 结构体默认值与解析字段匹配 |
| QinQ outer_tpid 接受/拒绝与每端口隔离 | Unit | `test/unit/test_profile_parser.c:480-602` | 接受 0/0x88A8/0x9100/0x9200；拒绝 0x8100/垃圾值；默认 TPID 不复制到 ports |
| C-VLAN 翻译列表、引号、拒绝路径、超长行、回滚 | Unit | `test/unit/test_profile_parser.c:607-935` | 合法列表解析；非法/自映射/重复/port_defaults 拒绝；>1023 行拒绝；丢弃条目回滚翻译 |
| 2.3 套件结果 | Unit | `./build/test_profile_parser` | 39/39 tests passed |
| Profile 结构检查与 loader profile 可用性 | 集成 Shell | `test/integration/test_profiles.sh`、`test/integration/test_loader.sh:80-85` | 仅启发式检查，不运行 parser；loader 测试需要 root 与构建产物 |

单元测试当前覆盖 39 个用例，包括 QinQ `outer_tpid`、C/S 翻译列表以及 `untagged_c_vlan`/`pcp`/`dei` 解析；不包含 `extends` 合并、`aux_xdp_hooks`、模块映射字段（`stage`、`optional`、`condition`、`config`）、`map_pin_namespace`、`management`、`voqd_config` 或 `vlans:` 解析用例（`test/unit/test_profile_parser.c`）。完整测试矩阵见 `docs/spec/zh-CN/09-TESTING-AND-VERIFICATION.md`。

## 9. 已知限制

| 限制 / 特性 | 值 / 行为 | 证据 |
|---|---|---|
| 行长度 | 1024 字节缓冲区，1023 数据字符；非翻译长行会被拆分/经 256 字节键值缓冲区截断 | `user/loader/profile_parser.c:31`、`user/loader/profile_parser.c:1728-1729` |
| 模块列表容量 | Parser 每列表 `MAX_MODULES` 32；Loader 总体 `MAX_MODULES` 64 | `user/loader/profile_parser.c:32`、`user/loader/profile_parser.c:514`、`user/loader/rswitch_loader.c:132` |
| 端口 / VLAN / allowed VLAN | 端口 64、VLAN 128、allowed VLAN 128；超额条目忽略；每 VLAN 16 tagged 与 16 untagged 端口名；allowed VLAN 无取值校验 | `user/loader/profile_parser.c:33-34`、`user/loader/profile_parser.c:1226`、`user/loader/profile_parser.c:1540`、`user/loader/profile_parser.c:1094`、`user/loader/profile_parser.h:52-53`、`user/loader/profile_parser.h:66-69` |
| 翻译 / 辅助 Hook / 模块配置上限 | `RS_MAX_PROFILE_XLATES` 2048（Map 容量 8192）；`RS_MAX_AUX_HOOKS` 32；每条目 16 个配置参数，键 32 字节，值 64 字节 | `user/loader/profile_parser.h:158`、`user/loader/profile_parser.h:13`、`user/loader/profile_parser.h:12`、`user/loader/profile_parser.h:29-32`、`sdk/include/rswitch_qinq_uapi.h:6`、`user/loader/profile_parser.c:1710-1716` |
| 继承深度 / Schema 版本 | 3 层父链；超过深度返回 `-ELOOP`；无显式循环检测表；`version` 仅存储/打印，从不校验 | `user/loader/profile_parser.c:35`、`user/loader/profile_parser.c:462-465`、`user/loader/profile_parser.c:1759-1760` |
| 未知键处理 | 未知顶层、settings、端口、Hook、management、VOQd 键静默忽略 | `user/loader/profile_parser.c:736`、`user/loader/profile_parser.c:1112-1116`、`user/loader/profile_parser.c:1744-1802` |
| YAML 子集特性 | 无 anchor/alias/多行字符串；注释剥离对引号处理简单；仅部分值去掉引号；`extends` 仅去掉双引号 | `user/loader/profile_parser.c:5-16`、`user/loader/profile_parser.c:62-78`、`user/loader/profile_parser.c:1761-1769` |
| 合并缺口 | `port_defaults` 与 `dhcp_snooping` 不继承；列表替换而非追加；子标量等于默认值时继承父值 | `user/loader/profile_parser.c:222-417` |
| 校验缺口 | 解析期不校验 `default_vlan`、`mac_aging_time`、`default_priority`、`allowed_vlans`、VLAN ID 或端口 `access/native/pvid` 范围 | `user/loader/profile_parser.c:699-704`、`user/loader/profile_parser.c:1082-1098`、`user/loader/profile_parser.c:1329-1330` |

| 过时文档说法 | 源码核验后的更正 | 证据 |
|---|---|---|
| `Configuration.md` 遗漏 `extends`、`settings.map_pin_namespace`、`aux_xdp_hooks`、`dhcp_snooping`；第 77、355-363 行称模块子字段与 `inherits:` 仍为 planned | 均已解析；映射字段与 `extends:` 已实现；键名为 `extends` 而非 `inherits`；`map_pin_namespace` 位于 `settings:` 下 | `user/loader/profile_parser.c:550-656`、`user/loader/profile_parser.c:717-735`、`user/loader/profile_parser.c:1422-1469`、`user/loader/profile_parser.c:1585-1722`、`user/loader/profile_parser.c:1761-1769` |
| `Configuration.md:134` 称 `ports:` 中接口覆盖默认值且其他接口仍用默认值；第 257-261 行展示嵌套 `software_queues:` | 任意非空 `ports:` 列表完全绕过 `port_defaults`；实际键为 `enable_sw_queues` 与 `sw_queue_depth` | `user/loader/rswitch_loader.c:1693-1766`、`user/loader/profile_parser.c:1412-1416` |
| `Configuration.md:96-106` 与 `Scenario_Profiles.md:111-121` 的 settings 默认值错误且遗漏 `multicast_flood` | Parser 默认值为 `mac_learning=0`、`vlan_enforcement=0`、`ringbuf_enabled=0`；存在 `multicast_flood=1` | `user/loader/profile_parser.c:142-151` |
| `Scenario_Profiles.md:86` 在 `all.yaml` 中列出 `qinq`/`egress_qinq`；`SUPERSEDED_MAP.md:53` 与 `Documentation_Index.md:33` 声称 5 或 18 个 profile | `all.yaml` 两者都未列出；当前树为 6 个活跃 profile 与 21 个归档文件 | `etc/profiles/all.yaml:17-32`、`etc/profiles/*.yaml`、`etc/profiles/archive/` |
| `Intent_Engine.md:135-137` 与 `policy_verify.py:93-121` 描述生成 profile 使用 `modules`、`egress_modules`、`config` | Parser 使用 `ingress`/`egress`；顶层 `modules` 与 `config` 被忽略；每模块配置位于条目的 `config:` 映射 | `user/loader/profile_parser.c:550-656`、`user/loader/profile_parser.c:1744-1802` |
| `Module_Developer_Guide.md:108` 称 stage 覆盖不支持；`platform-backlog.md:30-115` 将 stage/optional/config/extends 标为未完成 | Parser 与 loader 已实现全部四项 | `user/loader/profile_parser.c:550-656`、`user/loader/profile_parser.c:222-496`、`user/loader/rswitch_loader.c:601-627` |
| `QinQ_Module.md` 与 `product-backlog.md` 旧措辞可能仍在描述 2.3 之前的缺口 | ABI 2.3 的 parser/loader 打印与测试已覆盖 `outer_tpid`、C/S 翻译、untagged 开通与 PCP/DEI（`f25a15d`） | `test/unit/test_profile_parser.c`、`user/loader/rswitch_loader.c:1906-2190` |

## 10. 参考

- 被本规范取代的历史配置文档：`docs/deployment/Configuration.md`、`docs/usage/Scenario_Profiles.md`、`docs/usage/Intent_Engine.md`、`docs/usage/Policy_Verification.md`、`docs/Documentation_Index.md`（见 `docs/spec/SUPERSEDED_MAP.md:28-31`、`docs/spec/SUPERSEDED_MAP.md:53`）
- QinQ 与辅助 Hook 历史文档：`docs/development/QinQ_Module.md`、`docs/development/Aux_XDP_Hooks.md`（见 `docs/spec/SUPERSEDED_MAP.md:50-51`）
- Backlog 条目：`docs/backlog/platform-backlog.md:26-130`、`docs/backlog/product-backlog.md:11-40`
- 源码：`user/loader/profile_parser.h:1-237`、`user/loader/profile_parser.c:1-1975`、`user/loader/rswitch_loader.c:1-4319`、`user/loader/aux_hooks.c:1-235`
- Profile：`etc/profiles/*.yaml`、`etc/profiles/archive/*.yaml`（21 个归档文件）
- 测试：`test/unit/test_profile_parser.c:1-1014`、`test/integration/test_profiles.sh:1-89`、`test/unit/test_qinq.c`、`test/integration/test_qinq_egress_redirect.c`
- 相关规范：`docs/spec/en/05-MODULE-CATALOG-AND-STAGES.md`、`docs/spec/en/09-TESTING-AND-VERIFICATION.md`、`docs/spec/en/11-QINQ-MODULE.md`、`docs/spec/en/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md`
