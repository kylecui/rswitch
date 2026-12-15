# 04. 控制平面 Map 与生命周期（`2.2.0`）

> **权威基线**：`VERSION = 2.2.0`（`f25a15d`）
> **主要源码边界**：`bpf/core/map_defs.h`、`bpf/core/uapi.h`、`bpf/core/dispatcher.bpf.c`、`bpf/core/egress.bpf.c`、`bpf/modules/qinq_map.h`、`bpf/modules/qinq.bpf.c`、`bpf/modules/egress_qinq.bpf.c`、`bpf/modules/l2learn.bpf.c`、`bpf/modules/lastcall.bpf.c`、`bpf/modules/killswitch.bpf.c`、`bpf/modules/afxdp_redirect.bpf.c`、`bpf/modules/acl.bpf.c`、`bpf/modules/mirror.bpf.c`、`bpf/modules/route.bpf.c`、`bpf/modules/qos_classify.bpf.c`、`bpf/diag/diag_common.h`、`sdk/include/rswitch_maps.h`、`sdk/include/rswitch_helpers.h`、`sdk/include/rswitch_abi.h`、`sdk/include/rswitch_qinq_uapi.h`、`user/loader/rswitch_loader.c`、`user/loader/profile_parser.c`、`user/loader/profile_parser.h`、`user/loader/aux_hooks.c`、`user/reload/hot_reload.c`、`user/tools/rsvlanctl.c`、`scripts/unload.sh`、`scripts/verify_pin_paths.sh`、`scripts/hot-reload.sh`
>
> **唯一数据源**：加载、pin、manifest 与清理行为以 `user/loader/rswitch_loader.c` 为准；Core Map 定义以 `bpf/core/map_defs.h` 与 `bpf/core/uapi.h` 为准；QinQ Map 定义以 `bpf/modules/qinq_map.h` 为准

---

**证据约定**：源码引用使用行内 `path/to/file.c:123` 或区间 `path/to/file.c:123-145`。每条行为结论都必须可追溯到当前源码树；若代码与历史文档冲突，以源码与本规范为准。

## 1. 概述

rSwitch 将运行期状态保存在 `/sys/fs/bpf` 下的 pinned BPF Map 中，并在 `/run/rswitch/pipeline_manifest.json` 维护 JSON 格式的 pipeline manifest。Core `rs_*` Map 由 dispatcher 创建，并通过 `bpf_map__reuse_fd()` 与所有模块共享；模块自有 Map 由 owner 对象 pin；ingress `qinq` 模块持有四个 QinQ Map：`rs_qinq_config_map`、`rs_qinq_tpid_map`、`rs_qinq_xlate_map` 以及仅入向的 `rs_qinq_untag_map`，`egress_qinq` 在加载前只绑定前三个共享 Map。Loader 负责创建 pin root 与可选命名空间目录、在 `rs_meta[0]` 发布运行期 ABI 元数据、按 profile 配置 Map、挂载 XDP、原子写入 manifest、在 `hot_reload` 中镜像命名空间与 QinQ 绑定规则，并在清理时按受管前缀 unpin。本文定义 Map 清单、所有权模式、pin 路径约定、manifest 与 `rs_meta` 契约、加载与热重载生命周期以及清理行为。

| 所有权模式 | 契约 | 证据 |
|---|---|---|
| Core 共享 Map | Dispatcher 以 `pin_root_path = /sys/fs/bpf` 打开并 pin `rs_meta` 与共享 `rs_*` Map；模块与 egress core 通过 `bpf_map__reuse_fd()` 复用 FD | `user/loader/rswitch_loader.c:843-856`, `user/loader/rswitch_loader.c:901-934`, `user/loader/rswitch_loader.c:1146-1186` |
| 单一 Owner 模块 Map | 一个模块用 `LIBBPF_PIN_BY_NAME` 定义 Map；其他对象使用 `extern` 声明或 loader `reuse_fd`；示例包括 `rs_mac_table`（l2learn）与 `rs_xdp_devmap`（lastcall） | `bpf/modules/l2learn.bpf.c:47-55`, `bpf/modules/lastcall.bpf.c:32-42`, `bpf/core/map_defs.h:149-165` |
| 模块私有 Map | 普通模块 Map 按名称 pin 到 `/sys/fs/bpf/<name>`；设置 pin 命名空间后 pin 到 `/sys/fs/bpf/<namespace>/<name>`；`rs_` 开头的名称保持扁平路径 | `user/loader/rswitch_loader.c:1272-1324`, `user/loader/rswitch_loader.c:3942-3959` |
| QinQ 共享与仅入向 Map | `qinq` pin `rs_qinq_config_map`、`rs_qinq_tpid_map`、`rs_qinq_xlate_map` 以及受 `RS_QINQ_UNTAG_MAP_OWNER` 保护的仅入向 `rs_qinq_untag_map`；`egress_qinq` 清空 pin path 并只通过 `reuse_fd` 把三个共享 Map 绑定到 ingress 实例，Owner 缺失时失败；`rs_qinq_untag_map` 从不在 `egress_qinq` 中定义或绑定 | `bpf/modules/qinq_map.h:11-54`, `bpf/modules/qinq.bpf.c:5-8`, `user/loader/rswitch_loader.c:1217-1270`, `user/loader/rswitch_loader.c:1426-1432` |

## 2. 架构

控制平面有三类 Map 生产者：提供共享 pipeline Map 的 dispatcher core、定义模块自有 Map 的模块对象，以及写入 profile 配置的 loader。Loader 在 `bpf_object__load()` 之前解析 pin 位置，随后把 profile 数据写入 pinned Map、挂载程序并发布发现产物。

```mermaid
flowchart LR
    P["Profile + --pin-namespace"] --> C["load_core_programs()<br/>dispatcher pin_root=/sys/fs/bpf"]
    C --> M["publish_abi_meta()<br/>/sys/fs/bpf/rs_meta"]
    M --> I["load_modules() ingress<br/>reuse_shared_maps() + namespace"]
    I --> E["load_modules() egress<br/>reuse_fd + bind_egress_qinq_map()"]
    E --> W["configure_*()<br/>port, module, QinQ, VLAN, obs, devmaps"]
    W --> A["attach_xdp()"]
    A --> J["write_pipeline_manifest()<br/>/run/rswitch/pipeline_manifest.json"]
    J --> R["Runtime<br/>rsvlanctl updates, hot_reload swaps"]
    R --> U["cleanup()<br/>detach, unlink manifest, unpin, rmdir namespace"]
```

关键架构不变量：

- `rs_*` Core Map 始终位于 `/sys/fs/bpf` 扁平路径；设置 `settings.map_pin_namespace` 或 `--pin-namespace` 时，只有非 `rs_` 模块 Map 迁移到 `/sys/fs/bpf/<namespace>/`（`user/loader/rswitch_loader.c:1285-1297`）。
- Ingress pin 命名空间目录在首次加载命名空间 Map 前按需创建，权限为 `0755`，并在本次运行的所有模块间复用（`user/loader/rswitch_loader.c:1299-1303`, `user/loader/rswitch_loader.c:273-291`）。
- Egress core 打开时不使用自定义 pin root，并保留一个 `XDP_DEVMAP` owner 类型的私有 `rs_progs` 实例；其 FD 记录为 `rs_egress_progs_fd` 并由 egress 模块复用（`user/loader/rswitch_loader.c:875-952`, `user/loader/rswitch_loader.c:1414-1423`）。
- QinQ 绑定在 egress 对象 load 之前完成；共享绑定列表为三个 Map：`rs_qinq_config_map`、`rs_qinq_tpid_map`、`rs_qinq_xlate_map`，而 `rs_qinq_untag_map` 只编译进 ingress `qinq`，从不出现在 `egress_qinq` 中；缺失 ingress pin 时 loader 以错误中止模块加载，错误信息包含缺失 Map 名与所需的 `qinq` profile 模块（`user/loader/rswitch_loader.c:1212-1233`, `user/loader/rswitch_loader.c:1249-1257`, `user/loader/rswitch_loader.c:1426-1432`）。

## 3. 接口

### 3.1 Loader Map 生命周期函数

| 接口 | 方向 | 契约 | 证据 |
|---|---|---|---|
| `create_pin_dir(path)` | Loader 启动与命名空间 | 创建权限 `0755` 的目录；已存在但不是目录时返回失败 | `user/loader/rswitch_loader.c:273-291` |
| `get_pinned_maps(ctx)` | Core 加载与 `rs_meta` 发布之后 | 打开扁平 pinned FD：`rs_ctx_map`、`rs_progs`、`rs_prog_chain`、`rs_port_config_map`、`rs_xdp_devmap` 或 `rs_devmap`、`rs_ifindex_to_port_map`、`rs_stats_map`、`rs_event_bus`、`rs_vlan_map`、`rs_module_config_map`、`rs_obs_cfg_map`、`rs_diag_targets`；失败时回退到 dispatcher 对象 Map | `user/loader/rswitch_loader.c:1013-1131` |
| `reuse_shared_maps(obj, ctx)` | Ingress 模块加载 | 按固定顺序复用共享 Map FD：`rs_ctx_map`、`rs_progs`、`rs_prog_chain`、`rs_port_config_map`、`rs_ifindex_to_port_map`、`rs_stats_map`、`rs_event_bus`、`rs_vlan_map`、`rs_module_config_map`、`rs_devmap`、`rs_xdp_devmap`、`rs_obs_cfg_map`、`rs_obs_stats_map`、`rs_drop_stats_map`、`rs_hist_map`、`rs_stage_hit_map`、`rs_diag_targets`；不可用的 FD 跳过 | `user/loader/rswitch_loader.c:1146-1186` |
| `open_pinned_module_map(ctx, name)` | Loader 运行期 Map 写入 | 非 `rs_` 名称且设置命名空间时，先尝试 `/sys/fs/bpf/<ns>/<name>`，再回退到 `/sys/fs/bpf/<name>` | `user/loader/rswitch_loader.c:1195-1210` |
| `is_qinq_shared_map(name)` | Egress 模块加载 | 匹配硬编码的三项 `rs_qinq_shared_maps` 列表（`rs_qinq_config_map`、`rs_qinq_tpid_map`、`rs_qinq_xlate_map`）；`rs_qinq_untag_map` 有意不在其中，因为只有 ingress 对象定义它 | `user/loader/rswitch_loader.c:1217-1233` |
| `bind_egress_qinq_map(ctx, mod, map)` | Egress 模块加载，`bpf_object__load()` 之前 | 清空 Map pin path，打开已 pin 的 ingress Map，并通过 `bpf_map__reuse_fd()` 绑定；缺 pin 或绑定失败返回 `-1` | `user/loader/rswitch_loader.c:1235-1270` |
| `apply_module_map_pin_namespace(ctx, obj, mod)` | Ingress 与 egress 模块加载，`bpf_object__load()` 之前 | 跳过内部 Map、无 pin path 的 Map、`rs_*` 名称以及 dispatcher 对象中已有的 Map；其余 Map 的 pin path 改写为 `/sys/fs/bpf/<ns>/<name>` | `user/loader/rswitch_loader.c:1272-1324` |
| `publish_abi_meta(ctx)` | Dispatcher 加载之后、模块加载之前 | 在 dispatcher 对象中查找 `rs_meta`，填充 `struct rs_abi_meta`，写入 key `0`；缺 Map 或写失败只输出 WARN | `user/loader/rswitch_loader.c:982-1010`, `user/loader/rswitch_loader.c:4392` |
| `write_pipeline_manifest(ctx)` | `attach_xdp()` 之后 | 在 `/run/rswitch` 写临时文件，`fsync` 后 rename 为 `/run/rswitch/pipeline_manifest.json`；失败不致命 | `user/loader/rswitch_loader.c:3535-3678`, `user/loader/rswitch_loader.c:4481-4483` |
| `is_rswitch_managed_pin_name(name)` | Loader 清理与脚本对齐 | 前缀白名单：`rs_`、`acl_`、`afxdp_`、`qos_`、`voq_`、`voqd_`、`arp_`、`route_`、`mirror_`、`iface_`、`egress_`、`ingress_`、`veth_egress_`，外加精确名称 `xsks_map` 与 `qdepth_map` | `user/loader/rswitch_loader.c:3942-3959` |
| `unpin_maps(ctx)` | Loader 清理 | 在 `/sys/fs/bpf` 中删除受管名称的普通文件，然后在 `/sys/fs/bpf/<namespace>` 中做同样清理并对命名空间目录调用 `rmdir()` | `user/loader/rswitch_loader.c:3961-4014` |
| `profile_validate_pin_namespace(ns)` | Profile 解析与 CLI | 要求非空、长度小于 64、字符集仅 `[A-Za-z0-9_-]` | `user/loader/profile_parser.c:107-125` |

### 3.2 热重载 Map 函数

| 接口 | 方向 | 契约 | 证据 |
|---|---|---|---|
| `ensure_rs_progs_fd(ctx)` | 热重载各命令启动 | 使用调用方 `-p` 提供的 FD，或打开 `/sys/fs/bpf/rs_progs`；同时尝试打开 `/sys/fs/bpf/rs_prog_chain` | `user/reload/hot_reload.c:115-140` |
| `validate_pin_namespace(ns)` / `apply_pin_namespace()` | 热重载交换前 | 校验 `--pin-namespace` 或 `RSWITCH_PIN_NAMESPACE`，并把新对象的非 `rs_` Map pin path 改写为 `/sys/fs/bpf/<ns>/<name>` | `user/reload/hot_reload.c:531-605`, `user/reload/hot_reload.c:1231-1241` |
| `bind_egress_qinq_map(obj, mod)` | Egress 模块重载交换前 | 对 egress 对象把三个共享 Map `rs_qinq_config_map`、`rs_qinq_tpid_map`、`rs_qinq_xlate_map` 绑定到扁平 pinned ingress Map，并先清空 pin path；`rs_qinq_untag_map` 不在该列表中 | `user/reload/hot_reload.c:607-651`, `user/reload/hot_reload.c:696-701` |
| `read_module_metadata(path, desc)` | 重载与卸载 | 读取 `.rodata.mod`，把旧版裸值 `1` 解码为 ABI 1.0，在任何交换前拒绝 major 不匹配与更新 minor | `user/reload/hot_reload.c:143-235` |
| `verify_module_before_swap()` | 重载交换前 | 校验描述符名称与 Hook，使用 `pin_root_path = /sys/fs/bpf` 打开，应用命名空间与 egress QinQ 绑定，加载对象并通过 verifier；dry-run 在交换前停止 | `user/reload/hot_reload.c:653-732` |
| `atomic_module_swap()` | 重载应用 | 读取新 prog ID，以 `bpf_map_update_elem(..., BPF_ANY)` 更新 `rs_progs[slot]`，回读校验，不匹配时恢复 `old_fd`，随后关闭旧对象 | `user/reload/hot_reload.c:734-799` |
| `find_module_slot()` / `find_module_by_stage()` | 重载目标解析与 `verify` | 扫描 pinned `rs_progs` 槽位 `0..255` 并按程序名匹配；由槽位推导期望 Hook（`slot >= 128` 为 egress）；`verify` 按 Stage 元数据扫描已加载程序 | `user/reload/hot_reload.c:336-393`, `user/reload/hot_reload.c:459-498` |
| CLI 动作 | 运维 | 命令：`reload <module>`、`unload <module>`、`list`、`verify <stages...>`；选项：`-p/--prog-fd`、`--pin-namespace`、`-n/--dry-run`、`-v/--verbose`、`-h/--help` | `user/reload/hot_reload.c:1084-1117`, `user/reload/hot_reload.c:1119-1283` |
| `scripts/hot-reload.sh` | 包装脚本 | 通过 `bpftool` pinned 路径或名称搜索找到 `rs_progs` FD，再携带 `-p` 调用 `build/hot_reload`；支持 `reload`、`unload`、`list`、`verify` | `scripts/hot-reload.sh:20-87`, `scripts/hot-reload.sh:152-169` |

### 3.3 运行期 Map 编辑器

| 接口 | 方向 | 契约 | 证据 |
|---|---|---|---|
| `rsvlanctl` QinQ 命令 | 运维到 `rs_qinq_*` 与 `rs_port_config_map` | `set-qinq` 更新配置与 TPID Map，可通过 `--untagged-c-vlan`（`--untagged-pcp`、`--untagged-dei`）写入或删除 `rs_qinq_untag_map` 并设置 `vlan_mode = RS_VLAN_MODE_QINQ`；`del-qinq` 删除该端口的全部四类条目以及 kind C 和 kind S 两种 xlate 条目；`set-qinq-map` / `del-qinq-map` / `show-qinq-map` 以 `--kind c|s` 编辑 xlate Map，并校验 S-VLAN 翻译端点与端口 `s_vlan` 的关系 | `user/tools/rsvlanctl.c:496-618`, `user/tools/rsvlanctl.c:620-701`, `user/tools/rsvlanctl.c:708-886`, `user/tools/rsvlanctl.c:928-1012`, `user/tools/rsvlanctl.c:1172-1230` |
| `rsvlanctl` VLAN 命令 | 运维到 `rs_vlan_map` 与 `rs_port_config_map` | `list`、`show`、`create`、`delete`、`add-port`、`del-port` 通过 `bpf_obj_get` 打开扁平 `/sys/fs/bpf/rs_vlan_map` 与端口配置 Map | `user/tools/rsvlanctl.c:77-103`, `user/tools/rsvlanctl.c:164-363` |

## 4. 数据结构

### 4.1 Core 与共享 Map 清单

下表中的 Map 均以 `LIBBPF_PIN_BY_NAME` pin，并位于 `/sys/fs/bpf` 扁平路径；除特别说明外，dispatcher 与模块通过 loader FD 复用共享 ingress 实例。

| Map | 类型 / 最大条目 | Key / Value | Pin 与 Owner | 证据 |
|---|---|---|---|---|
| `rs_meta` | `ARRAY` / 1 | `__u32` key 0 / `struct rs_abi_meta` | `/sys/fs/bpf/rs_meta`；仅 dispatcher 定义 | `bpf/core/dispatcher.bpf.c:39-45`, `sdk/include/rswitch_abi.h:117-125` |
| `rs_ctx_map` | `PERCPU_ARRAY` / 1 | `__u32` / `struct rs_ctx` | 扁平；pipeline 共享 Map | `bpf/core/uapi.h:162-168`, `sdk/include/rswitch_maps.h:156-162` |
| `rs_progs` | `PROG_ARRAY` / `RS_MAX_PROGS`（256） | `__u32` slot / prog FD | 扁平的 ingress 实例由 dispatcher 持有；egress core 通过 FD 持有独立的未 pin `XDP_DEVMAP` 兼容实例 | `bpf/core/uapi.h:177-183`, `user/loader/rswitch_loader.c:875-952`, `user/loader/rswitch_loader.c:1414-1423` |
| `rs_prog_chain` | `ARRAY` / 256 | `__u32` slot / 下一个 `__u32` slot | 扁平；loader 写入 ingress 与 egress 链，key `0` 指向首个 egress slot | `bpf/core/uapi.h:203-209`, `user/loader/rswitch_loader.c:1580-1675` |
| `rs_event_bus` | `RINGBUF` / 1 MiB | 原始事件记录 | 扁平；共享事件总线 | `bpf/core/uapi.h:221-225`, `sdk/include/rswitch_maps.h:183-187` |
| `rs_port_config_map` | `HASH` / `RS_MAX_INTERFACES`（256） | `__u32` ifindex / `struct rs_port_config` | 扁平；Core 共享 | `bpf/core/map_defs.h:64-70`, `sdk/include/rswitch_abi.h:235` |
| `rs_ifindex_to_port_map` | `HASH` / 256 | `__u32` ifindex / `__u32` port index | 扁平；Core 共享 | `bpf/core/map_defs.h:77-83` |
| `rs_module_config_map` | `HASH` / 256 | `struct rs_module_config_key` / `struct rs_module_config_value` | 扁平；Core 共享 | `bpf/core/map_defs.h:90-111` |
| `rs_vlan_map` | `HASH` / `RS_MAX_VLANS`（4096） | `__u16` vlan / `struct rs_vlan_members` | 扁平；Core 共享；`rs_vlan_members` 是 Value 结构体，不是 Map | `bpf/core/map_defs.h:172-191` |
| `rs_stats_map` | `PERCPU_ARRAY` / 256 | `__u32` ifindex / `struct rs_stats` | 扁平；Core 共享 | `bpf/core/map_defs.h:205-224` |
| `rs_module_stats_map` | `PERCPU_ARRAY` / 64 | `__u32` module idx / `struct rs_module_stats` | 扁平；Core 共享 | `bpf/core/map_defs.h:227-245` |
| `rs_obs_cfg_map` | `ARRAY` / 1 | `__u32` / `struct rs_obs_cfg` | 扁平；observability；`rswitch_maps.h` 额外设置 `BPF_F_MMAPABLE` | `bpf/core/map_defs.h:257-263`, `sdk/include/rswitch_maps.h:272-279` |
| `rs_obs_stats_map` | `PERCPU_HASH` / 65536，`NO_PREALLOC` | `struct rs_obs_stats_key` / `struct rs_obs_stats_val` | 扁平；observability | `bpf/core/map_defs.h:265-272` |
| `rs_drop_stats_map` | `PERCPU_HASH` / 65536，`NO_PREALLOC` | `struct rs_drop_stats_key` / `struct rs_drop_stats_val` | 扁平；observability | `bpf/core/map_defs.h:274-281` |
| `rs_hist_map` | `PERCPU_HASH` / 32768，`NO_PREALLOC` | `struct rs_hist_key` / `struct rs_hist_val` | 扁平；observability | `bpf/core/map_defs.h:283-290` |
| `rs_stage_hit_map` | `PERCPU_HASH` / 8192，`NO_PREALLOC` | `struct rs_stage_hit_key` / `struct rs_stage_hit_val` | 扁平；observability | `bpf/core/map_defs.h:292-299` |
| `rs_diag_targets` | `HASH` / 128 | `struct rs_diag_target_key` / `struct rs_diag_target` | 扁平；由 loader 填充，`rsdiag` 读取 | `bpf/diag/diag_common.h:23-29`, `user/loader/rswitch_loader.c:2715-2820` |
| `rs_diag_ringbuf` | `RINGBUF` / 256 KiB | 原始诊断事件 | 扁平；仅由 `rsdiag` 加载 | `bpf/diag/diag_common.h:13-20` |
| `rs_mac_table` | `HASH` / 65536 | `struct rs_mac_key` / `struct rs_mac_entry` | 扁平；单一 Owner `l2learn`；其他对象使用 `extern` | `bpf/modules/l2learn.bpf.c:47-55`, `bpf/core/map_defs.h:158-165`, `user/loader/rswitch_loader.c:4411-4428` |
| `rs_xdp_devmap` | `DEVMAP` / 256 | `__u32` ifindex / `struct bpf_devmap_val` | 扁平；单一 Owner `lastcall`；loader 配置 egress hook 与接口 | `bpf/modules/lastcall.bpf.c:32-42`, `user/loader/rswitch_loader.c:1028-1033`, `user/loader/rswitch_loader.c:2860-2958` |
| `rs_killswitch_map`, `rs_killswitch_cfg` | `ARRAY` / 各 1 | `__u32` / `struct rs_killswitch_state`、`struct rs_killswitch_cfg` | 扁平；Owner 为 `killswitch` 模块 | `bpf/modules/killswitch.bpf.c:32-45`, `sdk/include/rswitch_killswitch.h:41-60` |

### 4.2 QinQ 模块自有 Map

| Map | 类型 / 最大条目 | Key / Value | 所有权与绑定 | 证据 |
|---|---|---|---|---|
| `rs_qinq_config_map` | `HASH` / 256 | `__u32` ifindex / `struct rs_qinq_config`（8 字节：s_vlan、c_vlan_start、c_vlan_end、pad） | 由 ingress `qinq` 定义并 pin；`egress_qinq` 通过 `reuse_fd` 绑定 | `bpf/modules/qinq_map.h:11-17`, `sdk/include/rswitch_abi.h:258-263`, `user/loader/rswitch_loader.c:1221-1270` |
| `rs_qinq_tpid_map` | `HASH` / 256 | `__u32` ifindex / `struct rs_qinq_tpid_cfg`（4 字节：outer_tpid、reserved） | 由 ingress `qinq` 定义并 pin；允许 TPID `0x88A8`、`0x9100`、`0x9200` | `bpf/modules/qinq_map.h:19-27`, `sdk/include/rswitch_qinq_uapi.h:3-7`, `user/loader/rswitch_loader.c:2036-2045` |
| `rs_qinq_xlate_map` | `HASH` / `RS_MAX_QINQ_XLATES`（8192） | `struct rs_qinq_xlate_key`（8 字节：ifindex、vid、dir、kind） / `struct rs_qinq_xlate_val`（4 字节：new_vid、reserved） | 由 ingress `qinq` 定义并 pin；方向 ingress `0`、egress `1`；kind C `0`（`RS_QINQ_XLATE_C`）与 kind S `1`（`RS_QINQ_XLATE_S`）；Key 为 `{ifindex, vid, dir, kind}` | `bpf/modules/qinq_map.h:29-38`, `sdk/include/rswitch_qinq_uapi.h:8-11`, `bpf/modules/qinq.bpf.c:72-87`, `bpf/modules/egress_qinq.bpf.c:38-52` |
| `rs_qinq_untag_map` | `HASH` / 256（`RS_MAX_INTERFACES`） | `__u32` ifindex / `struct rs_qinq_untag_cfg`（6 字节：c_vlan、pcp、dei、reserved） | 仅由 ingress `qinq` 在 `RS_QINQ_UNTAG_MAP_OWNER` 下定义并 pin（`LIBBPF_PIN_BY_NAME`）；`c_vlan == 0` 或缺失条目时关闭 untagged provisioning 并保持默认丢弃；不在 `egress_qinq` 中定义；由 `scripts/unload.sh` 删除并在 `scripts/verify_pin_paths.sh` 中作为可选项检查 | `bpf/modules/qinq_map.h:40-54`, `sdk/include/rswitch_qinq_uapi.h:12-14`, `bpf/modules/qinq.bpf.c:5-8`, `scripts/unload.sh:27-35`, `scripts/verify_pin_paths.sh:49-52` |

QinQ Map 契约：`configure_qinq()` 校验 QinQ 端口与翻译条目后，写入 `rs_qinq_config_map[ifindex]`、`rs_qinq_tpid_map[ifindex]`、每条翻译配置对应一个带 `kind`（`RS_QINQ_XLATE_C` 或 `RS_QINQ_XLATE_S`）的 `rs_qinq_xlate_map` 条目，并且只为 `untagged_c_vlan != 0` 的端口写入 `rs_qinq_untag_map[ifindex]`。S-VLAN 翻译会校验端点关系：ingress S 条目把 wire S-VLAN 翻译为端口的 `s_vlan`（`to == s_vlan`），egress S 条目把 `s_vlan` 翻译为 wire S-VLAN（`from == s_vlan`）。当请求 untagged provisioning、ingress S 翻译或 egress S 翻译时，loader 要求相关模块的 ABI minor `>= 3`（`qinq` 缺失或过旧为硬错误；`egress_qinq` 缺失只警告，存在但 ABI `< 2.3` 为错误）。缺少 config/TPID pin、需要时缺少 xlate 或 untag pin、模块 ABI 过旧或 S 端点无效都会使 `configure_qinq()` 以包含 Map 名或特性名的错误失败。四个名称均以 `rs_` 开头，因此即使设置命名空间也保持在扁平 pin 路径。数据面行为详见文档 11（`user/loader/rswitch_loader.c:1884-1923`, `user/loader/rswitch_loader.c:1956-2012`, `user/loader/rswitch_loader.c:2032-2090`, `user/loader/rswitch_loader.c:2092-2133`, `user/loader/rswitch_loader.c:2164-2343`）。

### 4.3 模块自有与私有 Map 分组

| 分组 / Owner | 代表 Map | Pin 行为 | 证据 |
|---|---|---|---|
| ACL（`acl`） | `acl_5tuple_map`、`acl_pdp_map`、`acl_psp_map`、`acl_pp_map`、`acl_lpm_src_map`、`acl_lpm_dst_map`、`acl_config_map`、`acl_stats_map` | 设置命名空间时非 `rs_` 名称进入 `/sys/fs/bpf/<ns>/`；loader 清理覆盖 `acl_` 前缀 | `bpf/modules/acl.bpf.c:89-257`, `user/loader/rswitch_loader.c:3944` |
| AF_XDP / VOQ（`afxdp_redirect`、`egress_qos`） | `voq_ringbuf`（64 MiB ringbuf）、`qos_config_map`、`voqd_state_map`、`qdepth_map`、`afxdp_cpumap`（CPUMAP 128）、`xsks_map`（XSKMAP 128）、`afxdp_devmap`（DEVMAP_HASH 256） | 按默认规则命名空间化；`afxdp_`、`qos_`、`voq_`、`voqd_`、`xsks_map`、`qdepth_map` 在清理白名单中 | `bpf/modules/afxdp_redirect.bpf.c:35-101`, `bpf/modules/egress_qos.bpf.c:161-183`, `user/loader/rswitch_loader.c:3945-3958` |
| Mirror（`mirror`） | `mirror_config_map`、`mirror_session_stats`、`port_mirror_map`、`mirror_filter_rules`、`mirror_stats`、`mirror_pcap_rb`、`tx_port` | 按默认规则命名空间化；覆盖 `mirror_` 前缀 | `bpf/modules/mirror.bpf.c:133-183`, `user/loader/rswitch_loader.c:3952` |
| 路由与 ARP（`route`、`arp_learn`） | `route_tbl`、`arp_tbl`、`ecmp_groups`、`iface_cfg`、`route_stats`、`route_cfg`、`arp_config` | 命名空间化；覆盖 `route_`、`arp_`、`iface_` 前缀 | `bpf/modules/route.bpf.c:150-205`, `bpf/modules/arp_learn.bpf.c:56-92`, `user/loader/rswitch_loader.c:3950-3953` |
| QoS 分类（`qos_classify`） | `qos_dscp_map`、`qos_port_map`、`qos_vlan_map`、`qos_subnet_map`、`qos_config_map`、`qos_stats_map` | 命名空间化；覆盖 `qos_` 前缀 | `bpf/modules/qos_classify.bpf.c:55-99`, `user/loader/rswitch_loader.c:3947` |
| 其他模块 | 示例：`dhcp_snoop_config_map`、`sg_config_map`、`lacp_agg_map`、`lldp_neighbor_map`、`stp_port_state_map`、`flow_table_map`、`nat_table`、`tunnel_config_map`、`egress_final_stats` | 按默认规则命名空间化；其中许多前缀不在 loader 清理白名单内 | `bpf/modules/dhcp_snoop.bpf.c:83-108`, `bpf/modules/source_guard.bpf.c:60-84`, `bpf/modules/lacp.bpf.c:62-71`, `bpf/modules/lldp.bpf.c:46-47`, `user/loader/rswitch_loader.c:3942-3959` |
| Veth egress | `voq_egress_devmap`、`veth_egress_config_map`、`veth_egress_stats` | 启用 veth egress 时单独加载；以 `veth_egress_` 开头的 stats/config 名称被前缀覆盖 | `bpf/modules/veth_egress.bpf.c:26-42`, `user/loader/rswitch_loader.c:3062-3070` |

### 4.4 ABI 元数据与 QinQ Value 布局

| 结构 / 字段 | 类型 / 大小 | 含义 | 证据 |
|---|---|---|---|
| `rs_abi_meta.abi_major` | `__u32` / 4 | Loader ABI major，`RS_ABI_VERSION_MAJOR`（2） | `sdk/include/rswitch_abi.h:56`, `sdk/include/rswitch_abi.h:118`, `user/loader/rswitch_loader.c:993-999` |
| `rs_abi_meta.abi_minor` | `__u32` / 4 | Loader ABI minor，`RS_ABI_VERSION_MINOR`（3） | `sdk/include/rswitch_abi.h:57`, `sdk/include/rswitch_abi.h:119`, `user/loader/rswitch_loader.c:995` |
| `rs_abi_meta.capabilities` | `__u32` / 4 | `RS_CAPS_IMPLEMENTED`（`0xfff`：Stage 范围、manifest、pin 命名空间、aux hook、obs opt-out、fail-closed tailcall、QinQ TPID、CVID xlate、inner PCP/DEI、SVID xlate（bit 9，`RS_CAP_QINQ_SVID_XLATE`）、untagged 开通（bit 10，`RS_CAP_QINQ_UNTAG_PROVISION`）、routed 重建（bit 11，`RS_CAP_QINQ_ROUTED_REBUILD`）） | `sdk/include/rswitch_abi.h:76-102`, `user/loader/rswitch_loader.c:996` |
| `rs_abi_meta.reserved` | `__u32` / 4 | 写 0；读取方忽略 | `sdk/include/rswitch_abi.h:121`, `user/loader/rswitch_loader.c:997` |
| `rs_abi_meta.version` | `char[32]` / 32 | `rswitch <major>.<minor>` NUL 结尾字符串，结构体总大小 48 | `sdk/include/rswitch_abi.h:117-123`, `user/loader/rswitch_loader.c:998-999` |
| `rs_qinq_config` | 8 字节 | `s_vlan`、`c_vlan_start`、`c_vlan_end`、`pad` | `sdk/include/rswitch_abi.h:258-263` |
| `rs_qinq_tpid_cfg` | 4 字节 | `outer_tpid`（`__u16`）、`reserved`（`__u16`） | `sdk/include/rswitch_qinq_uapi.h:7` |
| `rs_qinq_untag_cfg` | 6 字节 | `c_vlan`（`__u16`）、`pcp`（`__u8`）、`dei`（`__u8`）、`reserved`（`__u16`）；`c_vlan == 0` 关闭 untagged provisioning | `sdk/include/rswitch_qinq_uapi.h:12-14` |
| `rs_qinq_xlate_key` / `rs_qinq_xlate_val` | 8 字节 / 4 字节 | Key `{ifindex, vid, dir, kind}`（dir 0/1，kind C `0` / S `1`）；Value `{new_vid, reserved}` | `sdk/include/rswitch_qinq_uapi.h:8-11` |

### 4.5 Pipeline Manifest Schema

`/run/rswitch/pipeline_manifest.json` 在 `attach_xdp()` 成功后写入：在 `/run/rswitch` 通过 `mkstemp()` 按 `.pipeline_manifest.json.XXXXXX` 创建临时文件，执行 `fchmod(0644)`、`fflush`、`fsync`，再以 `rename()` 原子发布（`user/loader/rswitch_loader.c:3563-3673`）。成功后 loader 打印 `  Pipeline manifest: /run/rswitch/pipeline_manifest.json`；创建或 rename 失败时只输出 WARN（`user/loader/rswitch_loader.c:3675`, `user/loader/rswitch_loader.c:4481-4483`）。

| 字段 | 类型 | 含义 | 证据 |
|---|---|---|---|
| `schema_version` | number | manifest schema 版本，当前为 `1` | `user/loader/rswitch_loader.c:3583-3584` |
| `generated_at` | string | 由 `time(NULL)` 得到的加载器墙上时钟秒数，编码为十进制字符串 | `user/loader/rswitch_loader.c:3585` |
| `ingress[]` | 对象数组 | 已加载 ingress 模块：`slot`、`name`、`stage`、`prog_id`、`xdp_mode` | `user/loader/rswitch_loader.c:3587-3608` |
| `ingress[].xdp_mode` | string | 任一接口为 generic 时为 `generic`，否则任一接口为 native 时为 `native`，否则 `unknown` | `user/loader/rswitch_loader.c:3551-3561` |
| `egress[]` | 对象数组 | 已加载 egress 模块：`slot`、`name`、`stage`、`prog_id`；egress 条目不输出 `xdp_mode` | `user/loader/rswitch_loader.c:3610-3629` |
| `interfaces[]` | 对象数组 | 已挂载接口：`ifindex`、`name`、`xdp_mode` | `user/loader/rswitch_loader.c:3631-3649` |
| `prog_id` | number | 来自 `bpf_prog_get_info_by_fd()` 的内核程序 ID | `user/loader/rswitch_loader.c:3521-3533`, `user/loader/rswitch_loader.c:3598` |

示例形态：

```json
{
  "schema_version": 1,
  "generated_at": "1760000000",
  "ingress": [
    { "slot": 1, "name": "qinq", "stage": 21, "prog_id": 123, "xdp_mode": "native" }
  ],
  "egress": [
    { "slot": 255, "name": "egress_qinq", "stage": 185, "prog_id": 456 }
  ],
  "interfaces": [
    { "ifindex": 2, "name": "eth0", "xdp_mode": "native" }
  ]
}
```

`remove_pipeline_manifest()` 在 `cleanup()` 中于 XDP detach 与 aux hook teardown 之后删除该文件（`user/loader/rswitch_loader.c:3680-3688`, `user/loader/rswitch_loader.c:4091-4095`）。能力位 `RS_CAP_PIPELINE_MANIFEST` 向外部消费者声明该契约（`sdk/include/rswitch_abi.h:77`）。当前源码树内没有工具读取该文件；它是下游发现契约，且 loader 在热重载期间不会刷新它。

## 5. 配置

### 5.1 Pin 路径与命名约定

| 路径 / 名称模式 | 生产者 | 清理与校验行为 | 证据 |
|---|---|---|---|
| `/sys/fs/bpf/rs_*` | Core dispatcher 与 `rs_` 前缀模块 Map（`rs_mac_table`、`rs_xdp_devmap`、`rs_qinq_*`、`rs_killswitch_*`、`rs_diag_*`、`rs_meta`） | 始终保持扁平；loader 删除任意以 `rs_` 开头的普通文件（含 `rs_qinq_untag_map`）；`scripts/unload.sh` 另有包含 `rs_qinq_untag_map` 的显式列表 | `user/loader/rswitch_loader.c:1294-1295`, `user/loader/rswitch_loader.c:3944`, `scripts/unload.sh:27-35` |
| `/sys/fs/bpf/<namespace>/<map>` | 设置 `settings.map_pin_namespace` 或 `--pin-namespace` 时的非 `rs_` 模块 Map | 通过 `create_pin_dir()` 以权限 `0755` 创建；loader 清理目录内受管名称后调用 `rmdir()`；跳过 `rs_` Map 与 dispatcher Map | `user/loader/rswitch_loader.c:1272-1324`, `user/loader/rswitch_loader.c:4006-4011`, `user/loader/rswitch_loader.c:273-291` |
| Loader 白名单前缀 | `rs_`、`acl_`、`afxdp_`、`qos_`、`voq_`、`voqd_`、`arp_`、`route_`、`mirror_`、`iface_`、`egress_`、`ingress_`、`veth_egress_`，精确名称 `xsks_map`、`qdepth_map` | `is_rswitch_managed_pin_name()` 决定 `unpin_maps_in_dir()` 删除哪些条目；仅考虑 `S_ISREG` 条目 | `user/loader/rswitch_loader.c:3942-3996` |
| 其他模块前缀 | 例如 `dhcp_`、`sg_`、`ct_`、`lacp_`、`lldp_`、`stp_`、`flow_`、`nat_`、`tunnel_`、`sflow_`、`rl_` | 不被 loader 白名单匹配，因此 loader 清理后仍留在 pin 目录或命名空间中 | `user/loader/rswitch_loader.c:3942-3959`, `bpf/modules/dhcp_snoop.bpf.c:83-108`, `bpf/modules/conntrack.bpf.c:86-103` |
| 历史 `qinq_config_map` | 早期未加 `rs_` 前缀的 QinQ config pin | Loader 因不匹配 `rs_` 不会删除；`scripts/unload.sh` 删除 `/sys/fs/bpf/qinq_config_map` 以及一级路径 `/sys/fs/bpf/*/qinq_config_map` | `scripts/unload.sh:37-44`, `docs/development/QinQ_Module.md:171` |
| `scripts/verify_pin_paths.sh` | 运维诊断 | 缺少 `CORE_MAPS` 时脚本失败；缺少 `MODULE_MAPS`（`rs_mac_table`）时输出警告；`OPTIONAL_MAPS` 缺失忽略（包括 `rs_qinq_untag_map`），全部缺失时仅输出提示；标记残留 `/sys/fs/bpf/rswitch` 目录；通过 `bpftool map show` 统计 `rs_` Map | `scripts/verify_pin_paths.sh:25-53`, `scripts/verify_pin_paths.sh:82-103`, `scripts/verify_pin_paths.sh:131-139` |

### 5.2 配置项

| 键 / 宏 | 默认值 | 取值 / 约束 | 证据 |
|---|---|---|---|
| `settings.map_pin_namespace` | 空（扁平 `/sys/fs/bpf`） | 非空字符串，长度至多 63，匹配 `[A-Za-z0-9_-]`；子 profile 缺失时从 `extends` 继承；CLI `--pin-namespace` 覆盖 profile 值 | `user/loader/profile_parser.h:145`, `user/loader/profile_parser.c:107-125`, `user/loader/profile_parser.c:287-291`, `user/loader/profile_parser.c:720-738`, `user/loader/rswitch_loader.c:4324-4328` |
| Loader `--pin-namespace <ns>` | 无 | 相同校验；启动时打印解析后的命名空间；仅作用于非 `rs_` 模块 Map | `user/loader/rswitch_loader.c:4182`, `user/loader/rswitch_loader.c:4267-4272`, `user/loader/rswitch_loader.c:4351-4354` |
| 热重载 `--pin-namespace` / `RSWITCH_PIN_NAMESPACE` | 无 | CLI 优先；选项缺失时读取环境变量；同样遵守 `[A-Za-z0-9_-]` 与长度约束 | `user/reload/hot_reload.c:531-549`, `user/reload/hot_reload.c:1158-1165`, `user/reload/hot_reload.c:1231-1241` |
| `RS_NO_OBS_MAPS` | 未定义 | 编译期宏，省略 observability Map 定义并把 helper 更新编译为空操作；`sdk/include/rswitch_maps.h` 与 `sdk/include/rswitch_helpers.h` 遵守，但 `bpf/core/map_defs.h` 未加保护 | `sdk/include/rswitch_maps.h:270-320`, `sdk/include/rswitch_helpers.h:295-335`, `bpf/core/map_defs.h:257-299` |
| `RS_DEFINE_PIPELINE_MAPS` | 未定义 | 定义宏且未包含 `rswitch_maps.h` 时，`rswitch_helpers.h` 引入 `rswitch_maps.h`，生成具体 pipeline Map 定义而非 extern | `sdk/include/rswitch_helpers.h:257-259` |
| `RS_MAC_TABLE_OWNER` | 未定义 | Owner 模块定义 `rs_mac_table` 并跳过 extern 声明与 MAC helper；当前 Owner 为 `l2learn` | `sdk/include/rswitch_maps.h:216-231`, `sdk/include/rswitch_maps.h:349-373`, `bpf/modules/l2learn.bpf.c:15-17` |
| QinQ profile 键 | 关闭 | `vlan_mode: qinq`、`s_vlan`、`c_vlan_range` 或 `c_vlan_start`/`c_vlan_end`、`outer_tpid`（`0x88A8`、`0x9100`、`0x9200`）、`untagged_c_vlan` / `untagged_pcp` / `untagged_dei`（ABI 2.3；`untagged_c_vlan` 为 0 表示关闭）、`ports:` 条目上的 `c_vlan_translate_in` / `c_vlan_translate_out` 与 `s_vlan_translate_in` / `s_vlan_translate_out`；用于填充 `rs_qinq_config_map`、`rs_qinq_tpid_map`、`rs_qinq_xlate_map`（kind C 与 S）和 `rs_qinq_untag_map` | `user/loader/profile_parser.c:831-1056`, `user/loader/profile_parser.h:52-60`, `user/loader/rswitch_loader.c:1884-1923`, `user/loader/rswitch_loader.c:2025-2090`, `user/loader/rswitch_loader.c:2164-2343` |
| 模块条目 `config` | 无 | 每条目模块 key/value 参数写入 `rs_module_config_map`，在模块加载后写入 | `user/loader/rswitch_loader.c:2362-2412` |
| `aux_xdp_hooks` | 无 | Loader 以 `bpf_object__open_file()` 与 `bpf_object__load()` 加载辅助项目对象；loader 不对这些对象应用 `map_pin_namespace`，teardown 仅 detach 并关闭对象 | `user/loader/aux_hooks.c:139-146`, `user/loader/aux_hooks.c:208-235`, `user/loader/rswitch_loader.c:4485-4487` |
| `rsvlanctl` 运行期编辑 | 实时 Map | `set-qinq`、`del-qinq`、`set-qinq-map`、`del-qinq-map` 需要相应的 `rs_qinq_*` pin（pre-2.3 模块下 `rs_qinq_untag_map` 可选）；`set-qinq` 接受 `--untagged-c-vlan/--untagged-pcp/--untagged-dei`，xlate 命令接受 `--kind c|s`；`list`/`create`/`add-port`/`del-port` 编辑 `rs_vlan_map` 与 `rs_port_config_map` | `user/tools/rsvlanctl.c:105-129`, `user/tools/rsvlanctl.c:496-618`, `user/tools/rsvlanctl.c:737-1012`, `user/tools/rsvlanctl.c:164-363` |

## 6. 生命周期与失败处理

QinQ Map 生命周期：`configure_qinq()` 打开 `rs_qinq_config_map`、`rs_qinq_tpid_map`、`rs_qinq_xlate_map`，以及仅在存在 `untagged_c_vlan != 0` 的 QinQ 端口时打开 `rs_qinq_untag_map`；写入 config、TPID、可选 untag 以及带 `kind` 的 C/S xlate 条目，校验 S 端点与端口 `s_vlan` 的关系，并对 ABI 2.3 特性要求已加载 QinQ 模块的 ABI minor `>= 3`（`qinq` 为 untagged provisioning 与 ingress S 翻译必需；egress S 翻译针对 `egress_qinq`，模块缺失只警告）。Loader 与 `hot_reload` 的共享绑定列表仍为三个共享 Map（`config`、`tpid`、`xlate`）；`rs_qinq_untag_map` 仅入向，清理/卸载列表包含它（`user/loader/rswitch_loader.c:1884-1923`, `user/loader/rswitch_loader.c:1956-2012`, `user/loader/rswitch_loader.c:2032-2090`, `user/loader/rswitch_loader.c:2092-2133`, `user/loader/rswitch_loader.c:2164-2343`, `user/loader/rswitch_loader.c:1217-1233`, `scripts/unload.sh:27-35`）。

### 6.1 启动与清理顺序

1. **解析 profile 并确定命名空间。** Loader 解析 `--profile`，继承 `settings.map_pin_namespace`，应用 `--pin-namespace` 覆盖；校验接口并创建 `/sys/fs/bpf`（`user/loader/rswitch_loader.c:4288-4371`, `user/loader/rswitch_loader.c:4324-4328`）。
2. **发现模块并校验依赖。** `discover_modules()` 扫描 `build/bpf` 并按 profile 过滤；`validate_dependencies()` 在任何 Map 创建前拒绝缺失或循环依赖（`user/loader/rswitch_loader.c:4375-4384`, `user/loader/rswitch_loader.c:546-556`, `user/loader/rswitch_loader.c:707-718`）。
3. **加载 Core 程序。** Dispatcher 以 `pin_root_path = /sys/fs/bpf` 打开并 pin `rs_meta` 与共享 Core Map；egress core 不使用自定义 pin root，清空 `rs_progs` pin path，复用兼容的 dispatcher Map，并保留自己的 `XDP_DEVMAP` `rs_progs` FD（`user/loader/rswitch_loader.c:834-952`）。
4. **发布 `rs_meta`。** `publish_abi_meta()` 在任意模块加载前向 `rs_meta[0]` 写入 ABI 2.3 与能力位；失败只输出警告（`user/loader/rswitch_loader.c:982-1010`, `user/loader/rswitch_loader.c:4392`）。
5. **解析 pinned FD。** `get_pinned_maps()` 从扁平 `/sys/fs/bpf` 路径打开共享 Map FD，失败时回退到 dispatcher 对象（`user/loader/rswitch_loader.c:1013-1131`, `user/loader/rswitch_loader.c:4395`）。
6. **加载 ingress 模块。** `load_modules()` 按 Stage 排序，保证 Owner 模块先加载；ingress 对象以 pin root 打开，调用 `reuse_shared_maps()`，对非 `rs_` Map 应用命名空间 pin path，然后 load（`user/loader/rswitch_loader.c:1378-1506`, `user/loader/rswitch_loader.c:1453-1472`）。
7. **加载 egress 模块并绑定 QinQ Map。** Egress 对象不使用 pin root 打开，清空 `rs_progs` pin path 并复用 egress core `rs_progs`，通过 `reuse_fd` 把三个共享 `rs_qinq_*` Map（`config`、`tpid`、`xlate`）绑定到 pinned ingress 实例，复用其他共享数据 Map 并应用命名空间路径；`rs_qinq_untag_map` 仅入向且不绑定；缺失共享 QinQ pin 会中止加载（`user/loader/rswitch_loader.c:1391-1469`, `user/loader/rswitch_loader.c:1426-1432`）。
8. **填充配置 Map。** `build_prog_array()` 填充 ingress 与 egress 槽位及 `rs_prog_chain`；随后 loader 写入模块配置、端口、通过 `configure_qinq()` 写入 QinQ Map（config、TPID、带 kind 的 xlate 以及可选 untag provisioning）、默认 VLAN membership、observability 配置、诊断目标与 devmap（`user/loader/rswitch_loader.c:1509-1680`, `user/loader/rswitch_loader.c:2164-2343`, `user/loader/rswitch_loader.c:4432-4462`）。
9. **挂载并发布 manifest。** `attach_xdp()` 挂载 dispatcher；`write_pipeline_manifest()` 原子写入 JSON；随后应用 aux hook、启动管理 veth 与 VOQd；lifecycle 状态在构建 pipeline 前恢复，在关闭时保存（`user/loader/rswitch_loader.c:4476-4501`, `user/loader/rswitch_loader.c:4430`, `user/loader/rswitch_loader.c:4523`, `user/loader/rswitch_loader.c:4205-4211`）。
10. **清理。** 收到信号或初始化失败时，`cleanup()` 停止 VOQd、拆除管理 veth、刷新 TX 队列、detach XDP、teardown aux hook、删除 manifest、关闭 FD 与对象、在 `/sys/fs/bpf` 与命名空间目录中 unpin 受管名称（包括 `rs_qinq_untag_map`），并删除命名空间目录（`user/loader/rswitch_loader.c:4017-4134`, `user/loader/rswitch_loader.c:4518-4546`）。

```mermaid
sequenceDiagram
    participant OP as Operator
    participant LD as rswitch_loader
    participant BPF as bpffs /run
    OP->>LD: profile + --pin-namespace
    LD->>BPF: create /sys/fs/bpf and namespace dir
    LD->>BPF: load dispatcher (pin rs_meta + shared rs_*)
    LD->>BPF: publish rs_meta[0]
    LD->>BPF: load ingress modules (reuse_fd + namespace)
    LD->>BPF: load qinq (pins rs_qinq_config/tpid/xlate + rs_qinq_untag_map)
    LD->>BPF: load egress modules (bind 3 shared rs_qinq_* by reuse_fd)
    LD->>BPF: write port, module, QinQ, VLAN, obs, devmap maps
    LD->>BPF: attach XDP, write pipeline_manifest.json atomically
    OP->>BPF: rsvlanctl / hot_reload runtime updates
    LD->>BPF: cleanup: unlink manifest, unpin managed files, rmdir namespace
```

### 6.2 热重载顺序

1. **解析 Map FD。** `ensure_rs_progs_fd()` 打开 pinned `/sys/fs/bpf/rs_progs`，除非传入 `-p`；同时打开 `rs_prog_chain`（`user/reload/hot_reload.c:115-140`）。
2. **定位目标槽位。** `find_module_slot()` 扫描 pinned `rs_progs` 的 `0..255` 槽位并按 XDP 程序名匹配；以槽位阈值 `128` 推导 Hook（`user/reload/hot_reload.c:459-498`, `user/reload/hot_reload.c:454-457`）。
3. **校验替换对象。** `read_module_metadata()` 读取 `.rodata.mod`，要求 ABI major 相等且 minor 不大于平台；`verify_module_before_swap()` 校验名称与 Hook，以 pin root 打开，应用命名空间与 egress QinQ 绑定，并加载对象（`user/reload/hot_reload.c:143-235`, `user/reload/hot_reload.c:653-732`）。
4. **Dry-run 与 verify。** `--dry-run` 在预校验后停止且不修改 `rs_progs`；`verify <stages...>` 检查已加载程序的 Stage 元数据且不修改 Map（`user/reload/hot_reload.c:727-737`, `user/reload/hot_reload.c:396-416`）。
5. **原子交换与回滚。** `atomic_module_swap()` 以 `BPF_ANY` 更新 `rs_progs[slot]`，回读 prog ID，读到不同值时恢复旧 FD（`user/reload/hot_reload.c:734-769`）。
6. **关闭并记录。** 仅在验证成功后关闭旧对象；失败时输出 `RELOAD <module> FAILED` 日志并尝试打开 `rs_event_bus`（`user/reload/hot_reload.c:418-440`, `user/reload/hot_reload.c:827-854`）。
7. **进程退出。** `hot_reload` 为短生命周期工具，执行单条命令后退出；pipeline 状态、manifest 与 pin 由长期运行的 loader 持有，重载工具不改变它们（`user/reload/hot_reload.c:1246-1281`）。

### 6.3 失败处理

| 失败场景 | 行为 | 证据 |
|---|---|---|
| `rs_meta` 缺失或写入失败 | 仅输出警告；loader 继续加载模块，因为数据面不读取该 Map | `user/loader/rswitch_loader.c:988-1005` |
| 命名空间路径存在但不是目录 | `create_pin_dir()` 输出错误，loader 中止 | `user/loader/rswitch_loader.c:275-291`, `user/loader/rswitch_loader.c:1299-1302` |
| 命名空间 pin 路径过长或 `set_pin_path` 失败 | 关闭对象后以包含 Map 名的错误中止模块加载 | `user/loader/rswitch_loader.c:1305-1317`, `user/loader/rswitch_loader.c:1465-1469` |
| `egress_qinq` 缺少 ingress `qinq` pin | `bind_egress_qinq_map()` 输出 `egress_qinq requires the qinq ingress module in the profile` 并返回 `-1`，中止加载；`rs_qinq_untag_map` 不在共享绑定列表中 | `user/loader/rswitch_loader.c:1251-1257`, `user/loader/rswitch_loader.c:1426-1432` |
| profile 配置 QinQ 端口但缺少 `rs_qinq_config_map` 或 `rs_qinq_tpid_map` | `configure_qinq()` 以缺失 Map 名报错并触发 cleanup | `user/loader/rswitch_loader.c:2224-2261`, `user/loader/rswitch_loader.c:4444-4447` |
| QinQ 翻译条目超过 `RS_MAX_QINQ_XLATES` | 在打开 Map 前由 profile 检查拒绝；`write_qinq_port()` 在累计超限时也返回 `E2BIG` | `user/loader/rswitch_loader.c:2206-2210`, `user/loader/rswitch_loader.c:2079-2082` |
| 请求 QinQ untag provisioning 或 S-VLAN 翻译但模块早于 ABI 2.3 | `qinq_require_abi_minor()` 在任何 Map 写入前拒绝：`qinq` 用于 untagged provisioning 与 ingress S 翻译，已加载的 `egress_qinq` 用于 egress S 翻译；缺失 `egress_qinq` 只告警 | `user/loader/rswitch_loader.c:2092-2133`, `user/loader/rswitch_loader.c:2231-2250` |
| QinQ S-VLAN 翻译端点与端口 `s_vlan` 不一致 | `validate_port_xlates()` 拒绝 ingress S 条目 `to != s_vlan` 以及 egress S 条目 `from != s_vlan` | `user/loader/rswitch_loader.c:1956-2012` |
| 配置了 untagged provisioning 但缺少 `rs_qinq_untag_map` | `configure_qinq()` 以缺失 untag Map 名报错并触发 cleanup | `user/loader/rswitch_loader.c:2275-2287`, `user/loader/rswitch_loader.c:4444-4447` |
| manifest 目录、临时文件、写入或 rename 失败 | 仅输出警告；loader 继续运行 | `user/loader/rswitch_loader.c:3545-3549`, `user/loader/rswitch_loader.c:3651-3672`, `user/loader/rswitch_loader.c:4481-4483` |
| 热重载 ABI、名称、Hook、verifier 或打开失败 | 预校验失败且不交换；旧模块保持生效 | `user/reload/hot_reload.c:199-224`, `user/reload/hot_reload.c:665-725` |
| 热重载回读不匹配 | 把旧 FD 恢复到槽位并关闭新对象 | `user/reload/hot_reload.c:761-769` |
| `unpin_maps_in_dir()` unlink 失败 | 输出警告并累加失败计数；清理继续 | `user/loader/rswitch_loader.c:3984-3991` |
| Map 已创建后 loader 初始化失败 | 失败路径调用 `cleanup()`，删除 manifest、unpin 受管文件并关闭对象 | `user/loader/rswitch_loader.c:4387-4401`, `user/loader/rswitch_loader.c:4433-4483` |

## 7. 可观测性

| 观测面 | 内容 | 使用方式 | 证据 |
|---|---|---|---|
| Pinned Map dump | 所有 pinned Map 内容与形态 | `bpftool map dump pinned /sys/fs/bpf/<name>`；`bpftool map show pinned /sys/fs/bpf/rs_progs` | `user/loader/rswitch_loader.c:1013-1062`, `test/integration/test_rsvlanctl_qinq.sh:92-127` |
| Pin 路径检查 | 必选 Core Map、可选模块 Map、扁平名称、历史目录检查 | `sudo ./scripts/verify_pin_paths.sh` | `scripts/verify_pin_paths.sh:25-53`, `scripts/verify_pin_paths.sh:96-121` |
| Pipeline manifest | 已加载 ingress/egress 槽位、Stage、prog ID、接口模式 | 读取 `/run/rswitch/pipeline_manifest.json`；干净关闭后文件不存在 | `user/loader/rswitch_loader.c:3535-3678`, `user/loader/rswitch_loader.c:4095` |
| `rs_meta` 发现 | ABI major/minor、能力掩码、版本字符串 | `bpftool map dump pinned /sys/fs/bpf/rs_meta`；loader 发布时打印 `ABI meta: ...` | `bpf/core/dispatcher.bpf.c:39-45`, `user/loader/rswitch_loader.c:1007-1008` |
| Loader lifecycle 日志 | unpin 名称、manifest 删除、错误、命名空间解析 | Loader 标准输出与 `RS_LOG_*` 消息 | `user/loader/rswitch_loader.c:3989-4013`, `user/loader/rswitch_loader.c:3682-3686`, `user/loader/rswitch_loader.c:4351-4354` |
| 热重载诊断 | 交换结果、verify Stage 状态、已加载模块列表 | `sudo ./build/hot_reload reload <module> --dry-run`；`list`；`verify <stages...>`；包装脚本 `scripts/hot-reload.sh` | `user/reload/hot_reload.c:396-416`, `user/reload/hot_reload.c:1001-1081`, `scripts/hot-reload.sh:152-169` |
| QinQ Map 检查 | 每端口配置、TPID、翻译条目（kind C/S）、untagged provisioning（c_vlan/pcp/dei） | `rsvlanctl show-qinq`、`rsvlanctl show-qinq-map [ifname]` | `user/tools/rsvlanctl.c:620-701`, `user/tools/rsvlanctl.c:833-886` |

## 8. 测试

| 测试 | 范围 | 命令 / 位置 | 预期结果 |
|---|---|---|---|
| QinQ profile parser 单元 | 单元 | `test/unit/test_profile_parser.c:489-940`, `test/unit/test_profile_parser.c:950-976`, `test/unit/test_profile_parser.c:1051-1652`；通过 `test/unit/run_tests.sh` 运行 | TPID 取值、C-VLAN 与 S-VLAN xlate 语法、`untagged_*` 键、port defaults 与随附的 `l2-qinq.yaml` 按声明解析；没有测试覆盖 `map_pin_namespace` 校验 |
| QinQ ingress Map 形态 | 单元 | `test/unit/test_qinq.c:320-348`, `test/unit/test_qinq.c:2107-2743`；`sudo ./test/unit/run_tests.sh` | `rs_qinq_config_map`、`rs_qinq_tpid_map`、`rs_qinq_xlate_map`、`rs_qinq_untag_map` 存在，类型为 HASH 且 key/value 大小符合预期；运行期用例覆盖 TPID、C/S 翻译与来自 `rs_qinq_untag_map` 的 untagged provisioning |
| `egress_qinq` Map 形态与往返 | 单元 | `test/unit/test_egress_qinq.c:127-187`, `test/unit/test_egress_qinq.c:191-241`, `test/unit/test_egress_qinq.c:310-363`；`test/unit/run_tests.sh:95-100` | `egress_qinq` 对象加载成功，共享 Map 形态符合预期，不定义 `rs_qinq_untag_map`，TPID 与 kind C/S xlate 条目可按 UAPI 布局往返 |
| `rsvlanctl` QinQ Map 编辑 | 集成，需 root、bpftool、私有 bpffs | `make test-qinq-cli`；`test/integration/test_rsvlanctl_qinq.sh:194-466` | `set-qinq` 带 TPID 与 untagged 选项写入 config、TPID 和 `rs_qinq_untag_map` 条目；`set-qinq-map`/`del-qinq-map`/`show-qinq-map` 处理 kind C 与 S；`del-qinq` 删除 config、TPID、untag 及两种 xlate kind 并重置 `vlan_mode` |
| QinQ egress 重定向 | 集成，需 root 与 veth | `make test-qinq-e2e`；`Makefile:616-618`；`test/integration/test_qinq_egress_redirect.c:1-77` | 36 个向量、685 条断言全部通过：真实 devmap 重定向覆盖 TPID、C/S 翻译、PCP/DEI 与 routed/stripped 重建；case 3 期望 outer PCP 5 且保留 wire tag 的 inner PCP 1，与 ABI 2.3 一致 |
| 热重载冒烟 | 集成 | `test/integration/test_hotreload.sh:16-54` | 二进制存在、help/usage 可用、dry-run 路径可达；没有真实槽位交换测试 |
| Map pin 脚本 | 手工诊断 | `sudo ./scripts/verify_pin_paths.sh` | Core Map 全部找到且无残留 `/sys/fs/bpf/rswitch`；可选 Map（包括 `rs_qinq_untag_map`）仅作提示 |
| Loader Map 生命周期、命名空间、manifest、`rs_meta`、unpin | 覆盖缺口 | 当前源码树没有专项单元或集成测试 | 仅支持手工 `bpftool` 与 manifest 检查；这些行为没有自动回归测试 |

## 9. 已知限制

- Egress QinQ 绑定列表在 loader 与热重载中硬编码为三个共享 `rs_qinq_*` Map（`rs_qinq_config_map`、`rs_qinq_tpid_map`、`rs_qinq_xlate_map`），并有意排除仅入向的 `rs_qinq_untag_map`；未来新增跨模块共享 Map 时必须显式更新列表（`user/loader/rswitch_loader.c:1217-1233`, `user/reload/hot_reload.c:607-613`）。
- 命名空间隔离仅作用于非 `rs_` 模块 Map；`rs_*` Map（包括 `rs_qinq_*`、`rs_mac_table`、`rs_xdp_devmap`、`rs_killswitch_*`）保持扁平，不按项目隔离（`user/loader/rswitch_loader.c:1285-1297`, `user/loader/rswitch_loader.c:3942-3959`）。
- Loader 清理使用前缀白名单，忽略其他前缀，例如 `dhcp_`、`sg_`、`ct_`、`lacp_`、`lldp_`、`stp_`、`flow_`、`nat_`、`tunnel_`、`sflow_`、`rl_`；命名空间 `rmdir()` 返回值被忽略，且 loader 不删除历史 `qinq_config_map` pin（仅 `scripts/unload.sh` 删除）。`rs_qinq_untag_map` 由 `rs_` 前缀规则及 `scripts/unload.sh` 显式列表删除（`user/loader/rswitch_loader.c:3942-3959`, `user/loader/rswitch_loader.c:4006-4011`, `scripts/unload.sh:27-44`）。
- 启动时不会清理既有 pin；兼容的 pinned Map 由 `reuse_shared_maps()` 或 libbpf 按名称复用，因此旧状态可能跨重启保留；同路径下不兼容的陈旧 pin 会导致 `bpf_object__load()` 失败而不是被重置（`user/loader/rswitch_loader.c:1146-1186`, `user/loader/rswitch_loader.c:1472-1479`, `user/loader/rswitch_loader.c:4369-4401`）。
- 热重载只操作 pinned `/sys/fs/bpf/rs_progs`，而 egress pipeline 使用 loader 捕获的独立私有未 pin `rs_progs` FD；因此在正常 loader 配置下无法通过 pinned Map 定位 egress 槽位，`unload` 删除的 key 是声明的 `desc.stage` 而非解析得到的槽位（`user/loader/rswitch_loader.c:875-952`, `user/loader/rswitch_loader.c:1414-1423`, `user/reload/hot_reload.c:864-949`）。
- 热重载解析 `rs_prog_chain` FD 但从不读写；`list` 扫描内核中全部已加载 XDP 程序而非 `rs_progs` 槽位；`bind_egress_qinq_map()` 对三个共享 Map 打开扁平 `/sys/fs/bpf/<name>` 而无命名空间回退，并忽略 `rs_qinq_untag_map`，目前因 QinQ 名均以 `rs_` 开头且 untag 仅入向才不受影响（`user/reload/hot_reload.c:91`, `user/reload/hot_reload.c:618-651`, `user/reload/hot_reload.c:1001-1081`）。
- `RS_NO_OBS_MAPS` 在 `sdk/include/rswitch_maps.h` 与 helper 主体中生效，但 `bpf/core/map_defs.h` 无条件下定义全部五个 observability Map，且 `rs_obs_cfg_map` 未像 SDK 头文件那样设置 `BPF_F_MMAPABLE`（`bpf/core/map_defs.h:257-299`, `sdk/include/rswitch_maps.h:270-320`）。
- `scripts/verify_pin_paths.sh` 的可选 Map 名称存在陈旧项（`acl_rules`、`acl_rule_order`、`mirror_stats` 等），与当前模块 Map（`acl_5tuple_map`、`acl_stats_map`、`mirror_session_stats`、`mirror_filter_rules`）不一致；未检查 observability、killswitch、诊断、模块统计或命名空间 Map，且仅通过旧 `/sys/fs/bpf/rswitch` 目录检查残留；它已在 `OPTIONAL_MAPS` 中列出 `rs_qinq_untag_map`（`scripts/verify_pin_paths.sh:38-53`, `bpf/modules/acl.bpf.c:89-257`, `bpf/modules/mirror.bpf.c:133-183`）。
- 历史文档中的部分名称在当前源码树中不存在：`rs_stats_snapshot` 与 `rs_progs_egress` 均不存在；统计 Map 是 `rs_stats_map` 与 `rs_module_stats_map`，egress 使用私有 `rs_progs` FD，`rs_vlan_members` 是 Map Value 结构体而非 Map（`bpf/core/map_defs.h:172-245`, `user/loader/rswitch_loader.c:942-952`）。
- 历史 SDK 头文件中的尺寸常量不一致：`sdk/include/uapi.h:26` 仍写 `RS_MAX_INTERFACES 64`，而 `bpf/core/uapi.h:26` 与 `sdk/include/rswitch_abi.h:235` 定义为 256，Core Map 定义使用 256。`bpf/core/map_defs.h:194-198` 仍注释 `rs_xdp_devmap` 无需 pin，但 `lastcall` 实际以 `LIBBPF_PIN_BY_NAME` pin 该 Map。
- 辅助 XDP hook 以默认 libbpf pin root 加载外部项目对象且不应用 `map_pin_namespace`；teardown 仅 detach 并关闭对象，不 unpin 这些对象创建的 Map（`user/loader/aux_hooks.c:139-146`, `user/loader/aux_hooks.c:208-235`）。
- Manifest 当前没有源码树内读取方，热重载期间不刷新，egress 条目缺少 `xdp_mode`；`generated_at` 输出为字符串而非 JSON number（`user/loader/rswitch_loader.c:3585`, `user/loader/rswitch_loader.c:3610-3629`）。
- 历史文档漂移：`docs/development/MAP_PINNING.md` 列出不存在的 `rs_progs_egress` 且未记录 `map_pin_namespace`；`docs/development/Platform_Architecture.md` 与 `docs/development/API_Reference.md` 的 Map 列表不完整，已在 `docs/spec/SUPERSEDED_MAP.md:25`、`docs/spec/SUPERSEDED_MAP.md:17`、`docs/spec/SUPERSEDED_MAP.md:21` 跟踪。

## 10. 参考

- 历史文档（见 `docs/spec/SUPERSEDED_MAP.md`）：`docs/development/MAP_PINNING.md`、`docs/development/Hot_Reload.md`、`docs/development/Distributed_State_Sync.md`、`docs/development/Platform_Architecture.md`、`docs/development/API_Reference.md`、`docs/development/API_Reference_Generated.md`、`docs/development/Module_Developer_Guide.md`、`docs/development/QinQ_Module.md`、`docs/development/Aux_XDP_Hooks.md`。
- Core Map 与 pipeline 源码：`bpf/core/map_defs.h`、`bpf/core/uapi.h`、`bpf/core/dispatcher.bpf.c`、`bpf/core/egress.bpf.c`、`bpf/diag/diag_common.h`。
- 模块 Map 源码：`bpf/modules/qinq_map.h`、`bpf/modules/qinq.bpf.c`、`bpf/modules/egress_qinq.bpf.c`、`bpf/modules/l2learn.bpf.c`、`bpf/modules/lastcall.bpf.c`、`bpf/modules/killswitch.bpf.c`、`bpf/modules/acl.bpf.c`、`bpf/modules/afxdp_redirect.bpf.c`、`bpf/modules/mirror.bpf.c`、`bpf/modules/route.bpf.c`、`bpf/modules/qos_classify.bpf.c`。
- SDK 头文件：`sdk/include/rswitch_maps.h`、`sdk/include/rswitch_helpers.h`、`sdk/include/rswitch_abi.h`、`sdk/include/rswitch_qinq_uapi.h`、`sdk/include/rswitch_killswitch.h`。
- Loader、重载、工具与脚本：`user/loader/rswitch_loader.c`、`user/loader/profile_parser.c`、`user/loader/profile_parser.h`、`user/loader/aux_hooks.c`、`user/reload/hot_reload.c`、`user/tools/rsvlanctl.c`、`scripts/unload.sh`、`scripts/verify_pin_paths.sh`、`scripts/hot-reload.sh`。
- 相关规范文档：[01. 总体架构](01-OVERALL-ARCHITECTURE.md)、[02. 数据平面与 XDP 流水线](02-DATA-PLANE-XDP-PIPELINE.md)、[03. ABI 与模块接口](03-ABI-AND-MODULE-INTERFACE.md)、[05. 模块目录与 Stage 编排](05-MODULE-CATALOG-AND-STAGES.md)、[06. 配置与 Profile Schema](06-CONFIGURATION-AND-PROFILE-SCHEMA.md)、[11. QinQ 模块](11-QINQ-MODULE.md)、[12. Aux XDP Hook 与扩展机制](12-AUX-XDP-HOOKS-AND-EXTENSIONS.md)。
