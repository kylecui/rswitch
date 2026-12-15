# 10. 故障排查与已知问题（`2.2.0`）

> **权威基线**：`VERSION = 2.2.0`（`f25a15d`）
> **主要源码边界**：`user/loader/rswitch_loader.c`、`user/loader/profile_parser.c`、`user/reload/hot_reload.c`、`user/voqd/voqd.c`、`user/voqd/state_ctrl.c`、`bpf/core/afxdp_common.h`、`bpf/core/dispatcher.bpf.c`、`bpf/core/egress.bpf.c`、`bpf/modules/*.bpf.c`、`bpf/modules/qinq_map.h`、`user/killswitch/rs_killswitch_watchdog.c`、`user/mgmt/mgmtd.c`、`user/tools/rsdiag.c`、`sdk/include/rswitch_abi.h`、`sdk/include/rswitch_helpers.h`、`sdk/include/rswitch_killswitch.h`、`scripts/*.sh`、`etc/systemd/*.service`、`Makefile`、`test/unit/*`、`test/integration/*`、`docs/development/DEGRADATION.md`、`docs/development/Dev_Safety_Mechanism.md`、`docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md`
>
> **唯一数据源**：当前仓库源码（`file:line`）；历史文档映射见 `docs/spec/SUPERSEDED_MAP.md`。

---

**证据约定**：源码引用使用行内 `path/to/file.c:123` 或区间 `path/to/file.c:123-145`。每条行为结论都必须可追溯到当前源码树；若代码与历史文档冲突，以源码与本规范为准。

## 1. 概述

本文档是 `2.2.0` 源码树面向运维人员与开发者的恢复指南。它把症状映射到可能原因、诊断命令、源码证据与修复方式，覆盖构建、Loader 启动、XDP attach 与模式选择、丢包与 tail-call 排查、pin 生命周期、热重载、Profile 继承、VOQd 降级、管理面认证、systemd 与 watchdog 行为，以及开发用 killswitch。文档同时列出当前限制，并纠正历史文档中的过时描述。

任务说明中提到的 `docs/troubleshooting/Troubleshooting.md` 并不存在。权威的历史排错文档是 `docs/usage/Troubleshooting.md`（`docs/spec/SUPERSEDED_MAP.md:47`、`docs/spec/SUPERSEDED_MAP.md:59`）。

| 排查原则 | 规则 | 证据 |
|---|---|---|
| 源码优先 | 历史叙述与 `file:line` 冲突时，以源码和本规范为准 | `docs/spec/SUPERSEDED_MAP.md:59-61` |
| 确认实际生效状态 | attach 成功不等于模式正确；检查 `bpftool net` 与 `ip -d link` | `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:362-374` |
| 停止竞争 Loader | 扁平 `rs_*` pin 与全局清理在多个 Loader 之间共享 | `user/loader/rswitch_loader.c:1287-1294`、`user/loader/rswitch_loader.c:3712-3784` |
| 清理前保留证据 | 在 `unload.sh` 或 `rm` 前读取 `rs_meta`、manifest、丢包统计与日志 | `user/loader/rswitch_loader.c:1025-1061`、`user/loader/rswitch_loader.c:3305-3448`、`user/tools/rsdiag.c:562-576` |
| 破坏性测试先告警 | 单元测试 Runner 会停止服务并清空 `/sys/fs/bpf/*` | `test/unit/run_tests.sh:19-30`、`test/unit/run_tests.sh:55-58` |

## 2. 架构

排错流程按构建期、加载期、attach 期与运行期划分故障域。每个故障域都有主要证据来源，避免把驱动或 pin 问题误判为转发逻辑问题。

```mermaid
flowchart LR
    A["Symptom"] --> B{"Failure domain"}
    B -->|build| C["make / vmlinux / compiler guards"]
    B -->|startup| D["loader logs / discovery / ABI / profile"]
    B -->|attach| E["bpftool net / ip -d link / xdp_devmap_xmit"]
    B -->|datapath| F["drop stats / manifest / rsdiag"]
    B -->|runtime services| G["systemctl / journald / mgmtd / killswitch"]
    C --> H["Fix and rebuild"]
    D --> H
    E --> H
    F --> H
    G --> H
```

| 故障域 | 首要证据 | 关键源码 |
|---|---|---|
| 构建与 ABI 布局 | 编译错误、弃用告警、`_Static_assert` | `Makefile:126-146`、`sdk/include/rswitch_abi.h:119`、`sdk/include/rswitch_abi.h:336-339` |
| Profile 与模块选择 | Loader stdout 与 `--verbose` 发现日志 | `user/loader/rswitch_loader.c:601-697`、`user/loader/rswitch_loader.c:4058-4098` |
| ABI 协商 | `ABI REJECT` 或 `ABI accept` 日志 | `user/loader/rswitch_loader.c:377-399` |
| Stage 与依赖校验 | `Stage conflict`、`requires`、`Dependency cycle` | `user/loader/rswitch_loader.c:522-543`、`user/loader/rswitch_loader.c:727-789` |
| XDP attach 与模式 | Loader attach 日志、`bpftool net show dev`、`ip -d link show` | `user/loader/rswitch_loader.c:3460-3493`、`user/loader/rswitch_loader.c:3281-3288` |
| Tail call 与丢包 | `rs_drop_stats_map`、`rsdiag dump --view reason`、manifest | `sdk/include/rswitch_helpers.h:486-536`、`user/tools/rsdiag.c:837-924` |
| 运行期服务 | `systemctl status`、`journalctl -u <unit>`、`voqd_state_map` | `etc/systemd/rswitch.service:1-27`、`user/voqd/state_ctrl.c:315-344` |

## 3. 接口

### 3.1 运维与诊断接口

| 接口 | 方向 | 契约 | 证据 |
|---|---|---|---|
| `rswitch_loader` CLI | 运维到 Loader | `-i/--ifaces`、`-m/--mode`、`-p/--profile`、`--pin-namespace`、`-v`、`-h`；`--ifaces` 必填 | `user/loader/rswitch_loader.c:4013-4052`、`user/loader/rswitch_loader.c:4100-4110` |
| `rswitch_loader` verbose 发现 | Loader 到 stdout | 输出 Profile、发现的模块、Stage、依赖与已加载模块 | `user/loader/rswitch_loader.c:647-677`、`user/loader/rswitch_loader.c:4058-4068` |
| `hot_reload` CLI | 运维到热重载工具 | `reload`、`unload`、`list`、`verify`；选项 `-p`、`--pin-namespace`、`-n/--dry-run`、`-v` | `user/reload/hot_reload.c:1084-1117`、`user/reload/hot_reload.c:1119-1283` |
| `scripts/hot-reload.sh` | 运维包装脚本 | 用 `bpftool` 查找 `rs_progs` FD，再调用 `build/hot_reload` | `scripts/hot-reload.sh:65-87`、`scripts/hot-reload.sh:152-169` |
| `rsdiag` | 运维到诊断工具 | `start` 选择程序，`status`，`dump --view matrix`，`dump --view reason`，`dump --view diff`，`dump --diag-live` | `user/tools/rsdiag.c:562-576`、`user/tools/rsdiag.c:1158-1174` |
| `rsdiag` drop reason 视图 | 工具到 `rs_drop_stats_map` | 按 reason、stage、module 聚合 per-CPU 丢包计数；`--top N` 限制行数 | `user/tools/rsdiag.c:837-924` |
| `/run/rswitch/pipeline_manifest.json` | Loader 到工具 | 原子写入的 JSON manifest，含 schema version、ingress、egress 与 interfaces | `user/loader/rswitch_loader.c:3305-3448` |
| `/sys/fs/bpf/rs_meta` | Loader 到工具 | 单条目 `rs_abi_meta` map，含 ABI 版本与 capability 位 | `sdk/include/rswitch_abi.h:111-119`、`user/loader/rswitch_loader.c:974-1010` |
| `scripts/unload.sh` | 运维清理 | 从接口 detach XDP，删除列出的 pin，删除历史 `qinq_config_map` | `scripts/unload.sh:14-44` |
| `scripts/verify_pin_paths.sh` | 运维校验 | 检查 core map、optional map、历史 `/sys/fs/bpf/rswitch` 目录与 `bpftool` 计数 | `scripts/verify_pin_paths.sh:25-52`、`scripts/verify_pin_paths.sh:95-137` |
| `systemctl` 单元 | 运维到服务 | `rswitch.service`、`rswitch-mgmtd.service`、`rswitch-mgmt-sshd.service`、`rswitch-killswitch.service`、`rswitch-watchdog.service` | `etc/systemd/rswitch.service:1-27`、`etc/systemd/rswitch-killswitch.service:1-16` |
| 管理 API | 客户端到 mgmtd | `/api/auth/login`、`/api/auth/logout`、session cookie `rs_session`；启用认证后其他 API 需认证 | `user/mgmt/mgmtd.c:6403-6415`、`user/mgmt/mgmtd.c:900-979` |
| Killswitch trigger 脚本 | 运维到设备 | 将单个 32 字节 key 作为 UDP payload 发送到默认端口 19999 | `scripts/rswitch-killswitch-trigger.sh:44-102` |
| `scripts/rswitch_diag.sh` | 运维便捷脚本 | 启动诊断脚本，但硬编码 `enp3s0` 至 `enp5s0` 与 `rc-local.service` | `scripts/rswitch_diag.sh:33-44`、`scripts/rswitch_diag.sh:65-71`、`scripts/rswitch_diag.sh:102-105` |

### 3.2 错误与边界接口

| 接口 | 方向 | 契约 | 证据 |
|---|---|---|---|
| `rs_record_drop(ctx, rctx, reason)` | 模块调用 | 设置 `drop_reason` 与 `action = XDP_DROP`；未定义 `RS_NO_OBS_MAPS` 时递增 `rs_drop_stats_map` 与 `rs_obs_stats_map` | `sdk/include/rswitch_helpers.h:486-536` |
| `RS_IS_PIPELINE_ACTIVE()` | 模块调用 | 对 `rs_ctx_map` 做零 key 查找；pipeline 缺失或未初始化时返回 false | `sdk/include/rswitch_helpers.h:344-353` |
| `RS_TAIL_CALL_NEXT` / `RS_TAIL_CALL_EGRESS` | 模块调用 | 限制 `call_depth < 32`；ingress 递增 `next_prog_id`；egress 在 `rs_prog_chain` 查下一 slot | `sdk/include/rswitch_helpers.h:355-382` |
| `RS_TAIL_CALL_NEXT_OR_DROP` / `RS_TAIL_CALL_EGRESS_OR_DROP` | 模块调用 | tail call 失败时记录 `RS_DROP_TAILCALL_FAIL` 并返回 `XDP_DROP` | `sdk/include/rswitch_helpers.h:538-558` |
| Dispatcher tail-call 回退 | 核心 XDP ingress | 无 pipeline 时 `XDP_PASS`；首个 tail call 失败时记录 `RS_DROP_TAILCALL_FAIL` 并返回 `XDP_DROP` | `bpf/core/dispatcher.bpf.c:255-285` |
| Egress core 回退 | 核心 XDP egress | egress chain 缺失或 egress tail call 失败时返回 `XDP_PASS` | `bpf/core/egress.bpf.c:135-161` |
| QinQ owner 绑定 | Loader 加载前 | `egress_qinq` 将 `rs_qinq_*` 绑定到已 pin 的 ingress 实例；缺 pin 时模块加载失败 | `user/loader/rswitch_loader.c:1239-1267`、`user/loader/rswitch_loader.c:1423-1429` |
| 热重载 ABI 门禁 | 热重载 swap 前 | 加载对象前拒绝 major 不匹配与更新的 minor | `user/reload/hot_reload.c:199-224` |
| Killswitch 状态锁存 | BPF 到 watchdog | 单调 action 锁存，不丢包，始终继续 pipeline | `bpf/modules/killswitch.bpf.c:59-69`、`bpf/modules/killswitch.bpf.c:115-117` |

## 4. 数据结构

| 结构 / 字段 | 类型 / 大小 | 含义 | 证据 |
|---|---|---|---|
| `rs_ctx.error` | `__u32` | 内部错误码，0 表示无错误；由模块与 dispatcher 设置 | `sdk/include/rswitch_abi.h:323-325` |
| `rs_ctx.drop_reason` | `__u32` | 最近记录的丢包原因；`0` 表示无 | `sdk/include/rswitch_abi.h:324-325`、`sdk/include/rswitch_abi.h:384-443` |
| `rs_ctx.action` | `__u8` | 当前 XDP action 值 | `sdk/include/rswitch_abi.h:319` |
| `rs_ctx.next_prog_id`、`rs_ctx.call_depth` | 各 `__u32` | tail-call slot 与深度计数，上限 `32` | `sdk/include/rswitch_abi.h:327-329`、`sdk/include/rswitch_helpers.h:359-365` |
| `rs_drop_stats_key` | `__u32 ifindex`、`rxq`、`pipeline_id`、`profile_id`、`stage_id`、`module_id`、`reason` | 丢包计数 key；`reason` 字段携带 `enum rs_drop_reason` | `sdk/include/rswitch_obs.h:75-84` |
| `rs_drop_stats_val` | `__u64 packets` | per-CPU 丢包计数值 | `sdk/include/rswitch_obs.h:86-88` |
| `enum rs_drop_reason` | `0-255` 分段 | `RS_DROP_TAILCALL_FAIL = 97`、`RS_DROP_UNHANDLED = 101`、用户范围 `128-255` | `sdk/include/rswitch_abi.h:384-443` |
| `rs_abi_meta` | 48 字节 | `abi_major`、`abi_minor`、`capabilities`、`reserved`、`version[32]` | `sdk/include/rswitch_abi.h:111-119` |
| `voqd_state` | 48 字节对齐 | `running`、`prio_mask`、`mode`、`last_heartbeat_ns`、`failover_count`、`overload_drops`、`flags` | `bpf/core/afxdp_common.h:53-63` |
| `voqd_mode` | enum | `BYPASS = 0`、`SHADOW = 1`、`ACTIVE = 2` | `bpf/core/afxdp_common.h:65-70` |
| `rs_killswitch_state` | 24 字节 | `action`、`trigger_ifindex`、`trigger_ts`、`trigger_count`、`pad` | `sdk/include/rswitch_killswitch.h:41-47` |
| `rs_killswitch_cfg` | 72 字节 | `udp_port`、`stop_key[32]`、`reboot_key[32]`、`enabled`、`pad[5]` | `sdk/include/rswitch_killswitch.h:54-60` |
| `rs_profile_module_entry` | 源码 / 配置映射 | `name`、`stage_override`、`optional`、`condition`、`config[16]` | `user/loader/profile_parser.h:139-146`、`user/loader/profile_parser.h:29-32` |
| `struct rs_qinq_config.pad` | `__u16` | 对齐填充；写 0，不得复用 | `sdk/include/rswitch_abi.h:252-257`、`docs/development/ABI_POLICY.md:85-87` |

## 5. 配置

| 键 / 字段 | 默认值 | 取值 / 约束 | 证据 |
|---|---|---|---|
| `settings.map_pin_namespace` | 空（扁平 `/sys/fs/bpf`） | 非空、长度小于 64、字符集 `[A-Za-z0-9_-]`；CLI `--pin-namespace` 覆盖 Profile | `user/loader/profile_parser.c:104-122`、`user/loader/profile_parser.c:284-288`、`user/loader/rswitch_loader.c:4094-4098` |
| `ingress:` / `egress:` 模块条目 `optional`、`condition`、`stage`、`config` | `optional=0`、`stage_override=-1`、空 config | 条件：`debug_mode`/`debug`、`stats_enabled`、`ringbuf_enabled`、`mac_learning`、`vlan_enforcement`；config 键值写入 `rs_module_config_map` | `user/loader/profile_parser.c:594-654`、`user/loader/rswitch_loader.c:491-520`、`user/loader/rswitch_loader.c:2132-2182` |
| `extends` | 空 | 父路径；深度超过 3 返回 `-ELOOP`；相对路径相对子文件目录解析 | `user/loader/profile_parser.c:35`、`user/loader/profile_parser.c:419-465` |
| `voqd_config.mode` | `0`（`BYPASS`） | `0=BYPASS`、`1=SHADOW`、`2=ACTIVE`；ACTIVE 启用 AF_XDP | `user/loader/profile_parser.c:153-171`、`user/voqd/voqd.c:307-317`、`user/voqd/voqd.c:406-412` |
| `voqd_config.prio_mask` | `0x0C` | `afxdp_redirect` 拦截的优先级位图 | `user/loader/profile_parser.c:157`、`bpf/modules/afxdp_redirect.bpf.c:295-299` |
| `voqd_config.enable_sw_queues`、`sw_queue_depth` | `0`、`1024` | 软件队列模拟；向 VOQd 传 `-q` 与 `-Q` | `user/loader/profile_parser.c:168-171`、`user/loader/rswitch_loader.c:3538-3544` |
| `management.auth_enabled` | `0` | 布尔值；CLI `-u` 或 `-P` 也会启用认证 | `user/loader/profile_parser.c:179`、`user/loader/profile_parser.c:1515-1527`、`user/mgmt/mgmtd.c:6786-6793` |
| `management.auth_password` | 空 | Profile 中明文，运行时哈希；`auth_password[0]` 为空时拒绝登录 | `user/loader/profile_parser.c:179`、`user/mgmt/mgmtd.c:461-474`、`user/mgmt/mgmtd.c:1035-1038` |
| `management.session_timeout`、`rate_limit_max_fails`、`rate_limit_lockout_sec` | `3600`、`5`、`300` | Session 过期秒数；登录失败次数阈值；锁定时长秒数 | `user/loader/profile_parser.c:180-182`、`user/mgmt/mgmtd.c:883-898`、`user/mgmt/mgmtd.c:1068-1075` |
| Killswitch UDP 端口与 key 路径 | `19999`、`/etc/rswitch/killswitch.key` | 可由 watchdog CLI 配置；key 文件为两行 64 字符 hex | `sdk/include/rswitch_killswitch.h:18-33`、`user/killswitch/rs_killswitch_watchdog.c:73-116`、`user/killswitch/rs_killswitch_watchdog.c:214-230` |
| VOQd heartbeat 超时与 overload 阈值 | `5s`、`1000` | heartbeat 超时常量位于 `bpf/core/afxdp_common.h`；overload 计数触发 BYPASS | `bpf/core/afxdp_common.h:77-79` |
| 服务资源限制 | `LimitMEMLOCK=infinity`、`LimitNOFILE=65535` | 设置在 `rswitch.service`；Loader 也会将 `RLIMIT_MEMLOCK` 设为 infinity | `etc/systemd/rswitch.service:18-24`、`user/loader/rswitch_loader.c:256-270` |

## 6. 生命周期与失败处理

### 6.1 构建失败

| 症状 | 可能原因 | 诊断 / 证据 | 修复 / 缓解 |
|---|---|---|---|
| `make` 因缺少库或头文件失败 | 缺少 clang/LLVM、libbpf 头文件、libxdp、libsystemd、sqlite3 或 OpenSSL | Makefile 硬编码 `/usr/local/bpf` 与 `../external/libbpf/src` 路径；链接 `-lsystemd`、`-lsqlite3`、`-lcrypto` | `Makefile:15-23`、`Makefile:200-205`、`Makefile:300-310` | 安装构建依赖与 `pkg-config` 包；更新 submodule |
| `make vmlinux` 报 `bpftool not found` 或 `/sys/kernel/btf/vmlinux not found` | 未安装 `bpftool` 或内核无 BTF | `Makefile:6` 与 `scripts/gen_vmlinux.sh:12-26` 会检查两者 | 安装 `linux-tools-$(uname -r)` 或传 `BPFTOOL=...`；使用启用 `CONFIG_DEBUG_INFO_BTF=y` 的内核 |
| `typedef redefinition with different types` | 模块包含系统头文件，与 `vmlinux.h` 冲突 | 历史 `docs/usage/Troubleshooting.md:241-245` 已过时，仍推荐弃用的 `rswitch_bpf.h` | 只包含 `rswitch_module.h`；BPF 代码不要包含 `<linux/if_ether.h>` 等系统头 |
| `uapi.h`、`rswitch_bpf.h`、`map_defs.h` 或 `module_abi.h` 弃用告警 | 包含了历史头文件 | 每个头文件发出 `#warning` 并指向 `rswitch_module.h` 或 `rswitch_maps.h` | `sdk/include/uapi.h:11`、`sdk/include/rswitch_bpf.h:5`、`sdk/include/map_defs.h:12`、`sdk/include/module_abi.h:14` | 替换为 `#include <rswitch_module.h>`，需要 Map 时再包含 `#include <rswitch_maps.h>` |
| `rs_abi_meta`、`rs_ctx` 或 QinQ Profile 断言导致 `_Static_assert` 失败 | 修改了 ABI 布局或 reserved 分区，或模块与 Loader 头文件不一致 | 守卫包括 `sizeof(rs_abi_meta) == 48`、`rs_ctx` reserved 尾部检查、QinQ 方向与容量检查 | `sdk/include/rswitch_abi.h:119`、`sdk/include/rswitch_abi.h:336-339`、`user/loader/profile_parser.c:37-41` | 不要复用 `pad[]` 或 `reserved[]`；从匹配源码树重新构建并校验 SDK 头文件 |
| Loader 链接缺少 `-lsystemd` | 未安装 `libsystemd-dev`；Loader 使用 `-DHAVE_SYSTEMD` 编译 | `Makefile:202-205` | 安装 `libsystemd-dev`，或明确调整构建；生产环境不要静默移除 notify 支持 |
| `make` 链接 VOQd 时报 `xsk.h` 或 `-lxdp` 缺失 | 无 `libxdp`；VOQd 使用 `-DHAVE_LIBBPF_XSK` 并链接 `LIBXDP_LIBS` | `Makefile:21-23`、`Makefile:216-225`，回退 stub 在 `user/voqd/afxdp_socket.c:415-428` | 安装 `libxdp-dev`；没有它时 VOQd 只支持 SHADOW/元数据模式 |

### 6.2 Loader 启动失败

| 症状 | 可能原因 | 诊断 / 证据 | 修复 / 缓解 |
|---|---|---|---|
| `Failed to load profile: <path>` | 文件缺失、解析错误、QinQ 语法错误或单行超过 1023 个数据字符 | 解析器使用 1024 字节 `fgets` 缓冲；显式 `--profile` 失败返回退出码 1；解析错误时释放部分 Profile | `user/loader/profile_parser.c:31`、`user/loader/profile_parser.c:1725-1812`、`user/loader/rswitch_loader.c:4058-4064` | 加 `-v` 运行；使用 2 空格缩进、不要用 tab、翻译项加引号，并检查 `--profile` 路径 |
| 历史症状 `Failed to load profile: voqd_config not found` | 历史消息已过时；`voqd_config` 是可选段，存在默认值 | 只有顶层键存在时才调用 `parse_voqd_config`；默认值由 `profile_init` 设置 | `docs/usage/Troubleshooting.md:142-149`、`user/loader/profile_parser.c:153-171`、`user/loader/profile_parser.c:1781-1783` | 不要为了满足解析错误而添加 `voqd_config`；检查真实错误行 |
| `ABI REJECT: module ... requires ABI ...; rebuild (major mismatch)` | 模块使用不同 ABI major 编译，包括历史裸值 `1` 被解码为 `1.0` | Loader 拒绝 major 不匹配；模块被 Profile 引用、模块是 `egress_final` 或 profile-less 模式下拒绝加载 pipeline | `user/loader/rswitch_loader.c:377-388`、`user/loader/rswitch_loader.c:680-697` | 用匹配的 SDK 头文件重新构建全部对象：`make clean && make`；外部模块执行 `make install-sdk` |
| 更新的 minor 触发 `ABI REJECT` | 模块基于比平台更新的 minor 构建 | 规则：`mod_minor > plat_minor` 拒绝；较旧 minor 接受并打 DEBUG 说明 | `user/loader/rswitch_loader.c:390-399` | 用平台头文件重建模块或升级 Loader |
| `Module X requires Y, which is not loaded` | `.rodata.moddep` 声明了依赖，但所选 Profile 中缺少 provider | 依赖校验拒绝缺失依赖、空依赖、自依赖、依赖过多与循环依赖 | `user/loader/rswitch_loader.c:721-750`、`user/loader/rswitch_loader.c:787` | 将 provider 加入 Profile；确保 provider stage 早于依赖者；顺序不对时 Loader 会告警 |
| `Dependency cycle detected across discovered modules` | `.rodata.moddep` 依赖图存在环 | Kahn 拓扑检查比较 `topo_count` 与模块数 | `user/loader/rswitch_loader.c:768-789` | 移除一条依赖或拆分模块；检查 `RS_DEPENDS_ON` 声明 |
| `Invalid ingress stage` 或 `Invalid egress stage` | 编译或覆盖的 stage 超出有效范围 | 入向有效 `10-99` 或 `200-299`；出向有效 `100-199` 或 `400-499` | `user/loader/rswitch_loader.c:522-543` | 修正 `RS_DECLARE_MODULE` 的 stage 或 Profile 的 `stage:` 覆盖 |
| `Stage conflict: modules A and B both use stage N` | 两个选中模块使用相同 hook 与有效 stage | 发现阶段只检查同一 hook 内的 stage 冲突 | `user/loader/rswitch_loader.c:629-637` | 移除其中一个模块或分配不同 stage；注意 `lldp` 与 `lacp` 都声明 stage `11`，同时加载会冲突 |
| `egress_qinq requires the qinq ingress module in the profile (map not pinned)` | 选中了 `egress_qinq` 但缺少 ingress `qinq`，或 owner pin 缺失 | Loader 在加载 egress 对象前绑定 QinQ Map，缺 pin 时中止 | `user/loader/rswitch_loader.c:1239-1267`、`user/loader/rswitch_loader.c:1423-1429`、`user/loader/rswitch_loader.c:1379-1382` | 在 ingress 列表加入 `qinq`；Loader 按 stage 排序，`qinq` stage 21 会先于 `egress_qinq` stage 185 加载 |
| `profile enables vlan_mode qinq but the 'qinq' module is not loaded` | Profile 配置了 QinQ 端口但缺少 `qinq`，或已 pin 对象早于 ABI 2.2 缺少 TPID/xlate Map | `configure_qinq` 打开 config/TPID/xlate/untag Map，失败时打印缺失 Map 名 | `user/loader/rswitch_loader.c:2023-2190` | 加载当前 `qinq.bpf.o`；重新构建；在 Profile 中加入 `qinq` |
| `profile uses QinQ 2.3 features but ... rs_qinq_untag_map ...` | Profile 配置 `untagged_c_vlan` 但缺少 `rs_qinq_untag_map`，或已加载 QinQ 模块 ABI minor < 3 | `configure_qinq` 打开 `rs_qinq_untag_map`；loader 对 2.3 特性要求模块 ABI minor >= 3 | `user/loader/rswitch_loader.c:2092-2125`、`user/loader/rswitch_loader.c:2158-2190` | 重新构建/加载当前 `qinq.bpf.o`（ABI 2.3）并在 Profile 中包含 `qinq` |
| S-VLAN 翻译与端口 s_vlan 不匹配 | `s_vlan_translate_in` 的 `to` != `s_vlan`，或 `s_vlan_translate_out` 的 `from` != `s_vlan` | Loader 校验端点并拒绝该 Profile | `user/loader/rswitch_loader.c:1989-1998` | 将 ingress S 的 `to` 与 egress S 的 `from` 设为端口 `s_vlan` |
| `untagged_c_vlan %d is outside the C-VLAN range %d-%d` | `untagged_c_vlan` 落在 `[c_vlan_start, c_vlan_end]` 之外 | `configure_qinq` 校验拒绝 | `user/loader/rswitch_loader.c:1916-1919` | 选择范围内的 untagged C-VLAN 或扩大范围 |
| 启用 2.3 特性时 QinQ 模块 minor < 3 报 `ABI REJECT` | Profile 使用 untagged 开通或 S 翻译但已加载 `qinq`/`egress_qinq` 模块为 minor < 3 构建 | Loader 基于已加载模块 ABI minor 门禁 | `user/loader/rswitch_loader.c:2098-2125` | 使用当前头文件重新构建模块（ABI 2.3） |
| `Failed to load module X` | BPF verifier 拒绝、缺 BTF 字段、Map reuse 失败或 program section 异常 | `load_modules` 记录错误并关闭对象；随后继续执行，可能返回成功但缺失模块 | `user/loader/rswitch_loader.c:1394-1400`、`user/loader/rswitch_loader.c:1469-1476`、`user/loader/rswitch_loader.c:1486-1491` | 使用 `-v`、dmesg 与 verifier 输出；检查 manifest 是否包含期望模块；不要假设退出码 0 表示所有 Profile 模块已加载 |
| `-i/--ifaces required` 或 `No valid interfaces specified` | 缺少或无效的接口列表；最多 64 个 | 接口解析接受接口名或数字 ifindex；有数量上限 | `user/loader/rswitch_loader.c:4100-4110`、`user/loader/rswitch_loader.c:3915-3942` | 传入存在的接口名或数字 ifindex，逗号分隔 |
| `Failed to increase RLIMIT_MEMLOCK limit` | 进程无法提高 memlock 限制；权限或硬限制不足 | Loader 启动时调用 `setrlimit(RLIMIT_MEMLOCK, infinity)` | `user/loader/rswitch_loader.c:256-270`、`user/loader/rswitch_loader.c:4135-4137` | 以 root 运行、提高硬限制或使用 systemd `LimitMEMLOCK=infinity` |
| `VOQd binary not found` 或 `Failed to start VOQd, continuing with fast-path only` | `rswitch-voqd` 未构建或启动失败；Loader 将启动失败视为警告 | Loader 检查可执行文件并 fork VOQd；`start_voqd` 失败不致命 | `user/loader/rswitch_loader.c:3504-3511`、`user/loader/rswitch_loader.c:4266-4270` | 执行 `make` 构建，检查 `/tmp/rswitch-voqd.log`，确认 `voqd_config.enabled` 与接口 |

### 6.3 XDP attach、模式选择与物理机数据路径

| 症状 | 可能原因 | 诊断 / 证据 | 修复 / 缓解 |
|---|---|---|---|
| `Failed to attach XDP to <iface> (ifindex=...)` | 接口缺失、未 UP、已有 XDP 程序，或权限/驱动错误 | Loader 使用 `DEFAULT_XDP_FLAGS = XDP_FLAGS_UPDATE_IF_NOEXIST` 附加；`attach_xdp` 中失败为致命 | `user/loader/rswitch_loader.c:163`、`user/loader/rswitch_loader.c:3460-3489` | 确认接口存在且 UP；detach 残留程序；检查 `bpftool net show dev <iface>` 与 `dmesg` |
| attach 成功但流量未走 native XDP | 默认 attach flags 让内核选择模式；驱动可能只支持 generic 或已回退 | Loader 用 `bpf_xdp_query` 打印实际模式；`query_xdp_mode` 在 `skb_prog_id > 0` 时返回 `generic`；manifest 记录模式 | `user/loader/rswitch_loader.c:3479-3488`、`user/loader/rswitch_loader.c:3281-3288`、`user/loader/rswitch_loader.c:3321-3331` | 逐口用 `bpftool net show dev <iface>` 与 `ip -d link show <iface>` 核验；检查驱动 native 支持 |
| 对 native-first 回退理解混乱 | 主 dispatcher 路径用默认 flags，不是显式 DRV 再 SKB 重试；显式 EOPNOTSUPP 回退存在于 aux hook attach | Aux hook `AUTO` 先试 `DRV_MODE`，`-EOPNOTSUPP` 时试 `SKB_MODE`；`mgmt-br` 复制物理口模式 | `user/loader/aux_hooks.c:84-100`、`user/loader/rswitch_loader.c:3163-3189` | 以实际观测模式为准；保持 ingress 与 egress 一致；不要假设 attach 成功即 native |
| Intel `igc` / I226-V native 模式 ingress 或 reply 黑洞 | 现场报告：I226-V native `XDP_TX` / redirect 路径可能静默丢包；状态未确认修复 | 现场报告 `jz_sniff_rn#112`；相同逻辑在 `vmxnet3`、`e1000e`、`virtio_net` 未复现 | `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:356`、`docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:380` | 该口改用 generic/SKB 或驱动侧调优；抓 `xdp:xdp_devmap_xmit`、`tx_dropped` 与 per-program counters；没有验证前不要声称已修复 |
| 混合模式后跨口投递失败 | native ingress 重定向到 generic egress 或相反；`pkt_type` 与 `CHECKSUM_PARTIAL` 语义变化 | 物理机部署文档指出混合模式会破坏 devmap 投递 | `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:382` | ingress 与重定向目标 egress 保持相同有效模式；检查所有端口包括 `mgmt-br` |
| native XDP 下 `mgmt0` 完全收不到包 | veth peer NAPI 未激活；devmap redirect 进入 veth 静默丢包 | Loader 给 `mgmt0` 挂最小 `XDP_PASS` 程序激活 NAPI；失败时记录告警 | `user/loader/rswitch_loader.c:2998-3046` | 确认 namespace 内已挂 `xdp_pass`；重启 Loader；检查 `bpftool prog list | grep xdp_pass` |
| SYN 可见但 SSH 或 Portal TCP 握手失败 | mgmt veth 或重定向 veth 路径仍开着 TX checksum、SG 或 TSO offload | Loader 对 `mgmt0` 与 `mgmt-br` 关闭 `tx`、`sg`、`tso`；init 脚本关闭交换口 offload | `user/loader/rswitch_loader.c:2990-2996`、`scripts/rswitch-init.sh:67-71`、`docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:386-393` | 在两端执行 `ethtool -K <iface> tx off sg off tso off`；用 `ethtool -k` 验证；检查 `TcpInCsumErrors` |
| 启动后管理 namespace 缺失 | Loader 的 `setup_mgmt_veth` 失败；Loader 只告警并继续 | `setup_mgmt_veth` 失败返回非零，main 中仅打告警 | `user/loader/rswitch_loader.c:2927-3052`、`user/loader/rswitch_loader.c:4260-4262` | 检查 Loader 日志中的 namespace/veth 错误；确认 `management.enabled` 与 `use_namespace`；确认有 `ip netns` |

### 6.4 Tail call、丢包原因与 pipeline 检查

| 症状 | 可能原因 | 诊断 / 证据 | 修复 / 缓解 |
|---|---|---|---|
| 出现丢包但没有明显模块 | 需要 stage 与 reason 归因 | `rs_record_drop` 递增 `rs_drop_stats_map`；`rsdiag dump --view reason --stage S --module M --top N` 显示主要丢包原因 | `sdk/include/rswitch_helpers.h:486-536`、`user/tools/rsdiag.c:837-924` | 先执行 `sudo ./build/rsdiag start --all`，再执行 `sudo ./build/rsdiag dump --view reason`；检查 manifest slot |
| 丢包原因显示为 `UNHANDLED` 或原始 `reason_101` | `RS_DROP_UNHANDLED = 101`；没有匹配的 handler 或显式 unhandled 路径 | `rs_drop_reason` 定义 `101`；`rsdiag` 映射为 `UNHANDLED` | `sdk/include/rswitch_abi.h:430-436`、`user/tools/rsdiag.c:193-213` | 找到设置 `drop_reason` 的模块；检查 Profile stage 链；判断后续 stage 是否应处理 |
| ingress 出现 `TAILCALL_FAIL` | 首个 program slot 缺失、`prog_chain` 不匹配或 tail-call 目标不存在 | 首个 tail call 失败时 dispatcher 记录 `RS_DROP_TAILCALL_FAIL` 并返回 `XDP_DROP`；`RS_TAIL_CALL_NEXT_OR_DROP` 也记录该原因 | `bpf/core/dispatcher.bpf.c:275-285`、`sdk/include/rswitch_helpers.h:538-547` | 检查 `/run/rswitch/pipeline_manifest.json`；检查 `rs_progs` slot 与 `rs_prog_chain`；用 Loader 重建 pipeline |
| egress tail call 失败但报文仍发出 | egress core 采用 fail-open 回退返回 `XDP_PASS`；模块普通宏后也可能返回 `XDP_PASS` | egress core 在无 chain 或 tail call 失败时返回 `XDP_PASS`；`egress_qinq` 等模块在普通 `RS_TAIL_CALL_EGRESS` 后返回 `XDP_PASS` | `bpf/core/egress.bpf.c:135-161`、`bpf/modules/egress_qinq.bpf.c:289-290`、`bpf/modules/egress_vlan.bpf.c:318-321` | 检查 egress slot 与 `rs_prog_chain[0]`；查看 manifest；不要假设 egress 失败一定丢包 |
| ingress 模块 tail call 失败并丢包 | 普通宏后模块自身返回 `XDP_DROP` | `vlan` 在 `RS_TAIL_CALL_NEXT` 后返回 `XDP_DROP`；fail-closed 宏会在返回前记录原因 | `bpf/modules/vlan.bpf.c:346-354`、`sdk/include/rswitch_helpers.h:543-558` | 检查缺失的下一模块或 stage 空洞；安全敏感模块使用 fail-closed 宏 |
| manifest 中缺少 pipeline 模块 | 模块加载失败后被跳过；Loader 继续执行 | `load_modules` 在 open/load/program 错误时关闭对象并 `continue`；`build_prog_array` 跳过没有对象的模块 | `user/loader/rswitch_loader.c:1394-1400`、`user/loader/rswitch_loader.c:1469-1476`、`user/loader/rswitch_loader.c:1486-1491`、`user/loader/rswitch_loader.c:1505-1516` | 搜索完整 Loader 日志中的 `Failed to load module`；修复 verifier 问题；即使退出码为 `0` 也需重启验证 |
| 运行期 ABI 能力不明确 | 需要确认 Loader ABI 与 feature 位 | `publish_abi_meta` 写入 `rs_abi_meta`；`RS_CAPS_IMPLEMENTED` 设置 user stages、manifest、namespace、aux hooks、obs opt-out、fail-closed tail calls、QinQ TPID、CVID/SVID xlate、inner PCP/DEI、untagged 开通、routed 重建位 | `user/loader/rswitch_loader.c:974-1010`、`sdk/include/rswitch_abi.h:76-102` | `sudo bpftool map dump pinned /sys/fs/bpf/rs_meta`；核对 `2.3` 与 caps `0xfff` |
| manifest 缺失或过时 | Loader 写入失败仅告警，或 cleanup 删除 manifest；热重载不会重写 manifest | attach 后原子写 manifest，失败只告警；cleanup 删除；热重载不重写 | `user/loader/rswitch_loader.c:3305-3448`、`user/loader/rswitch_loader.c:3450-3458`、`user/loader/rswitch_loader.c:4251-4253` | 检查 `/run/rswitch/pipeline_manifest.json`；修改 Profile 后重启 Loader；热重载只更新 `rs_progs` 条目 |

### 6.5 Map pin、清理与迁移

| 症状 | 可能原因 | 诊断 / 证据 | 修复 / 缓解 |
|---|---|---|---|
| 两个 rSwitch Loader 之间出现陈旧 Map 或 namespace 冲突 | 所有核心 `rs_*` Map 扁平 pin 到 `/sys/fs/bpf`；namespace 只作用于非 `rs_` 模块 Map | `apply_module_map_pin_namespace` 跳过 `rs_` 开头名称；`open_pinned_module_map` 只对非 `rs_` 名称使用 namespace | `user/loader/rswitch_loader.c:1195-1210`、`user/loader/rswitch_loader.c:1287-1294` | 启动另一个 Loader 前停止竞争 Loader；需要隔离时使用独立 netns；不要让两个 Loader 操作同一组扁平 pin |
| 模块 Map 报 `Map not found` | Loader 在 pin 出现前写入 Profile 配置，模块被跳过，或 pin 位于 namespace 下 | `configure_qinq` 等配置写入在模块加载后打开已 pin Map；namespace 查找先试 `<ns>/<map>` 再试扁平路径 | `user/loader/rswitch_loader.c:1195-1210`、`user/loader/rswitch_loader.c:2023-2050` | 检查 Loader 日志、确认模块已加载、查看 `ls /sys/fs/bpf` 与 namespace 目录；重建当前模块 |
| Loader 正常退出后仍有 pin 残留 | Loader 清理白名单未覆盖若干模块前缀 | 受管前缀包含 `rs_`、`acl_`、`afxdp_`、`qos_`、`voq_`、`voqd_`、`arp_`、`route_`、`mirror_`、`iface_`、`egress_`、`ingress_`、`veth_egress_`、`xsks_map`、`qdepth_map`；`dhcp_`、`sg_`、`ct_`、`lacp_`、`lldp_`、`stp_`、`flow_`、`nat_`、`tunnel_`、`sflow_`、`rl_` 不在匹配范围 | `user/loader/rswitch_loader.c:3712-3729`、`user/loader/rswitch_loader.c:3731-3784` | 使用 `scripts/unload.sh` 的显式列表，或停止 Loader 后手工删除已知陈旧 pin；不要盲目删除无关 pin |
| 历史 `qinq_config_map` pin 残留 | 旧构建使用无前缀名称；Loader 清理只匹配 `rs_` 与受管前缀；只有 `scripts/unload.sh` 删除该历史一级路径 | `scripts/unload.sh` 删除 `/sys/fs/bpf/qinq_config_map` 与 `/sys/fs/bpf/*/qinq_config_map`；Loader 不删除 | `scripts/unload.sh:37-44`、`user/loader/rswitch_loader.c:3712-3729` | 执行 `sudo ./scripts/unload.sh` 或手工删除历史 pin；用当前 `qinq` 模块重启 |
| `verify_pin_paths.sh` 报告核心 Map 缺失 | Loader 未运行、Map 未 pin 或 namespace 不匹配 | 脚本在任一核心 Map 缺失时失败；optional Map 只做提示；会标记历史 `/sys/fs/bpf/rswitch` 目录 | `scripts/verify_pin_paths.sh:25-52`、`scripts/verify_pin_paths.sh:81-102`、`scripts/verify_pin_paths.sh:130-137` | 先启动 Loader；检查 `ls /sys/fs/bpf`；确认没有旧构建依赖后再删除 `/sys/fs/bpf/rswitch` |

### 6.6 热重载失败与回滚

| 症状 | 可能原因 | 诊断 / 证据 | 修复 / 缓解 |
|---|---|---|---|
| `Failed to get rs_progs map` 或 `Make sure rSwitch is running and maps are pinned` | Loader 未运行、Map 未 pin 或 namespace 错误 | `ensure_rs_progs_fd` 打开 `/sys/fs/bpf/rs_progs` 或使用 `-p/--prog-fd`；包装脚本用 `bpftool` 找 FD | `user/reload/hot_reload.c:115-140`、`scripts/hot-reload.sh:65-87` | 启动 Loader；传 `-p <fd>` 或使用 `scripts/hot-reload.sh` |
| `Module X is not currently loaded in rs_progs` | 模块不在当前 pipeline；不支持 hot-add | `find_module_slot` 按程序名扫描 `rs_progs` 的 `0..255` slot；reload 要求已有 slot | `user/reload/hot_reload.c:459-493`、`user/reload/hot_reload.c:801-813`、`docs/development/Hot_Reload.md:52-54` | 通过 `rswitch_loader` 做完整 pipeline 重载；不要期望 hot-add |
| `Module name mismatch` 或 `Hook mismatch` | 新 `.bpf.o` 声明的 name 或 hook 与待替换 slot 不一致 | 校验比较 descriptor name 与由 slot 推导的 hook（`slot >= 128` 表示 egress） | `user/reload/hot_reload.c:453-457`、`user/reload/hot_reload.c:670-680` | 重建正确对象并传匹配名称；不要把 ingress 放入 egress slot |
| 热重载期间出现 `ABI REJECT` | 模块使用不同 ABI major 或更新 minor 编译 | 重载在加载前执行相同 major/minor 规则，并输出重建提示 | `user/reload/hot_reload.c:199-224` | 用当前 SDK 重建模块后重试 |
| `Verifier rejected <path>` | 新代码未通过 BPF verifier；swap 中止，旧程序仍生效 | 校验在 swap 前加载对象；失败时旧程序继续运行；dry-run 在 swap 前停止 | `user/reload/hot_reload.c:653-732`、`user/reload/hot_reload.c:801-835` | 查看 verifier 输出；修复边界检查、空指针检查、循环与 CO-RE 访问；应用前先用 `--dry-run` |
| `Swap verification failed` 或 `Failed to update rs_progs` | 更新失败或回读 prog ID 不匹配；工具尝试用旧 FD 恢复但忽略恢复返回值 | 原子 swap 更新 `rs_progs[slot]`、回读并尝试用旧 FD 更新；成功 swap 后无 post-swap 回滚 | `user/reload/hot_reload.c:734-769`、`docs/development/Hot_Reload.md:123-133` | 检查并发 reload/Loader；重新加载上一已知良好模块；恢复失败时重启 Loader |
| 热重载成功但 stage 语义与文档不一致 | `Hot_Reload.md` 声称声明的 stage 必须匹配 slot，但校验函数未比较 `desc.stage` 与 slot；只检查 name 与 hook | 校验 name、hook、ABI；slot 保持不变，新程序在旧 slot 运行 | `docs/development/Hot_Reload.md:57`、`user/reload/hot_reload.c:653-680` | 把 slot 视为固定 pipeline 位置；手工确认 stage 预期；按目标 stage 重建 |
| 热重载找不到对象 | 热重载硬编码相对当前目录的 `BUILD_DIR "./build/bpf"` | 路径为 `./build/bpf/<module>.bpf.o` | `user/reload/hot_reload.c:58-59`、`user/reload/hot_reload.c:801-816` | 在仓库根目录运行，确保 `./build/bpf` 中是重建对象，或后续为工具增加显式路径 |

### 6.7 Profile 继承与合并意外行为

| 症状 | 可能原因 | 诊断 / 证据 | 修复 / 缓解 |
|---|---|---|---|
| 子 Profile 意外继承父 Profile 配置 | 子标量值等于内置默认值时被视为未设置，并被父值替换 | `profile_merge` 对 settings、VOQd、management 与 hooks 子标量与 `profile_defaults()` 比较 | `user/loader/profile_parser.c:262-363`、`user/loader/profile_parser.c:222-237` | 设置非默认显式值，或需要默认值覆盖父值时避免 `extends` |
| 模块列表被替换或缺失 | 只有子列表 count 为 0 时才继承模块列表；不会追加列表元素 | 分别检查 `ingress_count == 0` 与 `egress_count == 0`，复制整个父列表 | `user/loader/profile_parser.c:238-260` | 在子 Profile 写完整期望的 ingress 与 egress 列表；理解列表为替换语义 |
| 子 `ports:` 未继承父 `port_defaults` 或翻译 | `port_defaults` 与 `dhcp_snooping` 没有合并分支；翻译只在端口列表被继承时才继承 | 翻译合并要求 `inherit_ports` 且子 `xlate_count == 0`；端口只在子 `port_count == 0` 时继承 | `user/loader/profile_parser.c:365-394`、`user/loader/profile_parser.c:222-417` | 在子 Profile 定义 `port_defaults`；子定义 `ports:` 时在子 `ports:` 项上定义翻译 |
| `extends` 链报 `Profile inheritance depth exceeded` 或 `-ELOOP` | 深度超过 `MAX_INHERIT_DEPTH`（3）或父子链存在环 | 递归加载递增 depth 并返回 `-ELOOP`；相对父路径相对子目录解析 | `user/loader/profile_parser.c:35`、`user/loader/profile_parser.c:419-465`、`user/loader/profile_parser.c:458-495` | 打平继承、修正父路径或移除环 |
| 未知 YAML 键被静默忽略 | 解析器只支持小型 YAML 子集，忽略未识别键 | 顶层解析器只识别已知键，`parse_key_value` 忽略不匹配行；不解析 `modules:` 与 `optional_modules:` | `user/loader/profile_parser.c:5-16`、`user/loader/profile_parser.c:1744-1802` | 使用 `ingress:`/`egress:` 映射内的 `optional`、`condition`、`stage`、`config`；用 `-v` 与 `profile_print` 验证 |

### 6.8 VOQd 模式与降级

| 症状 | 可能原因 | 诊断 / 证据 | 修复 / 缓解 |
|---|---|---|---|
| VOQd 退出或报 `VOQd process exited prematurely` | 缺少二进制、ACTIVE 模式缺 `-i`、ringbuf consumer 初始化失败或启动崩溃 | Loader 报告二进制缺失并记录 `/tmp/rswitch-voqd.log`；ACTIVE 需要接口名；AF_XDP socket 添加失败只告警并继续 | `user/loader/rswitch_loader.c:3504-3511`、`user/loader/rswitch_loader.c:3570-3595`、`user/voqd/voqd.c:451-468`、`user/voqd/voqd.c:472-489` | 构建全部二进制、传入接口、检查 `/tmp/rswitch-voqd.log`；无 AF_XDP 时使用 `-q` 软件队列或 SHADOW 模式 |
| VOQd 运行但不拦截流量 | 模式为 BYPASS、优先级 mask 未包含流量，或 running 标志被清除 | `afxdp_redirect` 读取 `voqd_state_map`；BYPASS 跳过所有处理；优先级 mask 对照 `rs_ctx->prio` 或 DSCP | `bpf/modules/afxdp_redirect.bpf.c:262-299`、`user/voqd/state_ctrl.c:79-124` | 导出 `voqd_state_map`；设置 `voqd_config.mode: active` 与 `prio_mask`；确认 `running=1`；检查 Profile 包含 `afxdp_redirect` |
| VOQd 在 heartbeat 丢失后自动降级到 BYPASS | `last_heartbeat_ns` 超过 `5s` 且启用 `VOQD_FLAG_AUTO_FAILOVER` 时，XDP 侧触发自动 failover | `afxdp_redirect` 设置 `running=0`、`mode=BYPASS`、递增 `failover_count`；heartbeat 间隔为 `1000ms` | `bpf/modules/afxdp_redirect.bpf.c:236-260`、`user/voqd/state_ctrl.h:16-17`、`bpf/core/afxdp_common.h:77-79` | 检查 VOQd 进程与日志；重启 VOQd；查看 `failover_count`；确认 CPU 调度与事件循环正常 |
| VOQd 在持续 overload 后自动降级 | Ringbuf reserve 失败次数超过 `VOQD_OVERLOAD_THRESHOLD`（`1000`）且启用降级标志 | SHADOW 与 ACTIVE 路径在 ringbuf reserve 失败时递增 `overload_drops`；满足条件后置 BYPASS 并递增 failover 计数 | `bpf/modules/afxdp_redirect.bpf.c:306-331`、`bpf/modules/afxdp_redirect.bpf.c:341-369`、`bpf/core/afxdp_common.h:77-79` | 增大 ringbuf 容量或缩小拦截优先级 mask；检查 `overload_drops`；重启 VOQd 重置模式 |
| VOQd 统计报告降级 | `state_ctrl_check_degradation` 检测到 BPF 模式与本地模式不一致并打告警 | 统计输出调用检查，显示 `failover_count`、`overload_drops` 与 `[DEGRADED]` | `user/voqd/state_ctrl.c:315-344`、`user/voqd/voqd.c:155-173` | 使用 `scripts/voqd_check.sh` 与 `bpftool map dump pinned /sys/fs/bpf/voqd_state_map`；对照 heartbeat 与 overload 计数 |
| VOQd 退出后内核仍停留在 ACTIVE 模式 | 正常清理显式设置 BYPASS，但异常 kill 或崩溃依赖 XDP 超时路径 | `voqd_cleanup` 调用 `state_ctrl_set_mode(..., BYPASS, 0)`；崩溃依赖 XDP heartbeat 超时 | `user/voqd/voqd.c:546-565`、`bpf/modules/afxdp_redirect.bpf.c:239-259` | 优雅停止 VOQd；检查 Map 模式；让 XDP 超时或重启 BYPASS Loader；尽量避免 `SIGKILL` |

### 6.9 降级策略矩阵

| 信号路径 | 行为 | 证据 |
|---|---|---|
| 模块不在 pipeline（`rs_ctx_map` 查找返回 NULL） | 默认模式为 `XDP_PASS`；安全模块可 drop，但必须记录原因 | `docs/development/DEGRADATION.md:12-19`、`docs/development/DEGRADATION.md:47-69`、`sdk/include/rswitch_helpers.h:338-353` |
| 下一 stage 缺失或 tail call 失败 | 普通宏在 `bpf_tail_call` 后继续执行，由模块选择最终返回（`XDP_PASS` 或 `XDP_DROP`）；fail-closed 宏记录 `RS_DROP_TAILCALL_FAIL` 并返回 `XDP_DROP` | `docs/development/DEGRADATION.md:71-82`、`sdk/include/rswitch_helpers.h:355-382`、`sdk/include/rswitch_helpers.h:538-558` |
| 配置 Map 为空或缺失 | 模式是在尝试 tail call 后放行；模块应显式处理 NULL | `docs/development/DEGRADATION.md:84-95` |
| ingress dispatcher 入口失败 | 无 pipeline 时放行；首个 tail call 失败时返回 `XDP_DROP` 并记录 drop reason | `bpf/core/dispatcher.bpf.c:255-285` |
| egress devmap 入口失败 | 缺少 egress pipeline 或 egress tail call 失败时返回 `XDP_PASS`（fail-open） | `bpf/core/egress.bpf.c:135-161` |
| 可观测性 opt-out 或丢包统计 | `RS_NO_OBS_MAPS` 编译掉可观测性更新；否则 `RS_RECORD_DROP` 同时更新 drop 与 obs Map | `sdk/include/rswitch_helpers.h:486-536`、`sdk/include/rswitch_abi.h:80`、`docs/development/ABI_POLICY.md:69` |
| AF_XDP 失败或不可用 | 无 `libxdp`/`xsk.h` 时得到编译 stub；SHADOW 与元数据模式仍可用；ACTIVE 需要可用 AF_XDP，否则在超时或 overload 时降级 | `user/voqd/afxdp_socket.c:415-428`、`user/voqd/voqd.c:406-412`、`bpf/modules/afxdp_redirect.bpf.c:236-369` |
| Loader 回退行为 | Dispatcher/egress 加载失败中止；模块加载失败记录并继续；attach 失败中止；manifest 失败告警；aux hook 失败跳过；VOQd/mgmt 失败告警并继续 | `user/loader/rswitch_loader.c:4156-4171`、`user/loader/rswitch_loader.c:1469-1476`、`user/loader/rswitch_loader.c:4246-4272`、`user/loader/aux_hooks.c:125-176` |
| systemd 服务失败 | `rswitch.service` 配置 `OnFailure=rswitch-failsafe.service` 与 `StartLimitBurst=3`；failsafe 创建带 DHCP 的 L2 bridge | `etc/systemd/rswitch.service:6-8`、`scripts/rswitch-failsafe.sh:39-99` |
| 开发引导失败 | `rswitch-dev-deploy.sh` 非零退出且不启动 rswitch，设备保持普通 Ubuntu 访问 | `scripts/rswitch-dev-deploy.sh:79-109`、`etc/systemd/rswitch-dev-deploy.service:1-19` |

### 6.10 管理 Portal 与认证

| 症状 | 可能原因 | 诊断 / 证据 | 修复 / 缓解 |
|---|---|---|---|
| `:8080` Portal 不可达 | `management.enabled` 为 false、namespace 缺失、mgmtd 未启动、监听绑定失败或到 `mgmt0` 的 XDP 路径异常 | `rswitch-mgmtd-start.sh` 在禁用时跳过，等待 namespace 并启动 `dhcpcd`，超时后回退自管理 namespace；mgmtd 进入 namespace 并监听 `0.0.0.0:<port>` | `scripts/rswitch-mgmtd-start.sh:138-178`、`user/mgmt/mgmtd.c:6809-6867` | 检查 `systemctl status rswitch-mgmtd`、`ip netns list`、`ip netns exec rswitch-mgmt ip addr`、`ss -tlnp`；确认管理口模式与 offload |
| 本机能访问 Portal 但网络不可达 | namespace 错误、DHCP 客户端缺失、`mgmt-br` 未注册 VLAN 或 devmap，或模式混用 | Loader 把 `mgmt-br` 注册到 port config、devmap 与 VLAN；启动脚本启动 DHCP；管理 Portal 文档列出坑点 | `user/loader/rswitch_loader.c:3054-3189`、`scripts/rswitch-mgmtd-start.sh:162-167`、`docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:380-393` | 检查 DHCP 租约与路由；确认 `mgmt0` 有 XDP_PASS；两端关闭 TX checksum/SG/TSO；检查 XDP 模式一致 |
| API 返回 `401 authentication required` | `auth_enabled` 为真且没有有效 `rs_session` cookie；可能未配置密码 | 只有认证关闭时 `check_auth` 才放行；登录端点期望 JSON `username` 与 `password`；密码缺失返回 `no password configured` | `user/mgmt/mgmtd.c:930-979`、`user/mgmt/mgmtd.c:1000-1077` | 用 `POST /api/auth/login` 和 cookie jar 登录；配置 `management.auth_user` 与 `management.auth_password`；不要依赖空密码 |
| 登录返回 `429 too many authentication failures` | 触发限流锁定；默认 5 次失败锁定 300 秒 | `failed_attempts` 递增；达到 `max_fails` 后设置锁定；返回 `retry_after` | `user/mgmt/mgmtd.c:1022-1027`、`user/mgmt/mgmtd.c:1068-1075`、`user/loader/profile_parser.c:181-182` | 等待锁定结束或重启 mgmtd；修正凭据；必要时调整 Profile 限流键 |
| 配置了 Profile 但认证看起来未启用 | CLI `-u`/`-P` 覆盖，或 Profile 加载失败；`auth_enabled` 默认为 false | mgmtd 默认 `auth_enabled = 0`、空密码；CLI 认证值会启用认证；Profile 解析失败会退出 | `user/mgmt/mgmtd.c:1529-1549`、`user/mgmt/mgmtd.c:6649-6659`、`user/mgmt/mgmtd.c:6786-6795` | 检查 mgmtd 启动日志与 Profile；确认 `-f` 路径有效；检查启动时密码已哈希 |

### 6.11 systemd、watchdog、权限与 memlock

| 症状 | 可能原因 | 诊断 / 证据 | 修复 / 缓解 |
|---|---|---|---|
| `rswitch.service` 停在 activating 或 notify 失败 | Loader 未发送 `READY=1`，或服务以缺失二进制/Profile/namespace 启动 | 单元使用 `Type=notify`；Loader 通过 `sd_notify` 发送 status、READY、STOPPING；只有 `HAVE_SYSTEMD` 才编译 notify | `etc/systemd/rswitch.service:10-17`、`user/loader/rswitch_loader.c:143-148`、`user/loader/rswitch_loader.c:4143`、`user/loader/rswitch_loader.c:4273`、`user/loader/rswitch_loader.c:4292` | 检查 `journalctl -u rswitch`；确认构建有 `libsystemd-dev`、`--profile` 路径与启动脚本正确 |
| 服务反复重启后触发 failsafe | 启动失败达到 `StartLimitBurst=3`；`OnFailure=rswitch-failsafe.service` 建立 bridge | 单元设置 `Restart=on-failure`、`RestartSec=5`、60 秒内 3 次上限与 OnFailure failsafe | `etc/systemd/rswitch.service:6-19`、`scripts/rswitch-failsafe.sh:39-99` | 查看 journal 找根因；重试 `rswitch` 前停止 failsafe；执行 `rswitch-failsafe.sh teardown` |
| Watchdog 服务无法向 systemd notify | `rswitch-watchdog` 未构建，或 `WATCHDOG_USEC` 处理失败；它发送 READY 与周期 `WATCHDOG=1` | `rswitch-watchdog.service` 使用 `Type=notify`、`WatchdogSec=30`；设置 `WATCHDOG_USEC` 时二进制周期 ping | `etc/systemd/rswitch-watchdog.service:7-13`、`user/watchdog/watchdog.c:813-839` | 构建 `rswitch-watchdog`；检查 journal；验证 systemd 依赖；注意 `rswitch-watchdog` 未列在 `rswitch.service` 的 Wants 中 |
| Killswitch 服务失败或循环重启 | `/etc/rswitch/killswitch.key` 格式错误；watchdog 在 key 错误时退出；Loader 启动前 pinned Map 不存在 | watchdog 校验两行 64 hex 字符；读取或 Map 打开错误时退出；单元每 3 秒重启 | `user/killswitch/rs_killswitch_watchdog.c:73-116`、`user/killswitch/rs_killswitch_watchdog.c:276-304`、`etc/systemd/rswitch-killswitch.service:4-13` | 写入正确的两行 hex key；先启动 `rswitch.service`；检查 `journalctl -u rswitch-killswitch` |
| `mgmt` namespace 服务未就绪 | `rswitch-mgmt-sshd.service` 等待 namespace 至多 30 秒并期望 `/run/sshd`；`BindsTo=rswitch.service` | 单元创建 `/run/sshd`、轮询 netns、在 namespace 内运行 sshd；mgmtd 单元绑定到 rswitch | `etc/systemd/rswitch-mgmt-sshd.service:1-12`、`etc/systemd/rswitch-mgmtd.service:1-17` | 先启动 Loader；检查 namespace 与 journal；确认 `/run/sshd` 存在；确认单元已 enable |
| 权限或 memlock 错误 | Loader、测试、脚本需要 root 或兼容限制 | Loader 将 memlock 提升至 infinity；脚本检查 `EUID -ne 0`；单元设置 LimitMEMLOCK；单元未显式裁剪 capability | `user/loader/rswitch_loader.c:256-270`、`scripts/unload.sh:6-10`、`scripts/verify_pin_paths.sh:17-22`、`test/unit/run_tests.sh:7-10`、`etc/systemd/rswitch.service:20-24` | 以 root 或配置兼容 capability 与限制运行；使用 `LimitMEMLOCK=infinity`；不要在非特权环境运行 BPF 工具 |

### 6.12 开发安全与 killswitch 语义

| 症状 | 可能原因 | 诊断 / 证据 | 修复 / 缓解 |
|---|---|---|---|
| 启动物理机 dev 构建后失联 | 引导宽限期结束并启动构建；管理面未就绪；killswitch 未启用或配置错误 | Dev deploy 等待 `GRACE_PERIOD`（默认 60s），执行 fetch/checkout/pull/rebuild，仅构建成功且 `AUTO_START=true` 时启动 rswitch；失败退出，保持普通 Ubuntu | `scripts/rswitch-dev-deploy.sh:8-12`、`scripts/rswitch-dev-deploy.sh:46-109`、`etc/systemd/rswitch-dev-deploy.service:1-19` | 保留控制台或带外入口；设置保守宽限期；生产使用标准 `rswitch.service` 与 failsafe |
| Killswitch trigger 报文无效果 | 模块未在活动 Profile 中、cfg Map `enabled == 0`、watchdog 未运行、UDP 端口错误、非 UDP 报文或 key 不匹配 | 模块检查 UDP 协议、cfg enabled、UDP 端口，再比较 32 字节 payload 与 stop/reboot key；cfg 仅由 watchdog 启动时写入 | `bpf/modules/killswitch.bpf.c:78-113`、`user/killswitch/rs_killswitch_watchdog.c:134-158`、`user/killswitch/rs_killswitch_watchdog.c:298-304` | 在 ingress Profile 加入 `killswitch`，启动 `rswitch-killswitch.service`，检查 cfg Map 与端口；发往 XDP 口可达的 unicast 目标 |
| Killswitch key 文件被拒绝 | key 文件不是两行 64 hex 字符 | watchdog 从第一行读 stop key，从第二行读 reboot key；错误时输出 `invalid stop/reboot key format (expected 64 hex chars)` | `user/killswitch/rs_killswitch_watchdog.c:73-116` | 用 `openssl rand -hex 32` 生成两个 key，每行一个；历史 `key=value` 与单行格式会失败 |
| Killswitch trigger 脚本发送了非预期 action | 没有 payload action byte；trigger 脚本按行号选择 key 并发送原 key 字节 | 脚本对 `stop` 读第 1 行、对 `reboot` 读第 2 行，hex 解码后发送 UDP payload 到 19999；模块将 payload 与 stop 或 reboot key 比较 | `scripts/rswitch-killswitch-trigger.sh:44-102`、`bpf/modules/killswitch.bpf.c:97-113` | 正确传 action 参数；确认目标 IP 为 unicast；不要假设 payload 内有 action byte |
| Killswitch action Map 保持置位或重复触发 | watchdog 每 500ms 轮询，执行命令后把 action Map 重置为 `NONE`；reboot 路径不可逆 | `handle_action` 对 STOP 执行 `systemctl stop rswitch` 再执行 failsafe setup；对 REBOOT 执行 `systemctl reboot`；随后总是重置 Map | `user/killswitch/rs_killswitch_watchdog.c:182-212`、`user/killswitch/rs_killswitch_watchdog.c:311-328` | 检查 `rs_killswitch_map`；watchdog 停止时重启；修正 key/端口；用 `--dry-run` 验证 |
| rSwitch 崩溃后 killswitch 消失 | Killswitch 只运行在 XDP pipeline 内；未实现 libxdp pre-dispatch chain | 历史文档说明当前设计依赖运行中的 pipeline；libxdp survivability 是独立项目 | `docs/development/Dev_Safety_Mechanism.md:194-203`、`bpf/modules/killswitch.bpf.c:1-11` | 依赖引导宽限期、failsafe bridge 与带外入口；不要声称具备崩溃存活能力 |
| Dev safety 文档与源码矛盾 | 历史文档写 stage 5、单行 key、action byte、源过滤与 `RS_FLAG_MAY_DROP`；源码为 stage 10、两行 key、仅 payload key、无源过滤，且 flags 仅 `RS_FLAG_NEED_L2L3_PARSE` | 源码模块在 stage 10 声明 `RS_STAGE_KILLSWITCH`，flags 为 `RS_FLAG_NEED_L2L3_PARSE`；key 文件读取器期望两行；没有源过滤逻辑 | `docs/development/Dev_Safety_Mechanism.md:8`、`docs/development/Dev_Safety_Mechanism.md:89-103`、`docs/development/Dev_Safety_Mechanism.md:138-142`、`bpf/modules/killswitch.bpf.c:23-29`、`bpf/modules/killswitch.bpf.c:78-117` | 按本节源码语义操作；把历史措辞视为已取代 |

## 7. 可观测性

| 信号 | 命令 / 位置 | 解释 | 证据 |
|---|---|---|---|
| Loader 结构化日志 | `journalctl -u rswitch -n 200` 或 Loader stdout | `ABI REJECT`、`Failed to load module`、`Failed to attach`、`VOQd process exited prematurely`、`Failed to load profile` 标识失败阶段 | `user/loader/rswitch_loader.c:384-392`、`user/loader/rswitch_loader.c:1471-1472`、`user/loader/rswitch_loader.c:3478-3480`、`user/loader/rswitch_loader.c:3595-3600` |
| Pipeline manifest | `cat /run/rswitch/pipeline_manifest.json` | 列出 ingress 与 egress 的 slot、name、stage、prog ID 与 interface `xdp_mode`；模块缺失或 slot 空洞解释 tail-call 失败 | `user/loader/rswitch_loader.c:3305-3448` |
| 运行期 ABI 元数据 | `sudo bpftool map dump pinned /sys/fs/bpf/rs_meta` | 确认 Loader ABI `2.3` 与 capability mask `0xfff`；不匹配说明 Loader 陈旧或 Map 缺失 | `sdk/include/rswitch_abi.h:76-96`、`sdk/include/rswitch_abi.h:111-119`、`user/loader/rswitch_loader.c:982-1010` |
| 丢包统计 | `sudo ./build/rsdiag start --all`；`sudo ./build/rsdiag dump --view reason --stage S --module M --top N` | 显示按 stage 与 module 归因的主要丢包原因；`UNHANDLED` 对应 `RS_DROP_UNHANDLED = 101` | `user/tools/rsdiag.c:562-576`、`user/tools/rsdiag.c:837-924`、`sdk/include/rswitch_abi.h:430-436` |
| Stage hit 矩阵与 diff | `rsdiag dump --view matrix --pipeline P --profile R`；`rsdiag dump --view diff --old-profile X --new-profile Y` | 显示哪些 stage 看到流量并比较 Profile；缺失 hit 用于缩小失败 stage | `user/tools/rsdiag.c:562-576`、`user/tools/rsdiag.c:804-835`、`user/tools/rsdiag.c:1136-1174` |
| 实时诊断 | 执行 `rsdiag start ...` 后运行 `sudo ./build/rsdiag dump --diag-live` | 从 ringbuf 流式输出 tag、stage、module、action 与 reason | `user/tools/rsdiag.c:546-560`、`user/tools/rsdiag.c:1146-1147` |
| XDP 模式与计数器 | `sudo bpftool net show dev <iface>`；`sudo ip -d link show <iface>`；`xdp:xdp_devmap_xmit` tracepoint；`tx_dropped` | 区分 generic、native 与 offload；tracepoint 与 `tx_dropped` 暴露驱动层丢包 | `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:362-393` |
| Map pin 清单 | `ls /sys/fs/bpf | grep rs_`；`sudo ./scripts/verify_pin_paths.sh`；`sudo bpftool map list | grep rs_` | 缺少核心 Map 导致启动失败；QinQ optional Map 在模块未加载时不存在 | `scripts/verify_pin_paths.sh:24-52`、`scripts/verify_pin_paths.sh:105-120` |
| VOQd 状态 | `sudo bpftool map dump pinned /sys/fs/bpf/voqd_state_map`；`sudo ./scripts/voqd_check.sh`；`/tmp/rswitch-voqd.log` | 显示模式（`0=BYPASS`、`1=SHADOW`、`2=ACTIVE`）、heartbeat、`failover_count`、`overload_drops` | `user/voqd/state_ctrl.c:79-124`、`bpf/core/afxdp_common.h:53-79`、`scripts/voqd_check.sh:9-57` |
| 管理日志 | `journalctl -u rswitch-mgmtd -n 100`；`journalctl -u rswitch-mgmt-sshd -n 100` | 显示 namespace 进入、`Failed to listen`、认证配置、DHCP 与 web root 回退 | `user/mgmt/mgmtd.c:6809-6867`、`scripts/rswitch-mgmtd-start.sh:138-178` |
| Killswitch Map 与日志 | `sudo bpftool map dump pinned /sys/fs/bpf/rs_killswitch_map`；`sudo bpftool map dump pinned /sys/fs/bpf/rs_killswitch_cfg`；`journalctl -u rswitch-killswitch` | State 显示 action 与触发计数；config key 不会按文本打印，但 enabled 与 port 字段显示配置已写入；watchdog 日志报告 action 执行 | `bpf/modules/killswitch.bpf.c:31-45`、`sdk/include/rswitch_killswitch.h:41-60`、`user/killswitch/rs_killswitch_watchdog.c:311-328` |

## 8. 测试

| 测试 | 范围 | 命令 / 位置 | 预期结果 |
|---|---|---|---|
| 单元测试二进制构建 | 单元 | `make test` | 构建测试二进制并提示运行 `sudo ./test/unit/run_tests.sh` | `Makefile:633-635` |
| BPF 单元测试 Runner | 单元，破坏性 | `sudo ./test/unit/run_tests.sh` | 停止 rswitch 服务，在每个测试前清空 `/sys/fs/bpf/*`，运行 dispatcher、ACL、VLAN、STP、rate limiter、source guard、conntrack、ARP、L2Learn、route、mirror、QinQ、egress_qinq 与 profile parser 测试 | `test/unit/run_tests.sh:16-58`、`test/unit/run_tests.sh:55-100` |
| Profile parser 测试 | 单元 | 构建为 `test_profile_parser`；由 `run_tests.sh` 或直接调用 | 覆盖解析器、继承与校验；Runner 在测试间清理 pin | `Makefile:626-633`、`test/unit/run_tests.sh:7-30` |
| QinQ ingress 单元测试 | 单元 | `sudo ./build/test_qinq build/bpf/qinq.bpf.o` | 覆盖双标签校验、push 行为、TPID、ingress/egress 翻译与 PCP/DEI 透传 | `test/unit/test_qinq.c:1455-1459`、`test/unit/test_qinq.c:1722-1726`、`test/unit/test_qinq.c:2004-2007` |
| Egress QinQ 对象形态 | 单元加载 | `sudo ./build/test_egress_qinq build/bpf/egress_qinq.bpf.o` | 检查 Map 与对象加载，因为开发内核上 `xdp/devmap` 不能运行 `BPF_PROG_TEST_RUN` | `test/unit/test_egress_qinq.c:127-134`、`docs/development/QinQ_Module.md:91` |
| Egress QinQ 数据面 | 集成，root + netns + veth | `make test-qinq-e2e` | 在 unshared netns 运行；创建 veth 并 attach XDP；不触碰真实网卡或 `/sys/fs/bpf`；期望 0 个断言失败 | `Makefile:596-618`、`test/integration/run_qinq_e2e.sh:1-31` |
| rsvlanctl QinQ CLI 冒烟 | 集成，root + 私有 netns/mount + bpffs | `make test-qinq-cli` | 在 `unshare -m -n` 下重启自身，挂载私有 bpffs，创建 veth，检查 QinQ Map 变更；需要 root、bpftool、python3 | `Makefile:620-624`、`test/integration/test_rsvlanctl_qinq.sh:7-19`、`test/integration/test_rsvlanctl_qinq.sh:143-155` |
| 集成测试套件 | 集成，依赖环境 | `sudo bash ./test/integration/run_all.sh` | 运行 loader、profile、pipeline、hot-reload、VLAN、ACL、route 脚本；Loader Map 缺失时脚本可能 skip | `test/integration/run_all.sh:1-35`、`test/integration/test_acl_rules.sh:75`、`test/integration/test_route_forwarding.sh:74` |
| BPF 程序测试 harness | 单元，`BPF_PROG_TEST_RUN` | `make test-bpf` | 以 root 运行 ACL、dispatcher、VLAN、route harness 并输出 JUnit | `Makefile:506-528`、`Makefile:637-640` |
| Fuzz | Fuzz | `make fuzz` | 构建 fuzz 模块目标；需要 root 与环境支持 | `Makefile:90`、`Makefile:530-535` |

测试执行警告：

- `test/unit/run_tests.sh` 在 `rswitch` 活跃时停止 `rswitch-mgmtd` 与 `rswitch`，且 `cleanup_bpf()` 在每个测试前执行 `rm -f /sys/fs/bpf/*`（`test/unit/run_tests.sh:19-30`、`test/unit/run_tests.sh:55-58`）。它会在退出时重启服务，但无法恢复被测试删除的 Map（`test/unit/run_tests.sh:32-44`）。不要在 production 设备上运行；使用测试虚拟机或隔离环境。
- 多个单元测试加载带 `LIBBPF_PIN_BY_NAME` 的对象；`rs_test_open` 不清空 pin path（`test/unit/rs_test_runner.c:48-69`），因此 Runner 每个测试前清空 `/sys/fs/bpf/*`。QinQ 测试会显式清空自身对象的 pin path（`test/unit/test_qinq.c:254-273`）。
- `make test-qinq-e2e` 需要 root 与支持 netns、veth 的内核；它 unshared 自己的 netns 且不留下 pin（`test/integration/run_qinq_e2e.sh:2-18`）。`make test-qinq-cli` 需要 root、`bpftool` 与 `python3`，同样使用私有 netns 与私有 bpffs（`Makefile:620-624`、`test/integration/test_rsvlanctl_qinq.sh:143-155`）。
- `make test-qinq-e2e` 不在 `make test` 内，因为开发内核上 `xdp/devmap` 程序不能运行 `BPF_PROG_TEST_RUN`（`Makefile:596-599`、`docs/development/QinQ_Module.md:91`）。

## 9. 已知限制

- **QinQ untagged 开通为可选项。** 未配置 `untagged_c_vlan` 的端口仍按 Case C 丢弃 untagged/priority-tag 帧；启用后 untagged 帧获得配置的 C-VLAN（priority-tag 保留 PCP/DEI）并压入 S-tag（`bpf/modules/qinq.bpf.c`、`sdk/include/rswitch_qinq_uapi.h`）。
- **真正剥离标签后内层 PCP/DEI 不保留。** Route/NAT 只改写 L2/L3 并保留线上标签，因此内层 PCP/DEI 与外层 DEI 可保留；若线上标签不存在（被外部模块剥离），egress 以 `egress_vlan ?: ingress_vlan` 与配置重建 C+S，PCP = `ctx->prio & 7`、DEI = 0。不支持多层 S-tag 堆叠。
- **QinQ S-VLAN 不是表驱动。** Service VLAN 为 per-port `s_vlan`；没有 S-VLAN 到 S-VLAN 的映射表（`docs/development/QinQ_Module.md:178`）。
- **QinQ 翻译项在加载时不校验 range 或 VLAN membership。** Profile 解析器只检查语法、重复与容量上限；ingress admission check 在运行期拒绝未知 internal VID（`docs/development/QinQ_Module.md:179`、`bpf/modules/qinq.bpf.c:320-321`）。
- **QinQ 测试覆盖与 e2e 计数已更新。** `test_qinq` 53 个用例，`test_profile_parser` 39/39，e2e 36 个向量 / 685 条断言，`test_rsvlanctl_qinq.sh` 175 条断言；声称缺少 QinQ 覆盖的旧备注已被取代（`docs/development/QinQ_Module.md`、`docs/spec/zh-CN/11-QINQ-MODULE.md`）。
- **Stage 常量漂移。** `RS_STAGE_KILLSWITCH` 与 `RS_STAGE_PREPROCESS` 都等于 `10`；`lldp` 与 `lacp` 都声明 stage `11`，同时加载冲突；历史常量未覆盖 `conntrack` stage `32`、`qos_classify` stage `25`、`qinq` stage `21` 或 egress stage（`sdk/include/rswitch_abi.h:208-217`、`bpf/modules/killswitch.bpf.c:17-29`、`bpf/modules/lldp.bpf.c:6`、`bpf/modules/lacp.bpf.c:6`、`bpf/modules/qinq.bpf.c:7`）。
- **剩余过时文档。** `docs/testing/Test_Cases.md:1343-1349` 仍写 5 个 Profile；`docs/backlog/product-backlog.md:17-21` 仍把 QinQ TPID/inner PCP-DEI 列为缺失；`docs/marketplace/modules.json` 仍报 ABI 1.0。`Documentation_Index.md` 与 `SUPERSEDED_MAP.md` 现已写 6 个 Profile。
- **README Known Limitations 过时。** `README.md:491-492` 将有状态连接跟踪与 ingress QoS 分类标为 planned，但 `bpf/modules/conntrack.bpf.c:12-14` 与 `bpf/modules/qos_classify.bpf.c:13-15` 已存在并有单元测试（`Makefile:633`）；它们不在默认活跃 Profile 中，集成仍不完整。`README.md:493` 写 QinQ TPID/翻译仍 planned，但源码已实现；`README.md:494-495` 写 per-module config 与条件加载 planned，但逐条 `config:`、`optional:`、`condition:` 解析已存在（`user/loader/profile_parser.c:594-654`）。
- **历史排错与安全文档包含过时指导。** `docs/troubleshooting/Troubleshooting.md` 不存在；权威历史文件是 `docs/usage/Troubleshooting.md`（`docs/spec/SUPERSEDED_MAP.md:47`、`docs/spec/SUPERSEDED_MAP.md:59`）。`docs/usage/Troubleshooting.md:144` 描述解析器不会输出的 `voqd_config not found` 错误；行 245 推荐弃用的 `rswitch_bpf.h`；行 176 提到的 `--xdp-mode` 标志不在 Loader 选项中（`user/loader/rswitch_loader.c:4013-4052`）。`docs/development/Dev_Safety_Mechanism.md:8`、`:33`、`:90`、`:103`、`:138-142` 与源码 stage 10、两行 key、无 action byte、无源过滤、`RS_FLAG_NEED_L2L3_PARSE` 声明冲突；行 `:185` 写 stage 10，与源码一致。
- **Pad 策略严格。** `rs_ctx.pad`、`rs_layers.pad` 与 `rs_qinq_config.pad` 仍是对齐填充，非 major bump 不得复用；`rs_qinq_config.pad` 写 0（`sdk/include/rswitch_abi.h:252-257`、`sdk/include/rswitch_abi.h:302-304`、`docs/development/ABI_POLICY.md:145-146`、`docs/development/ABI_POLICY.md:173-186`）。`rs_abi_meta.reserved` 必须写 0 且读取方忽略（`sdk/include/rswitch_abi.h:108-119`）。
- **Loader 模块加载失败非致命。** `load_modules` 记录 `Failed to load module` 后关闭对象并继续，最终返回成功；必需的 Profile 模块可能从运行 pipeline 中消失，而 Loader 退出码仍为 0（`user/loader/rswitch_loader.c:1394-1400`、`user/loader/rswitch_loader.c:1469-1476`、`user/loader/rswitch_loader.c:1501-1502`）。必须检查 manifest 与 verbose 日志。
- **扁平 `rs_*` pin 阻碍多 Loader 隔离。** `rs_*` Map 忽略 `map_pin_namespace` 并总是扁平 pin；两个 Loader 会共享并可能互相覆盖核心 Map（`user/loader/rswitch_loader.c:1200-1209`、`user/loader/rswitch_loader.c:1287-1294`）。Loader 清理使用前缀白名单，会留下多个模块前缀的 pin；历史 `qinq_config_map` 只由 `scripts/unload.sh` 删除（`user/loader/rswitch_loader.c:3712-3729`、`scripts/unload.sh:37-44`）。
- **热重载限制与文档不一致。** 不支持 hot-add、不支持多模块原子 swap、成功 swap 后无自动回滚；回读不匹配会尝试用旧 FD 恢复但忽略返回值；`Hot_Reload.md` 声称校验 stage/slot，但 `verify_module_before_swap` 没有做；模块对象路径硬编码为 `./build/bpf`（`user/reload/hot_reload.c:58-59`、`user/reload/hot_reload.c:653-680`、`user/reload/hot_reload.c:734-769`、`docs/development/Hot_Reload.md:52-60`）。
- **Loader 清理未覆盖所有模块前缀。** `dhcp_`、`sg_`、`ct_`、`lacp_`、`lldp_`、`stp_`、`flow_`、`nat_`、`tunnel_`、`sflow_`、`rl_` 等前缀不在清理白名单中，会在 Loader 退出后保持 pinned（`user/loader/rswitch_loader.c:3712-3729`、`bpf/modules/dhcp_snoop.bpf.c:83-108`）。
- **Egress devmap 失败为 fail-open，而 ingress 入口为 fail-closed。** Dispatcher 首个 tail call 失败记录 `RS_DROP_TAILCALL_FAIL` 并返回 `XDP_DROP`；egress core 缺少或失败 chain 返回 `XDP_PASS`；模块级回退取决于模块使用普通宏还是 fail-closed 宏（`bpf/core/dispatcher.bpf.c:275-285`、`bpf/core/egress.bpf.c:155-161`、`sdk/include/rswitch_helpers.h:543-558`）。
- **VOQd ACTIVE 依赖 AF_XDP 或会降级。** AF_XDP socket 添加失败时 VOQd 记录告警并以软件队列继续；无 `libxdp` 时 stub 只支持 SHADOW/元数据；设置标志后，heartbeat 超时 `5s` 或 overload 计数超过 `1000` 时 XDP 自动 failover 到 BYPASS（`user/voqd/voqd.c:451-468`、`user/voqd/afxdp_socket.c:415-428`、`bpf/modules/afxdp_redirect.bpf.c:239-259`、`bpf/modules/afxdp_redirect.bpf.c:327-331`）。
- **Killswitch 仅在 pipeline 内生效，不具备崩溃存活能力。** 只有模块出现在活动 ingress Profile 时才运行，不丢弃触发报文，不实现源 MAC/IP 过滤，且 rSwitch 崩溃或程序被替换后消失；libxdp pre-dispatch survivability 未实现（`bpf/modules/killswitch.bpf.c:115-117`、`docs/development/Dev_Safety_Mechanism.md:194-203`）。
- **管理面默认配置在未显式设置时不安全。** `auth_enabled` 默认 `0`，密码默认为空，启用认证但密码为空时登录返回 `no password configured`；Profile 示例带 `rswitch` 密码，运维必须修改（`user/loader/profile_parser.c:179`、`user/mgmt/mgmtd.c:1540-1544`、`user/mgmt/mgmtd.c:1035-1038`、`etc/profiles/all.yaml:92-94`）。
- **诊断辅助脚本含过时硬编码假设。** `scripts/rswitch_diag.sh` 只检查 `enp3s0` 至 `enp5s0`，查找 `rc-local.service`，并提示过时路径 `/home/jzzn/...`（`scripts/rswitch_diag.sh:33-44`、`scripts/rswitch_diag.sh:65-71`、`scripts/rswitch_diag.sh:102-105`）。应直接使用 `bpftool`、manifest、`rsdiag` 与 systemd 单元。
- **历史 Map 名 `rs_progs_egress` 不存在。** `docs/development/MAP_PINNING.md:37` 列出 `rs_progs_egress`，但 egress 使用以 FD 捕获的私有 `rs_progs` 实例，并非该名称的 pinned Map（`user/loader/rswitch_loader.c:875-952`、`user/loader/rswitch_loader.c:1411-1420`）。

## 10. 参考

- 被取代的历史文档（见 `docs/spec/SUPERSEDED_MAP.md`）：`docs/usage/Troubleshooting.md`、`docs/development/DEGRADATION.md`、`docs/development/Dev_Safety_Mechanism.md`、`docs/development/QinQ_Module.md`、`docs/development/Hot_Reload.md`、`docs/development/MAP_PINNING.md`、`docs/development/ABI_POLICY.md`、`docs/development/Module_Developer_Guide.md`、`docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md`
- `docs/development/DEGRADATION.md`
- `docs/development/Dev_Safety_Mechanism.md`
- `docs/development/QinQ_Module.md`
- `docs/development/Hot_Reload.md`
- `docs/development/MAP_PINNING.md`
- `docs/development/ABI_POLICY.md`
- `docs/backlog/product-backlog.md`
- `docs/backlog/platform-backlog.md`
- `docs/backlog/api-backlog.md`
- `user/loader/rswitch_loader.c`
- `user/loader/profile_parser.c`
- `user/reload/hot_reload.c`
- `user/voqd/voqd.c`
- `user/voqd/state_ctrl.c`
- `user/killswitch/rs_killswitch_watchdog.c`
- `user/mgmt/mgmtd.c`
- `user/tools/rsdiag.c`
- `bpf/modules/killswitch.bpf.c`
- `bpf/modules/qinq.bpf.c`
- `bpf/modules/egress_qinq.bpf.c`
- `bpf/core/dispatcher.bpf.c`
- `bpf/core/egress.bpf.c`
- `sdk/include/rswitch_abi.h`
- `sdk/include/rswitch_helpers.h`
- `sdk/include/rswitch_killswitch.h`
- `scripts/unload.sh`
- `scripts/verify_pin_paths.sh`
- `scripts/rswitch-dev-deploy.sh`
- `scripts/rswitch-killswitch-trigger.sh`
- `scripts/rswitch-failsafe.sh`
- `etc/systemd/rswitch.service`
- `etc/systemd/rswitch-mgmtd.service`
- `etc/systemd/rswitch-mgmt-sshd.service`
- `etc/systemd/rswitch-killswitch.service`
- `etc/systemd/rswitch-watchdog.service`
