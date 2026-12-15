# 01. 总体架构（`2.2.0`）

> **权威基线**：`VERSION = 2.2.0`（`f25a15d`）
> **主要源码边界**：`bpf/core/`、`bpf/modules/`、`sdk/include/`、`user/`、`etc/profiles/`、`etc/systemd/`、`scripts/`、`test/`
>
> **唯一数据源**：当前仓库源码（`file:line`）；历史文档映射见 `docs/spec/SUPERSEDED_MAP.md`。

---

**证据约定**：源码引用使用行内 `path/to/file.c:123` 或区间 `path/to/file.c:123-145`。每条行为结论都必须可追溯到当前源码树；若代码与历史文档冲突，以源码与本规范为准。

## 1. 概述

rSwitch 是一个 profile 驱动、可重构的 Linux XDP 交换机。数据平面由统一的入向 XDP dispatcher 与 devmap 出向 hook 组成，两者各自运行一条由 YAML profile 选择的有序 BPF 模块 tail-call 链。当前源码树面向 ABI 2.3（`sdk/include/rswitch_abi.h:56-58`），包含 `bpf/modules/` 下 28 个模块对象和 2 个核心对象（`bpf/core/dispatcher.bpf.c`、`bpf/core/egress.bpf.c`），`etc/profiles/` 提供 6 个活跃 profile，历史 profile 归档在 `etc/profiles/archive/`。带版本的 profile 行为以源码为第一依据，并在本规范中用行内证据固化。

| 项目 | 当前状态 | 证据 |
|---|---|---|
| 版本基线 / ABI | `2.2.0` 基线；ABI `MAJOR=2`、`MINOR=3` | `sdk/include/rswitch_abi.h:56-58` |
| 入向入口 | `rswitch_dispatcher` XDP 程序，按 profile 进入 tail-call 链 | `bpf/core/dispatcher.bpf.c:207-285` |
| 出向入口 | `rswitch_egress` devmap 程序，进入出向 tail-call 链 | `bpf/core/egress.bpf.c:55-162` |
| 核心对象 | `dispatcher.bpf.o`、`egress.bpf.o`，先于模块加载 | `user/loader/rswitch_loader.c:834-971` |
| 模块清单 | 28 个模块 BPF 对象，通过 `.rodata.mod` 自描述 | `Makefile:85-88`，模块表见第 2 节 |
| 活跃 Profile | `all`、`dumb`、`l2-unmanaged`、`l2-simple-managed`、`l3-full`、`l2-qinq` | `etc/profiles/all.yaml:13`、`etc/profiles/l2-qinq.yaml:28` |
| Stage 范围 | 核心入向 `10-99`、核心出向 `100-199`；用户入向 `200-299`、用户出向 `400-499` | `sdk/include/rswitch_abi.h:208-223`、`user/loader/rswitch_loader.c:522-543` |
| 持久状态 | 常驻 BPF Map 位于 `/sys/fs/bpf/rs_*`；运行时 manifest 位于 `/run/rswitch/pipeline_manifest.json` | `user/loader/rswitch_loader.c:1013-1131`、`user/loader/rswitch_loader.c:3305-3448` |

## 2. 架构

### 2.1 分层与组件边界

| 平面 | 主要组件 | 职责 | 证据 |
|---|---|---|---|
| 数据平面 | `dispatcher.bpf.c`、`egress.bpf.c`、28 个模块、`rs_progs`、`rs_prog_chain`、`rs_ctx_map`、`rs_xdp_devmap` | 解析报文，按顺序执行入向和出向模块，通过 devmap 转发到 NIC TX | `bpf/core/dispatcher.bpf.c:207-285`、`bpf/core/egress.bpf.c:55-162`、`bpf/modules/lastcall.bpf.c:28-42` |
| 控制平面 | `rswitch_loader`、`profile_parser`、`hot_reload`、常驻 Map、`rs_meta`、pipeline manifest、Map pin namespace | 校验 profile 与 ABI，加载/挂载程序，填充 Map 和链 slot，原子替换模块 | `user/loader/rswitch_loader.c:3972-4318`、`user/reload/hot_reload.c:734-855` |
| 管理与可观测性平面 | `rswitchctl` 与各专用 CLI、`rsvlanctl`、`rswitch-mgmtd`、`rswitch-voqd`、`rswitch-telemetry`、`rswitch-prometheus`、`rswitch-events`、`rswitch-sflow`、`rsdiag`、`rs_packet_trace` | 运行时配置、REST/Portal 管理、QoS 调度、指标导出、事件消费与诊断 | `Makefile:53-80`、`user/mgmt/mgmtd.c:6403-6452`、`user/voqd/voqd.c:356-373`、`user/telemetry/telemetry.c:791-835` |

### 2.2 数据路径

```mermaid
flowchart LR
    NIC_IN["NIC RX / ingress XDP"] --> DISP["rswitch_dispatcher"]
    DISP --> IPIPE["Ingress tail-call pipeline<br/>rs_progs[0..N]"]
    IPIPE --> LAST["lastcall stage 90"]
    LAST --> DEVMAP["rs_xdp_devmap<br/>bpf_redirect_map"]
    DEVMAP --> EGRESS["rswitch_egress<br/>devmap hook"]
    EGRESS --> EPIPE["Egress tail-call pipeline<br/>rs_progs[255..] via rs_prog_chain"]
    EPIPE --> NIC_OUT["NIC TX"]
    CTL["rswitch_loader / profile / hot_reload"] -.-> IPIPE
    CTL -.-> EPIPE
```

| 路径片段 | 行为 | 证据 |
|---|---|---|
| 入向旁路与解析 | 未配置、dumb（`mgmt_type == 0`）或 disabled 端口直接 `XDP_PASS` 旁路；managed 端口初始化 per-CPU `rs_ctx`，解析 Ethernet/VLAN/IP/L4，Ethernet 解析失败时丢包 | `bpf/core/dispatcher.bpf.c:51-61`、`bpf/core/dispatcher.bpf.c:64-184`、`bpf/core/dispatcher.bpf.c:216-240` |
| 入向分发 | Dispatcher 把 slot 设为 `0`，更新 RX 统计与 L0 观测，然后 tail-call `rs_progs[0]`；tail-call 失败记录 `RS_DROP_TAILCALL_FAIL` 并丢包 | `bpf/core/dispatcher.bpf.c:253-285`、`sdk/include/rswitch_helpers.h:359-365` |
| 入向模块链 | 模块按 stage 升序从 slot `0` 执行；`RS_TAIL_CALL_NEXT` 递增 `next_prog_id`；fail-closed 宏在缺失下一 slot 时丢包 | `user/loader/rswitch_loader.c:1516-1593`、`sdk/include/rswitch_helpers.h:543-547` |
| 转发到 devmap | `lastcall` 独占 `rs_xdp_devmap`；单播调用 `bpf_redirect_map(..., egress_ifindex, 0)`，泛洪使用 `BPF_F_BROADCAST | BPF_F_EXCLUDE_INGRESS` | `bpf/modules/lastcall.bpf.c:28-42`、`bpf/modules/lastcall.bpf.c:123-130`、`bpf/modules/lastcall.bpf.c:160-167` |
| Devmap 填充 | Loader 在 `lastcall` 对象中找到 `rs_xdp_devmap`，为每个接口把 `rswitch_egress` 写入 `bpf_devmap_val.bpf_prog.fd` | `user/loader/rswitch_loader.c:2630-2705` |
| 出向入口 | `rswitch_egress` 累加 TX 统计，读取 `rs_prog_chain[0]` 作为首个出向 slot 并 tail-call；缺失链或 tail-call 失败时回退为 `XDP_PASS` | `bpf/core/egress.bpf.c:62-83`、`bpf/core/egress.bpf.c:135-161` |
| 出向模块链 | 出向 slot 从 `255` 递减；`RS_TAIL_CALL_EGRESS` 通过 `rs_prog_chain` 查找下一 slot；`egress_final` 结束出向链 | `user/loader/rswitch_loader.c:1595-1673`、`sdk/include/rswitch_helpers.h:372-382` |
| 镜像出向 | `rswitch_egress_mirror` 只更新 TX 计数并返回 `XDP_PASS`，不执行出向模块链 | `bpf/core/egress.bpf.c:169-189` |

### 2.3 Stage、Slot 与模块目录

| 项目 | 规则 | 证据 |
|---|---|---|
| Stage 范围 | 核心入向 `10-99`、核心出向 `100-199`；用户入向 `200-299`、用户出向 `400-499`；越界由 loader 拒绝 | `sdk/include/rswitch_abi.h:208-223`、`user/loader/rswitch_loader.c:522-543` |
| 排序 | 模块按实际生效 stage 升序排序；相同 hook 且相同 stage 直接判定冲突 | `user/loader/rswitch_loader.c:824-831`、`user/loader/rswitch_loader.c:629-637` |
| 依赖 | `RS_DEPENDS_ON` 元数据经拓扑校验；缺失依赖或存在环则拒绝加载 | `sdk/include/rswitch_abi.h:174-186`、`user/loader/rswitch_loader.c:707-789` |
| 入向 Slot | 按排序结果分配递增 slot `0..N`；只有 profile 选中的模块占用 slot | `user/loader/rswitch_loader.c:1541-1593` |
| 出向 Slot | 在独立的 `XDP_DEVMAP` 兼容 `rs_progs` 实例中从 `255` 递减分配；`rs_prog_chain[0]` 指向首个出向 slot | `user/loader/rswitch_loader.c:875-951`、`user/loader/rswitch_loader.c:1542`、`user/loader/rswitch_loader.c:1595-1673` |
| Profile 选择 | 未出现在活跃 profile 中的模块会被跳过；`egress_final` 始终加载；optional 条目按 `condition` 判断；条目级 `stage` 覆盖编译期默认值 | `user/loader/rswitch_loader.c:589-621` |

`bpf/modules/` 下的 28 个模块对象如下。"Optional" 标记文档或实现中的可选模块；"selectable" 表示是否加载完全由 profile 成员关系决定。

| 模块 | Hook | Stage | 说明 | 证据 |
|---|---|---|---|---|
| `veth_egress` | ingress | 0 | 独立挂载在 `veth_voq_out` 的 XDP 程序，不在 tail-call 链中 | `bpf/modules/veth_egress.bpf.c:12-18` |
| `killswitch` | ingress | 10 | 紧急停机触发模块；selectable | `bpf/modules/killswitch.bpf.c:23-29` |
| `lacp` | ingress | 11 | LACP 控制协议 | `bpf/modules/lacp.bpf.c:12-15` |
| `lldp` | ingress | 11 | LLDP 协议与事件 | `bpf/modules/lldp.bpf.c:13-16` |
| `stp` | ingress | 12 | 生成树协议 | `bpf/modules/stp.bpf.c:13-16` |
| `tunnel` | ingress | 15 | VXLAN/GRE 封装与解封装 | `bpf/modules/tunnel.bpf.c:12-16` |
| `source_guard` | ingress | 18 | IP-MAC-Port 源校验 | `bpf/modules/source_guard.bpf.c:12-15` |
| `dhcp_snoop` | ingress | 19 | DHCP snooping 与可信端口 | `bpf/modules/dhcp_snoop.bpf.c:12-16` |
| `vlan` | ingress | 20 | 802.1Q access/trunk/hybrid 策略执行 | `bpf/modules/vlan.bpf.c:27-33` |
| `qinq` | ingress | 21 | 可选 802.1ad 入向校验、翻译与 S-tag push | `bpf/modules/qinq.bpf.c:38-44` |
| `arp_learn` | ingress | 25 | 为 `route` 提供被动 ARP 学习 | `bpf/modules/arp_learn.bpf.c:25-27` |
| `qos_classify` | ingress | 25 | QoS 流量分类 | `bpf/modules/qos_classify.bpf.c:13-16` |
| `rate_limiter` | ingress | 28 | 令牌桶限速 | `bpf/modules/rate_limiter.bpf.c:13-16` |
| `acl` | ingress | 30 | 多级报文过滤 | `bpf/modules/acl.bpf.c:42-47` |
| `conntrack` | ingress | 32 | 有状态连接跟踪 | `bpf/modules/conntrack.bpf.c:12-15` |
| `mirror` | ingress | 45 | SPAN/RSPAN/ERSPAN 镜像 | `bpf/modules/mirror.bpf.c:19-25` |
| `route` | ingress | 50 | IPv4 LPM 路由 | `bpf/modules/route.bpf.c:39-42` |
| `nat` | ingress | 55 | SNAT/DNAT 地址转换 | `bpf/modules/nat.bpf.c:12-16` |
| `flow_table` | ingress | 60 | OpenFlow 风格逐流转发 | `bpf/modules/flow_table.bpf.c:13-18` |
| `l2learn` | ingress | 80 | MAC 学习与转发表 | `bpf/modules/l2learn.bpf.c:28-33` |
| `afxdp_redirect` | ingress | 85 | 高优先级 AF_XDP 重定向 | `bpf/modules/afxdp_redirect.bpf.c:27-33` |
| `core_stats` | ingress | 85 | CO-RE 统计示例（`core_example.bpf.c`） | `bpf/modules/core_example.bpf.c:31-32` |
| `sflow` | ingress | 85 | sFlow/NetFlow 采样 | `bpf/modules/sflow.bpf.c:13-17` |
| `lastcall` | ingress | 90 | 最终转发决策与 devmap 重定向 | `bpf/modules/lastcall.bpf.c:45-51` |
| `egress_qos` | egress | 170 | 出向优先级分类与标记 | `bpf/modules/egress_qos.bpf.c:42-48` |
| `egress_vlan` | egress | 180 | 出向 VLAN 标签操作与隔离检查 | `bpf/modules/egress_vlan.bpf.c:40-46` |
| `egress_qinq` | egress | 185 | 可选 802.1ad 出向标签栈归一化 | `bpf/modules/egress_qinq.bpf.c:13-19` |
| `egress_final` | egress | 190 | 最终出向阶段；loader 始终加载 | `bpf/modules/egress_final.bpf.c:33-39`、`user/loader/rswitch_loader.c:592-594` |

两个核心对象是 `dispatcher.bpf.c`（入口 `rswitch_dispatcher`、`rswitch_bypass` 以及 `rs_meta`）和 `egress.bpf.c`（入口 `rswitch_egress`、`rswitch_egress_mirror`）；模块发现阶段会显式跳过它们，由 loader 单独打开加载（`user/loader/rswitch_loader.c:565-571`、`user/loader/rswitch_loader.c:834-970`、`bpf/core/dispatcher.bpf.c:39-45`、`bpf/core/egress.bpf.c:55-56`、`bpf/core/egress.bpf.c:169-170`）。

### 2.4 运行时组件、进程与权限

| 组件 / 二进制 | 角色 | 权限与进程模型 | 证据 |
|---|---|---|---|
| `rswitch_loader` | 发现模块，加载核心与模块对象，构建链，配置 Map/端口/devmap，挂载 XDP，按需启动 VOQd，写 manifest | 前台长驻进程；需要 root 且 `RLIMIT_MEMLOCK=infinity`；通过 `sd_notify` 上报 `STATUS`、`READY=1`、`STOPPING=1` | `user/loader/rswitch_loader.c:257-269`、`user/loader/rswitch_loader.c:3460-3493`、`user/loader/rswitch_loader.c:4143`、`user/loader/rswitch_loader.c:4273`、`user/loader/rswitch_loader.c:4292`、`scripts/load.sh:90-103` |
| `hot_reload` | 校验新模块对象，原子替换 `rs_progs[slot]` 并验证，失败时回滚；支持 `reload`、`unload`、`list`、`verify` | 以 root 操作常驻 `rs_progs` 与 `rs_prog_chain`；可选 `--pin-namespace` | `user/reload/hot_reload.c:734-855`、`user/reload/hot_reload.c:1084-1117`、`user/reload/hot_reload.c:1247-1280`、`scripts/hot-reload.sh:20-49` |
| `rswitchctl` 与专用 CLI（`rsportctl`、`rsvlanctl`、`rsaclctl`、`rsroutectl`、`rsqosctl`、`rsflowctl`、`rsnatctl`、`rsvoqctl`、`rstunnelctl`） | 查看或修改常驻 Map、profile、统计、ACL、镜像、VLAN/QinQ、路由、QoS 与隧道 | 读取 `/sys/fs/bpf` 的用户态工具；访问 Map 需要 BPF 权限；`rsvlanctl` 会同步修改 `rs_port_config_map` 中的 `vlan_mode` | `Makefile:59-68`、`user/ctl/rswitchctl.c:2211-2251`、`user/tools/rsvlanctl.c:817-839`、`user/tools/rsvlanctl.c:961-992` |
| `rswitch-voqd` | 用户态 VOQ 调度器，支持 `bypass`、`shadow`、`active` 模式与可选软件队列 | 当 `voqd_config.enabled` 为真时由 loader 拉起；loader 监控其存活；AF_XDP 与 Map 访问需要 root/BPF 权限 | `user/voqd/voqd.c:356-373`、`user/loader/rswitch_loader.c:3496-3609`、`user/loader/rswitch_loader.c:4266-4271` |
| `rswitch-mgmtd` | HTTP 管理 Portal 与 REST API（`/api/system`、`/api/ports`、`/api/modules`、`/api/vlans`、`/api/acls`、`/api/routes`、`/api/profiles` 等） | 默认监听 `http://0.0.0.0:8080`；可进入管理 netns 并按配置启用认证；`management.enabled` 为真时由 wrapper 启动 | `user/mgmt/mgmtd.c:1529-1550`、`user/mgmt/mgmtd.c:6403-6452`、`user/mgmt/mgmtd.c:6797`、`scripts/rswitch-mgmtd-start.sh:138-147` |
| 协议/守护辅助进程 | `rswitch-stpd`、`rswitch-lldpd`、`rswitch-lacpd`、`rswitch-controller`、`rswitch-agent`、`rswitch-snmpagent`、`rswitch-watchdog`、`rs-killswitch-watchdog` | 与核心工具一同构建的独立用户态进程 | `Makefile:56-58`、`Makefile:75-80` |
| 遥测与诊断 | `rswitch-telemetry`、`rswitch-prometheus`、`rswitch-events`、`rswitch-sflow`、`rsdiag`、`rs_packet_trace` | 读取常驻 Map 与 ringbuf；对外提供 HTTP 指标或输出日志/事件流 | `Makefile:69-78`、`user/telemetry/telemetry.c:791-835`、`user/exporter/prometheus_exporter.c:1150-1166`、`user/events/event_consumer.c:254-288`、`user/tools/rsdiag.c:562-576` |

`etc/systemd/` 下的 systemd unit：

| Unit | 类型 | 用途 | 证据 |
|---|---|---|---|
| `rswitch.service` | `Type=notify` | 主服务；`Wants` mgmtd、mgmt-sshd、killswitch；`OnFailure=rswitch-failsafe.service`；`LimitMEMLOCK=infinity` | `etc/systemd/rswitch.service:1-24` |
| `rswitch-dev.service` | `Type=forking` | 开发环境启动器，使用 init 脚本和 PID 文件 | `etc/systemd/rswitch-dev.service:1-25` |
| `rswitch-dev-deploy.service` | `Type=oneshot` | 执行开发部署脚本 | `etc/systemd/rswitch-dev-deploy.service:7-16` |
| `rswitch-failsafe.service` | `Type=oneshot` | 通过 `rswitch-failsafe.sh` 建立 L2 bridge 回退 | `etc/systemd/rswitch-failsafe.service:6-12` |
| `rswitch-mgmtd.service` | `Type=simple` | 管理守护进程 wrapper；`BindsTo=rswitch.service` | `etc/systemd/rswitch-mgmtd.service:7-17` |
| `rswitch-mgmt-sshd.service` | `Type=simple` | 在 `rswitch-mgmt` netns 中运行 `sshd` | `etc/systemd/rswitch-mgmt-sshd.service:6-12` |
| `rswitch-killswitch.service` | `Type=simple` | 带密钥文件的 killswitch watchdog | `etc/systemd/rswitch-killswitch.service:7-13` |
| `rswitch-watchdog.service` | `Type=notify` | 健康 watchdog；`WatchdogSec=30`；standalone 代码发送 `READY=1` 与 `WATCHDOG=1` | `etc/systemd/rswitch-watchdog.service:7-13`、`user/watchdog/watchdog.c:813-840` |

## 3. 接口

| 接口 | 方向 | 契约 | 证据 |
|---|---|---|---|
| `RS_DECLARE_MODULE(name, hook, stage, flags, desc)` | module 到 loader | 在 `.rodata.mod` 嵌入带 `RS_ABI_VERSION` 的 `struct rs_module_desc`；loader 读取它完成发现与 ABI 协商 | `sdk/include/rswitch_abi.h:161-170`、`user/loader/rswitch_loader.c:305-348` |
| `RS_DEPENDS_ON(...)` | module 到 loader | 在 `.rodata.moddep` 嵌入依赖列表；loader 拒绝缺失依赖与依赖环 | `sdk/include/rswitch_abi.h:174-186`、`user/loader/rswitch_loader.c:404-449`、`user/loader/rswitch_loader.c:707-789` |
| `RS_GET_CTX`、`RS_TAIL_CALL_NEXT`、`RS_TAIL_CALL_EGRESS`、`RS_EMIT_EVENT` | module helper | 访问 per-CPU `rs_ctx`，推进入向或出向链，发送 ringbuf 事件 | `sdk/include/rswitch_helpers.h:338-394` |
| `RS_TAIL_CALL_NEXT_OR_DROP`、`RS_TAIL_CALL_EGRESS_OR_DROP` | module helper | fail-closed 链推进：记录 `RS_DROP_TAILCALL_FAIL` 并返回 `XDP_DROP` | `sdk/include/rswitch_helpers.h:543-558` |
| `rswitch_loader` CLI | operator 到 control plane | `--profile`、`--ifaces`、`--mode`、`--pin-namespace`、`--verbose`；无 profile 时尝试 `./etc/profiles/<mode>.yaml`，再退回旧版全模块模式 | `user/loader/rswitch_loader.c:4013-4051`、`user/loader/rswitch_loader.c:4058-4098` |
| `hot_reload` CLI | operator 到 control plane | `reload <module>`、`unload <module>`、`list`、`verify <stages...>`、`--dry-run`、`--pin-namespace`、`RSWITCH_PIN_NAMESPACE` | `user/reload/hot_reload.c:1084-1117`、`user/reload/hot_reload.c:1231-1280` |
| `rswitchctl` CLI | operator 到 control plane | 状态检查、profile 校验、reload、统计、ACL/mirror 控制、`show-abi` | `user/ctl/rswitchctl.c:2211-2251`、`user/ctl/rswitchctl.c:2358-2371`、`user/ctl/rswitchctl_extended.c:95-137` |
| `rsvlanctl` CLI | operator 到 control plane | VLAN 增删查改，以及 QinQ `set-qinq`、`show-qinq`、`del-qinq`、`set-qinq-map`、`show-qinq-map`、`del-qinq-map` | `user/tools/rsvlanctl.c:817-839`、`user/tools/rsvlanctl.c:961-992` |
| `rswitch-mgmtd` HTTP/REST API | operator/browser 到 control plane | Portal 与 `/api/*` JSON 接口；除 login 外 API 路由经过认证中间件 | `user/mgmt/mgmtd.c:1529-1550`、`user/mgmt/mgmtd.c:6403-6452` |
| `rs_meta` Map | user/control plane | key `0` 返回包含 ABI 与能力位的 `struct rs_abi_meta`；由 dispatcher 独占并 pin 到 `/sys/fs/bpf/rs_meta` | `bpf/core/dispatcher.bpf.c:39-45`、`sdk/include/rswitch_abi.h:111-119`、`user/loader/rswitch_loader.c:982-1010` |
| Pipeline manifest | tooling/observability | 原子发布 JSON，包含 `schema_version`、`generated_at`、ingress/egress 的 `slot`、`name`、`stage`、`prog_id` 以及接口 `xdp_mode` | `user/loader/rswitch_loader.c:3305-3448` |
| `aux_xdp_hooks` profile 接口 | operator 到 loader | 声明非流水线 XDP 挂载点，字段为 `iface`、`object`、`program`、`mode`、`disable_offloads`；loader 负责挂载与卸载 | `user/loader/profile_parser.h:15-27`、`user/loader/profile_parser.c:1799-1800`、`user/loader/rswitch_loader.c:4255-4257`、`user/loader/aux_hooks.c:103-227` |

## 4. 数据结构

| 结构 / 字段 | 类型 / 大小 | 含义 | 证据 |
|---|---|---|---|
| `struct rs_ctx` | `rs_ctx_map` 中的 per-CPU 报文上下文 | 入向/出向共享状态：元数据、解析层、VLAN、QoS、转发决策、错误/丢包原因、链状态与 reserved 区 | `sdk/include/rswitch_abi.h:296-339` |
| `rs_ctx.layers`（`struct rs_layers`） | offset 与 5-tuple 字段 | Ethernet 协议、VLAN ID/深度、L2/L3/L4/payload offset、地址与端口 | `sdk/include/rswitch_abi.h:270-292` |
| `rs_ctx.reserved[16]` | 64 bytes | bytes `0-47` 为 USER scratch；bytes `48-63` 为 CORE 观测字段（`pipeline_id`、`profile_id`、`obs_burst_used`、`obs_flow_hash`） | `sdk/include/rswitch_abi.h:449-465`、`docs/development/ABI_POLICY.md:170-184` |
| `struct rs_module_desc` | `.rodata.mod` 元数据 | `abi_version`、`hook`、`stage`、`flags`、`name[32]`、`description[64]`、`reserved[4]` | `sdk/include/rswitch_abi.h:141-149` |
| `struct rs_module_deps` | `.rodata.moddep` 元数据 | 最多 4 个依赖模块名 | `sdk/include/rswitch_abi.h:151-157` |
| `struct rs_abi_meta` | 48 bytes，ABI major 2 冻结 | `abi_major`、`abi_minor`、`capabilities`、reserved、`version[32]` | `sdk/include/rswitch_abi.h:111-119` |
| `struct rs_port_config` | `rs_port_config_map` 的 value | 每端口 enable、管理类型、VLAN 模式、学习、VLAN 列表、QoS 与安全字段 | `bpf/core/map_defs.h:31-60` |
| `rs_ctx_map` | `PERCPU_ARRAY`，key `0`，1 个 entry | 在 tail-call 链间传递的 per-CPU `struct rs_ctx` | `sdk/include/rswitch_maps.h:155-162` |
| `rs_progs` | `PROG_ARRAY`，`RS_MAX_PROGS=256` | 入向 slot 数组，以及独立的出向 `XDP_DEVMAP` prog array | `sdk/include/rswitch_maps.h:164-171`、`sdk/include/rswitch_abi.h:228`、`user/loader/rswitch_loader.c:875-951` |
| `rs_prog_chain` | `ARRAY`，256 entries | 入向/出向链下一 slot 查找表；key `0` 为首个出向 slot | `sdk/include/rswitch_maps.h:173-180`、`user/loader/rswitch_loader.c:1658-1673` |
| `rs_event_bus` | `RINGBUF`，1 MiB | 统一结构化事件总线 | `sdk/include/rswitch_maps.h:182-187` |
| `rs_stats_map`、`rs_module_stats_map` | `PERCPU_ARRAY`（256 接口；64 模块） | 每接口、每模块的报文/字节/丢包/错误计数 | `bpf/core/map_defs.h:205-245` |
| `rs_obs_cfg_map`、`rs_obs_stats_map`、`rs_drop_stats_map`、`rs_hist_map`、`rs_stage_hit_map` | L0 可观测性 Map | 观测配置、动作/stage 计数、drop 原因分类、报文长度直方图、stage 命中计数 | `bpf/core/map_defs.h:257-299` |
| `rs_xdp_devmap` | 由 `lastcall` 独占的 devmap | 把 egress ifindex 映射到带 `rswitch_egress` 的 `bpf_devmap_val` | `bpf/modules/lastcall.bpf.c:28-42`、`user/loader/rswitch_loader.c:2640-2705` |
| QinQ Map | `rs_qinq_config_map`、`rs_qinq_tpid_map`、`rs_qinq_xlate_map` | 每端口 S-VLAN 配置、outer TPID（`0x88A8`/`0x9100`/`0x9200`）与 C-VLAN 翻译项（最多 8192 条） | `bpf/modules/qinq_map.h:11-38`、`sdk/include/rswitch_qinq_uapi.h:1-11` |

## 5. 配置

| 键 / 字段 | 默认值 | 取值 / 约束 | 证据 |
|---|---|---|---|
| Profile 顶层键 | 无 | `name`、`description`、`version`、`extends`、`ingress`、`egress`、`settings`、`voqd_config`、`management`、`dhcp_snooping`、`ports`、`port_defaults`、`vlans`、`aux_xdp_hooks` | `user/loader/profile_parser.c:1754-1802` |
| `extends` | 空 | 继承父 profile；子模块列表为空时才继承父列表；ports/settings 按默认值合并 | `user/loader/profile_parser.c:1759-1769`、`user/loader/profile_parser.c:238-360` |
| `ingress` / `egress` 条目 | profile 驱动 | 可以是模块名，或 `name` 加 `stage`、`optional`、`condition`、`config` 子字段 | `user/loader/profile_parser.c:539-665` |
| 模块条目 `optional` / `condition` | `false` / 空 | 支持 `debug_mode`、`stats_enabled`、`ringbuf_enabled`、`mac_learning`、`vlan_enforcement`；条件不满足则跳过模块 | `user/loader/rswitch_loader.c:491-520`、`user/loader/rswitch_loader.c:604-621` |
| 模块条目 `config` | 无 | 每个条目最多 16 个 key/value，按 bool/int/string 推断写入 `rs_module_config_map` | `user/loader/profile_parser.h:12`、`user/loader/profile_parser.c:602-655`、`user/loader/rswitch_loader.c:2132-2182` |
| `settings` 默认值 | `mac_learning=0`、`mac_aging_time=300`、`vlan_enforcement=0`、`default_vlan=1`、泛洪 `1`、`stats_enabled=1`、`ringbuf_enabled=0`、`debug=0` | `map_pin_namespace` 默认为空；非空值必须满足 `[A-Za-z0-9_-]`，最长 63 字符 | `user/loader/profile_parser.c:141-150`、`user/loader/profile_parser.c:717-734` |
| `settings.map_pin_namespace` / `--pin-namespace` | 空（平铺 `/sys/fs/bpf`） | CLI 优先于 profile；非 `rs_*` 模块 Map pin 到 `/sys/fs/bpf/<namespace>/` | `user/loader/rswitch_loader.c:1269-1320`、`user/loader/rswitch_loader.c:4094-4098` |
| `voqd_config.mode` | `0`（`BYPASS`） | `bypass`（0）、`shadow`（1）、`active`（2）；priority mask 默认 `0x0C`；可选软件队列 | `user/loader/profile_parser.c:153-171`、`user/voqd/voqd.c:359-366` |
| `management` | 关闭，端口 `8080` | `enabled`、`port`、`web_root`、`use_namespace`、`namespace_name`、`iface_mode`、认证与限流字段；mgmtd 监听 `http://0.0.0.0:<port>` | `user/loader/profile_parser.c:173-182`、`user/loader/profile_parser.c:1471-1531`、`user/mgmt/mgmtd.c:1529-1550` |
| `ports` / `port_defaults` VLAN 键 | `vlan_mode` 未设置/off | `vlan_mode`: `off|access|trunk|hybrid|qinq`；`access_vlan`、`native_vlan`、`pvid`、VLAN 列表、`mac_learning`、`default_priority` | `user/loader/profile_parser.h:35-60`、`user/loader/profile_parser.c:1072-1082`、`user/loader/profile_parser.c:1156-1181` |
| QinQ 端口键 | `outer_tpid=0x88A8`，identity translation | `vlan_mode: qinq`、`s_vlan`、`c_vlan_start`/`c_vlan_end` 或 `c_vlan_range`、`outer_tpid`（`0x88A8`/`0x9100`/`0x9200`），每端口 `c_vlan_translate_in`/`c_vlan_translate_out` | `user/loader/profile_parser.c:834-899`、`user/loader/profile_parser.c:1099-1120`、`user/loader/profile_parser.c:1182-1191`、`docs/development/QinQ_Module.md:107-120` |
| `aux_xdp_hooks` | 无 | 最多 32 个 hook；字段 `iface`、`object`、`program`、`mode`（`auto|native|generic`）、`disable_offloads` | `user/loader/profile_parser.h:13-27`、`user/loader/profile_parser.c:1665-1711` |

`etc/profiles/` 下的活跃 profile（历史 profile 归档在 `etc/profiles/archive/`）：

| Profile | 入向模块 | 出向模块 | 用途 | 证据 |
|---|---|---|---|---|
| `all` | `killswitch`、`vlan`、`dhcp_snoop`、`arp_learn`、`acl`、`mirror`、`route`、`l2learn`、`afxdp_redirect`、`lastcall` | `egress_qos`、`egress_vlan`、`egress_final` | 开发/测试组合，启用 VOQd | `etc/profiles/all.yaml:13-32`、`etc/profiles/all.yaml:65-70` |
| `dumb` | `lastcall` | `egress_final` | 无学习、无 VLAN 的泛洪 hub | `etc/profiles/dumb.yaml:12-20` |
| `l2-unmanaged` | `l2learn`、`lastcall` | `egress_final` | 无 VLAN 管理的 L2 学习交换 | `etc/profiles/l2-unmanaged.yaml:12-21` |
| `l2-simple-managed` | `vlan`、`dhcp_snoop`、`l2learn`、`lastcall` | `egress_vlan`、`egress_final` | 带 DHCP snooping 与 Portal 的托管 L2 | `etc/profiles/l2-simple-managed.yaml:15-27`、`etc/profiles/l2-simple-managed.yaml:50-64` |
| `l3-full` | `vlan`、`dhcp_snoop`、`acl`、`mirror`、`route`、`l2learn`、`lastcall` | `egress_qos`、`egress_vlan`、`egress_final` | L3 路由 + ACL + 镜像 + QoS | `etc/profiles/l3-full.yaml:19-35` |
| `l2-qinq` | `vlan`、`qinq`、`acl`、`l2learn`、`lastcall` | `egress_vlan`、`egress_qinq`、`egress_final` | 802.1ad QinQ 校验与出向标签栈归一化 | `etc/profiles/l2-qinq.yaml:28-42` |

## 6. 生命周期与失败处理

| 阶段 | 行为 | 证据 |
|---|---|---|
| 构建 | `make vmlinux` 准备 `bpf/include/vmlinux.h`；`make` 构建用户态工具、核心对象和全部模块对象 | `Makefile:127-131`、`Makefile:85-92`、`scripts/build.sh:36-37` |
| 配置 | Loader 解析带继承的 `--profile`，解析 `--pin-namespace` 或 `settings.map_pin_namespace`，校验接口 | `user/loader/rswitch_loader.c:4058-4124`、`user/loader/rswitch_loader.c:4094-4098` |
| 发现与校验 | 扫描 `build/bpf/*.bpf.o`，读取 `.rodata.mod` 与 `.rodata.moddep`，执行 ABI 协商、profile 成员过滤、optional 条件、stage 覆盖、stage 范围、冲突检查与依赖环检查 | `user/loader/rswitch_loader.c:546-705`、`user/loader/rswitch_loader.c:370-402`、`user/loader/rswitch_loader.c:604-637`、`user/loader/rswitch_loader.c:707-789` |
| 加载核心与模块 | 带 pin root 加载 dispatcher；不带 pin root 加载 egress 以保留独立的 `XDP_DEVMAP` `rs_progs`；发布 `rs_meta`；为模块复用共享 Map 并按 stage 顺序加载 | `user/loader/rswitch_loader.c:834-970`、`user/loader/rswitch_loader.c:982-1010`、`user/loader/rswitch_loader.c:1375-1503`、`user/loader/rswitch_loader.c:4162-4171` |
| 建链与配置 | 排序模块，填充入向/出向 prog array 与 `rs_prog_chain`，写模块配置，配置端口、VLAN、QoS、观测、诊断目标、devmap、veth egress，挂载 XDP，写 manifest，应用 aux hook，启动管理 veth 与 VOQd | `user/loader/rswitch_loader.c:1506-1677`、`user/loader/rswitch_loader.c:4202-4271` |
| 就绪 | Loader 发送 `READY=1\nSTATUS=Pipeline loaded, attached to interfaces`；systemd `rswitch.service` 使用 `Type=notify` | `user/loader/rswitch_loader.c:4273`、`etc/systemd/rswitch.service:10-12` |
| 运行与热重载 | Loader 以 100 ms 周期循环，每 10 s 检查 VOQd 存活，处理 `SIGINT`/`SIGTERM`/`SIGHUP`；`hot_reload` 预校验 ABI/stage/pin namespace 并原子替换 `rs_progs[slot]` | `user/loader/rswitch_loader.c:250-254`、`user/loader/rswitch_loader.c:4127-4130`、`user/loader/rswitch_loader.c:4283-4311`、`user/reload/hot_reload.c:734-855` |
| 关闭与清理 | 收到信号后 loader 发送 `STOPPING=1`，保存 lifecycle 状态，flush TX 队列，脱离 XDP，卸载 aux hook 与管理 veth，移除 manifest，关闭 FD 与对象，unpin 受管前缀和 namespace 目录 | `user/loader/rswitch_loader.c:4288-4295`、`user/loader/rswitch_loader.c:3787-3912`、`user/loader/rswitch_loader.c:3712-3784`、`user/loader/rswitch_loader.c:3975-3981` |
| 辅助脚本 | `scripts/load.sh` 以 root 加载 profile；`scripts/hot-reload.sh` 封装 `hot_reload`；`scripts/rswitch-init.sh` 是 systemd 入口；`scripts/unload.sh` 强制脱离 XDP 并清理受管 pin | `scripts/load.sh:90-103`、`scripts/hot-reload.sh:20-49`、`scripts/rswitch-init.sh:452-477`、`scripts/unload.sh:27-44` |

| 失败 / 边界情况 | 处理方式 | 证据 |
|---|---|---|
| ABI 不匹配 | major 不一致或模块 minor 高于平台时拒绝加载；更旧 minor 接受并输出 debug 提示 | `user/loader/rswitch_loader.c:370-402`、`user/reload/hot_reload.c:200-225` |
| Stage 冲突或越界 | Loader 拒绝加载并输出明确错误 | `user/loader/rswitch_loader.c:522-543`、`user/loader/rswitch_loader.c:629-637` |
| 依赖缺失或成环 | Loader 拒绝加载 | `user/loader/rswitch_loader.c:707-789` |
| 入向报文畸形 | Dispatcher 记录 `RS_DROP_PARSE_ETH`，更新统计并返回 `XDP_DROP` | `bpf/core/dispatcher.bpf.c:230-241`、`bpf/core/dispatcher.bpf.c:275-285` |
| Tail-call 失败 | Dispatcher 返回 `XDP_DROP`；fail-closed 模块宏返回 `XDP_DROP`；出向 devmap 入口回退为 `XDP_PASS` | `bpf/core/dispatcher.bpf.c:278-285`、`sdk/include/rswitch_helpers.h:543-558`、`bpf/core/egress.bpf.c:138-161` |
| 热重载失败 | 预校验失败保留旧模块；替换后校验不一致则恢复旧 FD 并关闭新对象 | `user/reload/hot_reload.c:653-732`、`user/reload/hot_reload.c:761-769`、`user/reload/hot_reload.c:801-855` |
| Optional 模块条件不满足 | 跳过模块并输出 info 日志；`egress_final` 不受 profile 过滤 | `user/loader/rswitch_loader.c:589-617` |
| VOQd 或管理面设置失败 | Loader 输出告警，继续运行 fast path 或无管理面模式 | `user/loader/rswitch_loader.c:4259-4262`、`user/loader/rswitch_loader.c:4266-4271` |

## 7. 可观测性

| 观测面 | 内容 | 访问路径 | 证据 |
|---|---|---|---|
| ABI/能力发现 | `rs_meta` Map key `0` 提供 ABI major/minor、`RS_CAPS_IMPLEMENTED`（`0xfff`，含 QinQ 位）与版本字符串 | 常驻 Map `/sys/fs/bpf/rs_meta`；由 loader 写入 | `bpf/core/dispatcher.bpf.c:39-45`、`sdk/include/rswitch_abi.h:76-119`、`user/loader/rswitch_loader.c:982-1010` |
| 每端口与每模块计数 | RX/TX/drop/error 字节与报文计数，模块处理计数 | `rs_stats_map`、`rs_module_stats_map`；`rswitchctl show-stats`、mgmtd、telemetry | `bpf/core/map_defs.h:205-245`、`user/ctl/rswitchctl_extended.c:243-267`、`user/loader/rswitch_loader.c:1013-1131` |
| L0 遥测 Map | 观测配置、动作/stage 计数、drop 原因计数、直方图、stage 命中 | `rs_obs_cfg_map`、`rs_obs_stats_map`、`rs_drop_stats_map`、`rs_hist_map`、`rs_stage_hit_map`；`rsdiag` 与 exporter | `bpf/core/map_defs.h:247-299`、`user/tools/rsdiag.c:258-290`、`user/telemetry/telemetry.c:28-34` |
| 结构化事件 | 模块与 loader/hot-reload 写入的 ringbuf 事件 | `rs_event_bus`（1 MiB）；`rswitch-events` 消费 MAC/policy/error 事件 | `sdk/include/rswitch_maps.h:182-187`、`sdk/include/rswitch_helpers.h:384-394`、`user/events/event_consumer.c:254-288` |
| 流水线检查 | 当前 tail-call 链、已加载模块、端口、MAC、邻居、健康状态、ABI | `rswitchctl show-pipeline`、`show-ports`、`show-macs`、`show-neighbors`、`show-stats`、`health`、`show-abi`；mgmtd API | `user/ctl/rswitchctl.c:2211-2237`、`user/ctl/rswitchctl.c:2358-2371`、`user/ctl/rswitchctl_extended.c:95-137` |
| 运行时 pipeline manifest | JSON 形式的 ingress、egress、interfaces slot/name/stage/prog_id/xdp_mode 清单 | `/run/rswitch/pipeline_manifest.json`；正常关闭时删除 | `user/loader/rswitch_loader.c:3305-3448`、`user/loader/rswitch_loader.c:3450-3458`、`user/loader/rswitch_loader.c:3865` |
| Prometheus exporter | 通过 HTTP 暴露快照指标；`rswitch-prometheus` 默认端口 `9417` 与路径 `/metrics`；`rswitch-telemetry` 默认 `0.0.0.0:9090` | `rswitch-prometheus -p`、`rswitch-telemetry -p ADDR:PORT -i INTERVAL` | `user/exporter/prometheus_exporter.h:8-9`、`user/exporter/prometheus_exporter.c:960-1030`、`user/telemetry/telemetry.c:635-704`、`user/telemetry/telemetry.c:791-835` |
| sFlow/NetFlow 导出 | 从 ringbuf 采样流与接口计数导出到 collector | `rswitch-sflow` | `user/sflow/sflow_export.c:452-472`、`user/sflow/sflow_export.c:557-609` |
| 管理 Portal | 静态 Portal 与系统、端口、模块、VLAN、ACL、路由、NAT、profile、快照、审计 REST JSON | `rswitch-mgmtd`，监听 `http://0.0.0.0:<port>`（默认 `8080`） | `user/mgmt/mgmtd.c:1529-1550`、`user/mgmt/mgmtd.c:6403-6452`、`user/mgmt/mgmtd.c:6797` |
| 报文追踪与诊断 | 按 CPU dump `rs_ctx_map`；可观测性 matrix/reason/diff/diag 流 | `rs_packet_trace`、`rs_packet_trace_v2`、`rsdiag start`、`rsdiag dump --view ...` | `user/tools/rs_packet_trace.c:96-120`、`user/tools/rsdiag.c:562-576` |

## 8. 测试

| 测试 | 范围 | 命令 / 位置 | 预期结果 |
|---|---|---|---|
| 单元测试构建与运行 | Dispatcher、ACL、VLAN、STP、rate limiter、source guard、conntrack、ARP learn、L2 learn、route、mirror、QinQ、egress_qinq、profile parser 目标 | `make test`，然后 `sudo ./test/unit/run_tests.sh` | 测试二进制构建完成；runner 输出 all BPF unit tests passed；需要 root，运行期间会停止/重启 `rswitch` 服务并清空 `/sys/fs/bpf/*`（`Makefile:627-629`、`test/unit/run_tests.sh:7-29`、`test/unit/run_tests.sh:57-101`） |
| BPF_PROG_RUN harness | ACL、dispatcher、VLAN、route 数据平面执行 | `make test-bpf` | root harness 二进制运行并输出 JUnit XML（`Makefile:631-636`） |
| CI BPF harness 构建 | dispatcher、VLAN、route BPF harness 二进制 | `make test-ci` | 构建出供 CI 执行的二进制（`Makefile:638-642`） |
| 集成测试套件 | Loader、profile、pipeline、热重载、VLAN 过滤、ACL 规则、路由转发 | `make integration-test` 或 `sudo bash ./test/integration/run_all.sh` | 7 个测试套件全部通过（`test/integration/run_all.sh:27-38`） |
| QinQ 出向数据面测试 | 隔离 netns 中 `egress_qinq` devmap 重定向改包 | `make test-qinq-e2e` | harness 创建独立 netns、挂载 XDP 并断言标签改写；不属于 `make test`（`Makefile:616-618`、`test/integration/run_qinq_e2e.sh:1-17`、`docs/development/QinQ_Module.md:91`） |
| Fuzz | ACL 模块解析/模块 harness | `make fuzz` | harness 对 `acl.bpf.o` 执行 10000 次迭代（`Makefile:644-646`） |
| Benchmark | 延迟与吞吐脚本 | `make benchmark` | 运行 `test/benchmark/` 下的基准套件（`Makefile:652-654`） |

## 9. 已知限制

- QinQ 不会自动开通未打标签的客户报文：QinQ 端口上的 untagged 报文按 VLAN filter miss 丢弃，且没有每端口默认 C-VLAN（`docs/development/QinQ_Module.md:177`、`bpf/modules/qinq.bpf.c:31-34`）。
- QinQ 的 S-VLAN 不是表驱动：`s_vlan` 按端口配置并在出向重新写入，因此没有 S-VLAN 到 S-VLAN 的映射表或多 S 翻译能力（`docs/development/QinQ_Module.md:22`、`docs/development/QinQ_Module.md:74`、`docs/development/QinQ_Module.md:178`）。
- QinQ C-VLAN 翻译项在加载期只校验语法、重复和 profile 上限，不校验 C-VLAN 范围或 VLAN 成员关系；非法 internal VID 会在运行期丢包（`docs/development/QinQ_Module.md:179`、`user/loader/rswitch_loader.c:1982-2051`）。
- QinQ 的 untagged/priority-tag 自动开通需通过 profile（`untagged_c_vlan`）显式开启；未开启时 untagged 帧仍被丢弃。真正剥离标签后内层 PCP/DEI 无法保留（egress 以 PCP=`ctx->prio & 7`、DEI=0 重建 VID/S；普通 routed/NAT 报文保留线上标签，因此 PCP/DEI 可保留）。不支持多层 S-tag 堆叠（见 `docs/spec/zh-CN/11-QINQ-MODULE.md`）。
- 出向 devmap 入口与入向 fail-closed 模块行为不同：缺失 `rs_prog_chain[0]` 或出向 tail-call 失败时返回 `XDP_PASS` 而不是丢包（`bpf/core/egress.bpf.c:138-161`、`sdk/include/rswitch_helpers.h:543-558`）。
- `veth_egress` 声明 stage `0`，作为独立 XDP 程序挂载在 `veth_voq_out`，因此不在入向/出向 tail-call 链和 stage 范围校验路径内（`bpf/modules/veth_egress.bpf.c:12-18`、`user/loader/rswitch_loader.c:3892-3899`）。

## 10. 参考

- `docs/spec/zh-CN/02-DATA-PLANE-XDP-PIPELINE.md`：入向/出向流水线、dispatcher、Stage 顺序、报文路径与失败处理。
- `docs/spec/zh-CN/03-ABI-AND-MODULE-INTERFACE.md`：ABI 版本语义、`rs_ctx` 布局、模块元数据、能力标志与稳定性规则。
- `docs/spec/zh-CN/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md`：常驻 Map、Map 所有权、热重载、状态同步与 pin 约定。
- `docs/spec/zh-CN/05-MODULE-CATALOG-AND-STAGES.md`：完整模块目录、Stage 分配、标志、依赖与出向行为。
- `docs/spec/zh-CN/06-CONFIGURATION-AND-PROFILE-SCHEMA.md`：YAML schema、继承、端口默认值、namespace、aux hook 与校验。
- `docs/spec/zh-CN/07-MANAGEMENT-OBSERVABILITY-TOOLS.md`：CLI/管理工具、Portal、REST/事件总线、指标、日志与可观测性栈。
- `docs/spec/zh-CN/08-DEPLOYMENT-AND-OPERATIONS.md`：安装、NIC 配置、systemd、VOQd、安全加固、运维与物理机 XDP。
- `docs/spec/zh-CN/11-QINQ-MODULE.md`：QinQ 架构、标签处理、配置、限制与测试。
- `docs/spec/zh-CN/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md`：Aux XDP Hook 模型、扩展点与相关 backlog。
- `docs/spec/SUPERSEDED_MAP.md` 中映射的历史文档：`docs/development/Platform_Architecture.md`、`docs/development/Architecture.md`、`docs/concepts/Reconfigurable_Architecture.md`、`docs/concepts/Framework_Guide.md`、`docs/development/QinQ_Module.md`、`docs/development/ABI_POLICY.md`。
- 源码入口：`sdk/include/rswitch_abi.h`、`bpf/core/dispatcher.bpf.c`、`bpf/core/egress.bpf.c`、`user/loader/rswitch_loader.c`、`user/loader/profile_parser.c`、`user/reload/hot_reload.c`、`user/mgmt/mgmtd.c`、`etc/profiles/`、`etc/systemd/`、`scripts/`、`test/`。
