# 02. 数据平面与 XDP 流水线（`2.2.0`）

> **权威基线**：`VERSION = 2.2.0`（`607fb40`）
> **主要源码边界**：`bpf/core/dispatcher.bpf.c`、`bpf/core/egress.bpf.c`、`bpf/include/rswitch_parsing.h`、`bpf/include/parsing_helpers.h`、`sdk/include/rswitch_abi.h`、`sdk/include/rswitch_helpers.h`、`bpf/core/map_defs.h`、`bpf/core/uapi.h`、`bpf/modules/*.bpf.c`、`user/loader/rswitch_loader.c`
>
> **唯一数据源**：`sdk/include/rswitch_abi.h`（ABI 2.2 布局）、`bpf/core/dispatcher.bpf.c`、`bpf/core/egress.bpf.c`、`user/loader/rswitch_loader.c`（流水线组装）

---

**证据约定**：源码引用使用行内 `path/to/file.c:123` 或区间 `path/to/file.c:123-145`。每条行为结论都必须可追溯到当前源码树；若代码与历史文档冲突，以源码与本规范为准。

## 1. 概述

rSwitch 通过 XDP 上的两条 tail-call 流水线处理报文：入向流水线由 `rswitch_dispatcher` 进入，出向流水线由 devmap hook `rswitch_egress` 进入。Loader 从 ELF 读取模块元数据，按 stage 排序，将入向模块放入从 0 开始连续递增的 `rs_progs` slot，并将出向模块放入从 255 开始递减的 slot，同时在 `rs_prog_chain` 中建立链表。所有模块共享 per-CPU `rs_ctx`（ABI 2.2，144 字节），保存解析偏移、VLAN/QoS 元数据、转发决策与丢弃状态。本文定义解析流程、slot 语义、Stage 顺序、报文路径、上下文布局、丢弃记录、manifest 输出、失败处理与测试。

## 2. 架构

```mermaid
flowchart LR
    RX["NIC RX"] --> DISP["rswitch_dispatcher<br/>XDP ingress, stage id 10"]
    DISP --> S0["rs_progs[0]"]
    S0 --> SN["rs_progs[1..N]<br/>ingress stages ascending"]
    SN --> LAST["lastcall stage 90"]
    LAST --> DEVMAP["rs_xdp_devmap<br/>bpf_redirect_map"]
    DEVMAP --> EGR["rswitch_egress<br/>xdp/devmap hook"]
    EGR --> ENTRY["rs_prog_chain[0] = slot 255"]
    ENTRY --> ES["rs_progs[255..255-M]<br/>egress stages descending"]
    ES --> EF["egress_final stage 190"]
    EF --> TX["XDP_PASS to target port"]
```

### 2.1 入向核心入口与解析

- 当端口没有配置、`mgmt_type == 0` 或 `enabled == 0` 时，dispatcher 直接以 `XDP_PASS` 绕过流水线（`bpf/core/dispatcher.bpf.c:51-61`、`bpf/core/dispatcher.bpf.c:213-220`）。
- `init_context` 清零 `rs_ctx`，设置 `ifindex`、`egress_ifindex = 0`、`action = XDP_PASS`、`timestamp`，以及来自端口配置或 `0xFF` 的 `prio`（`bpf/core/dispatcher.bpf.c:71-81`）。
- Ethernet 与 VLAN 解析调用 `parse_ethhdr_vlan(&nh, data_end, &eth, &vlans)`（`bpf/core/dispatcher.bpf.c:86-91`）。`proto_is_vlan()` 识别 `0x8100`、`0x88A8`、`0x9100`、`0x9200`（`bpf/include/parsing_helpers.h:156-162`）。展开循环受 `VLAN_MAX_DEPTH = 2` 限制，按由外到内顺序记录 `h_vlan_TCI & 0x0FFF`（`bpf/include/parsing_helpers.h:139-141`、`bpf/include/parsing_helpers.h:189-203`）。
- Dispatcher 以主机字节序保存 `eth_proto`，设置 `l2_offset = 0`，将收集到的 VID 复制到 `layers.vlan_ids[0..1]`，对每个非零 VID 递增 `layers.vlan_depth`，并把 `layers.l3_offset` 设为全部已解析 VLAN tag 之后的游标位置（`bpf/core/dispatcher.bpf.c:98-114`）。
- IPv4 解析保存 `saddr`、`daddr`、`ip_proto`，从 `tos` 提取 `dscp` 与 `ecn`，设置 `l4_offset`，解析 TCP/UDP 端口与 `payload_offset`；其他 IP 协议保持 `sport = dport = 0`，`payload_offset` 指向 L4 游标（`bpf/core/dispatcher.bpf.c:116-163`）。畸形 IPv4 头会设置 `parsed = 1` 并返回成功，但 L3/L4 字段为空（`bpf/core/dispatcher.bpf.c:121-125`）。
- ARP 将 `ip_proto = saddr = daddr = sport = dport = 0`；其他非 IP EtherType 保持 L3/L4 元数据为零（`bpf/core/dispatcher.bpf.c:165-180`）。成功初始化在结尾设置 `rctx->parsed = 1`（`bpf/core/dispatcher.bpf.c:182`）。
- Ethernet/VLAN 解析失败会设置 `RS_ERROR_PARSE_FAILED` 与 `RS_DROP_PARSE_ETH`，dispatcher 记录丢弃并返回 `XDP_DROP`（`bpf/core/dispatcher.bpf.c:92-96`、`bpf/core/dispatcher.bpf.c:231-240`）。
- `bpf/include/rswitch_parsing.h` 中的 `parse_packet_layers()` 是备用 helper，使用相同的 `proto_is_vlan()` TPID 集合与两层 tag 上限；IPv6 通过 `RS_DISABLE_IPV6` 编译关闭（`bpf/include/rswitch_parsing.h:17`、`bpf/include/rswitch_parsing.h:34-159`）。

### 2.2 流水线组装与 Slot 语义

- 发现阶段扫描 `*.bpf.o`，跳过 `dispatcher.bpf.o` 和 `egress.bpf.o`，按 profile 成员关系过滤但始终保留 `egress_final`，校验 stage 范围，并拒绝同一 hook 下的重复 stage（`user/loader/rswitch_loader.c:560-599`、`user/loader/rswitch_loader.c:522-540`、`user/loader/rswitch_loader.c:629-636`）。可选条目在条件为假时跳过，profile 条目可覆盖有效 stage（`user/loader/rswitch_loader.c:604-621`）。
- `build_prog_array()` 使用 `compare_modules()` 按 `stage` 对全部已发现模块排序（`user/loader/rswitch_loader.c:823-831`、`user/loader/rswitch_loader.c:1516-1517`）。Stage 只是排序键，不是 map 索引。
- 第一遍将已加载的入向模块写入 `rs_progs`，slot 从 `0` 开始连续递增（`ingress_idx`），记录 `prog_array_slot`，同时为下一个入向模块写入 `rs_prog_chain[slot] = slot + 1`，但 `RS_TAIL_CALL_NEXT` 从不读取该 chain（`user/loader/rswitch_loader.c:1541-1592`）。
- 第二遍将出向模块写入从 `255` 开始递减的 slot，为紧邻的下一个出向模块写入 `rs_prog_chain[slot] = slot - 1`，并记录第一个出向 slot（`user/loader/rswitch_loader.c:1595-1656`）。随后写入 `rs_prog_chain[0] = first_egress_slot` 作为 devmap 入口（`user/loader/rswitch_loader.c:1658-1672`）。
- 出向模块在可用时写入 egress core 对象自有的 `rs_progs` 实例（`BPF_XDP_DEVMAP` owner type），否则使用共享 map（`user/loader/rswitch_loader.c:1605-1607`、`user/loader/rswitch_loader.c:942-952`、`user/loader/rswitch_loader.c:875-899`）。slot 编号与 chain 语义一致，区别只在底层 map。
- 每个活动接口的 devmap 条目通过 `bpf_devmap_val.bpf_prog.fd = ctx->egress_fd` 填充（`user/loader/rswitch_loader.c:2630-2705`）。Dispatcher 通过 `bpf_xdp_attach` 挂载到各接口（`user/loader/rswitch_loader.c:3460-3493`）。
- `rs_xdp_devmap` 由 `lastcall` 拥有（`bpf/modules/lastcall.bpf.c:36-42`）。`rswitch_egress_mirror` 是独立的 `xdp/devmap` 程序，更新 TX 计数并返回 `XDP_PASS`（`bpf/core/egress.bpf.c:164-189`）。

### 2.3 入向 Stage 顺序与模块角色

Flags 列使用省略 `RS_FLAG_` 前缀的名称。核心 dispatcher 不在 `rs_progs` 中，其可观测 stage id 为 10（`bpf/core/dispatcher.bpf.c:24-27`）。

| Stage | 模块 | Flags | 角色 | 证据 |
|---|---|---|---|---|
| 0 | `veth_egress` | MODIFIES_PACKET, MAY_REDIRECT | 独立运行于 `veth_voq_out` 的 XDP 程序，不参与 tail-call 链 | `bpf/modules/veth_egress.bpf.c:12-18` |
| 10 | `killswitch` | NEED_L2L3_PARSE | 通过 magic UDP payload 触发 STOP/REBOOT，并为用户态锁存状态 | `bpf/modules/killswitch.bpf.c:23-29` |
| 11 | `lacp` | NEED_L2L3_PARSE, MAY_DROP, CREATES_EVENTS | LACP 链路聚合协议处理 | `bpf/modules/lacp.bpf.c:12-14` |
| 11 | `lldp` | NEED_L2L3_PARSE, CREATES_EVENTS | LLDP 帧处理与事件上报 | `bpf/modules/lldp.bpf.c:13-15` |
| 12 | `stp` | NEED_L2L3_PARSE, MAY_DROP, CREATES_EVENTS | STP/RSTP 端口状态执行 | `bpf/modules/stp.bpf.c:13-15` |
| 15 | `tunnel` | NEED_L2L3_PARSE, NEED_FLOW_INFO, MODIFIES_PACKET, MAY_DROP, CREATES_EVENTS | Tunnel 元数据处理与报文处理 | `bpf/modules/tunnel.bpf.c:12-16` |
| 18 | `source_guard` | NEED_L2L3_PARSE, MAY_DROP, CREATES_EVENTS | IP-MAC-端口源校验，违规时以 ACL_BLOCK 丢弃 | `bpf/modules/source_guard.bpf.c:12-14` |
| 19 | `dhcp_snoop` | NEED_L2L3_PARSE, NEED_FLOW_INFO, MAY_DROP, CREATES_EVENTS | DHCP snooping 与绑定表检查 | `bpf/modules/dhcp_snoop.bpf.c:12-15` |
| 20 | `vlan` | NEED_L2L3_PARSE, MAY_DROP | ACCESS/TRUNK/HYBRID VLAN 执行，跳过 QinQ 端口，设置 `ingress_vlan`、`prio`、`ecn` | `bpf/modules/vlan.bpf.c:27-33`、`bpf/modules/vlan.bpf.c:183-186` |
| 21 | `qinq` | NEED_L2L3_PARSE, NEED_VLAN_INFO, MODIFIES_PACKET, MAY_DROP | 可选 QinQ 入向校验、C-VLAN 转换与 S-tag 压入 | `bpf/modules/qinq.bpf.c:38-44` |
| 25 | `arp_learn` | NEED_L2L3_PARSE | 为 `route` 被动学习 ARP | `bpf/modules/arp_learn.bpf.c:25-27` |
| 25 | `qos_classify` | NEED_L2L3_PARSE, NEED_FLOW_INFO | QoS 分类并写入 `traffic_class` | `bpf/modules/qos_classify.bpf.c:13-15` |
| 28 | `rate_limiter` | NEED_L2L3_PARSE, MAY_DROP, NEED_FLOW_INFO | Token-bucket 限速，超限以 `RS_DROP_RATE_LIMIT` 丢弃 | `bpf/modules/rate_limiter.bpf.c:13-15`、`bpf/modules/rate_limiter.bpf.c:220-223` |
| 30 | `acl` | NEED_L2L3_PARSE, MAY_DROP, CREATES_EVENTS | 多级索引 ACL 过滤，命中丢弃记 `RS_DROP_ACL_BLOCK` | `bpf/modules/acl.bpf.c:42-48`、`bpf/modules/acl.bpf.c:279-288` |
| 32 | `conntrack` | NEED_L2L3_PARSE, NEED_FLOW_INFO, MAY_DROP | 有状态连接跟踪 | `bpf/modules/conntrack.bpf.c:12-14` |
| 45 | `mirror` | NEED_L2L3_PARSE, CREATES_EVENTS, MAY_REDIRECT | SPAN/RSPAN/ERSPAN/PCAP 复制到 tap devmap 或 ringbuf，原始报文继续 | `bpf/modules/mirror.bpf.c:19-25`、`bpf/modules/mirror.bpf.c:426-462` |
| 50 | `route` | NEED_L2L3_PARSE, MODIFIES_PACKET, MAY_REDIRECT | IPv4 LPM 路由、TTL 递减、L2 重写，设置 `egress_ifindex`、`modified = 1` | `bpf/modules/route.bpf.c:39-41`、`bpf/modules/route.bpf.c:413-425`、`bpf/modules/route.bpf.c:559-576` |
| 55 | `nat` | NEED_L2L3_PARSE, NEED_FLOW_INFO, MODIFIES_PACKET, MAY_DROP | DNAT/SNAT 地址与端口转换及校验和更新，依赖 `conntrack` | `bpf/modules/nat.bpf.c:12-17`、`bpf/modules/nat.bpf.c:208-412` |
| 60 | `flow_table` | NEED_L2L3_PARSE, NEED_FLOW_INFO, MODIFIES_PACKET, MAY_DROP, CREATES_EVENTS, MAY_REDIRECT | 逐流动作：转发、丢弃、设置 VLAN/DSCP、镜像、控制器上报 | `bpf/modules/flow_table.bpf.c:13-17`、`bpf/modules/flow_table.bpf.c:229-255` |
| 80 | `l2learn` | NEED_L2L3_PARSE, CREATES_EVENTS | MAC 学习，仅在 `egress_ifindex == 0` 时查目的 MAC | `bpf/modules/l2learn.bpf.c:28-34`、`bpf/modules/l2learn.bpf.c:225-240` |
| 85 | `afxdp_redirect` | CREATES_EVENTS, MAY_REDIRECT | VOQd AF_XDP 路径：SHADOW 元数据、ACTIVE `xsks_map` 重定向、BYPASS 回退 | `bpf/modules/afxdp_redirect.bpf.c:27-33`、`bpf/modules/afxdp_redirect.bpf.c:306-387` |
| 85 | `core_stats`（`core_example`） | 无 | CO-RE 报文统计参考模块 | `bpf/modules/core_example.bpf.c:31-32` |
| 85 | `sflow` | NEED_L2L3_PARSE, NEED_FLOW_INFO, CREATES_EVENTS | sFlow/NetFlow 报文采样 | `bpf/modules/sflow.bpf.c:13-16` |
| 90 | `lastcall` | MAY_REDIRECT | 最终转发：单播 `bpf_redirect_map` 或广播泛洪，拥有 `rs_xdp_devmap` | `bpf/modules/lastcall.bpf.c:45-51`、`bpf/modules/lastcall.bpf.c:96-171` |

### 2.4 出向 Stage 顺序与模块角色

devmap hook `rswitch_egress` 不是模块，也不在 `rs_progs` 中；它更新 TX 统计，读取 `rs_prog_chain[0]`，并 tail-call 到第一个出向 slot（`bpf/core/egress.bpf.c:55-161`）。出向模块使用 `SEC("xdp/devmap")` 与 `RS_TAIL_CALL_EGRESS`。

| Stage | 模块 | Flags | 角色 | 证据 |
|---|---|---|---|---|
| 170 | `egress_qos` | NEED_L2L3_PARSE, MODIFIES_PACKET, CREATES_EVENTS | 出向优先级分类、DSCP 标记、限速与拥塞丢弃 | `bpf/modules/egress_qos.bpf.c:42-48`、`bpf/modules/egress_qos.bpf.c:413-574` |
| 180 | `egress_vlan` | MODIFIES_PACKET | 对非路由报文执行 VLAN 隔离，并按端口模式添加/移除 tag，跳过 QinQ 端口 | `bpf/modules/egress_vlan.bpf.c:40-46`、`bpf/modules/egress_vlan.bpf.c:215-318` |
| 185 | `egress_qinq` | MODIFIES_PACKET, MAY_DROP | QinQ 出向：快照 tag、转换 C-VLAN、弹出至多两个 tag、压入 C+S 栈 | `bpf/modules/egress_qinq.bpf.c:13-19`、`bpf/modules/egress_qinq.bpf.c:184-290` |
| 190 | `egress_final` | 无 | 校验/修复 IPv4 校验和，清除 `parsed = 0`，设置 `action = XDP_PASS` 并返回 `XDP_PASS` | `bpf/modules/egress_final.bpf.c:33-39`、`bpf/modules/egress_final.bpf.c:247-331` |

### 2.5 报文路径

```mermaid
flowchart TD
    A["dispatcher: parse + rs_ctx"] --> B["vlan 20 / qinq 21"]
    B --> C["acl 30"]
    C -->|"deny"| D["RS_RECORD_DROP ACL_BLOCK -> XDP_DROP"]
    C -->|"permit"| E["mirror 45: copy to tap, original continues"]
    E --> F["route 50: L3 decision, modified=1"]
    F --> G["nat 55: DNAT/SNAT rewrite"]
    G --> H["l2learn 80: learn src; lookup dst only if egress_ifindex=0"]
    H --> I["afxdp_redirect 85"]
    I -->|"ACTIVE + socket"| J["bpf_redirect_map xsks_map"]
    I -->|"BYPASS / SHADOW / no socket"| K["lastcall 90"]
    K --> L["rs_xdp_devmap -> rswitch_egress"]
    L --> M["egress_qos 170 -> egress_vlan 180 -> egress_qinq 185 -> egress_final 190"]
    M --> N["XDP_PASS"]
```

- **L2 桥接：** `vlan` 执行策略校验并设置 `ingress_vlan`；`l2learn` 学习源 MAC、查找目的 MAC，并将 `egress_ifindex` 设置为目标端口或泛洪值 `0`（`bpf/modules/l2learn.bpf.c:276-284`、`bpf/modules/l2learn.bpf.c:162-203`）。`lastcall` 通过 `rs_xdp_devmap` 进行单播重定向，或以 `BPF_F_BROADCAST | BPF_F_EXCLUDE_INGRESS` 泛洪（`bpf/modules/lastcall.bpf.c:130-171`）。出向 hook 执行 VLAN 隔离与 tag 操作，最终由 `egress_final` 返回 `XDP_PASS`（`bpf/modules/egress_vlan.bpf.c:215-318`、`bpf/modules/egress_final.bpf.c:247-331`）。
- **L3 路由/NAT：** `route` 处理发往路由器的 IPv4 报文，递减 TTL，执行 LPM 查找，根据 ARP 重写 MAC（直连路由 ARP 未命中时使用广播），设置 `egress_ifindex` 并置 `modified = 1`（`bpf/modules/route.bpf.c:339-577`、`bpf/modules/route.bpf.c:413-425`）。`nat` 随后执行 DNAT/SNAT 与校验和更新并置 `modified`（`bpf/modules/nat.bpf.c:208-412`）。`l2learn` 因 `egress_ifindex != 0` 跳过目的查找（`bpf/modules/l2learn.bpf.c:234-240`）。`egress_vlan` 在 `modified == 1` 时跳过 VLAN 隔离（`bpf/modules/egress_vlan.bpf.c:215-238`）。
- **ACL 拒绝：** `acl` 对匹配规则或默认动作执行丢弃，调用 `RS_RECORD_DROP(..., RS_DROP_ACL_BLOCK)` 并返回 `XDP_DROP`（`bpf/modules/acl.bpf.c:271-288`、`bpf/modules/acl.bpf.c:476-488`）。
- **镜像：** `mirror` 通过 `bpf_redirect_map(&tx_port, span_port, 0)` 复制匹配会话，或将 PCAP/ERSPAN/RSPAN 数据写入 ringbuf，随后用 `RS_TAIL_CALL_NEXT` 让原始报文继续（`bpf/modules/mirror.bpf.c:426-520`）。独立的 `mirror_egress` devmap 程序处理出向镜像并返回 `XDP_PASS`（`bpf/modules/mirror.bpf.c:523-548`）。
- **AF_XDP：** `afxdp_redirect` 传递已有的 `XDP_DROP`，检查 VOQd 状态并处理模式：BYPASS 或状态/运行/ socket 缺失时继续下一模块；SHADOW 提交 `voq_meta` 并继续；ACTIVE 提交元数据并在 socket 存在时重定向到 `xsks_map`（`bpf/modules/afxdp_redirect.bpf.c:203-227`、`bpf/modules/afxdp_redirect.bpf.c:262-272`、`bpf/modules/afxdp_redirect.bpf.c:306-387`）。当设置 `VOQD_FLAG_DEGRADE_ON_OVERLOAD` 且 ringbuf 过载时可能强制降到 BYPASS（`bpf/modules/afxdp_redirect.bpf.c:323-331`、`bpf/modules/afxdp_redirect.bpf.c:360-369`）。
- **QinQ：** 核心解析识别四种 TPID 并记录最多两个 VID（`bpf/include/parsing_helpers.h:156-162`、`bpf/include/parsing_helpers.h:189-203`）。在 `vlan_mode == qinq` 端口上，`qinq` stage 21 校验 Case A 双层 tag（外层 TPID、`s_vlan`、线缆 C-VLAN 范围、内部 C-VLAN 成员关系及可选转换），以 `RS_DROP_VLAN_FILTER` 丢弃 Case C 输入，并在 Case B 使用 `bpf_xdp_adjust_head(-4)` 压入 S-tag，同时更新 `ingress_vlan`、`vlan_ids[0..1]`、`vlan_depth = 2`、`prio` 与各偏移（`bpf/modules/qinq.bpf.c:236-338`、`bpf/modules/qinq.bpf.c:155-233`）。出向时 `egress_vlan` 跳过 QinQ 端口（`bpf/modules/egress_vlan.bpf.c:247-249`）；`egress_qinq` stage 185 弹出至多两个已有 tag，转换并范围校验线缆 C-VLAN，压入 `0x8100` C-tag 与使用端口 TPID 的 S-tag，更新 `vlan_ids`/`vlan_depth`，并按 `(2 - old_depth) * 4` 调整 L3/L4 偏移（`bpf/modules/egress_qinq.bpf.c:190-231`、`bpf/modules/egress_qinq.bpf.c:234-290`）。

## 3. 接口

| 接口 | 方向 | 契约 | 证据 |
|---|---|---|---|
| `rswitch_dispatcher` | XDP 入向入口 | 未管理端口绕过；解析并初始化 `rs_ctx`；tail-call slot 0；解析或首次 tail-call 失败时丢弃 | `bpf/core/dispatcher.bpf.c:206-286` |
| `rswitch_egress` | `xdp/devmap` hook | 更新 TX 统计；tail-call `rs_prog_chain[0]`；上下文、chain 或 tail-call 不可用时放行 | `bpf/core/egress.bpf.c:55-161` |
| `rswitch_egress_mirror` | `xdp/devmap` hook | 为镜像副本更新 TX 统计并返回 `XDP_PASS` | `bpf/core/egress.bpf.c:164-189` |
| `RS_GET_CTX` | 模块 | 按 CPU 查找 `rs_ctx_map[0]`；调用方按模块策略检查 NULL | `sdk/include/rswitch_helpers.h:338-342` |
| `RS_IS_PIPELINE_ACTIVE` | 模块 | 对 `rs_ctx_map` 做零键布尔查找，用于检测独立运行模式 | `sdk/include/rswitch_helpers.h:350-353` |
| `RS_TAIL_CALL_NEXT` | 入向模块 | 检查 `call_depth < 32`，递增 depth 与 `next_prog_id`，tail-call `rs_progs[next_prog_id]` | `sdk/include/rswitch_helpers.h:359-365` |
| `RS_TAIL_CALL_EGRESS` | 出向模块 | 检查 depth，读取 `rs_prog_chain[next_prog_id]`，非零时 tail-call | `sdk/include/rswitch_helpers.h:372-382` |
| `RS_TAIL_CALL_NEXT_OR_DROP` / `RS_TAIL_CALL_EGRESS_OR_DROP` | 入向 / 出向 | 执行基础宏；若执行流返回，则记录 `RS_DROP_TAILCALL_FAIL` 并返回 `XDP_DROP` | `sdk/include/rswitch_helpers.h:543-558` |
| `RS_RECORD_DROP` | 任意模块 | 设置 `drop_reason` 与 `action = XDP_DROP`，更新丢弃与观测统计 | `sdk/include/rswitch_helpers.h:486-536` |
| `RS_OBS_STAGE_HIT` / `RS_OBS_FINAL_ACTION` | 任意模块 | 更新 stage 命中计数、报文长度直方图与动作观测统计 | `sdk/include/rswitch_helpers.h:455-484`、`sdk/include/rswitch_helpers.h:560-594` |

### 3.1 Tail-Call 契约

- 入向 tail-call 使用连续递增 slot 与 `next_prog_id + 1`；出向 tail-call 使用递减 slot 与只读 `rs_prog_chain` 查找。在错误 hook 上混用两种宏会沿着未构建的 chain 跳转（`sdk/include/rswitch_helpers.h:355-382`、`docs/development/Module_Developer_Guide.md:493-500`）。
- 两个基础宏都检查 `call_depth < 32`；达到上限或目标 slot 缺失时，`bpf_tail_call` 返回，执行流继续到宏之后的语句，由模块后续 return 决定放行或丢弃（`sdk/include/rswitch_helpers.h:359-382`、`sdk/include/rswitch_helpers.h:538-558`）。
- Fail-closed 模块使用 `_OR_DROP`：成功 tail-call 不会返回，因此能执行下一行就说明失败，wrapper 会记录 `RS_DROP_TAILCALL_FAIL`（97）并返回 `XDP_DROP`（`sdk/include/rswitch_helpers.h:543-558`）。
- dispatcher 对首次 tail-call 采用 fail-closed：失败时设置 `RS_ERROR_INTERNAL`，记录 `RS_DROP_TAILCALL_FAIL`，更新丢弃统计并返回 `XDP_DROP`（`bpf/core/dispatcher.bpf.c:275-286`）。出向 devmap hook 为 fail-open：缺少上下文、`rs_prog_chain[0]` 为 0、达到 depth 上限或出向 tail-call 失败都会返回 `XDP_PASS`（`bpf/core/egress.bpf.c:62-69`、`bpf/core/egress.bpf.c:136-161`）。
- `rs_prog_chain` 是容量为 `RS_MAX_PROGS = 256` 的 `u32` `ARRAY`；`rs_progs` 是同容量的 pinned `PROG_ARRAY`（`bpf/core/uapi.h:177-209`、`sdk/include/rswitch_abi.h:227-228`）。

## 4. 数据结构

### 4.1 `rs_ctx` 与 `rs_layers` 布局（ABI 2.2）

ABI 版本为 `2.2`（`RS_ABI_VERSION_MAJOR = 2`、`RS_ABI_VERSION_MINOR = 2`）（`sdk/include/rswitch_abi.h:56-61`）。以下偏移均为相对结构体起始的字节偏移；`rs_ctx` 为 144 字节，`rs_layers` 为 36 字节（`sdk/include/rswitch_abi.h:270-339`）。

| 结构 / 字段 | 类型 / 大小 | 偏移 | 含义 | 证据 |
|---|---|---|---|---|
| `rs_ctx.ifindex` | `__u32` | 0 | 入向接口索引 | `sdk/include/rswitch_abi.h:296-298` |
| `rs_ctx.timestamp` | `__u32` | 4 | 到达时间戳（纳秒截断为 `u32`） | `sdk/include/rswitch_abi.h:298-299` |
| `rs_ctx.parsed` / `modified` | 各 `__u8` | 8 / 9 | 解析有效标志与报文修改标志 | `sdk/include/rswitch_abi.h:301-304` |
| `rs_ctx.layers` | `struct rs_layers`（36 B） | 12 | 解析层次元数据与偏移 | `sdk/include/rswitch_abi.h:305` |
| `rs_ctx.ingress_vlan` | `__u16` | 48 | 入向分类 VLAN | `sdk/include/rswitch_abi.h:307-308` |
| `rs_ctx.egress_vlan` | `__u16` | 50 | 出向 VLAN 覆盖值，0 表示使用入向 VLAN | `sdk/include/rswitch_abi.h:309` |
| `rs_ctx.prio` | `__u8` | 52 | 优先级 0-7；0xFF 表示未分类默认值 | `sdk/include/rswitch_abi.h:311-312`、`bpf/core/dispatcher.bpf.c:80-81` |
| `rs_ctx.dscp` / `ecn` | 各 `__u8` | 53 / 54 | IPv4 DSCP 与 ECN 字段 | `sdk/include/rswitch_abi.h:313-314`、`bpf/core/dispatcher.bpf.c:132-134` |
| `rs_ctx.traffic_class` | `__u8` | 55 | 用户定义 QoS 类 | `sdk/include/rswitch_abi.h:315` |
| `rs_ctx.egress_ifindex` | `__u32` | 56 | 转发决策，0 表示泛洪 | `sdk/include/rswitch_abi.h:318`、`bpf/modules/l2learn.bpf.c:162-203` |
| `rs_ctx.action` | `__u8` | 60 | XDP 动作提示/决策 | `sdk/include/rswitch_abi.h:319` |
| `rs_ctx.mirror` / `mirror_port` | `__u8` / `__u16` | 61 / 62 | 镜像标志与目的端口 | `sdk/include/rswitch_abi.h:320-321` |
| `rs_ctx.error` / `drop_reason` | 各 `__u32` | 64 / 68 | 错误码与丢弃原因枚举值 | `sdk/include/rswitch_abi.h:323-325` |
| `rs_ctx.next_prog_id` / `call_depth` | 各 `__u32` | 72 / 76 | Tail-call slot 游标与深度保护 | `sdk/include/rswitch_abi.h:327-329` |
| `rs_ctx.reserved[16]` | `__u32[16]`（64 B） | 80 | USER scratch `[0..11]` 字节 80-127；CORE reserved `[12..15]` 字节 128-143 | `sdk/include/rswitch_abi.h:331-339`、`sdk/include/rswitch_abi.h:449-465` |
| `rs_layers.eth_proto` | `__u16` | 0 | 主机字节序 EtherType | `sdk/include/rswitch_abi.h:270-271` |
| `rs_layers.vlan_ids[2]` | `__u16[2]` | 2 | 由外到内的 VLAN ID | `sdk/include/rswitch_abi.h:272` |
| `rs_layers.vlan_depth` / `ip_proto` | 各 `__u8` | 6 / 7 | VLAN tag 数量与 IP 协议 | `sdk/include/rswitch_abi.h:274-275` |
| `rs_layers.saddr` / `daddr` | 各 `__be32` | 12 / 16 | IPv4 地址 | `sdk/include/rswitch_abi.h:278-280` |
| `rs_layers.sport` / `dport` | 各 `__be16` | 20 / 22 | L4 端口 | `sdk/include/rswitch_abi.h:282-284` |
| `rs_layers.l2_offset` / `l3_offset` | 各 `__u16` | 24 / 26 | Ethernet 与 L3 头偏移 | `sdk/include/rswitch_abi.h:286-288` |
| `rs_layers.l4_offset` / `payload_offset` | 各 `__u16` | 28 / 30 | L4 与 payload 偏移；0 表示未解析 | `sdk/include/rswitch_abi.h:289-290` |
| `rs_layers.payload_len` | `__u32` | 32 | Payload 长度（dispatcher 为 IPv4 设置） | `sdk/include/rswitch_abi.h:291`、`bpf/core/dispatcher.bpf.c:160-163` |

- Reserved 分区访问器将 `reserved[12]` 映射为 pipeline id、`[13]` 为 profile id、`[14]` 为 obs burst、`[15]` 为 obs flow hash；`reserved[0..11]` 可供用户模块使用（`sdk/include/rswitch_abi.h:447-465`）。静态断言固定最后 64 字节与 core slot 位置（`sdk/include/rswitch_abi.h:336-339`）。
- Verifier 安全的偏移掩码为 `RS_L2_OFFSET_MASK = 0x00`、`RS_L3_OFFSET_MASK = 0x3F`、`RS_L4_OFFSET_MASK = 0x7F`、`RS_PAYLOAD_MASK = 0xFF`（`sdk/include/rswitch_abi.h:260-265`）。

### 4.2 偏移维护

| 操作 | 偏移更新 | 证据 |
|---|---|---|
| Dispatcher 初始化 | `l2_offset = 0`；根据解析游标计算 `l3_offset`、`l4_offset`、`payload_offset`；由 `data_end` 计算 `payload_len` | `bpf/core/dispatcher.bpf.c:99-164` |
| QinQ 入向 S-tag 压入 | 非零时：`l3_offset += 4`、`l4_offset += 4`、`payload_offset += 4` | `bpf/modules/qinq.bpf.c:220-227` |
| `egress_vlan` tag 添加 / 移除 | 非零或 `>= 4` 时：`l3_offset ± 4`、`l4_offset ± 4`；不更新 `payload_offset` | `bpf/modules/egress_vlan.bpf.c:287-293`、`bpf/modules/egress_vlan.bpf.c:307-313` |
| `egress_qinq` 归一化 tag 栈 | `delta = (2 - old_depth) * 4`；delta 非零且偏移非零时：`l3_offset += delta`、`l4_offset += delta`；不更新 `payload_offset` | `bpf/modules/egress_qinq.bpf.c:272-287` |
| `tunnel` 解析 | 根据游标重算 `l3_offset`、`l4_offset`、`payload_offset`、`payload_len` | `bpf/modules/tunnel.bpf.c:130-162` |
| Verifier 访问 | 模块在指针运算前对偏移掩码，例如 `data + (l3_offset & RS_L3_OFFSET_MASK)` | `bpf/modules/route.bpf.c:401`、`bpf/modules/nat.bpf.c:239-250` |

### 4.3 丢弃原因与记录

丢弃枚举按类别划分取值区间（`sdk/include/rswitch_abi.h:384-443`）。

| 类别 | 关键值 | 当前代码中的发出方 | 证据 |
|---|---|---|---|
| 无丢弃 | `RS_DROP_NONE = 0` | 哨兵值 | `sdk/include/rswitch_abi.h:385-386` |
| 解析（1-15） | `RS_DROP_PARSE_ETH = 1`、`RS_DROP_PARSE_VLAN_TAG = 2`、`RS_DROP_PARSE_IP = 3` | Dispatcher、VLAN、QinQ、route、l2learn、egress_final | `sdk/include/rswitch_abi.h:388-395`、`bpf/core/dispatcher.bpf.c:231-240`、`bpf/modules/route.bpf.c:404-408` |
| VLAN（16-31） | `RS_DROP_VLAN_FILTER = 16` | VLAN 与 QinQ 的校验、成员关系、范围、模式失败 | `sdk/include/rswitch_abi.h:397-401`、`bpf/modules/vlan.bpf.c:175-180`、`bpf/modules/qinq.bpf.c:101-123` |
| ACL / 安全（32-47） | `RS_DROP_ACL_DENY = 32`、`RS_DROP_ACL_BLOCK = 36` | ACL、source_guard、dhcp_snoop 使用 `ACL_BLOCK`；`ACL_DENY` 已定义但 ACL 模块未发出 | `sdk/include/rswitch_abi.h:403-408`、`bpf/modules/acl.bpf.c:279-288`、`bpf/modules/source_guard.bpf.c:161-166` |
| 路由（48-63） | `RS_DROP_NO_FWD_ENTRY = 51`、`RS_DROP_TTL_EXCEEDED = 49` | Route、lastcall、flow_table；route 对路由缺失也使用 `NO_FWD_ENTRY` | `sdk/include/rswitch_abi.h:410-415`、`bpf/modules/route.bpf.c:435-446`、`bpf/modules/lastcall.bpf.c:112-117` |
| QoS（64-79） | `RS_DROP_RATE_LIMIT = 65`（别名 `RS_DROP_RATE_EXCEEDED`）、`RS_DROP_CONGESTION = 66` | `rate_limiter`、`egress_qos` | `sdk/include/rswitch_abi.h:417-422`、`bpf/modules/rate_limiter.bpf.c:220-223`、`bpf/modules/egress_qos.bpf.c:468-481` |
| 内部（96-111） | `RS_DROP_TAILCALL_FAIL = 97`、`RS_DROP_INTERNAL = 99`、`RS_DROP_PROG_NOT_FOUND = 100`、`RS_DROP_UNHANDLED = 101` | Dispatcher、fail-closed wrapper、lastcall 使用 `TAILCALL_FAIL` / `INTERNAL`；`PROG_NOT_FOUND` 与 `UNHANDLED` 已定义但当前模块未发出 | `sdk/include/rswitch_abi.h:430-436`、`bpf/core/dispatcher.bpf.c:278-285`、`bpf/modules/lastcall.bpf.c:97-101` |
| 用户（128-255） | `RS_DROP_USER_BASE = 128`、`RS_DROP_USER_MAX = 255` | 预留给外部模块 | `sdk/include/rswitch_abi.h:438-445` |

- `rs_record_drop()` 设置 `rctx->drop_reason = reason` 与 `rctx->action = XDP_DROP`，随后按 ifindex、rxq、pipeline id、profile id、stage id、module id、reason 键递增 `rs_drop_stats_map`，并以 `XDP_DROP` 动作递增 `rs_obs_stats_map`（`sdk/include/rswitch_helpers.h:486-533`）。丢弃统计 map 为 per-CPU hash（`bpf/core/map_defs.h:274-281`）。
- Dispatcher 在解析与首次 tail-call 失败时还会通过 `rs_stats_update_drop()` 递增 per-interface `rx_drops`（`bpf/core/dispatcher.bpf.c:239`、`bpf/core/dispatcher.bpf.c:283`、`bpf/core/map_defs.h:311-317`）。`egress_vlan` 隔离丢弃只递增 `tx_drops`，不调用 `RS_RECORD_DROP`（`bpf/modules/egress_vlan.bpf.c:221-232`）。

## 5. 配置

| 键 / 字段 | 默认值 | 取值 / 约束 | 证据 |
|---|---|---|---|
| `ingress:` 列表 | 无 | 仅表示成员关系；loader 忽略列表顺序并按 stage 排序 | `user/loader/profile_parser.c:503-545`、`user/loader/rswitch_loader.c:1516-1517` |
| `egress:` 列表 | 无 | 仅表示成员关系；出向模块按 stage 分配递减 slot | `user/loader/profile_parser.c:503-545`、`user/loader/rswitch_loader.c:1595-1656` |
| `name:` 条目 | 必需 | 模块名与 `RS_DECLARE_MODULE` 名称匹配 | `user/loader/profile_parser.c:550-555` |
| `stage:` 条目键 | 编译期 stage | Loader `stage_override`；入向合法范围 10-99 或 200-299，出向 100-199 或 400-499 | `user/loader/profile_parser.c:594-595`、`user/loader/rswitch_loader.c:619-627`、`user/loader/rswitch_loader.c:522-540` |
| `optional:` / `condition:` | `optional = 0` | 条件（`debug_mode`、`stats_enabled`、`ringbuf_enabled`、`mac_learning`、`vlan_enforcement`）为假时跳过可选模块 | `user/loader/profile_parser.c:596-599`、`user/loader/rswitch_loader.c:604-617`、`user/loader/rswitch_loader.c:491-520` |
| 同 hook 重复 stage | 拒绝 | 两个模块共享同一 hook 与有效 stage 时 loader 中止发现阶段 | `user/loader/rswitch_loader.c:629-636` |
| `egress_final` 成员关系 | 始终加载 | 即使出向 profile 列表省略也会作为基础设施加载 | `user/loader/rswitch_loader.c:589-599` |
| `vlan_mode: qinq`、`s_vlan`、`c_vlan_range` | 端口默认值 | 启用 `qinq`/`egress_qinq`；需要 `qinq` 钉住的 QinQ 配置 map | `user/loader/profile_parser.c:806-899`、`user/loader/rswitch_loader.c:1982-2039` |
| `outer_tpid` | `0x88A8` | 接受 `0x88A8`、`0x9100`、`0x9200`；拒绝 `0x8100` | `user/loader/profile_parser.c:806-829`、`user/loader/profile_parser.c:876-899` |
| `c_vlan_translate_in` / `c_vlan_translate_out` | identity | 每端口 `"from:to,..."` 条目，受 `RS_MAX_QINQ_XLATES` 限制；需要 `rs_qinq_xlate_map` | `user/loader/profile_parser.c:931-938`、`user/loader/rswitch_loader.c:2000-2045` |

## 6. 生命周期与失败处理

1. **发现与 ABI 检查：** `discover_modules()` 读取 ELF 元数据并记录 stage 冲突，缺失依赖随后由 `validate_dependencies()` 判定失败；profile 引用（或 `egress_final`，或无 profile 时的任意模块）的 ABI 不兼容模块会中止加载（`user/loader/rswitch_loader.c:680-696`、`user/loader/rswitch_loader.c:707-790`）。
2. **核心加载与元数据：** `load_core_programs()` 加载 dispatcher 与 egress core 对象，egress 使用自有 `BPF_XDP_DEVMAP` `rs_progs` 实例；`publish_abi_meta()` 写入 `rs_meta`（`user/loader/rswitch_loader.c:834-970`、`user/loader/rswitch_loader.c:982-1008`）。
3. **模块加载：** `load_modules()` 按 stage 排序，保证 `qinq`（21）先钉住 map，再由 `egress_qinq`（185）绑定；open、load 或 XDP 程序缺失失败会记录错误并跳过该模块（`user/loader/rswitch_loader.c:1375-1495`）。QinQ map 绑定失败返回 `-1` 并中止 loader（`user/loader/rswitch_loader.c:1423-1429`、`user/loader/rswitch_loader.c:1249-1254`）。
4. **流水线构建：** `build_prog_array()` 跳过对象或 FD 缺失的模块，因此入向 slot 在成功加载的模块之间保持连续；slot 分配与 chain 写入在 map 更新失败时可使 loader 失败（`user/loader/rswitch_loader.c:1546-1677`）。
5. **接口初始化：** QinQ profile 配置需要已钉住的 QinQ map，缺失时加载失败（`user/loader/rswitch_loader.c:2023-2038`、`user/loader/rswitch_loader.c:4213-4216`）；devmap 在 `attach_xdp()` 挂载 dispatcher 之前填充（`user/loader/rswitch_loader.c:4231-4249`）。
6. **Manifest：** 在挂载之后写入，并在正常退出时先 detach XDP 与拆除 aux hook，再移除 manifest（`user/loader/rswitch_loader.c:4251-4253`、`user/loader/rswitch_loader.c:3861-3865`）。

失败与降级行为：

- **Tail-call 深度：** 每个模块在递增前检查 `call_depth < 32`；达到 32 后执行流落入模块的 return 路径（`sdk/include/rswitch_helpers.h:359-382`、`bpf/core/egress.bpf.c:148-153`）。`_OR_DROP` 会把任何落入路径转换为 `RS_DROP_TAILCALL_FAIL` 加 `XDP_DROP`（`sdk/include/rswitch_helpers.h:543-558`）。
- **缺失可选模块：** `qinq` 与 `egress_qinq` 为可选 profile 模块；缺少 `qinq` 时 `egress_qinq` 因 map 未钉住而明确报错并绑定失败（`user/loader/rswitch_loader.c:1249-1254`）。启用 `vlan_mode: qinq` 但 `qinq` map 未钉住时加载失败（`user/loader/rswitch_loader.c:2023-2038`）。
- **模块加载失败：** 非 QinQ 的 open/load/程序缺失失败会记录日志并让模块缺席流水线；stage 范围、冲突、ABI 错误会中止发现，缺失 `RS_DEPENDS_ON` 目标或依赖环会中止 `validate_dependencies()`（`user/loader/rswitch_loader.c:743-745`、`user/loader/rswitch_loader.c:629-636`、`user/loader/rswitch_loader.c:1394-1490`）。
- **Killswitch：** stage 10 模块检查 UDP 报文的配置端口与 32 字节 STOP/REBOOT key，将请求动作锁存到 `rs_killswitch_map` 供用户态读取，然后总是继续流水线；它不会丢弃触发报文（`bpf/modules/killswitch.bpf.c:78-117`、`bpf/modules/killswitch.bpf.c:6-10`）。
- **优雅降级指导：** `DEGRADATION.md` 规定缺少 `rs_ctx_map` 时默认放行，安全模块可显式丢弃，使用 `RS_IS_PIPELINE_ACTIVE()` 检测，`rs_prog_chain` 或配置 map 为空时放行，始终处理 tail-call 落空，绝不空指针解引用（`docs/development/DEGRADATION.md:12-19`、`docs/development/DEGRADATION.md:21-95`、`docs/development/DEGRADATION.md:107-120`）。当前模块实现策略不一：`conntrack` 与 `afxdp_redirect` 在缺少 ctx 时返回 `XDP_PASS`，而 `killswitch`、`mirror`、`egress_qos` 返回 `XDP_DROP`（`bpf/modules/conntrack.bpf.c:200-201`、`bpf/modules/afxdp_redirect.bpf.c:204-206`、`bpf/modules/killswitch.bpf.c:74-76`、`bpf/modules/mirror.bpf.c:468-471`、`bpf/modules/egress_qos.bpf.c:416-419`）。

## 7. 可观测性

- 每个 stage 调用 `RS_OBS_STAGE_HIT`，按 pipeline/profile/stage/module 记录 stage 命中计数与报文长度直方图（`sdk/include/rswitch_helpers.h:455-484`）。最终动作使用 `RS_OBS_FINAL_ACTION`（`sdk/include/rswitch_helpers.h:560-594`）。
- 接口计数器位于 `rs_stats_map`（RX/TX 包数、字节数、丢弃数），由 dispatcher、出向 hook 与各模块更新（`bpf/core/map_defs.h:205-224`、`bpf/core/map_defs.h:301-317`、`bpf/core/egress.bpf.c:71-83`）。
- 丢弃遥测由 `rs_record_drop()` 写入 `rs_drop_stats_map` 与 `rs_obs_stats_map`；运行时丢弃原因字符串由 `rsdiag` 与遥测读取器等工具映射（`sdk/include/rswitch_helpers.h:486-533`、`user/tools/rsdiag.c:201-208`）。
- 运行时 ABI 发现使用钉住的 `rs_meta[0]`，包含 `abi_major`、`abi_minor`、能力位、保留字与版本字符串，由 loader 在 dispatcher 加载后发布（`bpf/core/dispatcher.bpf.c:39-45`、`user/loader/rswitch_loader.c:982-1008`、`sdk/include/rswitch_abi.h:76-117`）。
- Pipeline manifest `/run/rswitch/pipeline_manifest.json` 在 `attach_xdp()` 之后原子写入（临时文件加 rename），在正常清理时移除（`user/loader/rswitch_loader.c:3333-3445`、`user/loader/rswitch_loader.c:4251-4253`、`user/loader/rswitch_loader.c:3865`）。

| Manifest 字段 | 类型 | 含义 | 证据 |
|---|---|---|---|
| `schema_version` | number | Manifest schema，当前为 `1` | `user/loader/rswitch_loader.c:3353-3354` |
| `generated_at` | string | Loader 墙钟秒数的十进制字符串 | `user/loader/rswitch_loader.c:3355` |
| `ingress[]` | array | 已加载入向模块：`slot`、`name`、`stage`、`prog_id`、`xdp_mode` | `user/loader/rswitch_loader.c:3357-3378` |
| `egress[]` | array | 已加载出向模块：`slot`、`name`、`stage`、`prog_id` | `user/loader/rswitch_loader.c:3380-3399` |
| `interfaces[]` | array | 已挂载接口：`ifindex`、`name`、`xdp_mode` | `user/loader/rswitch_loader.c:3401-3419` |
| `xdp_mode` 取值 | string | 来自 `bpf_xdp_query` 的 `native`、`generic` 或 `unknown`；入向条目只要任一接口为 generic 就用 generic，否则任一为 native 就用 native | `user/loader/rswitch_loader.c:3281-3290`、`user/loader/rswitch_loader.c:3321-3331` |

示例结构：

```json
{
  "schema_version": 1,
  "generated_at": "1780000000",
  "ingress": [
    { "slot": 0, "name": "vlan", "stage": 20, "prog_id": 101, "xdp_mode": "native" }
  ],
  "egress": [
    { "slot": 255, "name": "egress_vlan", "stage": 180, "prog_id": 102 }
  ],
  "interfaces": [
    { "ifindex": 4, "name": "eth0", "xdp_mode": "native" }
  ]
}
```

## 8. 测试

| 测试 | 范围 | 命令 / 位置 | 预期结果 |
|---|---|---|---|
| Dispatcher BPF 测试 | 单元（`BPF_PROG_TEST_RUN`） | `test/ci/test_dispatcher_bpf.c`、`make test-bpf` | Bypass 返回 `XDP_PASS`；受管端口解析填充 `rs_ctx`；IPv4 与 ARP 元数据匹配；见 `Makefile:631-636` |
| 模块 BPF 单元测试 | 单元（`BPF_PROG_TEST_RUN` 或加载） | `test/unit/test_*.c`、`make test` | 覆盖 VLAN/ACL/route/QinQ/mirror/l2learn 行为；`run_tests.sh` 调用 dispatcher、VLAN、ACL BPF、QinQ、egress_qinq（`test/unit/run_tests.sh:57-99`） |
| QinQ 入向测试 | 单元（`BPF_PROG_TEST_RUN`） | `test/unit/test_qinq.c`、`sudo ./build/test_qinq build/bpf/qinq.bpf.o` | Case A/I1-I9、Case B/P1-P1b、拒绝 P2-P4/P7-P8、透传 P6，通过 `data_out` 断言 tag（`docs/development/QinQ_Module.md:78-89`） |
| egress_qinq 单元加载测试 | 单元（仅对象加载） | `test/unit/test_egress_qinq.c` | 以预期 map 加载成功；开发内核不支持对 `xdp/devmap` 执行 `BPF_PROG_TEST_RUN`（`test/unit/test_egress_qinq.c:10-14`） |
| egress_qinq devmap E2E | 集成（真实 devmap 重定向） | `make test-qinq-e2e` 或 `test/integration/run_qinq_e2e.sh` | 独立 netns 与 veth 对，通过真实 `bpf_redirect_map` 进入 `egress_qinq_xdp`；校验 tag 重写与丢弃场景（`test/integration/run_qinq_e2e.sh:1-25`、`test/integration/test_qinq_egress_redirect.c:1-51`） |
| 流水线集成测试 | 集成（XDP 挂载） | `test/integration/test_pipeline.sh` | 加载 dispatcher，校验核心 map，将 XDP 挂载到 veth 并探测流量（`test/integration/test_pipeline.sh:30-98`） |

完整测试矩阵与 CI 阈值见 [09-TESTING-AND-VERIFICATION.md](09-TESTING-AND-VERIFICATION.md)。

## 9. 已知限制

- IPv6 通过 `RS_DISABLE_IPV6` 编译关闭；dispatcher 只完整解析 IPv4 与 ARP，其他 EtherType 保持 L3/L4 字段为零（`bpf/include/rswitch_parsing.h:13-17`、`bpf/core/dispatcher.bpf.c:165-180`）。
- 核心解析最多捕获 `VLAN_MAX_DEPTH = 2` 个 tag；更深 tag 栈不会被完整解析，可能把 VLAN 头当作 L3（`bpf/include/parsing_helpers.h:139-141`、`bpf/include/parsing_helpers.h:189-203`）。`vlan_depth` 只统计 VID 大于零的条目（`bpf/core/dispatcher.bpf.c:103-111`）。
- `egress_vlan` 与 `egress_qinq` 在添加/移除 tag 后调整 `l3_offset` 与 `l4_offset`，但不更新 `payload_offset`；只有 `qinq` 同时调整三者（`bpf/modules/egress_vlan.bpf.c:287-313`、`bpf/modules/egress_qinq.bpf.c:281-287`、`bpf/modules/qinq.bpf.c:220-227`）。
- `sdk/include/rswitch_abi.h` 中的 stage 宏与当前模块描述符存在漂移：`RS_STAGE_ROUTE = 40` 与 route stage 50、`RS_STAGE_QOS = 50` 与 `qos_classify` 25、`RS_STAGE_MIRROR = 70` 与 `mirror` 45（`sdk/include/rswitch_abi.h:208-217`、`bpf/modules/route.bpf.c:39`、`bpf/modules/qos_classify.bpf.c:13`、`bpf/modules/mirror.bpf.c:19`）。排序以模块描述符 `stage` 为准。
- 多个模块共享 stage：`lacp` 与 `lldp` 在 11，`arp_learn` 与 `qos_classify` 在 25，`afxdp_redirect`、`core_stats`、`sflow` 在 85。两者同时出现在 profile 中时 loader 会拒绝同 hook 的重复 stage（`bpf/modules/lacp.bpf.c:12`、`bpf/modules/lldp.bpf.c:13`、`bpf/modules/arp_learn.bpf.c:25`、`bpf/modules/qos_classify.bpf.c:13`、`bpf/modules/afxdp_redirect.bpf.c:27`、`bpf/modules/core_example.bpf.c:31`、`bpf/modules/sflow.bpf.c:13`、`user/loader/rswitch_loader.c:629-636`）。
- 出向模块使用 `SEC("xdp/devmap")` 与 expected attach type `BPF_XDP_DEVMAP`；开发内核上该类型不支持 `BPF_PROG_TEST_RUN`，因此 `test_egress_qinq.c` 只做加载检查，必须依赖真实 devmap 集成测试（`test/unit/test_egress_qinq.c:10-14`、`user/loader/rswitch_loader.c:893-899`）。
- 基础 tail-call 宏在模块层为 fail-open：执行到宏之后的语句会返回模块自身 return 值；只有 `_OR_DROP` wrapper 强制 `XDP_DROP`（`sdk/include/rswitch_helpers.h:359-382`、`sdk/include/rswitch_helpers.h:543-558`）。出向 devmap hook 本身在上下文、chain 条目或 tail-call 不可用时返回 `XDP_PASS`（`bpf/core/egress.bpf.c:62-69`、`bpf/core/egress.bpf.c:136-161`）。
- `egress_vlan` 隔离丢弃只更新 `tx_drops`，不设置 `rs_ctx.drop_reason`，也不写入 `rs_drop_stats_map`（`bpf/modules/egress_vlan.bpf.c:221-232`）。
- 出向程序可能被插入 egress core 对象独立的 `rs_progs` map，而非 dispatcher 钉住的实例；工具必须从 manifest 或正确的 map 读取 slot 分配（`user/loader/rswitch_loader.c:875-899`、`user/loader/rswitch_loader.c:942-952`、`user/loader/rswitch_loader.c:1605-1607`）。
- QinQ 不自动开通 untagged 客户帧，也没有 S-VLAN 映射表；见 `docs/development/QinQ_Module.md:173-182`。

## 10. 参考

- 本文取代的历史架构与模块文档：`docs/development/Platform_Architecture.md`、`docs/development/Architecture.md`、`docs/development/Module_Developer_Guide.md`（见 `SUPERSEDED_MAP.md`）
- 历史 QinQ 与降级文档：`docs/development/QinQ_Module.md`、`docs/development/DEGRADATION.md`
- ABI 与 helper 源码：`sdk/include/rswitch_abi.h`、`sdk/include/rswitch_helpers.h`、`bpf/core/uapi.h`、`bpf/core/map_defs.h`
- 流水线与组装源码：`bpf/core/dispatcher.bpf.c`、`bpf/core/egress.bpf.c`、`bpf/include/rswitch_parsing.h`、`bpf/include/parsing_helpers.h`、`bpf/modules/*.bpf.c`、`user/loader/rswitch_loader.c`、`user/loader/profile_parser.c`
- 相关规范文档：[03-ABI-AND-MODULE-INTERFACE.md](03-ABI-AND-MODULE-INTERFACE.md)、[05-MODULE-CATALOG-AND-STAGES.md](05-MODULE-CATALOG-AND-STAGES.md)、[09-TESTING-AND-VERIFICATION.md](09-TESTING-AND-VERIFICATION.md)、[11-QINQ-MODULE.md](11-QINQ-MODULE.md)
- Backlog 跟踪：`docs/backlog/product-backlog.md`、`docs/backlog/platform-backlog.md`
