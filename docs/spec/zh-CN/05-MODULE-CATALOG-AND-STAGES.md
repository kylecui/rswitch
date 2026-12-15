# 05. 模块目录与 Stage 编排（`2.2.0`）

> **权威基线**：`VERSION = 2.2.0`（`607fb40`）
> **主要源码边界**：`bpf/modules/*.bpf.c`、`bpf/core/dispatcher.bpf.c`、`bpf/core/egress.bpf.c`、`bpf/core/map_defs.h`、`bpf/core/uapi.h`、`sdk/include/rswitch_abi.h`、`sdk/include/rswitch_helpers.h`、`user/loader/rswitch_loader.c`、`user/loader/profile_parser.c`、`user/loader/profile_parser.h`、`etc/profiles/*.yaml`、`test/unit/test_*.c`、`Makefile`
>
> **唯一数据源**：Hook、Stage 范围、标志与 drop reason 以 `sdk/include/rswitch_abi.h` 为准；模块声明以 `bpf/modules/*.bpf.c` 为准；加载选择与排序逻辑以 `user/loader/rswitch_loader.c` 为准

---

**证据约定**：源码引用使用行内 `path/to/file.c:123` 或区间 `path/to/file.c:123-145`。每条行为结论都必须可追溯到当前源码树；若代码与历史文档冲突，以源码与本规范为准。

## 1. 概述

当前源码树在 `bpf/modules/` 下包含 28 个 BPF 模块源文件，每个都通过 `RS_DECLARE_MODULE` 在 `.rodata.mod` 中声明一个 descriptor（`sdk/include/rswitch_abi.h:161-170`）。其中 23 个是可串联的 ingress 模块（`RS_HOOK_XDP_INGRESS`），1 个是位于 stage 0 的独立 `veth_egress` XDP 程序（`bpf/modules/veth_egress.bpf.c:12-18`），4 个是位于 stage 170、180、185、190 的 egress 模块（`RS_HOOK_XDP_EGRESS`）。`bpf/core/dispatcher.bpf.c` 的 `rswitch_dispatcher` 与 `bpf/core/egress.bpf.c` 的 `rswitch_egress` 是 core 入口程序，不是 profile 模块。loader 负责发现模块元数据、按当前 profile 过滤、应用 optional condition 与 stage override、拒绝非法或重复 stage、校验声明的依赖、按有效 stage 排序并构建 tail-call 流水线；`egress_final` 作为基础设施始终加载。6 个活跃 profile 只引用 28 个模块中的 15 个，另有 13 个模块未出现在任何活跃 profile 中。

## 2. 架构

loader 流程为：发现 `*.bpf.o`（跳过 `dispatcher.bpf.o` 与 `egress.bpf.o`），读取 `.rodata.mod` 与 `.rodata.moddep`，协商 ABI，按 profile membership 过滤并豁免 `egress_final`，评估 optional condition，应用 profile stage override，校验 stage 范围，按 hook 拒绝重复 stage，校验声明的依赖与环，然后按有效 stage 排序（`user/loader/rswitch_loader.c:546-705`、`user/loader/rswitch_loader.c:707-821`、`user/loader/rswitch_loader.c:823-831`）。`load_modules()` 在加载前再次排序，确保位于 stage 21 的 `qinq` 等 ingress owner 先 pin 共享 Map，再由 stage 185 的 `egress_qinq` 绑定（`user/loader/rswitch_loader.c:1375-1382`）。`build_prog_array()` 再次排序，并把 ingress 模块写入从 0 开始递增的 slot、把 egress 模块写入从 255 开始递减的 slot，同时写入 `rs_prog_chain` 链（`user/loader/rswitch_loader.c:1516-1677`）。

```mermaid
flowchart LR
    A["bpf/modules/*.bpf.c (28 descriptors)"] --> B["discover_modules: .rodata.mod / .rodata.moddep"]
    B --> C["profile membership + optional/condition + stage override"]
    C --> D["stage range + duplicate stage + dependency validation"]
    D --> E["qsort by effective stage"]
    E --> F["ingress slots 0..N ascending"]
    E --> G["egress slots 255.. descending"]
    DI["rswitch_dispatcher: XDP ingress, stage id 10"] --> F
    F --> LC["lastcall stage 90: rs_xdp_devmap"]
    LC --> EG["rswitch_egress: xdp/devmap hook"]
    EG --> G
    G --> EF["egress_final stage 190: XDP_PASS"]
    VE["veth_egress stage 0: standalone XDP on veth_voq_out"] --> VD["voq_egress_devmap to physical NIC"]
```

Core 对象与共享基础（不是 profile 模块）：

| 对象 / 头文件 | Hook / 类型 | Stage id / 归属 | 职责 | 证据 |
|---|---|---|---|---|
| `rswitch_dispatcher`（`bpf/core/dispatcher.bpf.c`） | `SEC("xdp")` core 入口 | Stage id 10（`RS_STAGE_PREPROCESS`），module id `RS_MOD_DISPATCHER` | 初始化并解析 `rs_ctx`，旁路 unmanaged 端口，tail-call ingress slot 0，失败时记录 `RS_DROP_PARSE_ETH` 与 `RS_DROP_TAILCALL_FAIL` | `bpf/core/dispatcher.bpf.c:24-27`、`bpf/core/dispatcher.bpf.c:206-286`、`sdk/include/rswitch_abi.h:209-210` |
| `rswitch_bypass`（`bpf/core/dispatcher.bpf.c`） | `SEC("xdp")` 替代入口 | 同文件，不在 `rs_progs` 中 | 调试用的最小 `rs_ctx` 初始化与 `XDP_PASS` | `bpf/core/dispatcher.bpf.c:288-313` |
| `rswitch_egress`（`bpf/core/egress.bpf.c`） | `SEC("xdp/devmap")` hook | Stage id 100，module id `RS_MOD_EGRESS`；不在 `rs_progs` 中 | 更新 TX 统计，读取 `rs_prog_chain[0]`，tail-call 首个 egress slot；context 缺失、链为空、深度超限或 tail call 失败时返回 `XDP_PASS` | `bpf/core/egress.bpf.c:27-30`、`bpf/core/egress.bpf.c:55-161` |
| `rswitch_egress_mirror`（`bpf/core/egress.bpf.c`） | `SEC("xdp/devmap")` hook | 同文件中的独立 devmap 程序 | 仅统计镜像副本的 TX，返回 `XDP_PASS` | `bpf/core/egress.bpf.c:164-189` |
| `bpf/core/map_defs.h`、`bpf/core/uapi.h`、`bpf/core/module_abi.h` | 共享头文件层 | 由 `bpf/include/rswitch_common.h` 包含 | 旧版共享 Map、API 与注册头文件；`uapi.h` 与 `module_abi.h` 发出弃用警告并指向 `rswitch_module.h` | `bpf/include/rswitch_common.h:17-21`、`bpf/core/uapi.h:11`、`bpf/core/module_abi.h:14`、`sdk/include/rswitch_module.h:5-18` |

Stage 范围与排序规则：

| 规则 / 范围 | loader 是否接受 | 说明 | 证据 |
|---|---|---|---|
| Core ingress Stage `10-99` | 是 | 头文件注释保留 ingress `10-99`；常量包括 `RS_STAGE_KILLSWITCH`/`PREPROCESS` 10、`VLAN` 20、`ACL` 30、`ROUTE` 40、`QOS` 50、`MIRROR` 70、`LEARN` 80、`LASTCALL` 90 | `sdk/include/rswitch_abi.h:208-217`、`user/loader/rswitch_loader.c:522-531` |
| Core egress Stage `100-199` | 是 | 当前 egress descriptor 使用 170、180、185、190；头文件只定义范围注释，没有逐个 core egress 常量 | `sdk/include/rswitch_abi.h:208`、`user/loader/rswitch_loader.c:532-540` |
| User ingress Stage `200-299` | 是 | 外部模块可使用该范围；当前树内没有模块使用 | `sdk/include/rswitch_abi.h:219-221`、`user/loader/rswitch_loader.c:524-531` |
| User egress Stage `400-499` | 是 | 外部模块可使用该范围；当前树内没有模块使用 | `sdk/include/rswitch_abi.h:222-223`、`user/loader/rswitch_loader.c:532-540` |
| Stage `300-399` 及其他值 | 否 | loader 没有覆盖该间隙的接受分支；`veth_egress` 的 stage 0 不在任何接受范围内，依赖 profile 永不引用它 | `user/loader/rswitch_loader.c:522-540`、`bpf/modules/veth_egress.bpf.c:12-18` |
| 排序 | 按 hook 有效 stage 升序 | `compare_modules()` 只按 `stage` 排序；YAML 中的模块列表顺序没有作用 | `user/loader/rswitch_loader.c:823-831`、`user/loader/rswitch_loader.c:1516-1517` |
| 重复 stage | 硬错误 | 发现两个已加载模块拥有相同 hook 和有效 stage 时拒绝 | `user/loader/rswitch_loader.c:629-637` |
| Stage override | 支持 | profile entry 的 `stage:` 在范围校验与冲突检查前覆盖编译期 stage | `user/loader/profile_parser.c:594-595`、`user/loader/rswitch_loader.c:619-627` |

Stage 常量与实际 descriptor 漂移：

| 常量或历史文档 | 值 | 实际模块 stage | 证据 |
|---|---|---|---|
| `RS_STAGE_ROUTE` | 40 | `route` descriptor stage 为 50；`route` 的可观测性 stage id 仍为 40 | `sdk/include/rswitch_abi.h:213`、`bpf/modules/route.bpf.c:32-33`、`bpf/modules/route.bpf.c:39-41` |
| `RS_STAGE_MIRROR` | 70 | `mirror` descriptor stage 为 45；`mirror` 的可观测性 stage id 仍为 70；`docs/development/API_Reference.md:392` 与 `docs/development/Module_Developer_Guide.md:170` 仍写 stage 40 | `sdk/include/rswitch_abi.h:215`、`bpf/modules/mirror.bpf.c:12-13`、`bpf/modules/mirror.bpf.c:19-25` |
| `RS_STAGE_QOS` | 50 | 没有模块声明 stage 50；`qos_classify` 使用 25；`route` 占用 50 | `sdk/include/rswitch_abi.h:214`、`bpf/modules/qos_classify.bpf.c:13-15`、`bpf/modules/route.bpf.c:39-41` |

按 hook 划分的 tail-call 语义：

| Hook | 宏 | Slot 与链行为 | 落空与 fail-closed 策略 | 证据 |
|---|---|---|---|---|
| Ingress | `RS_TAIL_CALL_NEXT` | Slot 从 0 开始连续递增；宏检查 `call_depth < 32`，递增 depth 与 `next_prog_id`，tail-call `rs_progs[next_prog_id]`；不读取 `rs_prog_chain` | 普通宏落空后执行模块返回（通常为 `XDP_PASS` 或 `XDP_DROP`）；`RS_TAIL_CALL_NEXT_OR_DROP` 记录 `RS_DROP_TAILCALL_FAIL` 并返回 `XDP_DROP`，用于 fail-closed 模块 | `sdk/include/rswitch_helpers.h:359-365`、`sdk/include/rswitch_helpers.h:543-547`、`user/loader/rswitch_loader.c:1546-1593` |
| Egress | `RS_TAIL_CALL_EGRESS` | Slot 从 255 开始递减；宏读取 `rs_prog_chain[next_prog_id]`，非零时 tail-call；`rs_prog_chain[0]` 是 devmap 入口 slot | 普通宏落空后执行模块返回；`RS_TAIL_CALL_EGRESS_OR_DROP` 记录 `RS_DROP_TAILCALL_FAIL` 并返回 `XDP_DROP` | `sdk/include/rswitch_helpers.h:372-382`、`sdk/include/rswitch_helpers.h:554-558`、`user/loader/rswitch_loader.c:1595-1673` |
| Devmap hook | 直接 `bpf_tail_call` | Hook 递增 depth 后 tail-call `rs_progs[rs_prog_chain[0]]` | Fail-open：context 缺失、链为空、深度超限或 tail call 失败均返回 `XDP_PASS` | `bpf/core/egress.bpf.c:135-161` |

Fail-closed 建议：除非明确需要链失败时放行到 host stack，新 ingress 与 egress 模块应优先使用 `RS_TAIL_CALL_NEXT_OR_DROP` 或 `RS_TAIL_CALL_EGRESS_OR_DROP`；当前树内多数模块使用普通宏并配合显式 return 语句（`sdk/include/rswitch_helpers.h:543-558`、`bpf/modules/vlan.bpf.c:350-354`、`bpf/modules/egress_final.bpf.c:329-331`）。Devmap hook 按设计保持 fail-open（`bpf/core/egress.bpf.c:155-161`）。

标志参考（`RS_FLAG_*`，全部为 `RS_API_STABLE`，bit 0 到 6）：

| Bit | Mask | Flag | 含义 | 证据 |
|---|---|---|---|---|
| 0 | `0x01` | `RS_FLAG_NEED_L2L3_PARSE` | 需要已解析的 L2/L3 头 | `sdk/include/rswitch_abi.h:131` |
| 1 | `0x02` | `RS_FLAG_NEED_VLAN_INFO` | 需要 VLAN 信息 | `sdk/include/rswitch_abi.h:132` |
| 2 | `0x04` | `RS_FLAG_NEED_FLOW_INFO` | 需要 5-tuple 流信息 | `sdk/include/rswitch_abi.h:133` |
| 3 | `0x08` | `RS_FLAG_MODIFIES_PACKET` | 可能修改报文数据 | `sdk/include/rswitch_abi.h:134` |
| 4 | `0x10` | `RS_FLAG_MAY_DROP` | 可能丢弃报文 | `sdk/include/rswitch_abi.h:135` |
| 5 | `0x20` | `RS_FLAG_CREATES_EVENTS` | 产生 ring-buffer 事件 | `sdk/include/rswitch_abi.h:136` |
| 6 | `0x40` | `RS_FLAG_MAY_REDIRECT` | 可能重定向报文 | `sdk/include/rswitch_abi.h:137` |

标志是声明式 descriptor 元数据；发现阶段在 verbose 模式打印标志，不会因为缺少或多余标志拒绝模块（`user/loader/rswitch_loader.c:647-668`）。

## 3. 接口

目录表中的 `Active profiles` 列图例：`A` = `all.yaml`，`D` = `dumb.yaml`，`U` = `l2-unmanaged.yaml`，`S` = `l2-simple-managed.yaml`，`F` = `l3-full.yaml`，`Q` = `l2-qinq.yaml`；`none` 表示该模块未被六个活跃 profile 中的任何一个列出。即使 profile 省略 `egress_final`，loader 也会始终加载它（`user/loader/rswitch_loader.c:589-599`）。

Ingress 模块目录（全部为 `RS_HOOK_XDP_INGRESS`，按实际编译 stage 排序）：

| Stage | Module | 源码与声明 | Flags | Deps | Active profiles | 职责与关键丢弃或重定向行为 |
|---|---|---|---|---|---|---|
| 10 | `killswitch` | `bpf/modules/killswitch.bpf.c:23-29` | `RS_FLAG_NEED_L2L3_PARSE` | none | A | 匹配 magic UDP payload 后在 `rs_killswitch_map` 锁存 STOP/REBOOT；始终继续且不丢弃（`bpf/modules/killswitch.bpf.c:71-118`） |
| 11 | `lacp` | `bpf/modules/lacp.bpf.c:12-14` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_MAY_DROP`、`RS_FLAG_CREATES_EVENTS` | none | none | 产生 LACPDU 事件；detached 状态静默丢弃，collecting 放行，distributing 继续 tail-call（`bpf/modules/lacp.bpf.c:103-149`） |
| 11 | `lldp` | `bpf/modules/lldp.bpf.c:13-15` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_CREATES_EVENTS` | none | none | 将 LLDP 帧复制到 `rs_event_bus` 并返回 `XDP_DROP`；其他帧继续 tail-call（`bpf/modules/lldp.bpf.c:55-99`） |
| 12 | `stp` | `bpf/modules/stp.bpf.c:13-15` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_MAY_DROP`、`RS_FLAG_CREATES_EVENTS` | none | none | BPDU 产生事件并 `XDP_PASS`；discarding 丢弃 `RS_DROP_NO_FWD_ENTRY`；learning 放行；forwarding 继续 tail-call（`bpf/modules/stp.bpf.c:112-165`） |
| 15 | `tunnel` | `bpf/modules/tunnel.bpf.c:12-16` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_NEED_FLOW_INFO`、`RS_FLAG_MODIFIES_PACKET`、`RS_FLAG_MAY_DROP`、`RS_FLAG_CREATES_EVENTS` | none | none | 仅做 VXLAN/GRE 解封装（封装由 user space 或 TC 完成）；重新解析内层头并始终继续（`bpf/modules/tunnel.bpf.c:15`、`bpf/modules/tunnel.bpf.c:340-389`） |
| 18 | `source_guard` | `bpf/modules/source_guard.bpf.c:12-14` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_MAY_DROP`、`RS_FLAG_CREATES_EVENTS` | none | none | 校验源 IP/MAC/端口绑定；strict 违规丢弃 `RS_DROP_ACL_BLOCK`，畸形以太网丢弃 `RS_DROP_PARSE_ETH`，并产生违规事件（`bpf/modules/source_guard.bpf.c:117-208`） |
| 19 | `dhcp_snoop` | `bpf/modules/dhcp_snoop.bpf.c:12-15` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_NEED_FLOW_INFO`、`RS_FLAG_MAY_DROP`、`RS_FLAG_CREATES_EVENTS` | none | A、S、F | 检查 DHCP；rogue server 应答丢弃 `RS_DROP_ACL_BLOCK`；DHCP ACK 安装 source-guard 绑定并产生 snoop 事件（`bpf/modules/dhcp_snoop.bpf.c:190-277`） |
| 20 | `vlan` | `bpf/modules/vlan.bpf.c:27-33` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_MAY_DROP` | none | A、S、F、Q | 执行 ACCESS/TRUNK/HYBRID 策略；策略失败丢弃 `RS_DROP_VLAN_FILTER`，解析失败丢弃 `RS_DROP_PARSE_ETH`；跳过 QinQ 端口（`bpf/modules/vlan.bpf.c:151-354`） |
| 21 | `qinq` | `bpf/modules/qinq.bpf.c:38-44` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_NEED_VLAN_INFO`、`RS_FLAG_MODIFIES_PACKET`、`RS_FLAG_MAY_DROP` | none | Q（optional） | 可选 QinQ ingress；校验双标签、翻译 C-VLAN、压入 S-tag；失败丢弃 `RS_DROP_VLAN_FILTER` 或 `RS_DROP_PARSE_ETH`；非 QinQ 端口直接放行（`bpf/modules/qinq.bpf.c:236-338`、`bpf/modules/qinq.bpf.c:340-368`） |
| 25 | `arp_learn` | `bpf/modules/arp_learn.bpf.c:25-27` | `RS_FLAG_NEED_L2L3_PARSE` | none | A | 从 ARP request 与 reply 被动学习源 IP/MAC；无丢弃路径（`bpf/modules/arp_learn.bpf.c:150-224`） |
| 25 | `qos_classify` | `bpf/modules/qos_classify.bpf.c:13-15` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_NEED_FLOW_INFO` | none | none | 通过 DSCP、端口、VLAN 或子网 Map 将 IPv4 分类到 `traffic_class`；无丢弃路径（`bpf/modules/qos_classify.bpf.c:108-210`） |
| 28 | `rate_limiter` | `bpf/modules/rate_limiter.bpf.c:13-15` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_MAY_DROP`、`RS_FLAG_NEED_FLOW_INFO` | none | none | Token bucket；exceed action 为 drop 时记录 `RS_DROP_RATE_LIMIT`，remark 与 pass 模式继续流水线（`bpf/modules/rate_limiter.bpf.c:176-235`） |
| 30 | `acl` | `bpf/modules/acl.bpf.c:42-48` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_MAY_DROP`、`RS_FLAG_CREATES_EVENTS` | none | A、F、Q | 两阶段优先级查找；deny 丢弃 `RS_DROP_ACL_BLOCK` 并产生 sampled drop event；redirect 设置 `egress_ifindex` 或 mirror 标志后继续（`bpf/modules/acl.bpf.c:279-316`、`bpf/modules/acl.bpf.c:469-494`） |
| 32 | `conntrack` | `bpf/modules/conntrack.bpf.c:12-14` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_NEED_FLOW_INFO`、`RS_FLAG_MAY_DROP` | none | none | 5-tuple 状态跟踪；配置了 `default_action` 时，new、超时或 RST 项返回 `XDP_DROP`，但未调用 `RS_RECORD_DROP`（`bpf/modules/conntrack.bpf.c:184-334`） |
| 45 | `mirror` | `bpf/modules/mirror.bpf.c:19-25` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_CREATES_EVENTS`、`RS_FLAG_MAY_REDIRECT` | none | A、F | 通过 `tx_port` 做 SPAN 重定向，通过 ring buffer 复制 PCAP/RSPAN/ERSPAN，原始报文继续；重定向失败只增加 `mirror_drops`，不丢原报文（`bpf/modules/mirror.bpf.c:426-462`、`bpf/modules/mirror.bpf.c:465-520`） |
| 50 | `route` | `bpf/modules/route.bpf.c:39-41` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_MODIFIES_PACKET`、`RS_FLAG_MAY_REDIRECT` | none | A、F | IPv4 LPM 查找、TTL 递减、MAC 重写；丢弃 `RS_DROP_PARSE_IP`、`RS_DROP_TTL_EXCEEDED`、`RS_DROP_NO_FWD_ENTRY`；设置 `egress_ifindex` 与 `modified = 1`（`bpf/modules/route.bpf.c:339-577`） |
| 55 | `nat` | `bpf/modules/nat.bpf.c:12-15` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_NEED_FLOW_INFO`、`RS_FLAG_MODIFIES_PACKET`、`RS_FLAG_MAY_DROP` | `conntrack`（`bpf/modules/nat.bpf.c:17`） | none | DNAT/SNAT/MASQ 改写并更新校验和；解析或边界失败返回 `XDP_DROP`，未调用 `RS_RECORD_DROP`（`bpf/modules/nat.bpf.c:208-412`） |
| 60 | `flow_table` | `bpf/modules/flow_table.bpf.c:13-17` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_NEED_FLOW_INFO`、`RS_FLAG_MODIFIES_PACKET`、`RS_FLAG_MAY_DROP`、`RS_FLAG_CREATES_EVENTS`、`RS_FLAG_MAY_REDIRECT` | none | none | 按流转发、drop 丢弃 `RS_DROP_NO_FWD_ENTRY`、设置 VLAN/DSCP、镜像或产生 controller 事件；forward 时设置 `action = XDP_REDIRECT`（`bpf/modules/flow_table.bpf.c:130-272`） |
| 80 | `l2learn` | `bpf/modules/l2learn.bpf.c:28-34` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_CREATES_EVENTS` | none | A、U、S、F、Q | 学习源 MAC 并产生 MAC 事件；仅当 `egress_ifindex == 0` 时查找目的 MAC；短帧丢弃 `RS_DROP_PARSE_ETH`（`bpf/modules/l2learn.bpf.c:206-304`） |
| 85 | `afxdp_redirect` | `bpf/modules/afxdp_redirect.bpf.c:27-33` | `RS_FLAG_CREATES_EVENTS`、`RS_FLAG_MAY_REDIRECT` | none | A | VOQd 模式：ACTIVE 重定向到 `xsks_map`，SHADOW 提交元数据，BYPASS 继续；保留此前设置的 `XDP_DROP`（`bpf/modules/afxdp_redirect.bpf.c:203-227`、`bpf/modules/afxdp_redirect.bpf.c:306-387`） |
| 85 | `core_stats` | `bpf/modules/core_example.bpf.c:31-32` | none | none | none | CO-RE 统计参考模块；更新 per-CPU 统计并继续 tail-call（`bpf/modules/core_example.bpf.c:148-176`） |
| 85 | `sflow` | `bpf/modules/sflow.bpf.c:13-16` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_NEED_FLOW_INFO`、`RS_FLAG_CREATES_EVENTS` | none | none | 采样报文并产生 sFlow 事件；ring buffer 失败时增加统计计数，流水线继续（`bpf/modules/sflow.bpf.c:110-189`） |
| 90 | `lastcall` | `bpf/modules/lastcall.bpf.c:45-51` | `RS_FLAG_MAY_REDIRECT` | none | A、D、U、S、F、Q | 最终转发；被抑制的报文丢弃 `RS_DROP_INTERNAL`，出口等于入口时丢弃 `RS_DROP_NO_FWD_ENTRY`；单播重定向或通过 `rs_xdp_devmap` 广播泛洪（`bpf/modules/lastcall.bpf.c:79-171`） |

Egress 模块目录（全部为 `RS_HOOK_XDP_EGRESS`，由 `rswitch_egress` devmap hook 进入并以递减 slot 调度）：

| Stage | Module | 源码与声明 | Flags | Deps / 加载说明 | Active profiles | 职责与关键丢弃或重定向行为 |
|---|---|---|---|---|---|---|
| 170 | `egress_qos` | `bpf/modules/egress_qos.bpf.c:42-48` | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_MODIFIES_PACKET`、`RS_FLAG_CREATES_EVENTS` | none | A、F | 优先级分类、DSCP 重写、ECN 标记、限速与拥塞控制；丢弃 `RS_DROP_RATE_LIMIT` 或 `RS_DROP_CONGESTION` 并产生 sampled 事件（`bpf/modules/egress_qos.bpf.c:413-574`） |
| 180 | `egress_vlan` | `bpf/modules/egress_vlan.bpf.c:40-46` | `RS_FLAG_MODIFIES_PACKET` | none | A、S、F、Q | 对非路由报文做 VLAN isolation，并按端口模式增删标签；跳过 QinQ 端口；isolation 丢包只增加 `tx_drops` 并返回 `XDP_DROP`，未调用 `RS_RECORD_DROP`（`bpf/modules/egress_vlan.bpf.c:169-321`） |
| 185 | `egress_qinq` | `bpf/modules/egress_qinq.bpf.c:13-19` | `RS_FLAG_MODIFIES_PACKET`、`RS_FLAG_MAY_DROP` | 隐式依赖 `qinq` Map owner；loader 绑定三个已 pin 的 QinQ Map，owner 缺失时加载失败（`user/loader/rswitch_loader.c:1216-1267`、`user/loader/rswitch_loader.c:1423-1429`） | Q（optional） | 可选 QinQ egress；弹出已有标签、翻译 C-VLAN、依次压入 C-tag 与 S-tag；处理失败返回 `XDP_DROP`，未调用 `RS_RECORD_DROP`；非 QinQ 端口放行（`bpf/modules/egress_qinq.bpf.c:234-290`） |
| 190 | `egress_final` | `bpf/modules/egress_final.bpf.c:33-39` | none | loader 即使未出现在 profile 中也始终加载（`user/loader/rswitch_loader.c:589-599`） | A、D、U、S、F、Q | 校验或修复 IPv4 校验和；无效 IP 头丢弃 `RS_DROP_PARSE_IP`；清除 `parsed = 0`，设置 `action = XDP_PASS` 并返回 `XDP_PASS`（`bpf/modules/egress_final.bpf.c:247-331`） |

独立模块：

| Module | 源码与声明 | Hook / Stage | loader 处理 | 职责 | 证据 |
|---|---|---|---|---|---|
| `veth_egress` | `bpf/modules/veth_egress.bpf.c:12-18` | `RS_HOOK_XDP_INGRESS`，stage 0，XDP 程序 `veth_egress_redirect` 与 `veth_egress_passthrough` | 未出现在任何活跃 profile；发现阶段按 profile 过滤跳过；loader 单独打开 `veth_egress.bpf.o`，仅当 profile 启用 `voqd_config.enabled`、`use_veth_egress` 且存在 `afxdp_redirect` 时挂到 `veth_voq_out` | 剥离 `voq_tx_meta`，填充 `rs_ctx`，通过 `voq_egress_devmap` 重定向到物理口；配置、meta 或边界失败时返回 `XDP_DROP`，未调用 `RS_RECORD_DROP` | `bpf/modules/veth_egress.bpf.c:58-139`、`user/loader/rswitch_loader.c:2739-2763`、`user/loader/rswitch_loader.c:2814-2861`、`user/loader/rswitch_loader.c:2905-2913` |

## 4. 数据结构

`struct rs_module_desc`（`.rodata.mod`，128 字节，8 字节对齐）：

| 字段 | 偏移 | 大小 | 含义 | 证据 |
|---|---|---|---|---|
| `abi_version` | 0 | 4 | 编译期 ABI 版本，必须等于 `RS_ABI_VERSION` | `sdk/include/rswitch_abi.h:142` |
| `hook` | 4 | 4 | `enum rs_hook_point` | `sdk/include/rswitch_abi.h:143` |
| `stage` | 8 | 4 | 流水线 stage，数值越小越早执行 | `sdk/include/rswitch_abi.h:144` |
| `flags` | 12 | 4 | `RS_FLAG_*` 的按位或 | `sdk/include/rswitch_abi.h:145` |
| `name` | 16 | 32 | NUL 结尾的模块名 | `sdk/include/rswitch_abi.h:146` |
| `description` | 48 | 64 | 可读描述 | `sdk/include/rswitch_abi.h:147` |
| `reserved` | 112 | 16 | 预留给 Minor 版本扩展 | `sdk/include/rswitch_abi.h:148` |

`struct rs_module_deps`（`.rodata.moddep`，136 字节，8 字节对齐）与依赖宏限制：

| 结构 / 字段 | 大小 / 限制 | 含义 | 证据 |
|---|---|---|---|
| `dep_count` | 4 字节 | 依赖数量 | `sdk/include/rswitch_abi.h:155` |
| `deps[RS_MAX_DEPS][RS_DEP_NAME_LEN]` | `4 x 32` 字节 | 最多 4 个依赖名；loader 将 `dep_count` 截断到 `RS_MAX_DEPS` 并强制 NUL 结尾 | `sdk/include/rswitch_abi.h:151-157`、`user/loader/rswitch_loader.c:436-441` |
| `RS_DECLARE_MODULE` / `RS_DEPENDS_ON_1..4` | 1 到 4 个名称 | 生成 `.rodata.mod` 与 `.rodata.moddep` section；当前只有 `nat` 使用 `RS_DEPENDS_ON` | `sdk/include/rswitch_abi.h:161-204`、`bpf/modules/nat.bpf.c:17` |

共享 Map 与流水线对象归属：

| 共享对象 | 定义 / owner | 使用方与契约 | 证据 |
|---|---|---|---|
| `rs_ctx_map`、`rs_progs`、`rs_prog_chain`、`rs_event_bus` | Core 流水线 Map；helpers 中为 `extern` 声明 | 由 dispatcher、core egress 与所有流水线模块共享；当 egress core 拥有兼容 `XDP_DEVMAP` 的实例时，`rs_progs` 在 egress 侧使用独立实例 | `sdk/include/rswitch_helpers.h:264-293`、`user/loader/rswitch_loader.c:1605-1607` |
| `rs_meta` | 仅 dispatcher core 定义 | 供 user space 读取运行时 ABI 与能力记录 | `bpf/core/dispatcher.bpf.c:39-45`、`user/loader/rswitch_loader.c:982-1010` |
| `rs_xdp_devmap` / `rs_devmap` | `lastcall` 所有 | 由 loader 填充的转发 devmap；`rswitch_egress` 作为 devmap egress 程序挂载 | `bpf/modules/lastcall.bpf.c:36-42`、`user/loader/rswitch_loader.c:2630-2705` |
| `rs_mac_table` | `l2learn` 所有（`RS_MAC_TABLE_OWNER`） | 其他模块通过 extern 或已 pin 实例访问 | `bpf/modules/l2learn.bpf.c:21-27`、`sdk/include/rswitch_maps.h:216-231` |
| `rs_qinq_config_map`、`rs_qinq_tpid_map`、`rs_qinq_xlate_map` | `qinq` 所有 | `egress_qinq` 在加载前绑定已 pin 实例；loader 按 profile 写入 | `bpf/modules/qinq_map.h:11-38`、`user/loader/rswitch_loader.c:1216-1267`、`user/loader/rswitch_loader.c:1975-2051` |
| `rs_module_config_map` | Core 共享 Map | loader 将各 entry 的 `config:` 键值对写入对应模块 | `user/loader/rswitch_loader.c:2132-2182`、`user/loader/profile_parser.h:12`、`user/loader/profile_parser.h:139-146` |

## 5. 配置

模块选择与加载控制：

| 键 / 字段 | 默认值 | 取值与约束 | 证据 |
|---|---|---|---|
| `ingress:` / `egress:` 列表项 | none | 模块名与 descriptor 的 `name` 匹配；loader 忽略 YAML 顺序并按有效 stage 排序 | `user/loader/profile_parser.c:503-555`、`user/loader/rswitch_loader.c:477-489`、`user/loader/rswitch_loader.c:1516-1517` |
| `name:` 子键 | 列表项值 | 列表项块内的替代键，用于启用子字段 | `user/loader/profile_parser.c:550-555`、`user/loader/profile_parser.c:600-601` |
| `stage:` 子键 | 编译期 descriptor stage | 整数 stage override；需通过 hook 范围与冲突检查 | `user/loader/profile_parser.c:594-595`、`user/loader/rswitch_loader.c:619-627`、`user/loader/rswitch_loader.c:522-540` |
| `optional:` 子键 | `0` | 布尔值；为 true 且 `condition` 为 false 时跳过模块 | `user/loader/profile_parser.c:596-597`、`user/loader/rswitch_loader.c:604-617` |
| `condition:` 子键 | 空（optional 时加载） | 可识别值：`debug_mode` 或 `debug`、`stats_enabled`、`ringbuf_enabled`、`mac_learning`、`vlan_enforcement`；未知值告警但仍加载 | `user/loader/profile_parser.c:598-599`、`user/loader/rswitch_loader.c:491-520` |
| `config:` 子块 | none | 每个模块 entry 最多 16 组键值（`RS_MAX_MODULE_CONFIG_PARAMS`）；loader 将带类型的 entry 写入 `rs_module_config_map` | `user/loader/profile_parser.c:602-655`、`user/loader/profile_parser.h:12`、`user/loader/rswitch_loader.c:2132-2182` |
| `egress_final` membership | 始终加载 | profile 过滤豁免 `egress_final`；未列出仍会加载 | `user/loader/rswitch_loader.c:589-599` |
| `voqd_config.use_veth_egress` | profile 值 | 仅当使用 profile、开启 VOQd、`use_veth_egress` 为 true 且已加载 `afxdp_redirect` 时挂载 `veth_egress` | `user/loader/rswitch_loader.c:2739-2763` |
| `RS_DEPENDS_ON` | none | 最多 `RS_MAX_DEPS`（4）个名称；依赖缺失、自依赖或成环中止加载；依赖 stage 未更早仅告警 | `sdk/include/rswitch_abi.h:151-204`、`user/loader/rswitch_loader.c:707-821` |
| 重复 stage | 拒绝 | 已加载模块出现相同 hook 与有效 stage 时中止发现 | `user/loader/rswitch_loader.c:629-637` |
| Profile-less 模式 | 加载所有发现模块 | 找不到 profile 文件时的旧式回退；当前源码树还会发现 stage 0 的 `veth_egress` 与重复 stage 模块，因此不能作为安全的全模块加载方式 | `user/loader/rswitch_loader.c:4078-4090`、`bpf/modules/veth_egress.bpf.c:12-18`、`user/loader/rswitch_loader.c:629-637` |

活跃 profile 映射（`etc/profiles/` 下 6 个 profile；ingress 与 egress 列表按有效 stage 排序展示）：

| Profile | Ingress 模块（有效顺序） | Egress 模块（有效顺序） | 数量 | 证据 |
|---|---|---|---|---|
| `all.yaml` | `killswitch` 10、`dhcp_snoop` 19、`vlan` 20、`arp_learn` 25、`acl` 30、`mirror` 45、`route` 50、`l2learn` 80、`afxdp_redirect` 85、`lastcall` 90 | `egress_qos` 170、`egress_vlan` 180、`egress_final` 190 | 13 | `etc/profiles/all.yaml:17-32`；YAML 顺序不同：`vlan` 在 `dhcp_snoop` 之前，且 `qinq`/`egress_qinq` 只出现在注释中 |
| `dumb.yaml` | `lastcall` 90 | `egress_final` 190 | 2 | `etc/profiles/dumb.yaml:16-20` |
| `l2-unmanaged.yaml` | `l2learn` 80、`lastcall` 90 | `egress_final` 190 | 3 | `etc/profiles/l2-unmanaged.yaml:16-21` |
| `l2-simple-managed.yaml` | `dhcp_snoop` 19、`vlan` 20、`l2learn` 80、`lastcall` 90 | `egress_vlan` 180、`egress_final` 190 | 6 | `etc/profiles/l2-simple-managed.yaml:19-27`；YAML 中 `vlan` 在 `dhcp_snoop` 之前 |
| `l3-full.yaml` | `dhcp_snoop` 19、`vlan` 20、`acl` 30、`mirror` 45、`route` 50、`l2learn` 80、`lastcall` 90 | `egress_qos` 170、`egress_vlan` 180、`egress_final` 190 | 10 | `etc/profiles/l3-full.yaml:23-35`；YAML 中 `vlan` 在 `dhcp_snoop` 之前 |
| `l2-qinq.yaml` | `vlan` 20、`qinq` 21、`acl` 30、`l2learn` 80、`lastcall` 90 | `egress_vlan` 180、`egress_qinq` 185、`egress_final` 190 | 8 | `etc/profiles/l2-qinq.yaml:32-42` |

`all.yaml` 不包含全部 28 个模块：它包含 10 个 ingress 和 3 个 egress 模块，遗漏了 `bpf/modules/` 中存在的 15 个模块（`etc/profiles/all.yaml:17-32`）。未出现在任何活跃 profile 中的 13 个模块是 `lacp`、`lldp`、`stp`、`tunnel`、`source_guard`、`qos_classify`、`rate_limiter`、`conntrack`、`nat`、`flow_table`、`core_stats`、`sflow` 与 `veth_egress`；其中 `veth_egress` 是通过独立的 VOQd veth 路径加载。`etc/profiles/archive/` 下有 21 个不活跃的历史 profile；`docs/spec/SUPERSEDED_MAP.md:29` 与 `README.md:333-340` 仍描述为 5 个活跃 profile 并遗漏 `l2-qinq`。

## 6. 生命周期与失败处理

1. `discover_modules()` 扫描 `*.bpf.o`（排除 `dispatcher.bpf.o` 与 `egress.bpf.o`），读取 `.rodata.mod` 与 `.rodata.moddep`，并协商 ABI（`user/loader/rswitch_loader.c:370-402`、`user/loader/rswitch_loader.c:546-577`）。
2. Profile 过滤跳过未出现在 `ingress:` 或 `egress:` 中的模块，`egress_final` 例外；optional entry 评估 `condition` 后可能被跳过；带 `stage:` 的 entry 替换有效 stage（`user/loader/rswitch_loader.c:589-622`）。
3. 有效 stage 先按 hook 校验，再检查同 hook 的重复 stage 冲突（`user/loader/rswitch_loader.c:522-543`、`user/loader/rswitch_loader.c:624-637`）。
4. `validate_dependencies()` 检查 `dep_count <= RS_MAX_DEPS`，拒绝空依赖、缺失依赖与自依赖，依赖 stage 未更早时告警，并用 Kahn 拓扑排序拒绝依赖环（`user/loader/rswitch_loader.c:707-821`）。
5. 模块在加载前按有效 stage 排序，ingress 复用共享 Map、egress 复用 core/egress Map 后加载；加载失败的模块会被跳过，不进入流水线（`user/loader/rswitch_loader.c:1375-1503`）。
6. `build_prog_array()` 按 stage 排序，ingress 写入递增 slot，egress 写入递减 slot，写入 `rs_prog_chain`，并把 `rs_prog_chain[0]` 设为第一个 egress slot（`user/loader/rswitch_loader.c:1506-1677`）。
7. 流水线构建完成后，`write_module_configs()` 将各 entry 的 `config:` 值写入 `rs_module_config_map`（`user/loader/rswitch_loader.c:4208-4209`、`user/loader/rswitch_loader.c:2132-2182`）。
8. 正常退出时，loader cleanup 关闭模块对象并移除 pin；egress 模块的 pin 生命周期跟随 egress core 对象（`user/loader/rswitch_loader.c:3774-3780`、`user/loader/rswitch_loader.c:3861-3865`）。

失败行为矩阵：

| 条件 | 行为 | 证据 |
|---|---|---|
| 目标模块 ABI 协商失败 | 中止发现；未被 profile 引用的旧对象仅告警并忽略 | `user/loader/rswitch_loader.c:680-697` |
| Optional condition 为 false | 输出 info 日志并跳过模块 | `user/loader/rswitch_loader.c:604-617` |
| Stage 超出 hook 范围 | 中止发现并报告 invalid stage | `user/loader/rswitch_loader.c:522-540`、`user/loader/rswitch_loader.c:624-627` |
| 相同 hook 与 stage 重复 | 中止发现并报告 stage conflict | `user/loader/rswitch_loader.c:629-637` |
| 依赖缺失或自依赖 | `validate_dependencies()` 中止加载 | `user/loader/rswitch_loader.c:743-751` |
| 依赖成环 | `validate_dependencies()` 中止加载 | `user/loader/rswitch_loader.c:786-789` |
| 依赖声明的 stage 晚于依赖方 | 仅告警，继续加载 | `user/loader/rswitch_loader.c:759-764` |
| `egress_qinq` 缺少 `qinq` | 因 QinQ Map 未 pin 而加载失败，报 Map 相关错误 | `user/loader/rswitch_loader.c:1248-1254` |
| 模块对象加载失败 | 记录日志并跳过该模块；构建阶段跳过缺失 FD | `user/loader/rswitch_loader.c:1394-1490`、`user/loader/rswitch_loader.c:1546-1554` |
| 使用普通 tail-call 宏时失败 | 由模块落空后的 return 决定丢弃或放行；`_OR_DROP` 变体记录 `RS_DROP_TAILCALL_FAIL` 并返回 `XDP_DROP` | `sdk/include/rswitch_helpers.h:359-382`、`sdk/include/rswitch_helpers.h:543-558` |
| Egress devmap hook 失败 | Fail-open，返回 `XDP_PASS` | `bpf/core/egress.bpf.c:135-161` |

## 7. 可观测性

除 `killswitch` 外，所有模块都调用 `RS_OBS_STAGE_HIT`（`sdk/include/rswitch_helpers.h:455-484`）；`killswitch` 没有 stage-hit 调用（`bpf/modules/killswitch.bpf.c:71-118`）。`RS_RECORD_DROP` 写入 `rs_drop_stats_map` 与 `rs_obs_stats_map`（`sdk/include/rswitch_helpers.h:486-536`）；`RS_OBS_FINAL_ACTION` 记录 action 计数与报文长度直方图（`sdk/include/rswitch_helpers.h:560-594`）；sampled event 通过 `rs_event_bus` 并受 gate 与 burst 限制（`sdk/include/rswitch_helpers.h:598-731`）。流水线 manifest 与运行时清单位于文档 02 与 04，管理读取侧位于文档 07。

| Module | `RS_RECORD_DROP` reasons | 统计、事件与诊断 |
|---|---|---|
| `acl` | `RS_DROP_ACL_BLOCK`（`bpf/modules/acl.bpf.c:279-288`、`bpf/modules/acl.bpf.c:476-488`） | deny 与 default drop 产生 sampled drop event；ACL 统计计数（`bpf/modules/acl.bpf.c:288`、`bpf/modules/acl.bpf.c:486`） |
| `dhcp_snoop` | rogue server 丢弃 `RS_DROP_ACL_BLOCK`（`bpf/modules/dhcp_snoop.bpf.c:251`） | rogue drop 与绑定创建产生 snoop 事件（`bpf/modules/dhcp_snoop.bpf.c:116-130`、`bpf/modules/dhcp_snoop.bpf.c:250-271`） |
| `vlan` | `RS_DROP_VLAN_FILTER`、`RS_DROP_PARSE_ETH`（`bpf/modules/vlan.bpf.c:170-179`、`bpf/modules/vlan.bpf.c:269-342`） | 仅 stage hit；模块不产生事件 |
| `qinq` | `RS_DROP_VLAN_FILTER`、`RS_DROP_PARSE_ETH`（`bpf/modules/qinq.bpf.c:104-121`、`bpf/modules/qinq.bpf.c:363`） | 仅 stage hit；模块不产生事件 |
| `route` | `RS_DROP_PARSE_IP`、`RS_DROP_TTL_EXCEEDED`、`RS_DROP_NO_FWD_ENTRY`（`bpf/modules/route.bpf.c:407-417`、`bpf/modules/route.bpf.c:439-528`） | 通过 `RS_EMIT_EVENT` 发出 ARP stale 与 ICMP redirect 事件，sampled drop event，route 统计计数（`bpf/modules/route.bpf.c:276`、`bpf/modules/route.bpf.c:444`） |
| `rate_limiter` | drop exceed action 记录 `RS_DROP_RATE_LIMIT`（`bpf/modules/rate_limiter.bpf.c:222`） | conform 与 exceed 统计计数 |
| `source_guard` | `RS_DROP_PARSE_ETH`、`RS_DROP_ACL_BLOCK`（`bpf/modules/source_guard.bpf.c:150-196`） | 违规事件与 source-guard 统计计数（`bpf/modules/source_guard.bpf.c:114`） |
| `stp` | `RS_DROP_PARSE_ETH`、`RS_DROP_NO_FWD_ENTRY`（`bpf/modules/stp.bpf.c:131-151`） | BPDU 事件与 STP 统计计数（`bpf/modules/stp.bpf.c:104`） |
| `flow_table` | drop action 记录 `RS_DROP_NO_FWD_ENTRY`（`bpf/modules/flow_table.bpf.c:237`） | controller 事件与 flow 统计计数（`bpf/modules/flow_table.bpf.c:127`、`bpf/modules/flow_table.bpf.c:256`） |
| `l2learn` | `RS_DROP_PARSE_ETH`（`bpf/modules/l2learn.bpf.c:271`） | MAC learned/moved 事件与 MAC 表更新（`bpf/modules/l2learn.bpf.c:96`） |
| `lastcall` | `RS_DROP_INTERNAL`、`RS_DROP_NO_FWD_ENTRY`（`bpf/modules/lastcall.bpf.c:99-117`） | drop 与 redirect 路径调用 `RS_OBS_FINAL_ACTION`（`bpf/modules/lastcall.bpf.c:100`、`bpf/modules/lastcall.bpf.c:134`、`bpf/modules/lastcall.bpf.c:170`） |
| `egress_qos` | `RS_DROP_RATE_LIMIT`、`RS_DROP_CONGESTION`（`bpf/modules/egress_qos.bpf.c:473`、`bpf/modules/egress_qos.bpf.c:529`） | sampled drop/sample 事件与 QoS 统计计数（`bpf/modules/egress_qos.bpf.c:479`、`bpf/modules/egress_qos.bpf.c:535`、`bpf/modules/egress_qos.bpf.c:569`） |
| `egress_final` | 无效 IP 头丢弃 `RS_DROP_PARSE_IP`（`bpf/modules/egress_final.bpf.c:286`） | `RS_OBS_FINAL_ACTION` 与 egress-final 统计计数（`bpf/modules/egress_final.bpf.c:287`、`bpf/modules/egress_final.bpf.c:330`） |
| `lacp` | none；detached 状态静默丢弃（`bpf/modules/lacp.bpf.c:138-139`） | LACPDU 事件（`bpf/modules/lacp.bpf.c:100`） |
| `lldp` | none；复制事件后返回 `XDP_DROP`（`bpf/modules/lldp.bpf.c:98`） | ring-buffer LLDP 帧事件（`bpf/modules/lldp.bpf.c:84-96`） |
| `mirror` | none；重定向失败增加 `mirror_drops`（`bpf/modules/mirror.bpf.c:456-459`） | sampled 事件、PCAP ring buffer、per-session 统计（`bpf/modules/mirror.bpf.c:386`、`bpf/modules/mirror.bpf.c:515`） |
| `sflow` | none；ring-buffer 失败增加计数（`bpf/modules/sflow.bpf.c:182-185`） | sFlow 采样事件与采样计数 |
| `arp_learn` | none（`bpf/modules/arp_learn.bpf.c:150-224`） | stage hit 与 ARP learn 统计计数 |
| `tunnel` | 当前路径无丢弃（`bpf/modules/tunnel.bpf.c:340-389`） | tunnel decap 统计计数；flag 声明 `CREATES_EVENTS` 但未发出事件 |
| `afxdp_redirect` | none；保留此前 `XDP_DROP`（`bpf/modules/afxdp_redirect.bpf.c:214-215`） | VOQ 元数据 ring buffer 与 VOQd 状态计数（`bpf/modules/afxdp_redirect.bpf.c:321`、`bpf/modules/afxdp_redirect.bpf.c:359`） |
| `conntrack` | none；drop 返回 `XDP_DROP` 且未调用 `RS_RECORD_DROP`（`bpf/modules/conntrack.bpf.c:239-242`） | conntrack 统计计数（`bpf/modules/conntrack.bpf.c:107-111`） |
| `nat` | none；解析与边界 drop 返回 `XDP_DROP` 且未调用 `RS_RECORD_DROP`（`bpf/modules/nat.bpf.c:241-247`） | NAT 统计计数 |
| `qos_classify` | none（`bpf/modules/qos_classify.bpf.c:108-210`） | 分类统计计数；写入 `traffic_class`（`bpf/modules/qos_classify.bpf.c:203-204`） |
| `egress_vlan` | none；isolation drop 增加 `tx_drops`（`bpf/modules/egress_vlan.bpf.c:226-232`） | 仅 stage hit 与 per-port TX drop 计数 |
| `egress_qinq` | none；失败返回 `XDP_DROP`（`bpf/modules/egress_qinq.bpf.c:276-278`） | 仅 stage hit |
| `veth_egress` | none；错误增加 `veth_egress_stats.rx_errors`（`bpf/modules/veth_egress.bpf.c:44-56`） | `veth_egress_stats`；存在 `rs_ctx` 时记录 stage hit（`bpf/modules/veth_egress.bpf.c:67-69`） |
| `core_stats` | none | per-CPU `core_stats_map` 计数（`bpf/modules/core_example.bpf.c:165-170`） |
| `killswitch` | none；锁存后始终放行（`bpf/modules/killswitch.bpf.c:98-117`） | `rs_killswitch_map` 状态与触发计数；无 `RS_OBS_STAGE_HIT` |

可观测性标识漂移：`killswitch` 声明 `RS_THIS_MODULE_ID = 10`，而不是 `RS_MOD_KILLSWITCH = 5`（`bpf/modules/killswitch.bpf.c:17-18`、`sdk/include/rswitch_abi.h:480`）；`qinq` 使用 `RS_MOD_VLAN`（`bpf/modules/qinq.bpf.c:8`）；`egress_qinq` 使用 `RS_MOD_EGRESS_VLAN`（`bpf/modules/egress_qinq.bpf.c:8`）；`route` 与 `mirror` 的 `RS_THIS_STAGE_ID` 分别为 40 与 70，而 descriptor stage 为 50 与 45（`bpf/modules/route.bpf.c:32-33`、`bpf/modules/mirror.bpf.c:12-13`）。通用可观测性 Map 与事件读取定义在 `sdk/include/rswitch_helpers.h`，并见文档 02、03、04 与 07。

## 8. 测试

| 测试 | 范围 | 命令或位置 | 预期结果 |
|---|---|---|---|
| `test_dispatcher` | Core `rswitch_dispatcher` | `test/unit/run_tests.sh:57` | unmanaged 放行、managed 解析与 tail-call 失败路径通过 |
| `test_acl` 与 `test_acl_bpf` | `acl` | `test/unit/run_tests.sh:60`、`test/unit/run_tests.sh:66-68` | ACL 关闭、默认放行/丢弃、5-tuple 丢弃、子网 BPF 测试通过 |
| `test_vlan` | `vlan` | `test/unit/run_tests.sh:63` | VLAN 模式与过滤测试通过 |
| `test_stp` | `stp` | `test/unit/run_tests.sh:71` | STP BPDU 与端口状态测试通过 |
| `test_rate_limiter` | `rate_limiter` | `test/unit/run_tests.sh:74` | 关闭、无 bucket、conform、exceed-drop、非 IPv4 路径通过 |
| `test_source_guard` | `source_guard` | `test/unit/run_tests.sh:77` | 绑定与违规测试通过 |
| `test_conntrack` | `conntrack` | `test/unit/run_tests.sh:80` | 关闭旁路、new、established、RST 测试通过 |
| `test_arp_learn` | `arp_learn` | `test/unit/run_tests.sh:83` | 非 ARP 放行、ARP request/reply 学习通过 |
| `test_l2learn` | `l2learn` | `test/unit/run_tests.sh:86` | 学习关闭、学习、已知目的与广播测试通过 |
| `test_route` | `route` | `test/unit/run_tests.sh:89` | 关闭旁路、TTL 超限、路由/ARP 转发测试通过 |
| `test_mirror` | `mirror` | `test/unit/run_tests.sh:92` | 无配置放行、PCAP session、过滤不匹配测试通过 |
| `test_qinq` | `qinq` | `test/unit/run_tests.sh:95` | ingress 双标签、C-tag 压入、TPID、翻译、元数据测试通过 |
| `test_egress_qinq` | `egress_qinq` | `test/unit/run_tests.sh:98-99` | 加载、程序类型、Map 形状与 TPID/xlate 往返测试通过；devmap 不可用 `BPF_PROG_TEST_RUN`，未运行数据面重写（`test/unit/test_egress_qinq.c:18-19`） |
| `test_profile_parser` | Profile parser 与六个 profile | 由 `make test` 构建（`Makefile:633`），`run_tests.sh` 不调用；手动 `./build/test_profile_parser` | profile 加载、QinQ 配置、TPID 与翻译 parser 测试通过（`test/unit/test_profile_parser.c:941-967`） |
| `test_qinq_e2e` | `egress_qinq` devmap 重定向 | `make test-qinq-e2e`（`Makefile:616-618`），不在 `make test` 内 | 隔离 netns 与 veth 重写测试；case 3 期望对于 ABI 2.2 的 inner PCP/DEI 携带已过时（`docs/development/QinQ_Module.md:91`） |

单测覆盖缺口：28 个模块中有 16 个没有专用单测，包括 `killswitch`、`lacp`、`lldp`、`tunnel`、`dhcp_snoop`、`qos_classify`、`nat`、`flow_table`、`afxdp_redirect`、`core_stats`、`sflow`、`lastcall`、`egress_qos`、`egress_vlan`、`egress_final` 与 `veth_egress`。`test/unit/run_tests.sh` 覆盖 12 个模块二进制与 dispatcher；`test_profile_parser` 未纳入该 runner。`test/integration/` 下的集成测试是场景级而非逐模块测试，完整测试矩阵见文档 09。

## 9. 已知限制

- Stage 常量与 descriptor 漂移：`RS_STAGE_ROUTE` 为 40，而 `route` 声明 50；`RS_STAGE_MIRROR` 为 70，而 `mirror` 声明 45；`RS_STAGE_QOS` 为 50，但没有模块使用；历史文档仍将 `mirror` 写为 40（`sdk/include/rswitch_abi.h:213-215`、`bpf/modules/route.bpf.c:39-41`、`bpf/modules/mirror.bpf.c:19-25`、`docs/development/API_Reference.md:392`）。
- 重复 stage 是 loader 硬错误：`lacp` 与 `lldp` 都使用 11，`arp_learn` 与 `qos_classify` 都使用 25，`afxdp_redirect`、`core_stats` 与 `sflow` 都使用 85（`user/loader/rswitch_loader.c:629-637`，模块声明见第 3 节）。活跃 profile 避开了这些组合，但自定义 profile 同时选择两者会导致发现失败。
- `veth_egress` 声明 stage 0，超出接受范围。它不在任何活跃 profile 中，会被 profile 过滤跳过；仅当 VOQd 与 `afxdp_redirect` 条件满足时 loader 才单独挂载它（`bpf/modules/veth_egress.bpf.c:12-18`、`user/loader/rswitch_loader.c:592-598`、`user/loader/rswitch_loader.c:2739-2763`）。Profile-less 模式会因 invalid ingress stage 拒绝它，并同样遇到重复 stage 冲突。
- 28 个模块中有 13 个未出现在六个活跃 profile 中：`lacp`、`lldp`、`stp`、`tunnel`、`source_guard`、`qos_classify`、`rate_limiter`、`conntrack`、`nat`、`flow_table`、`core_stats`、`sflow` 与 `veth_egress`。`stp`、`lacp` 与 `lldp` 模块与 `user/stpd`、`user/lacpd`、`user/lldpd` 目录同时存在，但没有活跃 profile 将它们接入流水线。
- `all.yaml` 并非全部模块：YAML 只列出 13 个模块，且头部注释提到的 `qinq` 与 `egress_qinq` 不在列表中（`etc/profiles/all.yaml:7-9`、`etc/profiles/all.yaml:17-32`）。README 与 `SUPERSEDED_MAP.md` 仍写 5 个活跃 profile 并遗漏 `l2-qinq`（`README.md:333-340`、`docs/spec/SUPERSEDED_MAP.md:29`）。
- 28 个模块中有 16 个缺少单测；`test_profile_parser` 未加入 `run_tests.sh`；egress devmap 模块无法通过 `BPF_PROG_TEST_RUN` 获得完整数据面重写覆盖（`test/unit/run_tests.sh:57-101`、`test/unit/test_egress_qinq.c:18-19`）。
- 历史文档相对源码已过时：README 称 stateful ACL/connection tracking 与 ingress QoS classification 仍为 planned（`README.md:28-29`、`README.md:491-495`），但 stage 32 的 `conntrack.bpf.c` 与 stage 25 的 `qos_classify.bpf.c` 已存在；README 称模块 `config:` 与条件加载未实现（`README.md:346-364`），但 entry 级 `config:`、`optional:`、`condition:` 与 `stage:` 已被解析并应用（`user/loader/profile_parser.c:594-655`、`user/loader/rswitch_loader.c:604-621`、`user/loader/rswitch_loader.c:2132-2182`）。README 示例使用不受支持的顶层 `modules:` 与 `optional_modules:` 键，因此仅 schema 声明部分过时。
- `docs/development/Module_Developer_Guide.md:108` 称 YAML stage override 不受支持，但 loader 会应用 `stage:` override（`user/loader/rswitch_loader.c:619-621`）；其 stage 指南将 `mirror` 写为 40，而 descriptor 为 45（`docs/development/Module_Developer_Guide.md:170`）。
- `docs/development/API_Reference.md` 遗漏 `RS_FLAG_MAY_REDIRECT`（`docs/development/API_Reference.md:101-106`），只列出部分模块，并仅报告 ABI version 1（`docs/development/API_Reference.md:564-570`）；`sdk/include/rswitch_abi.h:131-137` 定义了 7 个标志与 ABI 2.2。
- `docs/backlog/product-backlog.md` 过时声明：称 STP 无环路防护并把 `stp.bpf.c` 列为新模块（`docs/backlog/product-backlog.md:48-69`）；称 LACP 未实现并列出 `lacp.bpf.c`（`docs/backlog/product-backlog.md:77-88`）；称不存在 ingress 分类模块并列出 `qos_classify.bpf.c`（`docs/backlog/product-backlog.md:189-215`）；称 `rs_conntrack_map` 为新 Map，而 `conntrack.bpf.c` 使用 `ct_table`（`docs/backlog/product-backlog.md:152`、`bpf/modules/conntrack.bpf.c:81-87`）；将 `nat.bpf.c`、`rate_limiter.bpf.c`、`source_guard.bpf.c` 与 `flow_table.bpf.c` 列为新模块，但它们已分别位于 stage 55、28、18 与 60（`docs/backlog/product-backlog.md:156-179`、`docs/backlog/product-backlog.md:219-238`、`docs/backlog/product-backlog.md:259-271`、`docs/backlog/product-backlog.md:290-306`）；称 `mirror` 位于 stage 40，而 descriptor 为 45 且已支持过滤、session 与 PCAP（`docs/backlog/product-backlog.md:333`、`bpf/modules/mirror.bpf.c:19-25`）；称 QinQ per-port TPID 与 inner PCP/DEI 仍为缺口，但 ABI 2.2 已实现两者（`docs/backlog/product-backlog.md:19-21`、`sdk/include/rswitch_abi.h:82-84`、`bpf/modules/qinq.bpf.c:46-54`、`bpf/modules/egress_qinq.bpf.c:21-38`）；把 `tunnel` 描述为完整封装/解封装，而模块在 XDP 中只做解封装（`docs/backlog/product-backlog.md:311-323`、`bpf/modules/tunnel.bpf.c:15`）。
- QoS/ACL backlog 的措辞也夸大了 stateful ACL 集成：`conntrack.bpf.c` 跟踪 5-tuple 状态并通过 `rsaclctl` 暴露连接命令（`user/tools/rsaclctl.c:1917-1922`），但 `acl.bpf.c` 本身仍是 stateless，没有基于状态的规则匹配（`bpf/modules/acl.bpf.c:329-494`）。
- 部分 flag 声明与当前行为不一致：`tunnel` 声明 `RS_FLAG_CREATES_EVENTS` 但不产生事件；若干模块返回 `XDP_DROP` 却未调用 `RS_RECORD_DROP`（`conntrack`、`nat`、`egress_vlan`、`egress_qinq`、`lacp`、`lldp`、`veth_egress`），因此这些路径的 drop reason 统计不完整。
- 可观测性标识冲突：`qinq` 与 `vlan` 共用 `RS_MOD_VLAN`；`egress_qinq` 与 `egress_vlan` 共用 `RS_MOD_EGRESS_VLAN`；`killswitch` 使用 module id 10 而不是 `RS_MOD_KILLSWITCH`；`route` 与 `mirror` 的 stage id 与 descriptor stage 不同（`bpf/modules/qinq.bpf.c:7-8`、`bpf/modules/egress_qinq.bpf.c:7-8`、`bpf/modules/killswitch.bpf.c:17-18`、`sdk/include/rswitch_abi.h:477-496`）。

## 10. 参考

- 相关规范文档：[01. 总体架构](01-OVERALL-ARCHITECTURE.md)、[02. 数据平面与 XDP 流水线](02-DATA-PLANE-XDP-PIPELINE.md)、[03. ABI 与模块接口](03-ABI-AND-MODULE-INTERFACE.md)、[04. 控制平面 Map 与生命周期](04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md)、[06. 配置与 Profile Schema](06-CONFIGURATION-AND-PROFILE-SCHEMA.md)、[07. 管理、可观测性与工具](07-MANAGEMENT-OBSERVABILITY-TOOLS.md)、[09. 测试与验证](09-TESTING-AND-VERIFICATION.md)、[11. QinQ 模块](11-QINQ-MODULE.md)、[12. Aux XDP Hook 与扩展机制](12-AUX-XDP-HOOKS-AND-EXTENSIONS.md)。
- 历史文档（见 `docs/spec/SUPERSEDED_MAP.md`）：`docs/development/Module_Developer_Guide.md`、`docs/development/QinQ_Module.md`、`docs/development/API_Reference.md`、`docs/development/Architecture.md`、`docs/backlog/product-backlog.md`、`README.md`。
- 源码树：`bpf/modules/*.bpf.c`、`bpf/core/dispatcher.bpf.c`、`bpf/core/egress.bpf.c`、`bpf/core/map_defs.h`、`bpf/core/uapi.h`、`sdk/include/rswitch_abi.h`、`sdk/include/rswitch_helpers.h`、`sdk/include/rswitch_maps.h`、`user/loader/rswitch_loader.c`、`user/loader/profile_parser.c`、`user/loader/profile_parser.h`、`etc/profiles/*.yaml`、`test/unit/test_*.c`、`test/unit/run_tests.sh`、`Makefile`。
