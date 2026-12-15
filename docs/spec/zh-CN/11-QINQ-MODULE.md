# 11. QinQ 模块（`2.2.0`）

> **权威基线**：`VERSION = 2.2.0`（`607fb40`）
> **主要源码边界**：`bpf/modules/qinq.bpf.c`、`bpf/modules/egress_qinq.bpf.c`、`bpf/modules/qinq_map.h`、`sdk/include/rswitch_qinq_uapi.h`、`sdk/include/rswitch_abi.h`、`bpf/include/parsing_helpers.h`、`bpf/include/rswitch_parsing.h`、`user/loader/profile_parser.h`、`user/loader/profile_parser.c`、`user/loader/rswitch_loader.c`、`user/reload/hot_reload.c`、`user/tools/rsvlanctl.c`、`scripts/unload.sh`、`scripts/verify_pin_paths.sh`、`etc/profiles/l2-qinq.yaml`、`test/unit/test_qinq.c`、`test/unit/test_egress_qinq.c`、`test/unit/test_profile_parser.c`、`test/integration/test_qinq_egress_redirect.c`、`test/integration/test_rsvlanctl_qinq.sh`、`test/integration/run_qinq_e2e.sh`
>
> **唯一数据源**：当前仓库源码（`file:line`）；历史文档映射见 `docs/spec/SUPERSEDED_MAP.md`。

---

**证据约定**：源码引用使用行内 `path/to/file.c:123` 或区间 `path/to/file.c:123-145`。每条行为结论都必须可追溯到当前源码树；若代码与历史文档冲突，以源码与本规范为准。

## 1. 概述

QinQ（IEEE 802.1ad）在客户 VLAN（C-VLAN）外再封装一层服务 VLAN（S-VLAN）。rSwitch 将其实现为两个可选模块：入向 stage 21 的 `qinq` 和出向 stage 185 的 `egress_qinq`。核心报文解析器是冻结且 ABI 稳定的：它在所有端口上识别 `0x8100`、`0x88A8`、`0x9100`、`0x9200` 四种 VLAN TPID，并最多记录两个 VLAN ID。QinQ 数据面仅在 profile 选中可选模块时才存在；未加载 `qinq` 时，不会创建任何 QinQ 程序、stage 槽位或 `rs_qinq_*` Map。

能力模型：ABI 契约是强制且稳定的，模块本身是可选部署。`RS_VLAN_MODE_QINQ = 4` 和 `struct rs_qinq_config` 是 `sdk/include/rswitch_abi.h` 中的 `RS_API_STABLE` ABI 类型；ABI 2.2 通过 `RS_CAPS_IMPLEMENTED` 和 `rs_meta` 公布 capability bit 6 到 8（`RS_CAP_QINQ_TPID`、`RS_CAP_QINQ_CVID_XLATE`、`RS_CAP_QINQ_INNER_PCP_DEI`）（`sdk/include/rswitch_abi.h:82-96`、`sdk/include/rswitch_abi.h:240-257`）。模块按 stage 顺序加载，因此入向 owner 模块 stage 21 先于出向 consumer 模块 stage 185 加载（`user/loader/rswitch_loader.c:1379-1382`）。在非 QinQ 端口上两个模块都原样 tail-call 下一 stage；`vlan` 跳过 `vlan_mode == qinq` 的端口（`bpf/modules/vlan.bpf.c:183-186`），`egress_vlan` 仍先执行 VLAN isolation，再对 QinQ 端口跳过标签逻辑（`bpf/modules/egress_vlan.bpf.c:215-250`）。

| 模块 | Hook | Stage | 标志 | 职责 | 证据 |
|---|---|---|---|---|---|
| `qinq` | `RS_HOOK_XDP_INGRESS` | 21 | `RS_FLAG_NEED_L2L3_PARSE`、`RS_FLAG_NEED_VLAN_INFO`、`RS_FLAG_MODIFIES_PACKET`、`RS_FLAG_MAY_DROP` | 拥有 Map；校验 Case A、Case B 压入 S-tag、Case C 丢弃、翻译 C-VLAN | `bpf/modules/qinq.bpf.c:6-9`、`bpf/modules/qinq.bpf.c:38-44` |
| `egress_qinq` | `RS_HOOK_XDP_EGRESS` | 185 | `RS_FLAG_MODIFIES_PACKET`、`RS_FLAG_MAY_DROP` | 绑定 owner Map；快照线上标签、弹出至多两个标签、依次压入 C 和 S | `bpf/modules/egress_qinq.bpf.c:6-9`、`bpf/modules/egress_qinq.bpf.c:13-19` |

**帧格式。** TCI 布局为 `PCP[15:13]`、`DEI[12]`、`VID[11:0]`；QinQ 翻译 C-tag 时只改写 VID 位并保留 PCP/DEI（`bpf/modules/qinq.bpf.c:72-76`、`bpf/modules/egress_qinq.bpf.c:140-153`）。

| TPID | 名称 | 在 rSwitch 中的用途 | 证据 |
|---|---|---|---|
| `0x8100` | IEEE 802.1Q C-tag | 客户标签和出向内层标签；作为 `outer_tpid` 时被拒绝 | `bpf/include/parsing_helpers.h:156-162`、`user/loader/profile_parser.c:889-896` |
| `0x88A8` | IEEE 802.1ad S-tag | 无条目或 `outer_tpid == 0` 时的默认外层 TPID | `sdk/include/rswitch_qinq_uapi.h:3`、`bpf/modules/qinq.bpf.c:46-54` |
| `0x9100` | 传统 QinQ TPID | 可按端口选择的外层 TPID | `sdk/include/rswitch_qinq_uapi.h:4`、`user/loader/profile_parser.c:817-819` |
| `0x9200` | 传统 QinQ TPID | 可按端口选择的外层 TPID | `sdk/include/rswitch_qinq_uapi.h:5`、`user/loader/profile_parser.c:817-819` |

```text
TCI (2 bytes): | PCP[15:13] | DEI[12] | VID[11:0] |

Untagged:     | dst MAC 6 | src MAC 6 | ethertype 2 | payload |
802.1Q C-tag: | dst MAC 6 | src MAC 6 | 0x8100 | C-TCI | ethertype 2 | payload |
802.1ad QinQ: | dst MAC 6 | src MAC 6 | S-TPID | S-TCI | 0x8100 | C-TCI | ethertype 2 | payload |
```

共享解析器在两轮展开循环中对四种 TPID 调用 `proto_is_vlan()`，并在 `RS_VLAN_MAX_DEPTH = 2` 的范围内记录 `vlan_ids[]` 与 `vlan_depth`（`bpf/include/parsing_helpers.h:139-141`、`bpf/include/parsing_helpers.h:189-203`、`bpf/include/rswitch_parsing.h:56-78`、`sdk/include/rswitch_abi.h:232`）。

## 2. 架构

控制面通过 loader 和 `rsvlanctl` 管理三个 pinned Map；入向模块创建并 pin 它们，出向模块通过 `bpf_map__reuse_fd` 复用同一批 Map 实例。入向在 ACL 和 MAC learning 之前把 QinQ 端口帧规范化为 S+C 两层标签；出向在 `egress_vlan` isolation 检查之后，把帧规范化回出向端口配置的 S+C 栈。

```mermaid
flowchart LR
    CFG["profile_parser / rsvlanctl"] --> MAPS["pinned rs_qinq_config_map, rs_qinq_tpid_map, rs_qinq_xlate_map"]
    IN["XDP ingress dispatcher (4 TPIDs parsed)"] --> V["vlan stage 20: skip QINQ port"]
    V --> Q["qinq stage 21: validate or push S-tag"]
    Q -->|"lookup config, tpid, ingress xlate"| MAPS
    Q --> NEXT["acl, l2learn, lastcall stages"]
    NEXT --> EGR["devmap egress entry"]
    EGR --> EV["egress_vlan stage 180: isolation check, skip tag ops"]
    EV --> EQ["egress_qinq stage 185: pop, translate, push C+S"]
    EQ -->|"lookup config, tpid, egress xlate"| MAPS
    EQ --> EF["egress_final stage 190"]
```

| 边界 | 行为 | 证据 |
|---|---|---|
| 核心解析 | 识别四种 TPID，最多保存两个 VLAN ID；不含 QinQ 专用逻辑 | `bpf/include/parsing_helpers.h:156-162`、`bpf/include/rswitch_parsing.h:56-78` |
| 入向 stage 20 | 对 `RS_VLAN_MODE_QINQ` 直接 tail-call，`prio` 保持默认值直到 stage 21 | `bpf/modules/vlan.bpf.c:183-186` |
| 入向 stage 21 | 可选 owner 模块；非 QinQ 端口或缺少端口配置时原样通过 | `bpf/modules/qinq.bpf.c:340-368` |
| 出向 stage 180 | 非路由流量先执行 VLAN isolation，再判断 QinQ 原样通过 | `bpf/modules/egress_vlan.bpf.c:215-250` |
| 出向 stage 185 | 可选 consumer 模块；无出向端口、非 QinQ 端口或无 VLAN 信息时原样通过 | `bpf/modules/egress_qinq.bpf.c:234-291` |
| Map 所有权 | 单一 owner 为入向 `qinq`；`egress_qinq` 从不创建或 pin 副本 | `bpf/modules/qinq_map.h:11-38`、`user/loader/rswitch_loader.c:1216-1267` |

## 3. 接口

| 接口 | 方向 | 契约 | 证据 |
|---|---|---|---|
| `qinq_ingress` | XDP 入向 hook | stage 21 入口；丢弃或 tail-call 下一 stage | `bpf/modules/qinq.bpf.c:340-368` |
| `process_qinq_ingress` | 入向调用 | 查配置、选 TPID、分发 Case A/B/C | `bpf/modules/qinq.bpf.c:236-338` |
| `qinq_push_stag` | 入向调用 | Case B 校验、`bpf_xdp_adjust_head(-4)`、写 S-tag、更新元数据与偏移 | `bpf/modules/qinq.bpf.c:150-234` |
| `qinq_port_tpid` | 入向 helper | 读取 `rs_qinq_tpid_map[ifindex]`；缺失或为 0 返回 `0x88A8` | `bpf/modules/qinq.bpf.c:46-54` |
| `qinq_ingress_xlate_c` | 入向 helper | 查询 `{ifindex, wire VID, INGRESS, C}`；缺失为恒等映射 | `bpf/modules/qinq.bpf.c:56-70` |
| `validate_vlan_peers` | 入向 helper | 检查 `rs_vlan_map` 存在、有成员、包含入向端口；设置 `ingress_vlan` | `bpf/modules/qinq.bpf.c:94-128` |
| `egress_qinq_xdp` | XDP devmap 出向 hook | stage 185 入口；原样通过、丢弃或 tail-call 下一出向 stage | `bpf/modules/egress_qinq.bpf.c:234-291` |
| `egress_process_qinq` | 出向调用 | 快照、翻译、弹两个标签、压 C 和 S、更新 layers | `bpf/modules/egress_qinq.bpf.c:184-232` |
| `egress_snapshot_tags` | 出向 helper | 在弹出前捕获内层 TCI、内层存在性、外层 DEI | `bpf/modules/egress_qinq.bpf.c:61-103` |
| `egress_add_vlan_tag_with_tpid` | 出向 helper | 按指定 TPID、PCP、DEI、VID 压入 4 字节标签 | `bpf/modules/egress_qinq.bpf.c:140-182` |
| `proto_is_vlan` | 解析 helper | 对 `0x8100`、`0x88A8`、`0x9100`、`0x9200` 返回真 | `bpf/include/parsing_helpers.h:156-162` |
| `vlan_tag_pop` / `vlan_tag_push` | 解析 helper | 弹出外层 VLAN 头，或以 `0x8100` 压入标签并做 adjust head 与边界检查 | `bpf/include/parsing_helpers.h:560-646` |
| `configure_qinq` | Loader 调用 | 在模块加载和端口配置之后校验并写入配置、TPID、翻译 Map | `user/loader/rswitch_loader.c:1975-2113`、`user/loader/rswitch_loader.c:4210-4217` |
| `bind_egress_qinq_map` | Loader 与热重载 helper | 清除 pin path、打开已 pin 的 owner Map、复用 fd；owner Map 缺失时失败 | `user/loader/rswitch_loader.c:1239-1267`、`user/reload/hot_reload.c:618-649` |
| `rs_abi_negotiate_module` | Loader 调用 | 强制 major 相同且模块 minor 不大于平台 minor | `user/loader/rswitch_loader.c:357-413` |
| `publish_abi_meta` | Loader 调用 | 向 `rs_meta` 写入 ABI 版本、`RS_CAPS_IMPLEMENTED` 与 `rswitch 2.2` | `user/loader/rswitch_loader.c:974-1011` |

**入向契约（`qinq`）。** 只有端口配置存在且 `vlan_mode == RS_VLAN_MODE_QINQ` 时，报文才进入 Case A、B 或 C；否则模块直接 tail-call 下一 stage，不检查残留的 QinQ Map 条目（`bpf/modules/qinq.bpf.c:354-358`）。QinQ 端口缺少 `rs_qinq_config_map` 条目时以 `RS_ERROR_INVALID_VLAN` 和 `RS_DROP_VLAN_FILTER` 丢弃（`bpf/modules/qinq.bpf.c:254-260`）。若 `ctx->parsed` 为假，模块设置 `RS_ERROR_PARSE_FAILED` 与 `RS_DROP_PARSE_ETH` 并丢弃（`bpf/modules/qinq.bpf.c:360-365`）。

| Case | 线上条件 | 动作 | 结果元数据 | 证据 |
|---|---|---|---|---|
| A | 外层 EtherType 等于端口 TPID，内层 EtherType 为 `0x8100` | 校验 S-VLAN 等于 `s_vlan`、wire C 范围、内部 C 翻译与 membership；仅翻译时改写内层 VID | `vlan_ids[0]=s_vlan`、`vlan_ids[1]=internal C`、depth 2、`prio` 取 S-tag PCP、`ingress_vlan=internal C` | `bpf/modules/qinq.bpf.c:263-336` |
| B | 外层 EtherType 为 `0x8100` 且解析得到 `vlan_depth == 1` | 改写前执行相同 C 校验；压入端口 TPID、VID 为 `s_vlan` 的外层 S-tag；S-PCP 来自 C-PCP，S-DEI 为 0；保留 C PCP/DEI | `vlan_ids[0]=s_vlan`、`vlan_ids[1]=internal C`、depth 2、`prio=C PCP`、非零 l3/l4/payload 偏移加 4 | `bpf/modules/qinq.bpf.c:150-234`、`bpf/modules/qinq.bpf.c:265-267` |
| C | 无标签、非 VLAN EtherType、堆叠 C-tag、VID-0 priority tag 未通过 wire range，或截断 | 丢弃。不自动开通无标签客户帧 | 不改写报文 | `bpf/modules/qinq.bpf.c:269-293`、`bpf/modules/qinq.bpf.c:162-164`、`bpf/modules/qinq.bpf.c:168-174` |

**准入检查与错误。** A 和 B 都按 `c_vlan_start..c_vlan_end` 检查 wire C-VLAN，使用入向查询 `{ifindex, wire VID, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C}` 翻译，再在 `rs_vlan_map` 中按内部 C-VLAN 检查 tagged 或 untagged membership（`bpf/modules/qinq.bpf.c:94-128`、`bpf/modules/qinq.bpf.c:168-179`、`bpf/modules/qinq.bpf.c:308-321`）。缺失 VLAN、成员数为 0 或端口不是成员时设置 `ctx->error = RS_ERROR_INVALID_VLAN`，并通过 `RS_RECORD_DROP(..., RS_DROP_VLAN_FILTER)` 记录丢弃原因（`bpf/modules/qinq.bpf.c:94-128`、`bpf/modules/qinq.bpf.c:168-179`、`bpf/modules/qinq.bpf.c:308-321`）。`RS_ERROR_INVALID_VLAN` 为 `2`，`RS_DROP_VLAN_FILTER` 为 `16`，`RS_ERROR_PARSE_FAILED` 为 `1`，`RS_DROP_PARSE_ETH` 为 `1`（`sdk/include/rswitch_abi.h:343-349`、`sdk/include/rswitch_abi.h:389-401`）。Ethernet 或标签字节不足、`bpf_xdp_adjust_head` 失败等结构性失败直接返回 `XDP_DROP`，不设置 `drop_reason`；test A8 对截断的自定义 TPID 帧断言 drop reason 为 0（`bpf/modules/qinq.bpf.c:162-164`、`bpf/modules/qinq.bpf.c:196-197`、`bpf/modules/qinq.bpf.c:251-252`、`test/unit/test_qinq.c:1691-1724`）。

Case A 从外层 TCI 的 PCP 设置 `ctx->prio` 且不改写 `ctx->ecn`；Case B 从 C-tag PCP 设置 `ctx->prio` 且不改写 `ctx->ecn`，从而保留 dispatcher 得到的 IP ECN（`bpf/modules/qinq.bpf.c:140-148`、`bpf/modules/qinq.bpf.c:183-185`、`bpf/modules/qinq.bpf.c:218-227`、`bpf/modules/qinq.bpf.c:331`）。两条入向路径都刻意不设置 `ctx->modified`，因为 `egress_vlan` 将 `modified == 1` 视为路由流量并跳过 isolation（`bpf/modules/qinq.bpf.c:147-148`、`bpf/modules/egress_vlan.bpf.c:215-238`）。模块声明 `RS_FLAG_MODIFIES_PACKET` 与 `RS_FLAG_MAY_DROP`（`bpf/modules/qinq.bpf.c:42`、`sdk/include/rswitch_abi.h:134-135`）。

**出向契约（`egress_qinq`）。** 非 QinQ 出向端口、`egress_ifindex == 0`、以及无法解析 VLAN（`egress_vlan` 优先，否则 `ingress_vlan`）的帧原样通过（`bpf/modules/egress_qinq.bpf.c:248-270`）。对于有 VLAN 信息的 QinQ 端口，模块在改写前先快照线上标签。

| 线上初始状态 | `inner_tci` / `inner_present` | `outer_dei` | 证据 |
|---|---|---|---|
| Untagged | 0 / 0 | 0 | `bpf/modules/egress_qinq.bpf.c:69-78` |
| 单个 `0x8100` C-tag | C-tag TCI / 1 | 0 | `bpf/modules/egress_qinq.bpf.c:86-93` |
| 单个 S-TPID 标签（`0x88A8`、`0x9100`、`0x9200`） | 0 / 0 | 该标签 TCI 的 bit 12 | `bpf/modules/egress_qinq.bpf.c:86-93` |
| 两个标签（第一个是四种 TPID 之一，第二个也是四种 TPID 之一） | 第二个标签 TCI / 1 | 第一个标签 TCI 的 bit 12 | `bpf/modules/egress_qinq.bpf.c:96-102` |
| 标签区域被截断 | 快照失败 | 快照失败 | `bpf/modules/egress_qinq.bpf.c:73-74`、`bpf/modules/egress_qinq.bpf.c:80-81`、`bpf/modules/egress_qinq.bpf.c:96-97` |

| 出向步骤 | 行为 | 证据 |
|---|---|---|
| 1. 查配置 | `rs_qinq_config_map[egress_ifindex]`；缺失返回失败并由调用方丢弃 | `bpf/modules/egress_qinq.bpf.c:189-196`、`bpf/modules/egress_qinq.bpf.c:276-279` |
| 2. 快照 | 在弹出前捕获内层 TCI/存在性和外层 DEI | `bpf/modules/egress_qinq.bpf.c:198-199`、`bpf/modules/egress_qinq.bpf.c:61-103` |
| 3. TPID | `rs_qinq_tpid_map[egress_ifindex]`；缺失或为 0 表示 `0x88A8` | `bpf/modules/egress_qinq.bpf.c:29-36`、`bpf/modules/egress_qinq.bpf.c:201` |
| 4. 翻译与范围 | 出向查询 `{egress_ifindex, internal C, RS_QINQ_XLATE_EGRESS, RS_QINQ_XLATE_C}`；wire VID 必须位于 `c_vlan_start..c_vlan_end` | `bpf/modules/egress_qinq.bpf.c:38-52`、`bpf/modules/egress_qinq.bpf.c:203-206` |
| 5. 弹出至多两个标签 | `egress_packet_is_vlan_tagged` 和 `vlan_tag_pop` 接受四种 TPID；仍带标签时才执行第二次弹出 | `bpf/modules/egress_qinq.bpf.c:105-138`、`bpf/modules/egress_qinq.bpf.c:208-215`、`bpf/include/parsing_helpers.h:560-602` |
| 6. 压入内层 C-tag | TPID `0x8100`、VID `wire_c`；PCP/DEI 来自快照内层标签，否则 PCP 为 `ctx->prio`、DEI 为 0 | `bpf/modules/egress_qinq.bpf.c:217-223` |
| 7. 压入外层 S-tag | 端口 TPID、VID `s_vlan`、PCP `ctx->prio`、DEI 来自快照 `outer_dei` | `bpf/modules/egress_qinq.bpf.c:224-225`、`bpf/modules/egress_qinq.bpf.c:140-182` |
| 8. Layers | `vlan_depth=2`、`vlan_ids[0]=s_vlan`、`vlan_ids[1]=wire_c` | `bpf/modules/egress_qinq.bpf.c:227-229` |
| 9. 偏移 | `old_depth` 上限为 2；delta 为 `(2 - old_depth) * 4`；非零 `l3_offset` 与 `l4_offset` 增加 delta；这里不调整 `payload_offset` | `bpf/modules/egress_qinq.bpf.c:272-287` |

出向丢弃条件包括：缺失 `rs_qinq_config_map`、快照截断、翻译后 wire C-VLAN 超出范围、弹出失败、压入或 adjust 失败；这些情况从 `egress_qinq_xdp` 直接返回 `XDP_DROP`，不调用 `RS_RECORD_DROP`（`bpf/modules/egress_qinq.bpf.c:184-232`、`bpf/modules/egress_qinq.bpf.c:276-279`）。模块保持 `ctx->prio`、`ctx->egress_vlan`、`ctx->ingress_vlan`、`ctx->modified` 不变。对于非 modified 流量，VLAN isolation 仍在 stage 185 之前的 `egress_vlan` 中执行；QinQ 出向端口只有通过该检查后才被传递到 stage 185（`bpf/modules/egress_vlan.bpf.c:215-250`）。

## 4. 数据结构

| 结构 / 字段 | 类型 / 大小 | 含义 | 证据 |
|---|---|---|---|
| `enum rs_vlan_mode` | enum | `OFF=0`、`ACCESS=1`、`TRUNK=2`、`HYBRID=3`、`QINQ=4`；公共 ABI 类型 | `sdk/include/rswitch_abi.h:240-246` |
| `struct rs_qinq_config` | 8 字节 | `s_vlan`、`c_vlan_start`、`c_vlan_end`、`pad`（各 2 字节）；公共 ABI 类型 | `sdk/include/rswitch_abi.h:252-257` |
| `RS_VLAN_MAX_DEPTH` | macro | `2`；核心解析器与 `rs_layers.vlan_ids` 深度 | `sdk/include/rswitch_abi.h:232`、`sdk/include/rswitch_abi.h:272-274` |
| `RS_MAX_INTERFACES` | macro | `256`；QinQ 配置 Map 与 TPID Map 的最大条目数 | `sdk/include/rswitch_abi.h:229`、`bpf/modules/qinq_map.h:13`、`bpf/modules/qinq_map.h:23` |
| `RS_MAX_QINQ_XLATES` | macro | `8192`；翻译 Map 最大条目数 | `sdk/include/rswitch_qinq_uapi.h:6`、`bpf/modules/qinq_map.h:34` |
| `RS_QINQ_TPID_DEFAULT` / `_9100` / `_9200` | macro | `0x88A8`、`0x9100`、`0x9200`；允许的外层 TPID | `sdk/include/rswitch_qinq_uapi.h:3-5` |
| `struct rs_qinq_tpid_cfg` | 4 字节 | `outer_tpid`、`reserved`；Map value | `sdk/include/rswitch_qinq_uapi.h:7` |
| `enum rs_qinq_xlate_dir` | enum | `INGRESS=0`（wire 到 internal）、`EGRESS=1`（internal 到 wire） | `sdk/include/rswitch_qinq_uapi.h:8` |
| `enum rs_qinq_xlate_kind` | enum | `RS_QINQ_XLATE_C=0` | `sdk/include/rswitch_qinq_uapi.h:9` |
| `struct rs_qinq_xlate_key` | 8 字节 | `ifindex`、`vid`、`dir`、`kind` | `sdk/include/rswitch_qinq_uapi.h:10` |
| `struct rs_qinq_xlate_val` | 4 字节 | `new_vid`、`reserved` | `sdk/include/rswitch_qinq_uapi.h:11` |
| Capability bit 6 到 8 | flags | `RS_CAP_QINQ_TPID=1<<6`、`RS_CAP_QINQ_CVID_XLATE=1<<7`、`RS_CAP_QINQ_INNER_PCP_DEI=1<<8`；`RS_CAPS_IMPLEMENTED=0x1ff` | `sdk/include/rswitch_abi.h:82-96` |
| `struct rs_abi_meta` | 48 字节 | `abi_major=2`、`abi_minor=2`、`capabilities`、`reserved=0`、`version[32]`；pin 为 `rs_meta` | `sdk/include/rswitch_abi.h:111-119`、`bpf/core/dispatcher.bpf.c:32-45` |
| `rs_ctx.layers.vlan_ids` / `vlan_depth` | array[2] / u8 | 入向保存 `[s_vlan, internal C]`；出向保存 `[s_vlan, wire C]` | `sdk/include/rswitch_abi.h:270-274`、`bpf/modules/qinq.bpf.c:326-329`、`bpf/modules/egress_qinq.bpf.c:227-229` |
| `rs_ctx.prio` | u8 | 入向设置为外层 S-tag PCP；出向用于外层 PCP 以及无内层标签时的回退 | `bpf/modules/qinq.bpf.c:218`、`bpf/modules/qinq.bpf.c:331`、`bpf/modules/egress_qinq.bpf.c:191`、`bpf/modules/egress_qinq.bpf.c:219-224` |
| `rs_ctx.ecn` | u8 | dispatcher 得到的 IP ECN；`qinq` 入向不覆盖 | `bpf/modules/qinq.bpf.c:140-148`、`test/unit/test_qinq.c:2007-2073` |
| `rs_ctx.modified` | u8 | `qinq` 刻意不修改，保证 `egress_vlan` isolation 生效 | `bpf/modules/qinq.bpf.c:147-148`、`bpf/modules/egress_vlan.bpf.c:215-238` |

| Map | 类型 / key / value | 最大条目 | 所有权与 pin | 证据 |
|---|---|---|---|---|
| `rs_qinq_config_map` | HASH / `__u32 ifindex` / `struct rs_qinq_config` | `RS_MAX_INTERFACES` | 由入向 `qinq` 定义并 pin；两个模块读取；`LIBBPF_PIN_BY_NAME` | `bpf/modules/qinq_map.h:11-17` |
| `rs_qinq_tpid_map` | HASH / `__u32 ifindex` / `struct rs_qinq_tpid_cfg` | `RS_MAX_INTERFACES` | 由入向 `qinq` 定义并 pin；两个模块读取；`LIBBPF_PIN_BY_NAME` | `bpf/modules/qinq_map.h:19-27` |
| `rs_qinq_xlate_map` | HASH / `struct rs_qinq_xlate_key` / `struct rs_qinq_xlate_val` | `RS_MAX_QINQ_XLATES`（8192） | 由入向 `qinq` 定义并 pin；`qinq` 使用 `INGRESS`，`egress_qinq` 使用 `EGRESS`；`LIBBPF_PIN_BY_NAME` | `bpf/modules/qinq_map.h:29-38` |

**所有权、绑定与 pin namespace。** Loader 以 `pin_root_path = /sys/fs/bpf` 打开入向对象，因此 `qinq` 创建并 pin 三个 Map；出向对象不带 `pin_root_path` 打开，任何出现在 `rs_qinq_shared_maps[]` 中的出向 Map 在加载前通过清除 pin path、打开 `/sys/fs/bpf/<name>` 并调用 `bpf_map__reuse_fd` 完成绑定（`user/loader/rswitch_loader.c:1212-1267`、`user/loader/rswitch_loader.c:1397-1428`）。共享列表恰好为 `rs_qinq_config_map`、`rs_qinq_tpid_map`、`rs_qinq_xlate_map`，热重载路径重复同一列表与绑定逻辑（`user/reload/hot_reload.c:607-649`、`user/reload/hot_reload.c:690-699`）。若出向对象包含 QinQ Map 但入向 owner pin 不存在，绑定失败并报出 `egress_qinq requires the qinq ingress module in the profile`（`user/loader/rswitch_loader.c:1248-1253`、`user/reload/hot_reload.c:632-638`）。

`map_pin_namespace` 不作用于 `rs_*` Map：`open_pinned_module_map` 仅在 Map 名不以 `rs_` 开头时使用 namespace 子目录，`apply_module_map_pin_namespace` 跳过以 `rs_` 开头的名称，热重载同样跳过（`user/loader/rswitch_loader.c:1195-1210`、`user/loader/rswitch_loader.c:1269-1292`、`user/reload/hot_reload.c:551-575`）。因此无论是否配置 namespace，三个 QinQ Map 都固定在 `/sys/fs/bpf/rs_qinq_*` 扁平路径。

## 5. 配置

| Profile 键 | 默认值 | 取值 / 约束 | 证据 |
|---|---|---|---|
| `vlan_mode` | `off` | 字符串；`qinq` 映射为 `4`；只有 QinQ 端口进入两个模块 | `user/loader/profile_parser.c:780-789`、`bpf/modules/qinq.bpf.c:354-358` |
| `s_vlan` | 未设置（`0`） | 整数 `1..4094` 由 loader 校验；解析阶段接受 `0..4094`，随后 loader 拒绝非法值 | `user/loader/profile_parser.c:857-874`、`user/loader/rswitch_loader.c:1881-1902` |
| `c_vlan_start` / `c_vlan_end` | 未设置（`0`） | 整数 `1..4094`，`start <= end`；在 wire VID 上做闭区间检查 | `user/loader/profile_parser.c:857-874`、`user/loader/rswitch_loader.c:1881-1902` |
| `c_vlan_range` | 未设置 | 带引号或普通 `"A-B"` 简写，设置 start/end；A、B 为 `1..4094` 且 A <= B；解析器写入两个字段 | `user/loader/profile_parser.c:834-855` |
| `outer_tpid` | `0`（表示 `0x88A8`） | 十进制或 `0x` 十六进制；允许 `0`、`0x88A8`、`0x9100`、`0x9200`；`0x8100` 与其他值在解析时拒绝 | `user/loader/profile_parser.c:804-820`、`user/loader/profile_parser.c:876-900` |
| `c_vlan_translate_in` | 无条目（恒等映射） | `"from:to[,from:to...]"`，可选方括号与空白；wire 到 internal；仅允许在 `ports:` item 中；profile 上限 2048 条 | `user/loader/profile_parser.c:931-1019`、`user/loader/profile_parser.h:157-171` |
| `c_vlan_translate_out` | 无条目（恒等映射） | 相同语法与限制；internal 到 wire；仅允许在 `ports:` item 中 | `user/loader/profile_parser.c:931-1019`、`user/loader/profile_parser.c:1182-1186` |
| `port_defaults` QinQ 键 | 仅在无 `ports:` 列表时继承 | 接受 `vlan_mode`、`s_vlan`、`c_vlan_range/start/end`、`outer_tpid`；拒绝翻译键；显式 `ports:` 条目不与 defaults 合并 | `user/loader/profile_parser.c:1123-1198`、`user/loader/profile_parser.c:1182-1186`、`user/loader/rswitch_loader.c:1991-2018` |

**翻译校验与限制。** 每条记录必须使用十进制 VID `1..4094`，格式错误、越界或溢出的值都会被拒绝，且 `from != to`，同一端口同一方向不得有重复 `from`，整个 profile 最多 2048 条（`RS_MAX_PROFILE_XLATES`）；超过 1023 个数据字符的行直接拒绝而不截断（`user/loader/profile_parser.c:917-947`、`user/loader/profile_parser.c:989-1007`、`user/loader/profile_parser.c:791-802`、`user/loader/profile_parser.h:157-158`）。Loader 按 `RS_MAX_QINQ_XLATES`（8192）检查所需总条目数，仅在存在翻译条目时打开 `rs_qinq_xlate_map`，写入超过 Map 上限时以 `E2BIG` 失败（`user/loader/rswitch_loader.c:2007-2010`、`user/loader/rswitch_loader.c:2041-2050`、`user/loader/rswitch_loader.c:1960-1968`）。非 QinQ 端口上的条目会被忽略并打出 loader 警告（`user/loader/rswitch_loader.c:2000-2004`）。在 `extends:` 下，只有父 profile 的 `ports[]` 列表被继承时翻译条目才被继承；自行定义 `ports:` 的子 profile 不会继承父条目（`user/loader/profile_parser.c:373-395`）。缺少 `interface` 的 `ports:` item 会被丢弃并回滚其翻译条目（`user/loader/profile_parser.c:1257-1260`）。

**Profile 写入。** `configure_qinq` 在 `port_count > 0` 时选择显式 `ports:` 条目，否则将 `port_defaults` 应用到每个 `--ifaces` 接口，与 `configure_ports` 的选择保持一致（`user/loader/rswitch_loader.c:1991-2018`、`user/loader/rswitch_loader.c:1681-1822`）。对每个 QinQ 端口，它写入 `rs_qinq_config_map[ifindex]`、`rs_qinq_tpid_map[ifindex]`（`outer_tpid == 0` 时写默认 `0x88A8`），以及 `kind = RS_QINQ_XLATE_C` 的翻译条目（`user/loader/rswitch_loader.c:1930-1973`）。`l2-qinq.yaml` 是随仓库提供的可运行示例（`etc/profiles/l2-qinq.yaml:28-83`）：

```yaml
name: l2-qinq
version: "2.0"
ingress: [vlan, qinq, acl, l2learn, lastcall]
egress: [egress_vlan, egress_qinq, egress_final]
port_defaults:
  vlan_mode: qinq
  s_vlan: 200
  c_vlan_start: 10
  c_vlan_end: 199
  # c_vlan_range: "10-199"
  # outer_tpid: 0x9100
  mac_learning: true
  default_priority: 1
```

```yaml
ports:
  - interface: "ens35"
    vlan_mode: qinq
    s_vlan: 200
    c_vlan_range: "10-199"
    outer_tpid: 0x9100
    c_vlan_translate_in: "10:100, 11:101"
    c_vlan_translate_out: "100:10, 101:11"
    mac_learning: true
```

| CLI 命令 | 语法与行为 | 校验 / 错误 | 证据 |
|---|---|---|---|
| `set-qinq` | `set-qinq <ifname> --s-vlan <id> --c-vlan-range <a-b> [--outer-tpid <tpid>]`；选项顺序任意；更新配置与 TPID，并把 `vlan_mode` 设为 `qinq` | 需要且仅需要一个 `--s-vlan`、一个 `--c-vlan-range`，至多一个 `--outer-tpid`；VID `1..4094` 且 start <= end；TPID 限允许集合；拒绝 `0x8100`；端口必须存在于 `rs_port_config_map`；Map 缺失时非零退出；省略 TPID 时保留旧条目或默认 `0x88A8`；不修改翻译条目 | `user/tools/rsvlanctl.c:433-516`、`user/tools/rsvlanctl.c:844-904` |
| `show-qinq` | 打印 interface、ifindex、S-VLAN、C 范围、outer TPID；条目缺失或为 0 时标注默认 `0x88A8` | 需要 config 与 TPID Map 已 pin | `user/tools/rsvlanctl.c:518-576` |
| `del-qinq` | 删除配置条目、TPID 条目（容忍 ENOENT）、该 ifindex 的全部翻译条目，端口存在时把 `vlan_mode` 设为 `off` | 先打开三个 Map；配置条目缺失时失败；必需 Map 缺失时失败 | `user/tools/rsvlanctl.c:709-805` |
| `set-qinq-map` | `set-qinq-map <ifname> <ingress\|egress> <from> <to>`；写入 `{ifindex, from, dir, C}` 到 `to` | VID `1..4094`；`from != to`；方向仅 `ingress` 或 `egress`；接口必须存在；Map 必须已 pin；不做范围或 VLAN membership 检查 | `user/tools/rsvlanctl.c:578-618`、`user/tools/rsvlanctl.c:906-945` |
| `del-qinq-map` | `del-qinq-map <ifname> <ingress\|egress> <from>`；删除单个翻译 key | key 必须存在；Map 缺失或 key 缺失时非零退出 | `user/tools/rsvlanctl.c:620-653`、`user/tools/rsvlanctl.c:906-945` |
| `show-qinq-map` | `show-qinq-map [ifname]`；输出全部条目或过滤单个接口 | 可选接口必须存在；需要翻译 Map 已 pin | `user/tools/rsvlanctl.c:655-707` |

所有 QinQ 子命令都调用 `open_qinq_map`，pin 缺失时报出 `The map exists only while the 'qinq' ingress module is loaded` 并以非零状态退出（`user/tools/rsvlanctl.c:104-116`、`user/tools/rsvlanctl.c:807-840`）。

## 6. 生命周期与失败处理

1. **解析并校验 Profile。** `profile_load` 解析 QinQ 字段与翻译列表；语法、重复、自映射、`port_defaults` 限制、行长以及 2048 条上限错误都会使 profile 加载失败（`user/loader/profile_parser.c:931-1019`、`user/loader/profile_parser.c:1182-1186`）。随后 loader 对每个 QinQ 端口校验 `s_vlan` 和 C 范围为 `1..4094` 且 `start <= end`（`user/loader/rswitch_loader.c:1881-1902`）。
2. **发现并选择模块。** `qinq` 与 `egress_qinq` 仅在 profile 列出时加载；`egress_final` 始终允许（`user/loader/rswitch_loader.c:584-601`）。模块 ABI 描述符必须与平台 major 相同且 minor 不大于平台 minor，否则发现阶段以 `ABI REJECT` 中止（`user/loader/rswitch_loader.c:370-413`、`user/loader/rswitch_loader.c:680-698`）。
3. **按 stage 顺序加载并绑定 Map。** `load_modules()` 在加载前按 stage 排序，使 owner stage 21 先创建并 pin Map，consumer stage 185 随后绑定（`user/loader/rswitch_loader.c:1379-1382`）。对每个出向 QinQ Map，`bind_egress_qinq_map` 清除 pin path 并复用已 pin 的入向 fd；owner pin 缺失时加载失败（`user/loader/rswitch_loader.c:1423-1428`、`user/loader/rswitch_loader.c:1239-1267`）。
4. **构建流水线并配置 Map。** 先执行 `build_prog_array`，再由 `configure_ports` 写入 `vlan_mode` 等端口字段，随后在 VLAN Map 初始化和 XDP attach 之前执行 `configure_qinq`（`user/loader/rswitch_loader.c:4202-4217`、`user/loader/rswitch_loader.c:4219-4249`）。QinQ profile 缺少 `rs_qinq_config_map`、预 2.2 版 `qinq` 缺少 `rs_qinq_tpid_map`、或定义翻译但缺少 `rs_qinq_xlate_map` 时，`configure_qinq` 失败，loader 调用 `cleanup` 并以 `1` 退出（`user/loader/rswitch_loader.c:2023-2050`、`user/loader/rswitch_loader.c:4213-4217`）。
5. **发布运行时状态。** Loader 在 dispatcher 加载后写入 `rs_meta`（`user/loader/rswitch_loader.c:4162`、`user/loader/rswitch_loader.c:974-1011`），并在 attach 后写入 pipeline manifest（`user/loader/rswitch_loader.c:4251-4253`）。
6. **热重载。** 重载前先校验模块名、hook、ABI 与依赖；对 egress hook 对象在加载前调用 `bind_egress_qinq_map`，并应用跳过 `rs_*` 的 pin namespace（`user/reload/hot_reload.c:653-699`、`user/reload/hot_reload.c:818-830`）。加载后的切换以一次 Map 更新替换 `rs_progs` stage 槽位，并校验新 program id，不一致时恢复旧 fd（`user/reload/hot_reload.c:734-769`）。
7. **卸载与清理。** Loader cleanup 关闭对象，从扁平目录和 namespace 目录中 unpin 包含 `rs_*` 在内的托管名称，然后删除 manifest（`user/loader/rswitch_loader.c:3450-3455`、`user/loader/rswitch_loader.c:3712-3783`、`user/loader/rswitch_loader.c:3903`）。`scripts/unload.sh` 显式列出三个 QinQ Map，并额外清理旧路径 `/sys/fs/bpf/qinq_config_map` 以及一级 namespace 子目录中的副本（`scripts/unload.sh:27-44`）。`scripts/verify_pin_paths.sh` 把三个 Map 列入 optional maps，缺失时报告未加载而非报错（`scripts/verify_pin_paths.sh:38-52`、`scripts/verify_pin_paths.sh:84-92`）。

| 失败路径 | 触发条件 | 结果 | 证据 |
|---|---|---|---|
| Profile 启用 QinQ 但缺少 `qinq` 模块 | 没有 pinned 的 `rs_qinq_config_map` | `configure_qinq` 失败，cleanup，退出 `1` | `user/loader/rswitch_loader.c:2023-2028`、`user/loader/rswitch_loader.c:4213-4217` |
| Pinned `qinq` 来自预 2.2 构建 | `rs_qinq_tpid_map` 或 `rs_qinq_xlate_map` 缺失 | 加载失败并指出缺失 Map | `user/loader/rswitch_loader.c:2030-2050` |
| 有出向模块但无入向 owner | profile 含 `egress_qinq` 但不含 `qinq` | 加载前绑定失败；不创建私有出向副本 | `user/loader/rswitch_loader.c:1248-1253`、`user/loader/rswitch_loader.c:1423-1428`、`user/reload/hot_reload.c:632-638` |
| 运行时入向准入失败 | 缺配置、S TPID/协议不符、S-VLAN 不符、wire C 越界、internal C 非成员 | 设置 `ctx->error=RS_ERROR_INVALID_VLAN`、drop reason `RS_DROP_VLAN_FILTER`，改写前 `XDP_DROP` | `bpf/modules/qinq.bpf.c:94-128`、`bpf/modules/qinq.bpf.c:254-321` |
| 运行时结构性失败 | 头部/标签截断或 `bpf_xdp_adjust_head` 失败 | 直接 `XDP_DROP`，不调用 `RS_RECORD_DROP` | `bpf/modules/qinq.bpf.c:162-164`、`bpf/modules/qinq.bpf.c:196-197`、`bpf/modules/qinq.bpf.c:251-252` |
| 运行时出向失败 | 缺配置、快照截断、wire C 范围失败、弹出或压入失败 | `egress_process_qinq` 返回 `-1`；`egress_qinq_xdp` 返回 `XDP_DROP` 且不设置 drop reason | `bpf/modules/egress_qinq.bpf.c:184-232`、`bpf/modules/egress_qinq.bpf.c:276-279` |

**能力协商与兼容性。** ABI 2.2 的 `RS_CAPS_IMPLEMENTED` 包含 bit 6 到 8（`sdk/include/rswitch_abi.h:87-96`），`publish_abi_meta` 将 `capabilities = RS_CAPS_IMPLEMENTED` 以及 `abi_major=2`、`abi_minor=2` 写入 `rs_meta` 供运行时探测（`user/loader/rswitch_loader.c:974-1011`、`sdk/include/rswitch_abi.h:111-119`）。ABI 2.2 的 QinQ 扩展是纯增量：`rs_ctx`、`rs_layers`、`rs_qinq_config`、`rs_abi_meta` 布局不变；`rs_qinq_config.pad` 仍为写 0 的填充；缺失的 TPID 与翻译条目保持预 2.2 的 `0x88A8` 和恒等映射行为（`docs/development/ABI_POLICY.md:81-87`）。Loader 对每个模块对象强制 ABI 兼容：接受旧 minor，拒绝更新的 minor 和不同 major（`user/loader/rswitch_loader.c:370-413`）。Profile 的 `version` 只是被解析进 profile 结构的元数据（`user/loader/profile_parser.h:174-178`）；`configure_qinq` 中的 Map pin 检查才是 QinQ 特性的实际 profile 与构建兼容性门禁。

## 7. 可观测性

| 信号 | 当前行为 | 证据 |
|---|---|---|
| 入向 drop reason | 准入失败通过 `RS_RECORD_DROP` 设置 `ctx->drop_reason = RS_DROP_VLAN_FILTER (16)`；解析失败设置 `RS_DROP_PARSE_ETH (1)` 与 `RS_ERROR_PARSE_FAILED` | `bpf/modules/qinq.bpf.c:102-123`、`bpf/modules/qinq.bpf.c:168-172`、`bpf/modules/qinq.bpf.c:256-321`、`bpf/modules/qinq.bpf.c:362-363`、`bpf/include/rswitch_bpf.h:363` |
| 出向 drop reason | `egress_qinq_xdp` 处理失败时直接丢弃，不调用 `RS_RECORD_DROP`，因此不设置 `drop_reason` 也不更新 `rs_stats_map` | `bpf/modules/egress_qinq.bpf.c:276-279`、`bpf/modules/egress_qinq.bpf.c:184-232` |
| 出向 isolation 统计 | `egress_vlan` 在 stage 185 之前拒绝非成员时递增 `rs_stats_map[egress_ifindex].tx_drops` | `bpf/modules/egress_vlan.bpf.c:215-232` |
| Stage hit 插桩 | 两个模块都调用 `RS_OBS_STAGE_HIT`；当前共享头文件中该宏是空 stub，因此这些调用不产生 per-stage hit 计数 | `bpf/modules/qinq.bpf.c:349-352`、`bpf/modules/egress_qinq.bpf.c:243-246`、`bpf/include/rswitch_bpf.h:358-363` |
| Pipeline manifest | 生成的 `/run/rswitch/pipeline_manifest.json` 包含入向和出向模块条目的 `slot`、`name`、`stage`、`prog_id`（入向另有 `xdp_mode`）；加载后 `qinq` 出现在 stage 21，`egress_qinq` 出现在 stage 185 | `user/loader/rswitch_loader.c:3305-3445`、`user/loader/rswitch_loader.c:4251-4253` |
| 诊断模块映射 | Loader 在 `rsdiag` target 中把模块名 `qinq` 映射到 module id `20`（`RS_MOD_VLAN`），把 `egress_qinq` 映射到 `180`（`RS_MOD_EGRESS_VLAN`）；模块内部声明相同 enum id | `user/loader/rswitch_loader.c:2544-2558`、`bpf/modules/qinq.bpf.c:6-9`、`bpf/modules/egress_qinq.bpf.c:6-9` |
| 运行时能力发现 | `rs_meta` 携带 `abi_major`、`abi_minor`、`capabilities` 和 `version` 字符串；可用 `bpftool map dump pinned /sys/fs/bpf/rs_meta` 查看 | `sdk/include/rswitch_abi.h:111-119`、`user/loader/rswitch_loader.c:982-1011`、`docs/development/ABI_POLICY.md:42-79` |
| 日志 | BPF 调试日志通过 `rs_debug` 记录压入、通过和丢弃原因；loader 对被忽略的翻译打 warning，对模块或 Map 缺失打 error；`rsvlanctl` 记录命令校验错误 | `bpf/modules/qinq.bpf.c:229-230`、`bpf/modules/qinq.bpf.c:273-334`、`user/loader/rswitch_loader.c:2002-2004`、`user/loader/rswitch_loader.c:2024-2050`、`user/tools/rsvlanctl.c:877-899` |

## 8. 测试

| 测试 | 范围 | 命令 / 位置 | 预期结果 |
|---|---|---|---|
| `test_qinq` | 单元测试 36 个用例：I1 到 I9 的 Case A 与失败路径，P1/P1b/P2 到 P8 的 Case B 与 Case C，A1 到 A8 的 TPID，B1 到 B8 的翻译，C1 到 C2 的 PCP/ECN | `sudo ./build/test_qinq build/bpf/qinq.bpf.o`；`test/unit/test_qinq.c:2094-2129` | `36/36 tests passed`；使用未 pin 的 Map 与空 tail call 通过 `BPF_PROG_TEST_RUN` 执行，断言改写后的字节和 ctx 字段 |
| `test_egress_qinq` | 单元测试 7 个用例 E0 到 E6：对象加载、程序类型/attach、Map 形状、依赖 Map、test run 尝试、TPID/xlate 形状与 roundtrip | `sudo ./build/test_egress_qinq build/bpf/egress_qinq.bpf.o`；`test/unit/test_egress_qinq.c:320-326` | `7/7 tests passed`；E4 以 INFO 记录本内核不支持对 `xdp/devmap` 执行 `BPF_PROG_TEST_RUN`（`-EINVAL`），因此标签改写交由 e2e 覆盖 |
| `test_profile_parser` | 单元测试 25 个用例，其中 14 个 QinQ 用例：outer TPID 合法值/defaults/8100/垃圾值/按端口，xlate 列表/空白/格式错误/自映射/重复/port_defaults/行长/无接口丢弃，以及随仓库提供的 `l2-qinq.yaml` | `./build/test_profile_parser`；`test/unit/test_profile_parser.c:480-1010` | `25/25 tests passed`；`test_load_l2_qinq_profile` 校验随仓库 profile 字段 |
| `test_rsvlanctl_qinq.sh` | 集成测试，在私有 mount 与 network namespace、私有 bpffs 和 veth 中执行 rsvlanctl CLI smoke | `make test-qinq-cli` 或 `sudo bash test/integration/test_rsvlanctl_qinq.sh`；`test/integration/test_rsvlanctl_qinq.sh:1-25`、`test/integration/test_rsvlanctl_qinq.sh:186-293` | `66 passed, 0 failed`；检查 Map 内容和校验失败 |
| `test_qinq_egress_redirect` | 集成测试，在 unshared netns 中执行真实 devmap redirect 数据面；21 个向量，18 个 frame 向量和 3 个 drop 向量 | `make test-qinq-e2e`；向量定义 `test/integration/test_qinq_egress_redirect.c:531-765`；runner `test/integration/run_qinq_e2e.sh:10-31` | `394 passed, 0 failed (21/21 vectors clean)`；覆盖 case 1 到 3、A1 到 A6、B1 到 B4、C1 到 C6、N1 到 N2 |

**覆盖边界。** 入向单元测试覆盖默认与自定义 TPID、翻译、wire 范围与 internal membership 的检查顺序、元数据、ECN/PCP 保留、截断帧以及非 QinQ 原样通过（`test/unit/test_qinq.c:1459-2073`）。出向向量测试覆盖按端口 TPID、弹出 `0x9100` 与 `0x9200`、翻译后范围检查、内层与外层 PCP/DEI 保留、单 S-tag 与单 C-tag 形态、无标签帧、原样通过以及缺配置（`test/integration/test_qinq_egress_redirect.c:534-764`）。仓库内没有 mutation-testing harness；上表列出了当前仓库中全部 QinQ 专用可执行测试与检查（`test/unit/run_tests.sh`、`Makefile:596-624`）。已知测试缺口：loader 侧 `configure_qinq` 写入与 `bind_egress_qinq_map` 失败没有专门自动化测试；出向快照截断和 adjust/pop 失败分支未被执行；出向 `payload_offset` 调整未被断言。

## 9. 已知限制

- **不自动开通无标签客户帧。** QinQ 端口上的无标签帧会被丢弃；没有按端口的默认 C-VLAN，也不存在双压入路径（`bpf/modules/qinq.bpf.c:31-34`、`bpf/modules/qinq.bpf.c:269-278`、`docs/backlog/product-backlog.md:18`）。
- **没有 S-VLAN 翻译表。** 服务 VLAN 是每端口 `s_vlan`，入向校验、出向压入，并替换收到的任意 S-VLAN；不存在 S-VLAN 到 S-VLAN 的映射表（`docs/development/QinQ_Module.md:22`、`bpf/modules/qinq.bpf.c:300-306`、`bpf/modules/egress_qinq.bpf.c:224-225`）。
- **不支持多 S-tag 或任意标签栈。** 核心解析和 `rs_layers` 最多保存深度 2（`RS_VLAN_MAX_DEPTH`），入向只接受 S+C 或在单个 C 前压入 S（`bpf/include/rswitch_parsing.h:56-78`、`bpf/modules/qinq.bpf.c:284-298`、`sdk/include/rswitch_abi.h:232`）。
- **出向会规范化所有标签栈。** 弹出至多两个标签后总是先压 C（`0x8100`）再压 S（端口 TPID）；除 PCP/DEI 保留外不保留原始内层或外层标签。单个 S-tag 帧的内层回退为 PCP `ctx->prio`、DEI 0（`bpf/modules/egress_qinq.bpf.c:208-225`）。
- **通过 `outer_tpid: 0x8100` 禁用 S-tag 的方案被拒绝。** `0x8100` 是 C-tag TPID；只允许 `0x88A8`、`0x9100`、`0x9200`，不存在按端口的“无 S-tag”外层模式（`user/loader/profile_parser.c:889-896`、`user/tools/rsvlanctl.c:395-407`）。
- **Profile 上限低于 Map 上限。** Profile 最多接受 2048 条翻译记录，单行 key 上限 1023 字符，而 `rs_qinq_xlate_map` 可容纳 8192 条；超长内联列表被拒绝而不拆分（`user/loader/profile_parser.h:157-158`、`user/loader/profile_parser.c:31`、`user/loader/profile_parser.c:943-947`、`sdk/include/rswitch_qinq_uapi.h:6`）。
- **翻译条目在加载时不做范围与 membership 校验。** 解析器只检查语法、重复与上限；internal VID 只要具备 membership，即使超出 `c_vlan_start..c_vlan_end` 也可通过，而缺少成员则在运行时被丢弃（`test/unit/test_qinq.c:1909-1971`、`bpf/modules/qinq.bpf.c:318-321`）。
- **出向不更新 `payload_offset`。** 入向 Case B 同步平移 `l3_offset`、`l4_offset` 和 `payload_offset`；出向只按标签 delta 平移 `l3_offset` 与 `l4_offset`（`bpf/modules/qinq.bpf.c:220-227`、`bpf/modules/egress_qinq.bpf.c:281-287`）。
- **丢弃遥测有限。** 出向失败直接返回 `XDP_DROP` 而不设置 `drop_reason`；入向结构性截断与 adjust-head 失败同样跳过 `RS_RECORD_DROP`。当前头文件中的 stage-hit 调用展开为空 stub（`bpf/modules/egress_qinq.bpf.c:276-279`、`bpf/modules/qinq.bpf.c:162-164`、`bpf/include/rswitch_bpf.h:360-363`）。
- **端口 defaults 与按端口翻译的交互。** `c_vlan_translate_in/out` 在 `port_defaults` 下被拒绝；显式 `ports:` 条目不继承 `port_defaults` 的 `outer_tpid`；在 `extends` 下翻译条目仅随父端口列表一起继承（`user/loader/profile_parser.c:1182-1186`、`test/unit/test_profile_parser.c:577-600`、`user/loader/profile_parser.c:373-395`）。
- **历史文档漂移。** `docs/development/QinQ_Module.md` 仍声称没有测试覆盖非默认 TPID 或翻译条目、e2e case 3 仍期望两个 PCP 字段都等于 `ctx->prio`、以及新行为没有测试覆盖（`docs/development/QinQ_Module.md:89`、`docs/development/QinQ_Module.md:91`、`docs/development/QinQ_Module.md:180`）。`docs/backlog/product-backlog.md:17-21` 仍把按端口外层 TPID 与内层 PCP/DEI 保留列为剩余缺口，`docs/spec/SUPERSEDED_MAP.md:50` 仍把 TPID 处理与翻译描述为 planned。源码与本规范取代这些过时陈述。

## 10. 参考

- 历史 QinQ 文档：`docs/development/QinQ_Module.md`（见 `docs/spec/SUPERSEDED_MAP.md`，映射到 `[11]`）；其测试与缺口章节已过时，见第 9 节说明。
- ABI 稳定策略：`docs/development/ABI_POLICY.md`（ABI 2.2 capability bit、增量 Map 与 `rs_meta`）。
- 产品 Backlog：`docs/backlog/product-backlog.md` 1.1 QinQ / 802.1ad 节；其中 `17-21` 行的剩余缺口描述相对 ABI 2.2 源码已过时。
- 同系列规范：`docs/spec/zh-CN/02-DATA-PLANE-XDP-PIPELINE.md`、`docs/spec/zh-CN/03-ABI-AND-MODULE-INTERFACE.md`、`docs/spec/zh-CN/04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md`、`docs/spec/zh-CN/05-MODULE-CATALOG-AND-STAGES.md`、`docs/spec/zh-CN/06-CONFIGURATION-AND-PROFILE-SCHEMA.md`、`docs/spec/zh-CN/09-TESTING-AND-VERIFICATION.md`、`docs/spec/zh-CN/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md`。
- BPF 数据面：`bpf/modules/qinq.bpf.c`、`bpf/modules/egress_qinq.bpf.c`、`bpf/modules/qinq_map.h`、`bpf/modules/vlan.bpf.c`、`bpf/modules/egress_vlan.bpf.c`、`bpf/include/parsing_helpers.h`、`bpf/include/rswitch_parsing.h`。
- 共享 ABI 与 UAPI：`sdk/include/rswitch_abi.h`、`sdk/include/rswitch_qinq_uapi.h`。
- 控制面：`user/loader/profile_parser.h`、`user/loader/profile_parser.c`、`user/loader/rswitch_loader.c`、`user/reload/hot_reload.c`、`user/tools/rsvlanctl.c`、`etc/profiles/l2-qinq.yaml`。
- 运维脚本：`scripts/unload.sh`、`scripts/verify_pin_paths.sh`。
- 测试：`test/unit/test_qinq.c`、`test/unit/test_egress_qinq.c`、`test/unit/test_profile_parser.c`、`test/integration/test_qinq_egress_redirect.c`、`test/integration/test_rsvlanctl_qinq.sh`、`test/integration/run_qinq_e2e.sh`。
