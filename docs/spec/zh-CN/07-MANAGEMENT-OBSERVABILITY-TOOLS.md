# 07. 管理、可观测性与工具（`2.2.0`）

> **权威基线**：`VERSION = 2.2.0`（`607fb40`）
> **主要源码边界**：`user/mgmt/`、`web/`、`user/tools/`、`user/ctl/`、`user/exporter/`、`user/telemetry/`、`user/events/`、`user/sflow/`、`user/voqd/`、`user/loader/rswitch_loader.c`、`sdk/include/rswitch_obs.h`、`sdk/include/rswitch_maps.h`、`sdk/include/rswitch_abi.h`、`bpf/diag/`、`etc/systemd/`、`Makefile`
>
> **唯一数据源**：当前仓库源码（`file:line`）；历史文档映射见 `docs/spec/SUPERSEDED_MAP.md`。

---

**证据约定**：源码引用使用行内 `path/to/file.c:123` 或区间 `path/to/file.c:123-145`。每条行为结论都必须可追溯到当前源码树；若代码与历史文档冲突，以源码与本规范为准。

## 1. 概述

管理面是嵌入在 `rswitch-mgmtd` 中的 Mongoose HTTP 服务。它提供静态 Web Portal、JSON REST API 和 `/api/ws` WebSocket，可选运行在 `rswitch-mgmt` 网络命名空间中，并通过注册在 XDP 流水线里的 `mgmt-br` / `mgmt0` veth 接入数据面。请求会修改 pinned BPF Map，Portal 事件来自 `rs_event_bus`、SQLite、审计日志以及 Profile 与状态文件。可观测性由三层组成：L0 每 CPU 计数器、L1 在 `rs_event_bus` 上的采样事件、L2 由 `rsdiag` 按需加载的诊断探针。配套工具直接读取 pinned Map、导出 Prometheus 或 sFlow/NetFlow、消费事件并检查流水线。仓库没有 Python virtualenv，也没有 Node 构建流程；Portal 资源是静态 HTML 与 JS，并内置 Alpine 和 htmx 文件。

| 组件 | 位置 / 二进制 | 职责 | 证据 |
|---|---|---|---|
| 管理守护进程 | `user/mgmt/mgmtd.c` -> `build/rswitch-mgmtd` | HTTP Portal、REST、WebSocket、Map 增删改查、审计与事件持久化 | `Makefile:79`、`Makefile:301-310`、`user/mgmt/mgmtd.c:6403-6584` |
| 管理接口辅助模块 | `user/mgmt/mgmt_iface.c` | 命名空间、veth、DHCP 或静态 IP、mDNS、XDP_PASS 回退 | `user/mgmt/mgmt_iface.c:75-86`、`user/mgmt/mgmt_iface.c:471-546`、`user/mgmt/mgmt_iface.c:665-860` |
| 事件数据库 | `user/mgmt/event_db.c` -> 链接进 `rswitch-mgmtd` | SQLite 事件日志，支持裁剪与过滤查询 | `user/mgmt/event_db.h:7-17`、`user/mgmt/event_db.c:26-127`、`Makefile:310` |
| Web Portal | `web/*.html`、`web/auth.js`、`web/vendor/` | 静态 UI、登录弹窗、WebSocket 日志、Map 与 Profile 编辑器 | `web/auth.js:65-132`、`Makefile:723` |
| 嵌入式 HTTP 与 WS 库 | `user/mgmt/mongoose.c`、`user/mgmt/mongoose.h` | HTTP、WebSocket、JSON、字符串辅助 | `Makefile:284-286` |
| 配置 CLI 工具 | `rsvlanctl`、`rsaclctl`、`rsportctl`、`rsroutectl`、`rsnatctl`、`rstunnelctl`、`rsflowctl`、`rsqosctl`、`rsvoqctl` | 直接操作 Map 或 VOQd 状态 | `Makefile:59-68`、`Makefile:322-392` |
| 控制与开发 CLI | `user/ctl/rswitchctl.c` 及 `rswitchctl_*.c` | 流水线、统计、健康检查、ACL、镜像、Profile、注册表、回滚与开发流程 | `Makefile:313-320`、`user/ctl/rswitchctl.c:2188-2468` |
| 诊断 CLI | `user/tools/rsdiag.c`、`bpf/diag/*.bpf.c` | L0/L1 转储、L2 fentry/fexit 启动与实时 ringbuf 流 | `Makefile:433-438`、`user/tools/rsdiag.c:25-27`、`bpf/diag/diag_common.h:15-29` |
| 报文追踪 | `user/tools/rs_packet_trace.c`（v1）、`user/tools/rs_packet_trace_v2.c`（v2） | v1 轮询 `rs_ctx_map`；v2 加载 ringbuf BPF 对象 | `user/tools/rs_packet_trace.c:111-215`、`user/tools/rs_packet_trace_v2.c:135-163`、`Makefile:411-446` |
| 事件消费者 | `user/events/event_consumer.c` -> `build/rswitch-events` | 消费 `rs_event_bus`，记录 MAC、策略与错误事件 | `Makefile:70`、`Makefile:403-408`、`user/events/event_consumer.c:121-139` |
| 遥测导出器 | `user/telemetry/telemetry.c` -> `build/rswitch-telemetry` | 端口 9090 上的独立 Prometheus 文本服务 | `Makefile:395-400`、`user/telemetry/telemetry.c:791-863` |
| Prometheus 导出器 | `user/exporter/prometheus_exporter.c` -> `build/rswitch-prometheus` | 端口 9417 上的抓取服务，带指标缓存 | `Makefile:425-430`、`user/exporter/prometheus_exporter.h:8-10` |
| sFlow 导出器 | `user/sflow/sflow_export.c` -> `build/rswitch-sflow` | 从 ringbuf 样本和统计 Map 导出 sFlow 与 NetFlow UDP | `Makefile:418-423`、`user/sflow/sflow_export.c:557-689` |
| VOQd 守护进程 | `user/voqd/voqd.c` | 用户态调度器、状态 Map、心跳、整形器与 AF_XDP 路径 | `Makefile:216-225`、`user/voqd/voqd.c:262-606` |
| Loader 发现输出 | `rs_meta`、`/run/rswitch/pipeline_manifest.json` | 运行时 ABI 与能力 Map，以及流水线清单文件 | `user/loader/rswitch_loader.c:982-1010`、`user/loader/rswitch_loader.c:3305-3448` |
| 服务单元 | `etc/systemd/*.service` | 交换机、mgmtd、命名空间 sshd、watchdog、killswitch、failsafe 与开发单元 | `etc/systemd/rswitch.service:1-27`、`etc/systemd/rswitch-mgmtd.service:1-20` |

仓库布局说明：不存在 `user/diag/` 目录，诊断 BPF 代码位于 `bpf/diag/`。不存在独立的 `auth.c` 或 `routes.c`，认证与路由分发都在 `user/mgmt/mgmtd.c:930-1126` 和 `user/mgmt/mgmtd.c:6403-6520` 中内联实现。`user/telemetry/rswitch-events.c` 文件存在，但构建未引用它；`rswitch-events` 目标编译的是 `user/events/event_consumer.c`，见 `Makefile:403-408`。

## 2. 架构

Portal 请求从 `ev_handler` 进入。`OPTIONS` 返回 CORS 预检响应，`/api/ws` 先执行 `check_auth` 再升级，`/api/*` 进入 `dispatch_api`，其他路径从 `web_root` 提供静态资源并禁用缓存（`user/mgmt/mgmtd.c:6522-6583`）。`dispatch_api` 只把 `POST /api/auth/login` 排除在 `check_auth` 之外；`POST /api/auth/logout` 与其他所有接口都检查 `rs_session` Cookie（`user/mgmt/mgmtd.c:6403-6415`）。守护进程按 pinned 路径读取 BPF Map，把审计记录写入 JSON，把事件记录写入 SQLite，并用 WebSocket 定时器发送实时统计、健康状态变化和链路状态变化。

管理网络由 loader 准备。`setup_mgmt_veth` 创建 `rswitch-mgmt` 命名空间，创建宿主侧 `mgmt-br` 与命名空间侧 `mgmt0` 的 veth 对，关闭两端的 TX checksum、SG 和 TSO，在 `mgmt0` 上挂载一个 `XDP_PASS` 程序，把 `mgmt-br` 注册进 `rs_ifindex_to_port_map`、`rs_port_config_map`、devmap 和 VLAN 成员表，并按物理端口的 XDP 模式挂载 dispatcher（`user/loader/rswitch_loader.c:2927-3195`）。`mgmt_iface.c` 保留一条在 loader 未创建时自行创建相同对象的回退路径，并提供 DHCP 或静态 IP 配置（`user/mgmt/mgmt_iface.c:471-546`）。`rswitch-mgmtd` 通过 `rs_mgmt_iface_ns_probe` 检测 loader 托管状态，必要时创建缺失对象，获取 IP，打开 Map 与事件总线，然后在绑定监听端口前调用 `setns`（`user/mgmt/mgmtd.c:6809-6855`）。

```mermaid
flowchart LR
    subgraph DP["Data plane"]
        XDP["XDP pipeline modules"] --> BUS["rs_event_bus ringbuf 1MB"]
        XDP --> OBS["rs_obs_* / rs_drop_stats / rs_stage_hit / rs_hist maps"]
        XDP --> STATS["rs_stats_map / rs_module_stats_map"]
        XDP --> META["rs_meta + /run/rswitch/pipeline_manifest.json"]
        XDP --> SFMAP["sflow_config_map / sflow_counter_map"]
    end
    subgraph MGMT["Management plane"]
        LOADER["rswitch_loader"] --> VETH["mgmt-br / mgmt0 in rswitch-mgmt"]
        LOADER --> MGMTD["rswitch-mgmtd HTTP 8080"]
        MGMTD --> WEB["static portal + REST + /api/ws"]
        MGMTD --> PMAPS["pinned BPF maps (read/write)"]
        MGMTD --> STORE["SQLite events.db + audit.json + state files"]
        MGMTD --> BUS
    end
    subgraph TOOLS["Observability and CLI plane"]
        EV["rswitch-events"] --> BUS
        SFLOW["rswitch-sflow"] --> BUS
        SFLOW --> SFMAP
        PROM["rswitch-prometheus 9417"] --> OBS
        TEL["rswitch-telemetry 9090"] --> OBS
        DIAG["rsdiag"] --> DMAPS["rs_diag_targets / rs_diag_ringbuf"]
        CLITOOLS["rswitchctl and rs*ctl tools"] --> PMAPS
    end
    VETH --> XDP
    LOADER --> META
    LOADER --> DMAPS
```

## 3. 接口

### 3.1 CLI 工具与守护进程

| 工具 | 命令或模式 | 契约与说明 | 证据 |
|---|---|---|---|
| `rswitchctl` | `show`、`set-mode`、`set-flags`、`reset-stats`、`list-modules`、`list-loaded-modules`、`show-pipeline`、`show-ports`、`show-macs`、`show-stats`、`show-neighbors`、`health`、`flush-macs`、`get-telemetry`、`show-abi`、`reload`、`validate-profile`、`apply`、`confirm`、`rollback`、`snapshot-list`、`snapshot-create`、`show-topology`、`audit-log`、`audit-rotate`、`module`、`new-module`、`mirror-session`、`shutdown`、`dev <watch|trace|inspect|benchmark|verify|debug>`、ACL 与镜像组 | `show-abi` 打印编译期宏，`show-pipeline` 读取 `rs_progs`，`health` 调用 watchdog 检查，`shutdown` 向 `/var/run/rswitch.pid` 发信号 | `user/ctl/rswitchctl.c:1882-2150`、`user/ctl/rswitchctl.c:2188-2320`、`user/ctl/rswitchctl.c:1332-1339`、`user/ctl/rswitchctl.c:1397-1439` |
| `rsvlanctl` | `list`、`show <vlan>`、`create <vlan>`、`delete <vlan>`、`add-port <vlan> <if> [tagged|untagged]`、`del-port`、`set-qinq`、`show-qinq`、`del-qinq`、`set-qinq-map`、`del-qinq-map`、`show-qinq-map` | 直接操作 `rs_vlan_map` 与 QinQ Map；没有 `add` 或 `del` 命令 | `user/tools/rsvlanctl.c:807-840`、`user/tools/rsvlanctl.c:947-1001` |
| `rsaclctl` | `add-5t`、`add-proto-dst`、`add-proto-src`、`add-proto-port`、`add-lpm-src`、`add-lpm-dst`、`set-default`、`enable`、`disable`、`list`、`stats`、`clear`、conntrack、source guard、DHCP snooping | 七级 ACL Map 选择，以及 conntrack、绑定与 DHCP snooping 控制 | `user/tools/rsaclctl.c:1893-1951`、`user/tools/rsaclctl.c:1962-2030` |
| `rsportctl` | `<ifname> show` 与 `<ifname> set <vlan-mode|access-vlan|native-vlan|pvid|learning|allowed-vlans>` | 以 `BPF_EXIST` 更新 `rs_port_config_map` | `user/tools/rsportctl.c:155-172`、`user/tools/rsportctl.c:217-301` |
| `rsroutectl` | `add`、`add-ecmp`、`show`、`show-arp`、`flush-arp`、`set-arp-timeout`、`auto-populate`、`route-add`、`route-del`、`route-show`、`arp-add`、`arp-del`、`arp-show`、`iface-set`、`enable`、`disable`、`stats` | IPv4 路由、ECMP 路径、ARP 与接口状态控制 | `user/tools/rsroutectl.c:1010-1045`、`user/tools/rsroutectl.c:1059-1093` |
| `rsnatctl` | `add-snat`、`add-masquerade`、`add-dnat`、`del-dnat`、`show`、`show-translations`、`stats`、`flush`、`enable`、`disable` | NAT 规则与转换控制；没有 `add` 或 `conntrack` 动词 | `user/tools/rsnatctl.c:579-593`、`user/tools/rsnatctl.c:604-627` |
| `rstunnelctl` | `add-vxlan`、`del-vxlan`、`show-vxlan`、`add-gre`、`del-gre`、`show-gre`、`stats`、`enable`、`disable` | 隧道 Map 管理与统计 | `user/tools/rstunnelctl.c:470-483`、`user/tools/rstunnelctl.c:494-514` |
| `rsflowctl` | `add`、`del`、`show`、`flush`、`stats`、`enable`、`disable` | 带匹配与动作参数的流表规则编程 | `user/tools/rsflowctl.c:655-670`、`user/tools/rsflowctl.c:681-697` |
| `rsqosctl` | `add-dscp-rule`、`add-port-rule`、`add-vlan-rule`、`add-subnet-rule`、`show-classes`、`show-class-stats`、`enable`、`disable` | QoS 分类 Map；旧文档中的 `stats/queues/set-prio` 不存在 | `user/tools/rsqosctl.c:480-492`、`user/tools/rsqosctl.c:503-521` |
| `rsvoqctl` | `bypass`、`shadow`、`activate <mask>`、`status`、`queues`、`heartbeat`、`set-shaper`、`disable-shaper`、`show-shaper`、`set-wfq`、`show-wfq` | 写 `voqd_state_map` 与整形器 Map | `user/tools/rsvoqctl.c:54-87`、`user/tools/rsvoqctl.c:648-676` |
| `rsdiag` | `start [--dispatcher|--egress|--egress-final|--kernel|--module <name>|--all]`、`status`、`dump --view <matrix|reason|diff>`、`dump --diag-live` | 使用硬编码的 `./build/bpf/` 路径加载 `bpf/diag` 对象，并流式读取 `rs_diag_ringbuf` | `user/tools/rsdiag.c:25-27`、`user/tools/rsdiag.c:562-577`、`user/tools/rsdiag.c:1184-1462` |
| `rs_packet_trace` | 运行到中断 | v1 每 50 ms 轮询 `/sys/fs/bpf/rs_ctx_map` 并打印上下文字段 | `user/tools/rs_packet_trace.c:96-215` |
| `rs_packet_trace_v2` | 运行到中断 | 加载 `./build/bpf/packet_trace.bpf.o`，挂载 fentry，消费 `pkt_events` ringbuf；不在 `all` 中 | `user/tools/rs_packet_trace_v2.c:126-163`、`Makefile:92`、`Makefile:441-446` |
| `rswitch-events` | `-m` MAC 日志、`-p` 策略日志、`-e` 错误日志默认开启、`-h` | 实际二进制来自 `user/events/event_consumer.c`；打开 `/sys/fs/bpf/rs_event_bus` | `user/events/event_consumer.c:254-337`、`user/events/event_consumer.c:121-139` |
| `rswitch-voqd` | `-i/--interfaces`、`-m/--mode`、`-p/--ports`、`-P/--prio-mask`、`-z/--zero-copy`、`-q/--sw-queues`、`-Q/--queue-depth`、`-s/--scheduler`、`-S/--stats`、`-h` | 默认 BYPASS 模式与 10 s 统计间隔；状态存放在 `/sys/fs/bpf/voqd_state_map` | `user/voqd/voqd.c:262-374`、`user/voqd/voqd.c:30-31` |
| `rswitch-telemetry` | `-p ADDR:PORT` 默认 `0.0.0.0:9090`、`-i` 秒默认 5、`-h` | 独立 HTTP 服务；只从 `-p` 解析端口，地址部分被忽略；采集线程未启动 | `user/telemetry/telemetry.c:635-704`、`user/telemetry/telemetry.c:791-831`、`user/telemetry/telemetry.c:742-758` |
| `rswitch-prometheus` | `-p PORT` 默认 9417、`-i` 刷新秒默认 5、`-h` | 绑定 `0.0.0.0`，只服务 `GET /metrics` 与 `/metrics?...` | `user/exporter/prometheus_exporter.h:8-10`、`user/exporter/prometheus_exporter.c:256-292`、`user/exporter/prometheus_exporter.c:960-999` |
| `rswitch-sflow` | `-c/--collector IP:port`、`-a/--agent-ip`、`-s/--sample-rate`、`-n/--netflow-collector`、`-h` | 默认 127.0.0.1:6343、127.0.0.1:2055、采样比 1:1000、头长 128 B，计数器每 20 s 导出 | `user/sflow/sflow_export.c:557-615`、`user/sflow/sflow_export.c:25-26`、`user/sflow/sflow_export.h:11-16` |
| `rswitch_loader` 管理相关参数 | `-i/--ifaces`、`-m/--mode`、`-p/--profile`、`--pin-namespace`、`-v`、`-h` | `--pin-namespace` 作用于非 `rs_*` 模块 Map；管理 veth 使用 profile 的 `management:` 字段 | `user/loader/rswitch_loader.c:3944-3970`、`user/loader/rswitch_loader.c:4013-4043` |

### 3.2 REST 与 WebSocket 接口

| 分组 | 方法与路径 | 契约细节 | 证据 |
|---|---|---|---|
| Auth | `POST /api/auth/login`、`POST /api/auth/logout` | 登录接收 JSON `username` 与 `password`，返回 `rs_session` Cookie；登出清除会话；登录是唯一免认证 API | `user/mgmt/mgmtd.c:6405-6412`、`user/mgmt/mgmtd.c:1000-1126` |
| System | `GET /api/system/info`、`GET /api/system/health`、`POST /api/system/reboot`、`POST /api/system/shutdown`、`GET/PUT /api/system/network` | Info 返回主机名、硬编码版本、ABI、uptime、端口数、IP、内核、CPU、内存与 profile；网络 PUT 接收 `mode`、`static_ip`、`gateway` | `user/mgmt/mgmtd.c:6417-6428`、`user/mgmt/mgmtd.c:2130-2373` |
| Ports | `GET /api/ports`、`GET /api/ports/<id>/stats`、`PUT /api/ports/<id>/config` | 读取 `rs_port_config_map` 与每 CPU `rs_stats_map`；配置更新重写 Map 条目 | `user/mgmt/mgmtd.c:6430-6435`、`user/mgmt/mgmtd.c:2410-2679` |
| Modules | `GET /api/modules`、`GET /api/modules/<name>/stats`、`POST /api/modules/<name>/reload`、`PUT /api/modules/<name>/config` | 统计来自 `rs_module_stats_map`；reload 当前只记录审计并返回 OK；配置写入 `rs_module_config_map` | `user/mgmt/mgmtd.c:6437-6444`、`user/mgmt/mgmtd.c:2837-2915` |
| VLANs | `GET /api/vlans`、`POST /api/vlans`、`PUT /api/vlans/<id>`、`DELETE /api/vlans/<id>` | 创建与更新接收 `vlan_id` 及 `tagged_ports` / `untagged_ports` 数组，并同步端口 VLAN 配置 | `user/mgmt/mgmtd.c:6446-6453`、`user/mgmt/mgmtd.c:3174-3341` |
| ACLs | `GET /api/acls`、`POST /api/acls`、`PUT /api/acls/<id>`、`DELETE /api/acls/<id>` | 规则字段为 `action`、`src_ip`、`dst_ip`、`protocol`、`src_port`、`dst_port`、`priority`；CIDR 选择 LPM Map | `user/mgmt/mgmtd.c:6455-6462`、`user/mgmt/mgmtd.c:3926-4005`、`user/mgmt/mgmtd.c:4215-4445` |
| Routes | `GET /api/routes`、`POST /api/routes`、`DELETE /api/routes/<prefix>` | 添加接收 `prefix`、`next_hop`、`interface`、`metric`；删除从 URI 路径解析前缀 | `user/mgmt/mgmtd.c:6464-6469`、`user/mgmt/mgmtd.c:4522-4652` |
| NAT | `GET /api/nat/rules`、`POST /api/nat/rules`、`GET /api/nat/conntrack` | 列表调用 `rsnatctl show`；添加拼出 `rsnatctl add <args>`，conntrack 调用 `rsnatctl conntrack`，两个 CLI 动词都不存在 | `user/mgmt/mgmtd.c:6471-6476`、`user/mgmt/mgmtd.c:4654-4746` |
| Profiles | `GET /api/profiles`、`GET /api/profiles/active`、`POST /api/profiles/apply`、`GET/PUT/DELETE /api/profiles/<name>` | 文件来自 `$RSWITCH_HOME/etc/profiles/` 或 `/etc/rswitch/profiles/`；apply 写 systemd drop-in 并重启 `rswitch` | `user/mgmt/mgmtd.c:6478-6489`、`user/mgmt/mgmtd.c:4748-4761`、`user/mgmt/mgmtd.c:4831-4920` |
| Topology | `GET /api/topology` | 读取 `/var/lib/rswitch/lldp` 下的 LLDP JSON 文件 | `user/mgmt/mgmtd.c:6491-6492`、`user/mgmt/mgmtd.c:5024-5087`、`user/topology/topology.h:9` |
| Config | `GET /api/config/snapshots`、`POST /api/config/save`、`POST /api/config/reset`、`POST /api/config/export`、`POST /api/config/snapshot`、`POST /api/config/rollback/<id>`、`GET /api/config/audit` | save 写 `<profile>.state.json` 或 `/var/lib/rswitch/running_state.json`；reset 只删除该文件；export 创建新 profile 文件 | `user/mgmt/mgmtd.c:6494-6507`、`user/mgmt/mgmtd.c:5133-5141`、`user/mgmt/mgmtd.c:5637-5703` |
| Events | `GET /api/events` | 从 SQLite 按 `severity`、`category`、`search`、`before`、`after`、`limit` 过滤，limit 最大 1000，默认 200 | `user/mgmt/mgmtd.c:6509-6510`、`user/mgmt/mgmtd.c:6305-6396` |
| DHCP snooping | `GET /api/dhcp-snooping`、`POST /api/dhcp-snooping/config`、`POST /api/dhcp-snooping/trusted-ports` | 读写 `dhcp_snoop_config_map` 与 `dhcp_trusted_ports_map`；trusted-ports 接收 `action`（`add` 或 `remove`）与 `port` | `user/mgmt/mgmtd.c:6512-6517`、`user/mgmt/mgmtd.c:6106-6303` |
| WebSocket 与静态资源 | `GET /api/ws` 与所有非 `/api` 路径 | WebSocket 需要认证并广播事件和统计；静态文件从 `web_root` 提供且不校验认证 | `user/mgmt/mgmtd.c:6539-6579`、`user/mgmt/mgmtd.c:5956-6094` |

请求补充：事件数据库行以 `events(id, timestamp, severity, category, message)` 存入 SQLite（`user/mgmt/event_db.c:48-59`）；`POST /api/config/snapshot` 接收 `description`（`user/mgmt/mgmtd.c:5862-5879`）；系统重启与关机通过 `safe_exec` 调用 `/sbin/reboot` 或 `/sbin/shutdown -h now`（`user/mgmt/mgmtd.c:2235-2259`）；网络 PUT 通过 `rs_mgmt_iface_reconfigure` 重配命名空间 IP（`user/mgmt/mgmtd.c:2315-2373`）。

### 3.3 事件总线契约

| 事件类型或范围 | 生产者与载荷 | 消费者行为 | 证据 |
|---|---|---|---|
| `0x0002-0x0005` 可观测性事件 | `RS_EVENT_OBS_SAMPLE`、`DROP`、`REDIRECT_ERR`、`PROFILE_MARK`；载荷为 `struct rs_obs_event`，通过 `RS_EMIT_SAMPLED_EVENT` 发出 | ABI 常量；实建 `rswitch-events` 不解码该范围，未构建的 `user/telemetry/rswitch-events.c` 有解码器 | `sdk/include/rswitch_abi.h:500-505`、`sdk/include/rswitch_helpers.h:698-731`、`user/telemetry/rswitch-events.c:430-556`、`Makefile:403-408` |
| `0x0101-0x0103` L2 学习 | learned、moved、aged 常量；`l2learn.bpf.c` 发出 learned 与 moved，载荷为 `mac_learn_event`（`event_type`、`ifindex`、`vlan`、`mac[6]`、`timestamp`） | `mgmtd` 回调与 `rswitch-events` 记录；解码偏移与发出的 packed 布局不一致 | `bpf/modules/l2learn.bpf.c:58-64`、`bpf/modules/l2learn.bpf.c:82-98`、`bpf/modules/l2learn.bpf.c:133-156`、`user/mgmt/mgmtd.c:2003-2016`、`user/events/event_consumer.c:34-85` |
| `0x0110` STP BPDU | `stp.bpf.c`；载荷 `stp_bpdu_event` 含帧信息与最多 128 字节 BPDU | mgmtd 与实建事件消费者都没有专用解码器，走通用事件路径 | `bpf/modules/stp.bpf.c:56-63`、`bpf/modules/stp.bpf.c:79-110` |
| `0x0120` LACP | `lacp.bpf.c`；载荷 `lacp_event` 含 partner key、状态与 selected 标记 | 供 LACP daemon 使用者与通用 ringbuf 读取者消费 | `bpf/modules/lacp.bpf.c:42-55`、`bpf/modules/lacp.bpf.c:73-101`、`user/lacpd/lacpd.c:430` |
| `0x0130` LLDP 帧 | `lldp.bpf.c`；载荷 `lldp_frame_event` 含最多 2048 字节捕获帧 | 供 `rswitch-lldpd` 消费，并用于 Portal 拓扑 JSON | `bpf/modules/lldp.bpf.c:17-19`、`bpf/modules/lldp.bpf.c:32-39`、`bpf/modules/lldp.bpf.c:79-98`、`user/lldpd/lldpd.c:467`、`user/topology/topology.h:9` |
| `0x0210` source guard 违规 | `source_guard.bpf.c`；载荷 `sg_violation_event` 含地址与 MAC | 通用 ringbuf 流，由能解码违规事件的用户态程序记录 | `bpf/modules/source_guard.bpf.c:37-44`、`bpf/modules/source_guard.bpf.c:99-115` |
| `0x0220` DHCP snooping | `dhcp_snoop.bpf.c`；载荷 `dhcp_snoop_event` 含 `msg_type`、`action`、`yiaddr`、`chaddr` | `mgmtd` 特判解码该事件并以 `dhcp` 分类持久化 | `bpf/modules/dhcp_snoop.bpf.c:61-70`、`bpf/modules/dhcp_snoop.bpf.c:116-131`、`user/mgmt/mgmtd.c:2017-2056` |
| `0x0301-0x0302` 路由事件 | `route.bpf.c`；载荷 `route_event`，对应 ARP stale 与 ICMP redirect needed 标记 | 通用 ringbuf 消费者 | `bpf/modules/route.bpf.c:52-53`、`bpf/modules/route.bpf.c:114-122`、`bpf/modules/route.bpf.c:261-277` |
| `0x0510` 采样与流表冲突 | `sflow.bpf.c` 采样事件与 `flow_table.bpf.c` 控制器事件共用该值 | `rswitch-sflow` 把任何匹配事件强转为 `sflow_sample_event`；两种载荷布局不同 | `bpf/modules/sflow.bpf.c:18`、`bpf/modules/sflow.bpf.c:43-57`、`bpf/modules/flow_table.bpf.c:32`、`user/sflow/sflow_export.c:452-466` |
| `0xFF01-0xFF02` 错误事件 | ABI 常量，对应解析错误与 Map 满 | `mgmtd` 把错误映射为 critical 严重级别；实建事件消费者映射错误范围 | `sdk/include/rswitch_abi.h:540-542`、`user/mgmt/mgmtd.c:1965-1988`、`user/events/event_consumer.c:61-63` |

### 3.4 BPF Map 与 pinned 文件

| Map 或文件 | 类型、键 -> 值 | 用途 | 证据 |
|---|---|---|---|
| `rs_meta` | `ARRAY`，`u32(0)` -> `struct rs_abi_meta` | 运行时 ABI 版本与能力发现 | `bpf/core/dispatcher.bpf.c:39-45`、`sdk/include/rswitch_abi.h:101-119` |
| `rs_event_bus` | `RINGBUF`，1 MB | 模块与用户态共享的统一事件环 | `bpf/core/uapi.h:221-225`、`sdk/include/rswitch_maps.h:182-187` |
| `rs_obs_cfg_map` | `ARRAY`，1 项 -> `struct rs_obs_cfg` | L1 采样级别、事件掩码、ppm 与 burst 上限 | `bpf/core/map_defs.h:257-263`、`sdk/include/rswitch_maps.h:272-279` |
| `rs_obs_stats_map` | `PERCPU_HASH`，65536，`rs_obs_stats_key` -> `rs_obs_stats_val` | 按端口、Stage、模块统计报文与字节 | `bpf/core/map_defs.h:265-272`、`sdk/include/rswitch_obs.h:59-73` |
| `rs_drop_stats_map` | `PERCPU_HASH`，65536，`rs_drop_stats_key` -> `rs_drop_stats_val` | 按端口、流水线、Profile、Stage、模块统计丢弃原因 | `bpf/core/map_defs.h:274-281`、`sdk/include/rswitch_obs.h:75-88` |
| `rs_hist_map` | `PERCPU_HASH`，32768，`rs_hist_key` -> `rs_hist_val` | 按指标与桶统计报文长度直方图 | `bpf/core/map_defs.h:283-290`、`sdk/include/rswitch_obs.h:90-102` |
| `rs_stage_hit_map` | `PERCPU_HASH`，8192，`rs_stage_hit_key` -> `rs_stage_hit_val` | Stage 与模块命中矩阵 | `bpf/core/map_defs.h:292-299`、`sdk/include/rswitch_obs.h:104-113` |
| `rs_diag_ringbuf` | `RINGBUF`，256 KB | 仅由 `rsdiag` 加载的 L2 诊断事件流 | `bpf/diag/diag_common.h:15-20` |
| `rs_diag_targets` | `HASH`，128，`rs_diag_target_key` -> `rs_diag_target` | Loader 注册给 `rsdiag` 的程序 ID 与 BTF 目标 | `bpf/diag/diag_common.h:22-29`、`user/loader/rswitch_loader.c:2484-2589` |
| `rs_stats_map` | `PERCPU_ARRAY`，256，ifindex -> `struct rs_stats` | 每接口 RX/TX 报文、字节、丢弃与错误计数 | `bpf/core/map_defs.h:205-225` |
| `rs_module_stats_map` | `PERCPU_ARRAY`，64，module id -> `struct rs_module_stats` | 每模块 processed、forwarded、dropped、error 计数 | `bpf/core/map_defs.h:227-245` |
| `rs_port_config_map`、`rs_vlan_map`、`rs_mac_table`、ACL Map、`route_tbl` | 固定 pin 路径上的 Hash 或 LPM Map | Portal 的端口、VLAN、MAC、ACL、路由与 DHCP 操作 | `user/mgmt/mgmtd.c:72-90`、`user/mgmt/mgmtd.c:1581-1606` |
| `sflow_config_map`、`sflow_port_config_map`、`sflow_counter_map` | `ARRAY` 1 项、`HASH` 64、`PERCPU_ARRAY` 1 | sFlow 采样配置与丢弃计数 | `user/sflow/sflow_export.h:7-9`、`bpf/modules/sflow.bpf.c:59-81` |
| `/run/rswitch/pipeline_manifest.json` | JSON 文件，schema version 1 | 入向/出向 slot、名称、Stage、prog_id、XDP 模式与接口 | `user/loader/rswitch_loader.c:3305-3448` |

### 3.5 指标、日志与流式端点

| 端点或落盘位置 | 进程与位置 | 格式与内容 | 证据 |
|---|---|---|---|
| `GET /api/events` | `rswitch-mgmtd` | 来自 SQLite 的 JSON `events` 数组，带分页与过滤 | `user/mgmt/mgmtd.c:6305-6396`、`user/mgmt/event_db.c:129-210` |
| `GET /api/ws` | `rswitch-mgmtd` | 审计/BPF 事件 JSON 帧，以及周期统计和健康/链路变化 | `user/mgmt/mgmtd.c:1906-1938`、`user/mgmt/mgmtd.c:5956-6094`、`user/mgmt/mgmtd.c:6539-6562` |
| `http://0.0.0.0:9417/metrics` | `rswitch-prometheus` | Prometheus 文本；端口、模块、VOQd、静态与 obs 指标族 | `user/exporter/prometheus_exporter.c:106-139`、`user/exporter/prometheus_exporter.c:960-999` |
| `http://0.0.0.0:9090` | `rswitch-telemetry` | 任意 HTTP 请求都返回 Prometheus 文本；包含 RX/字节、VOQd 模式/故障切换、CPU、内存、obs 配置与 top drops | `user/telemetry/telemetry.c:444-531`、`user/telemetry/telemetry.c:635-704` |
| UDP `127.0.0.1:6343` 与 `127.0.0.1:2055` | `rswitch-sflow` | sFlow 流样本与接口计数器；NetFlow v9 模板与数据 | `user/sflow/sflow_export.c:126-416`、`user/sflow/sflow_export.h:11-16` |
| `rsdiag start` 与 `dump --diag-live` 标准输出 | `rsdiag` | L2 进入、退出、丢弃、重定向、检查点与异常 | `user/tools/rsdiag.c:1038-1074`、`user/tools/rsdiag.c:1184-1462` |
| `rswitchctl dev trace` 标准输出 | `rswitchctl` | 按模块过滤的 ringbuf 事件，每个事件一行 | `user/ctl/rswitchctl_dev.c:240-275`、`user/ctl/rswitchctl_dev.c:661-703` |
| `/var/log/rswitch/audit.json` | `rswitch-mgmtd` 通过 `rs_audit_log_result` | JSON 行，含 timestamp、severity、category、action、user、success、detail | `user/audit/audit.h:7`、`user/audit/audit.c:99-136` |
| `/var/lib/rswitch/events.db` | `rswitch-mgmtd` 通过 SQLite | 持久化事件行，最多 50,000 行，每 5,000 次插入裁剪一次 | `user/mgmt/event_db.h:7-9`、`user/mgmt/event_db.c:26-127` |
| stderr 与 journald | 所有工具与守护进程通过 `rs_log` | 带级别前缀和时间戳的日志行；systemd 单元默认把 stdout/stderr 送入 journal | `user/common/rs_log.c:53-94`、`etc/systemd/rswitch-mgmtd.service:1-20`、`etc/systemd/rswitch.service:10-24` |

### 3.6 认证与请求安全

| 机制 | 实际行为 | 证据 |
|---|---|---|
| 启用方式 | `auth_enabled` 默认 0；关闭时所有 API 调用都通过 `check_auth`；传入 `-u` 或 `-P` 会强制开启认证 | `user/mgmt/mgmtd.c:1539-1543`、`user/mgmt/mgmtd.c:930-942`、`user/mgmt/mgmtd.c:6786-6793` |
| 凭据 | Profile 保存 `auth_user` 与 `auth_password`；启动时用 salt 对密码做 SHA-256 HMAC 构造哈希，OpenSSL 不可用时走自定义回退哈希；没有默认密码 | `user/mgmt/mgmtd.c:375-476`、`user/mgmt/mgmtd.c:1035-1065`、`user/mgmt/mgmtd.c:1542-1543` |
| 会话 | 登录返回由 32 个随机字节生成的 64 字符十六进制 token；内存最多保存 64 个会话；默认 3600 s 过期 | `user/mgmt/mgmtd.c:722-743`、`user/mgmt/mgmtd.c:811-898`、`user/mgmt/mgmtd.c:1547` |
| Cookie | `rs_session` 为 `Path=/; HttpOnly; SameSite=Lax`，未设置 `Secure` | `user/mgmt/mgmtd.c:1168-1172`、`user/mgmt/mgmtd.c:1120-1123` |
| 暴力破解 | 默认 5 次失败登录触发 300 s 全局锁定；锁定状态是单个全局计数，不区分源 IP | `user/mgmt/mgmtd.c:732-737`、`user/mgmt/mgmtd.c:1022-1027`、`user/mgmt/mgmtd.c:1068-1075`、`user/mgmt/mgmtd.c:1548-1549` |
| CSRF 与 CORS | 没有 CSRF token；状态变更请求依赖 SameSite=Lax；`OPTIONS` 免认证；只有 `cors_origin` 非空时才输出 CORS 头，而 profile 解析器没有对应键 | `user/mgmt/mgmtd.c:943-944`、`user/mgmt/mgmtd.c:1128-1140`、`user/mgmt/mgmtd.c:1550`、`user/mgmt/mgmtd.c:6096-6104`、`user/loader/profile_parser.c:1471-1531` |
| 静态资源 | 非 `/api` 路径在任何认证检查之前提供；只暴露无敏感信息的 HTML、CSS 与 JS | `user/mgmt/mgmtd.c:6564-6579` |
| 敏感操作 | 重启与关机除会话认证外没有服务端二次确认；Dashboard 的 `hx-confirm` 仅在客户端生效 | `user/mgmt/mgmtd.c:2235-2259`、`web/index.html:84-86` |

## 4. 数据结构

| 结构或字段 | 类型 / 大小 | 含义 | 证据 |
|---|---|---|---|
| `rs_abi_meta` | `u32 abi_major`、`u32 abi_minor`、`u32 capabilities`、`u32 reserved`、`char version[32]`；固定 48 B | Loader 写入的运行时 ABI 标识，可从 `/sys/fs/bpf/rs_meta` 读取 | `sdk/include/rswitch_abi.h:111-119`、`user/loader/rswitch_loader.c:982-1010` |
| 能力位 | `RS_CAP_USER_STAGE_RANGE` 到 `RS_CAP_QINQ_INNER_PCP_DEI`，位 0..8 | 对外宣告的平台特性；ABI major 2 内只追加不改变含义 | `sdk/include/rswitch_abi.h:68-96` |
| `rs_obs_cfg` | `u32 level`、`u32 sample_ppm`、`u64 event_mask`、`u32 burst_limit`、`u32 reserved` | L1 配置：L0/L1/L2 级别、0..1,000,000 ppm、门控掩码、每报文 burst 上限 | `sdk/include/rswitch_obs.h:43-49`、`sdk/include/rswitch_abi.h:467-473` |
| `rs_obs_stats_key` / `rs_obs_stats_val` | 键：`u32 ifindex`、`u16 rxq`、`u16 pipeline_id`、`u16 profile_id`、`u16 stage_id`、`u16 module_id`、`u8 proto`、`u8 action`；值：`u64 packets`、`u64 bytes` | 带 Stage 信息的 L0 报文与字节计数 | `sdk/include/rswitch_obs.h:59-73` |
| `rs_drop_stats_key` / `rs_drop_stats_val` | 键：`u32 ifindex`、`u16 rxq`、pipeline/profile/stage/module/reason/reserved `u16`；值：`u64 packets` | 按原因与流水线 Stage 分布的丢弃计数 | `sdk/include/rswitch_obs.h:75-88` |
| `rs_hist_key` / `rs_hist_val` | 键：`u32 ifindex`、pipeline/profile/stage/module `u16`、`u8 metric`、`u8 bucket`；值：`u64 count` | Log2 报文长度直方图，16 个桶 | `sdk/include/rswitch_obs.h:53-57`、`sdk/include/rswitch_obs.h:90-102` |
| `rs_stage_hit_key` / `rs_stage_hit_val` | 键：`u16 pipeline_id`、`profile_id`、`stage_id`、`module_id`；值：`u64 hits` | Stage 命中矩阵 | `sdk/include/rswitch_obs.h:104-113` |
| `rs_obs_event` | 自然布局 56 B：`u16 event_type`、`u16 event_len`、`u32 ifindex`、`u32 rxq`、`u64 ts_ns`、四个 `u16` 存 pipeline/profile/stage/module、`u16 pkt_len`、`u16 reason`、`u8 ip_proto`、`u8 action`、`u16 flags`、`u32 flow_hash`、`u32 saddr`、`u32 daddr`、`u16 sport`、`u16 dport` | 带采样与异常标记的 L1 事件信封 | `sdk/include/rswitch_obs.h:117-145` |
| `rs_obs_event_gate_bit` | 枚举位 0..12 | drop、pass、redirect、parse、VLAN、ACL、route、QoS、mirror、internal、user、diag 白名单门控 | `sdk/include/rswitch_obs.h:25-39` |
| `enum rs_drop_reason` | `u16` 值：0 无丢弃；1-15 parse；16-31 VLAN；32-47 ACL；48-63 routing；64-79 QoS；80-95 mirror 或 redirect；96-111 internal；128-255 user | BPF 与工具共享的规范丢弃原因分类 | `sdk/include/rswitch_abi.h:351-443` |
| `rs_ctx.reserved[12..15]` | 偏移 48..63 处的 16 字节 | 核心 obs 槽位：`RS_CTX_PIPELINE_ID`、`RS_CTX_PROFILE_ID`、`RS_CTX_OBS_BURST_USED`、`RS_CTX_OBS_FLOW_HASH` | `sdk/include/rswitch_abi.h:447-465` |
| `struct mac_learn_event` | packed：`u32 event_type`、`u32 ifindex`、`u16 vlan`、`u8 mac[6]`、`u64 timestamp` | L2 学习与迁移事件载荷 | `bpf/modules/l2learn.bpf.c:58-64` |
| `struct dhcp_snoop_event` | `u32 event_type`、`u32 ifindex`、`u8 msg_type`、`u8 action`、`u16 pad`、`__be32 yiaddr`、`u8 chaddr[6]`、`u8 pad2[2]` | DHCP snooping 观察、恶意服务器丢弃与绑定创建事件 | `bpf/modules/dhcp_snoop.bpf.c:61-70` |
| `struct sflow_sample_event` | `u32 event_type`、`u32 ifindex`、`u64 timestamp_ns`、`u32 packet_len`、`u32 captured_len`、`__be32` 形式 IP、`__be16` 端口、`u8` proto、`u8` dscp、`u16` vlan、`u8 header[256]` | sFlow 报文采样载荷 | `bpf/modules/sflow.bpf.c:43-57`、`user/sflow/sflow_export.h:32-46` |
| `struct rs_diag_event` 与 `struct rs_diag_target` | 事件：时间戳、ID、地址、stage/module/tag/reason/action；目标：prog ID、BTF ID、stage/module、hook、kind、名称 | L2 诊断载荷与挂载目标发现记录 | `sdk/include/rswitch_obs.h:164-195` |
| `struct rs_health_status` | 五个状态整数、`uptime_sec`、`last_check_ns`、16 个 128 B detail 字符串 | Watchdog 健康结果；overall 0 健康、1 降级、2 严重 | `user/watchdog/watchdog.h:9-19`、`user/watchdog/watchdog.c:568-626` |
| `struct rs_mgmt_iface_config` | parent iface、namespace、veth 名称、mode、static IP、gateway、management VLAN | 管理命名空间与接口配置 | `user/mgmt/mgmt_iface.h:11-20` |
| `struct auth_session` | token `char[65]`、`time_t created`、`time_t last_seen`、`char remote_ip[64]` | 内存中的 Portal 会话记录 | `user/mgmt/mgmtd.c:722-737` |
| `struct event_row` | `int64_t id`、`int64_t timestamp`、`char severity[16]`、`char category[32]`、`char message[512]` | SQLite 事件查询结果行 | `user/mgmt/event_db.h:11-17` |

## 5. 配置

| 键、参数或环境变量 | 默认值 | 取值与约束 | 证据 |
|---|---|---|---|
| `management.enabled` | `false` | Profile 布尔值；为 false 时 loader 与启动脚本跳过管理 veth 和 mgmtd 启动 | `user/loader/profile_parser.c:173`、`user/loader/profile_parser.c:1496-1497`、`user/loader/rswitch_loader.c:2773-2776`、`scripts/rswitch-mgmtd-start.sh:138-141` |
| `management.port` | `8080` | 1..65535；management 启用时 profile 值覆盖 `-p` | `user/loader/profile_parser.c:174`、`user/mgmt/mgmtd.c:6661-6662`、`user/mgmt/mgmtd.c:6616-6622` |
| `management.web_root` | `/usr/share/rswitch/web` | 目录路径；无效或缺失时回退到 `$RSWITCH_HOME/web` 或 `/usr/share/rswitch/web` | `user/loader/profile_parser.c:175`、`user/mgmt/mgmtd.c:6663-6684` |
| `management.use_namespace` | `false` | 布尔值；启用命名空间创建、setns 与 mDNS | `user/loader/profile_parser.c:176`、`user/loader/profile_parser.c:1502-1503`、`user/mgmt/mgmtd.c:6809-6851` |
| `management.namespace_name` | `rswitch-mgmt` | loader、启动脚本与 mgmtd 使用的命名空间名 | `user/loader/profile_parser.c:177`、`user/mgmt/mgmt_iface.h:5`、`scripts/rswitch-mgmtd-start.sh:108` |
| `management.iface_mode` | `dhcp` | `dhcp`（0）或 `static`（1） | `user/loader/profile_parser.c:178`、`user/loader/profile_parser.c:1506-1508` |
| `management.static_ip` | 空 | static 模式必填；CIDR 字符串传给 `ip addr add` | `user/loader/profile_parser.c:1509-1510`、`user/mgmt/mgmt_iface.c:498-521` |
| `management.gateway` | 空 | static 模式可选默认网关 | `user/loader/profile_parser.c:1511-1512`、`user/mgmt/mgmt_iface.c:512-519` |
| `management.mgmt_vlan` | 结构中 `0`，loader 实际按 `1` 处理 | 非零 VLAN 会作为 untagged 成员加入 `mgmt-br`；loader 把 0 映射为 1 | `user/loader/profile_parser.c:1513-1514`、`user/loader/rswitch_loader.c:2950-2952` |
| `management.auth_enabled` | `false` | 对 API 与 WebSocket 要求会话认证 | `user/loader/profile_parser.c:179`、`user/mgmt/mgmtd.c:6687` |
| `management.auth_user` | Profile 结构中为空；独立 mgmtd 默认值为 `admin` | management 启用时 profile 值覆盖默认值；使用认证时必须显式设置 | `user/loader/profile_parser.h:106`、`user/loader/profile_parser.c:1517-1518`、`user/mgmt/mgmtd.c:1541`、`user/mgmt/mgmtd.c:6688` |
| `management.auth_password` | 空 | Profile 中为明文，启动时哈希；空密码登录返回 401 | `user/loader/profile_parser.h:107`、`user/mgmt/mgmtd.c:461-476`、`user/mgmt/mgmtd.c:1035-1038` |
| `management.session_timeout` | `3600` | 秒；每次认证检查时过期 | `user/loader/profile_parser.c:180`、`user/mgmt/mgmtd.c:883-898` |
| `management.rate_limit_max_fails` | `5` | 触发锁定前的失败登录次数 | `user/loader/profile_parser.c:181`、`user/mgmt/mgmtd.c:1068-1075` |
| `management.rate_limit_lockout_sec` | `300` | 全局锁定持续时间，单位秒 | `user/loader/profile_parser.c:182`、`user/mgmt/mgmtd.c:1548-1549` |
| `mgmtd -p PORT` | `8080` | CLI 端口；`management.enabled` 为 true 时被 profile 覆盖 | `user/mgmt/mgmtd.c:6586-6591`、`user/mgmt/mgmtd.c:6616-6622` |
| `mgmtd -w WEBROOT` | `/usr/share/rswitch/web` | 静态资源目录；启用 management 时被 profile 覆盖 | `user/mgmt/mgmtd.h:7-9`、`user/mgmt/mgmtd.c:6623-6625` |
| `mgmtd -n` | 关闭 | 启用命名空间设置、setns 与 mDNS | `user/mgmt/mgmtd.c:6626-6628` |
| `mgmtd -f PROFILE` | 无 | 从 profile 加载 management、模块与 DHCP snooping；失败退出码 1 | `user/mgmt/mgmtd.c:6629-6631`、`user/mgmt/mgmtd.c:6649-6659` |
| `mgmtd -u USER`、`-P PASS` | 无 | 在 profile 加载后覆盖凭据并强制 `auth_enabled=1` | `user/mgmt/mgmtd.c:6632-6641`、`user/mgmt/mgmtd.c:6786-6793` |
| `RSWITCH_HOME`、`RSWITCH_PROFILE`、`RSWITCH_INTERFACES` | `/opt/rswitch`、单元中的 profile 默认值、单元中的接口列表 | 定位构建产物、Web 根目录、Profile 与 loader 接口 | `user/loader/rswitch_loader.c:152-160`、`user/mgmt/mgmtd.c:6670-6674`、`scripts/rswitch-mgmtd-start.sh:12-20`、`etc/systemd/rswitch-mgmtd.service:9-13` |
| `MGMT_NAMESPACE`、`MGMT_NS_TIMEOUT` | `rswitch-mgmt`、服务 60 s、脚本 10 s | 覆盖启动脚本的命名空间名与等待超时 | `scripts/rswitch-mgmtd-start.sh:12-14`、`scripts/rswitch-mgmtd-start.sh:136-171`、`etc/systemd/rswitch-mgmtd.service:11-12` |
| `--pin-namespace` 与 `settings.map_pin_namespace` | 无 | CLI 覆盖 profile；把非 `rs_*` 模块 Map pin 到 `/sys/fs/bpf/<ns>/` 下 | `user/loader/rswitch_loader.c:3952`、`user/loader/rswitch_loader.c:4013-4043` |
| `rs_diag` 编译期对象路径 | `./build/bpf/diag_*.bpf.o` | 硬编码相对路径；必须在仓库根运行且提前构建诊断对象 | `user/tools/rsdiag.c:23-27`、`Makefile:148-153` |
| `rswitch-prometheus -p`、`-i` | 端口 `9417`、刷新 `5` s | 端口 1..65535，刷新 > 0；绑定 `0.0.0.0` | `user/exporter/prometheus_exporter.h:8-10`、`user/exporter/prometheus_exporter.c:256-292`、`user/exporter/prometheus_exporter.c:1016-1019` |
| `rswitch-telemetry -p`、`-i` | `0.0.0.0:9090`、`5` s | `-p` 保存完整绑定串但服务只使用 `:` 后面的端口；`-i` 供未启动的采集线程使用 | `user/telemetry/telemetry.c:654-663`、`user/telemetry/telemetry.c:791-831`、`user/telemetry/telemetry.c:742-758` |
| `rswitch-sflow --collector`、`--netflow-collector`、`--sample-rate`、`--agent-ip` | `127.0.0.1:6343`、`127.0.0.1:2055`、`1000`、`127.0.0.1` | 采样比 1:N；头长最大 256 B；配置写入 `sflow_config_map` | `user/sflow/sflow_export.c:557-658`、`user/sflow/sflow_export.c:520-537`、`user/sflow/sflow_export.h:11-16` |
| `rswitch-voqd` 参数 | 模式 `bypass`、`num_ports 4`、统计间隔 10 s、队列深度 1024、prio mask 0 | 状态 Map `/sys/fs/bpf/voqd_state_map`；ringbuf `/sys/fs/bpf/voq_ringbuf` | `user/voqd/voqd.c:30-31`、`user/voqd/voqd.c:262-374` |

## 6. 生命周期与失败处理

| 步骤 | 组件 | 行为 | 证据 |
|---|---|---|---|
| 1 | `rswitch_loader` | 安装信号处理，初始化 lifecycle 状态，提升 memlock 限制，创建 bpffs pin 目录，发送 `STATUS=Loading BPF pipeline...` | `user/loader/rswitch_loader.c:4127-4143` |
| 2 | `rswitch_loader` | 发现并加载核心与 profile 模块，写入 Map，注册诊断目标，写流水线清单，应用 aux hook | `user/loader/rswitch_loader.c:4146-4257`、`user/loader/rswitch_loader.c:4229` |
| 3 | `rswitch_loader` | 当 profile 启用 management 与命名空间时调用 `setup_mgmt_veth`，创建 `mgmt-br` / `mgmt0`，注册 Map 与 devmap，挂载 dispatcher | `user/loader/rswitch_loader.c:4259-4262`、`user/loader/rswitch_loader.c:2927-3195` |
| 4 | `rswitch_loader` | 当 profile 启用 VOQd 时启动 VOQd，发送 `READY=1`，进入主循环，并每 10 s 检查 VOQd 存活 | `user/loader/rswitch_loader.c:4266-4273`、`user/loader/rswitch_loader.c:4285-4310` |
| 5 | `rswitch-mgmtd` 启动脚本 | 检查 profile `management.enabled`，按需等待命名空间并启动 DHCP 客户端，然后 `exec nsenter ... rswitch-mgmtd -f PROFILE -n`；命名空间未就绪时以 mgmtd 自管理模式在根命名空间启动 | `scripts/rswitch-mgmtd-start.sh:135-178` |
| 6 | `rswitch-mgmtd` | 解析 CLI 与 profile，应用认证覆盖与哈希，初始化日志与审计，注册信号处理 | `user/mgmt/mgmtd.c:6610-6807` |
| 7 | `rswitch-mgmtd` | 创建或校验命名空间，获取 IP，打开 pinned Map，清理陈旧端口配置，加载运行状态，启动事件总线消费者，打开 SQLite 事件库 | `user/mgmt/mgmtd.c:6809-6835` |
| 8 | `rswitch-mgmtd` | 进入命名空间，初始化 Mongoose，监听 `http://0.0.0.0:<port>`，启动 mDNS，添加 WS 定时器，进入 manager 轮询循环 | `user/mgmt/mgmtd.c:6843-6879` |
| 9 | 关闭 | `SIGINT` 或 `SIGTERM` 清除运行标志；loader 发送 `STOPPING=1`，按配置保存 lifecycle 状态，停止 VOQd，清理授权与 veth；mgmtd 释放 manager，关闭 DB、事件总线、Map，并按所有权销毁 veth | `user/mgmt/mgmtd.c:1178-1182`、`user/mgmt/mgmtd.c:6881-6888`、`user/loader/rswitch_loader.c:4288-4295`、`user/loader/rswitch_loader.c:3794-3822` |

| 失败或条件 | 响应 | 证据 |
|---|---|---|
| Loader 清单写入失败 | 仅告警，loader 继续运行 | `user/loader/rswitch_loader.c:4251-4253` |
| 管理 veth 设置失败 | 仅告警，数据面在无管理面的情况下继续运行 | `user/loader/rswitch_loader.c:4259-4262` |
| VOQd 启动失败 | 仅告警，快速路径继续运行 | `user/loader/rswitch_loader.c:4266-4271` |
| mgmtd profile 加载失败 | 记录错误并退出 1 | `user/mgmt/mgmtd.c:6649-6659` |
| pinned Map 缺失 | `map_try_open` 告警；`mgmtd_maps_ensure` 每次调用重试；端点返回 503 或空数组 | `user/mgmt/mgmtd.c:1569-1579`、`user/mgmt/mgmtd.c:1672-1675`、`user/mgmt/mgmtd.c:2427-2430` |
| 事件总线不可用 | 告警且不创建消费者线程；Portal 继续运行但没有实时 ringbuf 事件 | `user/mgmt/mgmtd.c:2087-2113` |
| 事件数据库不可用 | 仅告警；事件不持久化 | `user/mgmt/mgmtd.c:6834-6835` |
| 监听绑定失败 | 释放 manager，关闭 DB、事件总线、Map，若 veth 非 loader 托管则销毁，退出 1 | `user/mgmt/mgmtd.c:6856-6865` |
| 进入命名空间失败 | 告警；Portal 继续运行，但可能无法通过管理 IP 访问 | `user/mgmt/mgmtd.c:6843-6851` |
| 认证失败 | 返回 HTTP 401；连续失败返回 HTTP 429 与 `retry_after`，直到锁定结束 | `user/mgmt/mgmtd.c:959-978`、`user/mgmt/mgmtd.c:1022-1027`、`user/mgmt/mgmtd.c:1068-1075` |
| Profile 应用 | 写 systemd drop-in，并通过 `systemd-run` 调度 `systemctl restart rswitch`；接口返回 restarting | `user/mgmt/mgmtd.c:4831-4920` |
| VOQd 心跳超时 | 状态 Map 驱动自动故障切换到 BYPASS；VOQd 退出清理时也写 BYPASS | `user/voqd/state_ctrl.c:314-343`、`user/voqd/voqd.c:547-576` |
| 导出器 Map 缺失 | `rswitch-prometheus` 每个 Map 只告警一次并在后续抓取重试；缺失 Map 导致部分指标 | `user/exporter/prometheus_exporter.c:302-322`、`user/exporter/prometheus_exporter.c:899-924` |
| sFlow 必需 Map 缺失 | 记录错误，释放资源并退出 1 | `user/sflow/sflow_export.c:645-654` |
| Watchdog 不健康 | 记录降级或严重细节；带 `-r` 时尝试恢复；健康周期内发送 `WATCHDOG=1` | `user/watchdog/watchdog.c:568-626`、`user/watchdog/watchdog.c:782-848` |

| Systemd 单元 | 类型与就绪方式 | 行为 | 证据 |
|---|---|---|---|
| `rswitch.service` | `Type=notify`、`NotifyAccess=all` | 等待 loader READY，拉起 mgmtd、命名空间 sshd、killswitch，失败时触发 failsafe | `etc/systemd/rswitch.service:1-27` |
| `rswitch-mgmtd.service` | `Type=simple` | `BindsTo` rswitch，以 60 s 命名空间超时运行启动脚本，失败重启；mgmtd 不发送 sd_notify | `etc/systemd/rswitch-mgmtd.service:1-20` |
| `rswitch-mgmt-sshd.service` | `Type=simple` | 最多等待 30 s 的命名空间，然后在 `rswitch-mgmt` 中运行 sshd | `etc/systemd/rswitch-mgmt-sshd.service:1-15` |
| `rswitch-watchdog.service` | `Type=notify`、`WatchdogSec=30` | 运行 `rswitch-watchdog -i 10 -r`，发送 READY 与 WATCHDOG 通知 | `etc/systemd/rswitch-watchdog.service:1-16`、`user/watchdog/watchdog.c:813-840` |
| `rswitch-killswitch.service` | `Type=simple` | 带 key 文件运行 killswitch watchdog，失败重启 | `etc/systemd/rswitch-killswitch.service:1-16` |
| `rswitch-failsafe.service` | `Type=oneshot`、`RemainAfterExit=yes` | rswitch 失败时拉起 fail-safe bridge | `etc/systemd/rswitch-failsafe.service:1-12` |
| `rswitch-dev.service`、`rswitch-dev-deploy.service` | `Type=forking` 与 `Type=oneshot` | 开发辅助单元，硬编码 `/home/kylecui/dev/rswitch` 与 `/opt/rswitch-src` 路径 | `etc/systemd/rswitch-dev.service:1-28`、`etc/systemd/rswitch-dev-deploy.service:1-19` |

## 7. 可观测性

L0 仪表始终开启：模块调用 `RS_OBS_STAGE_HIT`、`RS_RECORD_DROP` 与 `RS_OBS_FINAL_ACTION` 更新每 CPU Map（`sdk/include/rswitch_helpers.h:452-593`）。Loader 把 `rs_obs_cfg_map` 初始化为 level 0（仅 L0）、sample 1,000 ppm、掩码 `0xFFFF`、burst 4（`user/loader/rswitch_loader.c:2592-2622`）。L1 采样在预留 `rs_event_bus` 前依次检查门控白名单、模块专属 ppm 缩放、丢弃或异常覆盖、burst 计数（`sdk/include/rswitch_helpers.h:598-731`）。L2 诊断使用独立 ring buffer，目标通过 `rs_diag_targets` 发现，`rsdiag start` 打开 `bpf/diag` 对象，重定向 fentry/fexit 程序，挂载并流式输出事件（`user/tools/rsdiag.c:1184-1462`）。

| 观测面 | 数据产物 | 细节 | 证据 |
|---|---|---|---|
| 流水线 ABI 与清单 | `/sys/fs/bpf/rs_meta`、`/run/rswitch/pipeline_manifest.json` | ABI 2.2、能力掩码、版本字符串；入向与出向 slot、模块名、Stage、程序 ID、接口与 XDP 模式 | `user/loader/rswitch_loader.c:982-1010`、`user/loader/rswitch_loader.c:3305-3448`、`sdk/include/rswitch_abi.h:56-96` |
| `rswitch-prometheus` 指标族 | Counter 与 Gauge | `rswitch_port_rx/tx_packets_total`、字节、drop/error；`rswitch_module_packets_*` 与字节；`rswitch_voqd_mode`、`rswitch_voqd_queue_depth`；`rswitch_mac_table_entries`、`rswitch_vlan_count`、`rswitch_uptime_seconds`、`rswitch_info`；`rswitch_obs_stage_packets_total`、`rswitch_obs_stage_bytes_total`、`rswitch_drop_reason_total`、`rswitch_profile_stage_hit_total`、`rswitch_obs_config` | `user/exporter/prometheus_exporter.c:106-139`、`user/exporter/prometheus_exporter.c:766-897` |
| `rswitch-telemetry` 指标族 | Counter 与 Gauge | `rswitch_rx_packets`、`rswitch_rx_bytes`、`rswitch_voqd_mode`、`rswitch_voqd_failovers`、`rswitch_cpu_percent`、`rswitch_memory_mb`、`rswitch_obs_config_level`、`rswitch_obs_config_sample_ppm`、`rswitch_obs_config_event_mask`、`rswitch_obs_config_burst_limit`、`rswitch_top_drop_packets` | `user/telemetry/telemetry.c:444-531` |
| 事件流 | `rs_event_bus` | 多个读者都会收到同样的事件；`mgmtd` 持久化审计与 BPF 事件行并通过 `/api/ws` 广播；`rswitch-events`、`rswitch-sflow` 与 `rswitchctl dev trace` 是额外消费者 | `user/mgmt/mgmtd.c:2087-2113`、`user/events/event_consumer.c:121-139`、`user/sflow/sflow_export.c:645-659`、`user/ctl/rswitchctl_dev.c:661-703` |
| 事件与审计持久化 | SQLite 与 JSON | `events.db` 保留最新 50,000 行并批量裁剪；`audit.json` 追加转义 JSON 行，并可按时间戳归档轮转 | `user/mgmt/event_db.h:7-9`、`user/mgmt/event_db.c:81-127`、`user/audit/audit.c:99-136`、`user/audit/audit.c:309-332` |
| 健康检查与 watchdog | `rs_health_status`、JSON | 检查 pinned 程序、Map 可读性、VOQd 进程、计数器增长与模块陈旧；总分 0、1、2；mgmtd `/api/system/health` 与 `rswitchctl health` 共用同一检查器 | `user/watchdog/watchdog.c:568-672`、`user/mgmt/mgmtd.c:2214-2233`、`user/ctl/rswitchctl.c:1813-1848` |
| L2 诊断转储 | 标准输出表格 | `dump --view matrix`、`--view reason`、`--view diff` 与 `--diag-live` 读取 `rs_stage_hit_map`、`rs_drop_stats_map` 与 `rs_diag_ringbuf` | `user/tools/rsdiag.c:760-1173` |
| 日志 | stderr 与 journald，以及审计 JSON | `rs_log` 输出级别、本地时间戳、组件、文件、行号与消息；`rs_log_set_output` 可重定向；mgmtd 没有专用持久文本日志 | `user/common/rs_log.c:53-94`、`etc/systemd/rswitch-mgmtd.service:1-20` |
| 可观测性自身的监控 | Portal 与 watchdog 内部 | 健康状态变化与端口链路变化只在 `ws_timer_fn` 中检测，且没有 WebSocket 客户端时立即返回；ringbuf reserve 失败没有全局计数 | `user/mgmt/mgmtd.c:5956-6094`、`sdk/include/rswitch_helpers.h:715-721` |

## 8. 测试

| 测试 | 范围 | 命令 / 位置 | 预期结果 |
|---|---|---|---|
| 单元测试构建与解析检查 | Unit | `make test` 构建模块测试与 `test_profile_parser`；`test_profile_parser.c` 断言 `l3-full.yaml` 的 `management.enabled=1` 与 `management.port=8080` | 构建成功；解析断言通过 | `Makefile:633`、`test/unit/test_profile_parser.c:195-224` |
| 单元测试运行器 | Unit | `sudo ./test/unit/run_tests.sh` 停止 rswitch，运行 12 个模块二进制，随后恢复服务 | 所有 BPF 模块单元测试通过；该运行器不调用 profile parser 二进制 | `test/unit/run_tests.sh:16-41`、`test/unit/run_tests.sh:57-110` |
| rsvlanctl QinQ 冒烟测试 | CLI 与 Map 集成 | `make test-qinq-cli` -> `test/integration/test_rsvlanctl_qinq.sh` | 使用隔离 netns 与 bpffs；QinQ 设置、显示、删除与 Map 命令校验 Map 内容 | `Makefile:620-624`、`test/integration/test_rsvlanctl_qinq.sh:1-25` |
| 流水线 Map 集成测试 | 集成 | `test/integration/test_pipeline.sh` | Dispatcher 加载成功，pinned Map `rs_ctx_map`、`rs_progs`、`rs_prog_chain`、`rs_event_bus`、`rs_port_config_map`、`rs_stats_map` 存在 | `test/integration/test_pipeline.sh:36-59` |
| 遥测演示脚本 | 手动冒烟，无断言 | `scripts/test_qos_telemetry.sh` 在 127.0.0.1:9090 启动 `rswitch-telemetry` 并运行 `rswitch-events --help` | 仅人工观察 | `scripts/test_qos_telemetry.sh:8-22` |
| 自动化覆盖缺口 | Unit 与集成 | `make test` 目标只覆盖模块与 profile parser | 没有自动化测试覆盖 mgmtd HTTP、认证、WebSocket、SQLite 持久化、rsdiag、rswitch-prometheus、rswitch-sflow、rswitch-events 或 rswitch-voqd 守护进程 | `Makefile:633-635` |

完整测试清单与 CI 矩阵见第 09 篇文档。

## 9. 已知限制

- 旧版 `Event_Bus_Architecture.md` 描述 16 MB ring buffer 与更早的事件结构、枚举；当前源码在 `bpf/core/uapi.h:221-225` 定义 1 MB 的 `rs_event_bus`，规范事件范围在 `sdk/include/rswitch_abi.h:507-542`。
- 旧版 `OBSERVABILITY.md` 把 `rs_obs_stats_map` 写成 `PERCPU_ARRAY` 且每个值包含四个计数器；当前 Map 是 `PERCPU_HASH`，键为 `rs_obs_stats_key`，值只有 `packets` 与 `bytes`（`bpf/core/map_defs.h:265-272`、`sdk/include/rswitch_obs.h:59-73`）。其丢弃原因区间与 Prometheus 指标名也与 `sdk/include/rswitch_abi.h:351-443` 和 `user/exporter/prometheus_exporter.c:106-139` 不同。
- 旧版 `CLI_Reference.md` 记录了不存在的命令：`rswitchctl mac-table`、`mac-add`、`mac-del`、`show-events`、`stats`；`rsvlanctl add` 与 `del`；`rsaclctl add` 与 `del`；`rsqosctl stats`、`queues`、`set-prio`。实际分发见 `user/ctl/rswitchctl.c:2188-2320`、`user/tools/rsvlanctl.c:947-1001`、`user/tools/rsaclctl.c:1962-2030` 与 `user/tools/rsqosctl.c:503-521`。
- 旧版 CLI 文档列出的 `scripts/unpin_maps.sh`、`tools/scripts/all/disable_vlan_offload.sh` 与 `tools/scripts/all/promisc_switch.sh` 在源码树中不存在；`scripts/` 中提供的是 `unload.sh`、`promisc_switch_generic.sh` 等改名脚本。
- 旧版 `Management_Portal.md` 写 `web_root` 默认值为 `./web`；Profile 默认值在 `user/loader/profile_parser.c:175` 为 `/usr/share/rswitch/web`，无效时回退到 `$RSWITCH_HOME/web` 或 `/usr/share/rswitch/web`（`user/mgmt/mgmtd.c:6665-6684`）。其页面列表遗漏了 `web/` 中实际存在的 `dhcp.html`、`network.html` 与 `profiles.html`（`web/dhcp.html:176`、`web/network.html:165`、`web/profiles.html:200-220`）。
- 旧版 `Management_Portal_Guide.md` 称 WebSocket 日志来自 `rswitch-events`；实际由 `rswitch-mgmtd` 自己在线程中消费 `rs_event_bus` 并提供 `/api/ws`（`user/mgmt/mgmtd.c:2077-2113`、`user/mgmt/mgmtd.c:6539-6562`）。
- Portal 认证基于会话 Cookie，而非 HTTP Basic，尽管注释与帮助文本仍提到 Basic auth（`user/mgmt/mgmtd.c:6594-6595`、`user/loader/profile_parser.h:105`）。系统没有 CSRF token，Cookie 缺少 `Secure`，锁定状态对所有客户端全局生效，静态资源不校验认证（`user/mgmt/mgmtd.c:943-944`、`user/mgmt/mgmtd.c:1128-1172`、`user/mgmt/mgmtd.c:6564-6579`）。
- 仓库自带的管理 Profile 含示例凭据 `admin` / `rswitch`（`etc/profiles/l2-simple-managed.yaml:57-59`、`etc/profiles/l3-full.yaml:76-78`、`etc/profiles/all.yaml:92-94`）；这些是示例配置，部署前应修改。
- `POST /api/modules/<name>/reload` 只写审计并返回 OK，并不触发热重载（`user/mgmt/mgmtd.c:2837-2856`）。
- NAT Portal 处理函数没有接到真实 CLI 动词：`POST /api/nat/rules` 执行 `rsnatctl add <args>`，`GET /api/nat/conntrack` 执行 `rsnatctl conntrack`，两者在 `user/tools/rsnatctl.c:604-627` 中都不存在。
- `POST /api/config/reset` 只删除状态文件并提示调用者重启 mgmtd，不重置 BPF 状态（`user/mgmt/mgmtd.c:5637-5653`）。`POST /api/profiles/apply` 依赖 `systemd-run`、`nsenter`、shell 重定向与 systemd drop-in（`user/mgmt/mgmtd.c:4831-4920`）。
- `rswitch-mgmtd` 系统信息返回硬编码版本 `1.0.0`，不是 2.2.0（`user/mgmt/mgmtd.c:2200-2211`）；ABI 字段来自编译期宏，不读取 `rs_meta`。
- `rswitchctl show-abi` 只读编译期宏，不打开 `/sys/fs/bpf/rs_meta`（`user/ctl/rswitchctl.c:1332-1339`）；`rswitchctl show-pipeline` 读取 `rs_progs`，不读 `/run/rswitch/pipeline_manifest.json`（`user/ctl/rswitchctl_extended.c:95-137`）。清单只由 loader 写入与删除（`user/loader/rswitch_loader.c:3305-3458`）。
- `rswitchctl dev trace` 通过猜测的 `dev_event_header` 或事件类型映射过滤事件，而模块事件载荷有各自的布局（`user/ctl/rswitchctl_dev.c:240-275`、`bpf/modules/l2learn.bpf.c:58-64`）。
- `rsdiag` 硬编码 `./build/bpf/diag_dispatcher.bpf.o`、`diag_egress.bpf.o` 与 `diag_kernel.bpf.o`（`user/tools/rsdiag.c:25-27`），且 `make all` 不包含 `DIAG_OBJS`（`Makefile:87-92`）；必须显式构建诊断对象后 `rsdiag start` 才能工作。
- `rs_packet_trace` v1 定义了缺少 64 字节 reserved 尾部的陈旧局部 `rs_ctx`（`user/tools/rs_packet_trace.c:46-70` 对比 `bpf/core/uapi.h:89-126`），而 `rs_ctx_map` 存放的是完整结构，Map 查询可能写越界局部缓冲区。`rs_packet_trace_v2` 也不在 `all` 中（`Makefile:441-446`）。
- 实建 `rswitch-events` 使用 `event_consumer.c` 的处理结构，与模块实际发出载荷不匹配（`user/events/event_consumer.h:21-57` 对比 `bpf/modules/l2learn.bpf.c:58-64`），并且 `-e` 选项注册的是 MAC 处理器而非错误处理器（`user/events/event_consumer.c:305-315`）。单独的 `user/telemetry/rswitch-events.c` 不参与构建，打开的是不存在的 `/sys/fs/bpf/rs_event_ringbuf`（`user/telemetry/rswitch-events.c:720`）。
- `mgmtd` 的 MAC 事件解码器读取 `mac`、`vlan` 与 `ifindex` 的偏移与 `struct mac_learn_event` 不一致（`user/mgmt/mgmtd.c:2003-2016` 对比 `bpf/modules/l2learn.bpf.c:58-64`），因此 Portal 的 MAC 事件详情字段会错位。
- 事件类型 `0x0510` 同时定义给 `sflow_sample_event`（`bpf/modules/sflow.bpf.c:18`、`user/sflow/sflow_export.h:11`）与 `flow_controller_event`（`bpf/modules/flow_table.bpf.c:32`）；`rswitch-sflow` 会把任何 `0x0510` 事件强转为 sFlow 结构（`user/sflow/sflow_export.c:452-466`）。
- `rswitch-telemetry` 打开 `rs_obs_stats_map` 与 `rs_hist_map` 后不读取就直接关闭（`user/telemetry/telemetry.c:408-414`），HTTP 服务忽略请求方法与路径（`user/telemetry/telemetry.c:679-699`），`collection_thread` 从未启动（`user/telemetry/telemetry.c:742-758`），Kafka 导出未实现（`user/telemetry/telemetry.c:751-755`、`user/telemetry/telemetry.c:777-787`）。
- `rswitch-prometheus` 不读取 `rs_hist_map`，直方图仍未导出（`user/exporter/prometheus_exporter.c:66-102`、`user/exporter/prometheus_exporter.c:106-139`）。
- `mgmtd` 的健康状态变化检测、周期统计事件与端口链路变化事件都在 `ws_timer_fn` 中运行，而 `mgmtd_ws_client_count` 为零时该函数提前返回（`user/mgmt/mgmtd.c:5956-5972`、`user/mgmt/mgmtd.c:5998-6094`）。
- `rswitch-mgmtd.service` 使用 `Type=simple`，mgmtd 不发送 `sd_notify`（`etc/systemd/rswitch-mgmtd.service:8`）；loader 通过 `rs_sd_notify` 发送 `READY=1` 与 `STOPPING=1`（`user/loader/rswitch_loader.c:143-150`、`user/loader/rswitch_loader.c:4273`、`user/loader/rswitch_loader.c:4292`），watchdog 通过手写 socket 发送 `READY=1` / `WATCHDOG=1`（`user/watchdog/watchdog.c:675-712`、`user/watchdog/watchdog.c:816-840`），因此旧文档中“sd_notify planned”表述已过时，但 mgmtd 自身仍是 simple 服务。
- `rswitch-dev.service` 硬编码 `/home/kylecui/dev/rswitch` 路径（`etc/systemd/rswitch-dev.service:12-26`），不适合作为打包单元。
- 事件数据库持久化是尽力而为模式；SQLite 打开失败只记录告警（`user/mgmt/mgmtd.c:6834-6835`）。写入每 5,000 次裁剪到 50,000 行（`user/mgmt/event_db.h:7-9`、`user/mgmt/event_db.c:81-127`）。

## 10. 参考

- 被本规范取代的历史文档（见 `SUPERSEDED_MAP.md`）：`docs/deployment/Management_Portal.md`、`docs/usage/Management_Portal_Guide.md`、`docs/development/OBSERVABILITY.md`、`docs/usage/CLI_Reference.md`、`docs/paperwork/Event_Bus_Architecture.md`。
- 源码文件：`user/mgmt/mgmtd.c`、`user/mgmt/mgmt_iface.c`、`user/mgmt/event_db.c`、`user/mgmt/mongoose.c`、`web/`、`user/tools/`、`user/ctl/`、`user/exporter/prometheus_exporter.c`、`user/telemetry/telemetry.c`、`user/telemetry/rswitch-events.c`、`user/events/event_consumer.c`、`user/sflow/sflow_export.c`、`user/voqd/voqd.c`、`user/loader/rswitch_loader.c`、`bpf/diag/`、`sdk/include/rswitch_obs.h`、`sdk/include/rswitch_maps.h`、`sdk/include/rswitch_abi.h`、`etc/systemd/`、`Makefile`。
- 运行时发现与测试：`docs/development/ABI_POLICY.md`、`docs/development/MAP_PINNING.md`、`test/integration/test_pipeline.sh`、`test/integration/test_rsvlanctl_qinq.sh`、`test/unit/test_profile_parser.c`、`docs/spec/en/09-TESTING-AND-VERIFICATION.md`。
- Backlog 输入：`docs/backlog/platform-backlog.md`、`docs/backlog/api-backlog.md`、`docs/backlog/product-backlog.md`、`docs/backlog/ecosystem-backlog.md`。
