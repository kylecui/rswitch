# 08. 部署与运维（`2.2.0`）

> **权威基线**：`VERSION = 2.2.0`（`f25a15d`）
> **主要源码边界**：`Makefile`、`scripts/install.sh`、`scripts/uninstall.sh`、`scripts/build.sh`、`scripts/load.sh`、`scripts/unload.sh`、`scripts/hot-reload.sh`、`scripts/rswitch-init.sh`、`scripts/setup_veth_egress.sh`、`scripts/rswitch-mgmtd-start.sh`、`scripts/rswitch_start.sh`、`scripts/verify_pin_paths.sh`、`scripts/setup_nic_queues.sh`、`scripts/rswitch-failsafe.sh`、`etc/systemd/*.service`、`etc/profiles/*.yaml`、`user/loader/rswitch_loader.c`、`user/watchdog/watchdog.c`、`user/mgmt/mgmtd.c`、`user/mgmt/mgmt_iface.c`、`user/voqd/voqd.c`
>
> **唯一数据源**：当前仓库源码（`file:line`）；历史文档映射见 `docs/spec/SUPERSEDED_MAP.md`。

---

**证据约定**：源码引用使用行内 `path/to/file.c:123` 或区间 `path/to/file.c:123-145`。每条行为结论都必须可追溯到当前源码树；若代码与历史文档冲突，以源码与本规范为准。

## 1. 概述

rSwitch 的部署方式是源码构建后由 YAML profile 驱动 loader 启动，生产环境通常由 systemd 托管。Loader 打开并 pin 核心 Map，按 profile 加载 ingress 与 egress BPF 对象，写入 Map 配置，向 `--ifaces` 挂载 XDP，写出运行时 manifest，按需创建管理 veth 与 namespace，并按需以子进程启动 VOQd。生产 service unit 在此基础上增加 `sd_notify` 就绪通知、失败后的 failsafe bridge、包含 SSH 与 HTTP Portal 的管理 namespace、killswitch 守护进程，以及带 systemd watchdog ping 的可选健康 watchdog。

| 层面 | 当前契约 | 证据 |
|---|---|---|
| 构建 | `make vmlinux` 后执行 `make`，在 `build/` 生成二进制与 BPF 对象 | `Makefile:92`、`Makefile:127-146` |
| 安装 | `make install` 安装到 `/opt/rswitch`；`install.sh` 完成构建、安装、unit 生成与启动 | `Makefile:671-725`、`scripts/install.sh:308-402`、`scripts/install.sh:490-721` |
| 运行 | `rswitch_loader --profile <yaml> --ifaces <list>`；`--ifaces` 必填 | `user/loader/rswitch_loader.c:4058-4110` |
| 服务管理 | `rswitch.service` 使用 `Type=notify`，loader 发送 `READY=1`、`STOPPING=1` | `etc/systemd/rswitch.service:11`、`user/loader/rswitch_loader.c:143-150`、`user/loader/rswitch_loader.c:4273`、`user/loader/rswitch_loader.c:4292` |
| 管理面 | `mgmt-br` 加入 XDP 流水线；`mgmt0` 位于 `rswitch-mgmt`，支持 DHCP 或静态地址，Portal 监听 8080 | `user/loader/rswitch_loader.c:2927-3195`、`user/mgmt/mgmtd.c:6797-6872` |
| QoS | VOQd 支持 `bypass`、`shadow`、`active`；profile 中 `voqd_config.enabled` 为真时由 loader 启动 | `user/voqd/voqd.c:266-318`、`user/loader/rswitch_loader.c:3532-3608`、`user/loader/rswitch_loader.c:4266-4271` |

## 2. 架构

```mermaid
flowchart LR
    SRC["source tree"] --> BUILD["make vmlinux / make"]
    BUILD --> INSTALL["make install or scripts/install.sh"]
    INSTALL --> UNITS["/etc/systemd/system + /opt/rswitch"]
    UNITS --> INIT["rswitch-init.sh prepare / start"]
    INIT --> LOADER["rswitch_loader --profile --ifaces"]
    LOADER --> BPF["pins + XDP attach + manifest + rs_meta"]
    LOADER --> MGMT["mgmt-br / mgmt0 + rswitch-mgmt"]
    MGMT --> MGMTD["rswitch-mgmtd :8080"]
    LOADER --> VOQD["rswitch-voqd child process"]
    LOADER --> NOTIFY["sd_notify READY / STOPPING"]
    NOTIFY --> SYSTEMD["systemd rswitch.service"]
    SYSTEMD --> WATCH["rswitch-watchdog and rswitch-failsafe"]
```

### 2.1 构建与安装产物

| 产物 | 安装或运行位置 | 契约 | 证据 |
|---|---|---|---|
| Loader 与工具 | `build/rswitch_loader`、`hot_reload`、`rswitchctl`、`rsvlanctl`、`rsaclctl`、`rsqosctl`、`rsvoqctl`、`rswitch-mgmtd`、`rswitch-voqd`、`rswitch-watchdog`、`rs-killswitch-watchdog`、`rswitch-prometheus`、`rsdiag` | 由 `all` 构建；install 复制指定子集，并在文件存在时复制可选二进制 | `Makefile:53-92`、`Makefile:681-704` |
| BPF 对象 | `build/bpf/*.bpf.o`；安装到 `<prefix>/build/bpf/` | Dispatcher、egress core 与模块对象均从该目录发现 | `Makefile:85-88`、`Makefile:706`、`user/loader/rswitch_loader.c:152-160` |
| 默认安装根 | `/opt/rswitch` 或 `--prefix`，`--fhs` 时为 `/usr/lib/rswitch` | `INSTALL_PREFIX` 默认 `/opt/rswitch`；FHS 设置为 `/usr/lib/rswitch` | `Makefile:671`、`scripts/install.sh:29-30`、`scripts/install.sh:975-978` |
| FHS 链接 | `/etc/rswitch` 与 `/usr/share/doc/rswitch` | 对已安装 `etc/` 与 `docs/` 创建符号链接或副本，并创建 `/var/log/rswitch` | `scripts/install.sh:378-395` |
| 脚本 | `<prefix>/scripts/*.sh` | 安装器复制 init、failsafe、mgmtd start、unload、hot reload、veth、queue、detect、profile generator、installer、uninstaller、dev deploy、killswitch trigger，并标记可执行 | `Makefile:707-718`、`scripts/install.sh:373-376` |
| Profile 与 unit | `<prefix>/etc/profiles/`、`<prefix>/etc/systemd/`、`<prefix>/web/` | `make install` 复制全部 profile YAML、service 模板与 Web 资源；`install.sh` 将生效 unit 写入 `/etc/systemd/system` | `Makefile:719-723`、`scripts/install.sh:490-621` |
| SDK | `/usr/local/include/rswitch`、`lib/pkgconfig/rswitch.pc`、`share/rswitch` | `make install-sdk` 以 644 权限安装头文件、已生成的 `vmlinux.h`、pkg-config、模板与模块 Makefile | `Makefile:740-772` |
| 运行状态 | `/run/rswitch`、`/var/log/rswitch`、`/var/lib/rswitch`、`/tmp/rswitch-voqd.log`、`/etc/rswitch` | PID 文件、manifest、日志、持久化生命周期状态、VOQd 日志、killswitch key 与环境文件 | `scripts/rswitch-init.sh:11-14`、`user/loader/rswitch_loader.c:135-136`、`user/loader/rswitch_loader.c:3975-3981`、`user/loader/rswitch_loader.c:3573-3577` |

### 2.2 安装与启动顺序

| 步骤 | 行为 | 证据 |
|---|---|---|
| 预检 | `install.sh` 要求 root、kernel 5.8+、`/sys/kernel/btf/vmlinux`，对未测试架构告警，覆盖安装前停止已有 `rswitch` 与 `rswitch-mgmtd` | `scripts/install.sh:89-143` |
| 依赖 | 检测 apt、dnf 或 yum；校验 `clang`、`llvm-strip`、`make`、`gcc`、`pkg-config`；安装或构建 `bpftool` | `scripts/install.sh:146-306` |
| 构建 | 克隆 `RSWITCH_REPO`/`RSWITCH_BRANCH` 或使用 `RSWITCH_SRC`；构建 vendored `external/libbpf/src`；执行 `make vmlinux`、`make`、`make install INSTALL_PREFIX=...` | `scripts/install.sh:309-371` |
| 接口探测 | 运行 `rswitch-detect-ports.sh`；管理 NIC 默认取默认路由接口；交换口为物理 PCI Ethernet NIC，排除管理口、loopback、无线与虚拟命名 | `scripts/install.sh:405-457`、`scripts/rswitch-detect-ports.sh:28-102` |
| Profile 选择 | 交互选项为 `dumb`、`l2-unmanaged`、`l2-simple-managed`（默认）、`l3-full`、`all`；设置 `RSWITCH_PROFILE=<name>` 跳过提示并追加 `.yaml` | `scripts/install.sh:466-488` |
| Unit 生成 | 写入 `rswitch`、`rswitch-mgmtd`、`rswitch-failsafe`、`rswitch-watchdog`、`rswitch-mgmt-sshd`、`rswitch-killswitch`；重载 systemd | `scripts/install.sh:490-604`、`scripts/install.sh:606-621`、`scripts/install.sh:701-703` |
| IP 抑制 | 向 `/etc/dhcpcd.conf` 添加 `denyinterfaces`；仅当管理 NIC 不是交换口且 `systemd-networkd` 或 `NetworkManager` 活跃时加入（issue #13 防护）；写入 unmanaged `.network` 文件；清空交换口 IP | `scripts/install.sh:641-699` |
| 启用与启动 | 启用 `rswitch`、`rswitch-mgmtd`、`rswitch-mgmt-sshd`、`rswitch-killswitch`；启动 `rswitch.service`，再启动 `rswitch-mgmtd`，等待 namespace 内 DHCP 地址 | `scripts/install.sh:705-721`、`scripts/install.sh:829-894` |
| 就绪通知 | `rswitch-init.sh start` 后台启动 loader；loader 在挂载、veth 配置与 VOQd 启动后调用 `sd_notify(READY=1)` | `scripts/rswitch-init.sh:318-358`、`user/loader/rswitch_loader.c:4264-4273` |

## 3. 接口

### 3.1 Loader、安装器与辅助脚本

| 接口 | 调用方式 | 契约 | 证据 |
|---|---|---|---|
| `rswitch_loader` | `--profile <path>`、`--mode <preset>`、`--ifaces <list>`、`--pin-namespace <ns>`、`--verbose`、`--help` | 显式 profile 优先于 mode；mode 默认 `dumb`，加载 `./etc/profiles/<mode>.yaml`，缺失时回退到旧版加载全部模块；接口可为名称或 ifindex，最多 64 个 | `user/loader/rswitch_loader.c:3944-3970`、`user/loader/rswitch_loader.c:4023-4052`、`user/loader/rswitch_loader.c:4058-4110`、`user/loader/rswitch_loader.c:3915-3942` |
| `scripts/install.sh` | `-i/--interfaces`、`-m/--mgmt-nic`、`-p/--prefix`、`-f/--fhs`、`-y/--yes`；另有头部环境变量覆盖 | 六个阶段；退出码 0 成功、1 预检、2 依赖、3 构建、4 无交换口、5 安装/配置；日志写入 `/var/log/rswitch/install.log`；未设置 `RSWITCH_FORCE=1` 时交互确认 | `scripts/install.sh:7-24`、`scripts/install.sh:75-86`、`scripts/install.sh:928-988`、`scripts/install.sh:990-999` |
| `scripts/rswitch-init.sh` | `prepare`、`start`、`stop`、`reload`、`restart`、`status` | 配置 NIC 与 veth，带 PID 文件启动 loader，停止 loader 与 VOQd，卸载 BPF，销毁 veth；日志写入 `/var/log/rswitch/rswitch.log` | `scripts/rswitch-init.sh:8-14`、`scripts/rswitch-init.sh:290-390`、`scripts/rswitch-init.sh:392-478` |
| `scripts/load.sh` | `-p <profile>`、`-i <ifaces>`、`-m <mode>` | 执行 `rswitch_loader --profile ... --ifaces ... --mode ...`；其 `-m native/skb/hw` 帮助文本有误导性，因为 loader 的 `--mode` 选择 profile 预设而非 XDP 模式 | `scripts/load.sh:10-32`、`scripts/load.sh:102-103`、`user/loader/rswitch_loader.c:3949-3968` |
| `scripts/unload.sh` | 仅 root | 从所有带 xdp 的接口卸载 XDP，删除显式 pin 列表，并清理旧版 `qinq_config_map` 平铺路径或一级 namespace 路径 | `scripts/unload.sh:7-46` |
| `scripts/hot-reload.sh` | `reload <module>`、`unload <module>`、`list`、`verify [stages...]`；`-n`、`-v` | 通过 pinned 路径或 `bpftool map list` 查找 `rs_progs` FD，再调用 `build/hot_reload`；verify 默认检查 stages `20 80 90` | `scripts/hot-reload.sh:20-50`、`scripts/hot-reload.sh:66-87`、`scripts/hot-reload.sh:143-169` |
| `scripts/setup_veth_egress.sh` | `create|destroy|status`、`-p <profile>`、`-f` | 仅当 profile 启用 VOQd、`use_veth_egress` 且含 `afxdp_redirect` 模块时创建 `veth_voq_in` 与 `veth_voq_out`，除非显式覆盖；关闭 offload，设置 MTU 与 txqueue | `scripts/setup_veth_egress.sh:130-190`、`scripts/setup_veth_egress.sh:192-276`、`scripts/setup_veth_egress.sh:278-335` |
| `scripts/verify_pin_paths.sh` | 仅 root | 检查核心 Map、`rs_mac_table`、可选模块 Map、旧路径 `/sys/fs/bpf/rswitch`，并统计 `rs_` Map；缺少必需核心 Map 时失败 | `scripts/verify_pin_paths.sh:24-52`、`scripts/verify_pin_paths.sh:54-138` |
| `scripts/setup_nic_queues.sh` | `<iface> [afxdp_cpu]` | 要求至少 4 个 combined queue；将 queue 0 IRQ 固定到指定 CPU；输出调优建议；cleanup 脚本恢复 affinity | `scripts/setup_nic_queues.sh:12-17`、`scripts/setup_nic_queues.sh:49-118`、`scripts/cleanup_nic_queues.sh:42-76` |
| `scripts/rswitch-failsafe.sh` | `setup`、`teardown`、`status` | 移除 XDP，创建禁用 STP 的 `rswitch-br` bridge，将配置接口加入 bridge，从 `MAC_SOURCE_IFACE` 固定 bridge MAC，在 bridge 上启动 `dhcpcd` | `scripts/rswitch-failsafe.sh:8-12`、`scripts/rswitch-failsafe.sh:39-152` |
| `scripts/rswitch-mgmtd-start.sh` | 由 unit 以 `RSWITCH_HOME`、`RSWITCH_PROFILE`、`MGMT_NAMESPACE`、`MGMT_NS_TIMEOUT` 调用 | 管理面禁用时退出；`use_namespace=false` 时在 root namespace 启动；等待 namespace 与 `mgmt0 UP`，启动 `dhcpcd` 后尝试 `dhclient`，通过 `nsenter` 进入 namespace，或回退到自管理启动 | `scripts/rswitch-mgmtd-start.sh:12-20`、`scripts/rswitch-mgmtd-start.sh:125-178` |
| 实验室脚本 | `scripts/rswitch_start.sh`、`scripts/rswitch_diag.sh` | 硬编码 `/home/jzzn/dev/rswitch`、`enp3s0` 到 `enp5s0` 与 `rc-local.service`；不是可移植生产接口 | `scripts/rswitch_start.sh:13-15`、`scripts/rswitch_diag.sh:36`、`scripts/rswitch_diag.sh:67`、`scripts/rswitch_diag.sh:105` |

### 3.2 Systemd unit

| Unit | 类型与依赖 | 契约 | 证据 |
|---|---|---|---|
| `rswitch.service` | `Type=notify`、`NotifyAccess=all`、`Wants=network-online.target rswitch-mgmtd rswitch-mgmt-sshd rswitch-killswitch`、`OnFailure=rswitch-failsafe` | 停止前执行 failsafe teardown，准备 NIC，启动 loader，经 init 脚本停止与 reload；`LimitMEMLOCK=infinity`、`LimitNOFILE=65535`；模板环境默认包含 `RSWITCH_PROFILE=default.yaml` | `etc/systemd/rswitch.service:1-27` |
| `rswitch-mgmtd.service` | `Type=simple`、`BindsTo=rswitch.service`、`After=rswitch.service` | 运行 `rswitch-mgmtd-start.sh`；环境变量 `RSWITCH_HOME`、`RSWITCH_PROFILE`、`MGMT_NAMESPACE=rswitch-mgmt`、`MGMT_NS_TIMEOUT`；失败自动重启 | `etc/systemd/rswitch-mgmtd.service:1-20` |
| `rswitch-mgmt-sshd.service` | `Type=simple`、`BindsTo=rswitch.service`、`After=rswitch-mgmtd.service` | 创建 `/run/sshd`，最多等待 30 秒进入 `rswitch-mgmt` namespace，在 namespace 内运行 `sshd -D` | `etc/systemd/rswitch-mgmt-sshd.service:1-15`、`scripts/install.sh:587-604` |
| `rswitch-killswitch.service` | `Type=simple`、`Requires=rswitch.service`、`After=rswitch.service` | 运行 `rs-killswitch-watchdog --key-file /etc/rswitch/killswitch.key`；3 秒后失败重启 | `etc/systemd/rswitch-killswitch.service:1-16` |
| `rswitch-watchdog.service` | `Type=notify`、`PartOf=rswitch.service`、`After=rswitch.service`、`WatchdogSec=30` | 运行 `rswitch-watchdog -i 10 -r`；watchdog 发送 `READY=1`，并在半周期发送 `WATCHDOG=1`；`install.sh` 未启用该 unit | `etc/systemd/rswitch-watchdog.service:1-16`、`user/watchdog/watchdog.c:813-839`、`scripts/install.sh:567-585`、`scripts/install.sh:705-710` |
| `rswitch-failsafe.service` | `Type=oneshot`、`RemainAfterExit=yes`、`Conflicts=rswitch.service` | 运行 `rswitch-failsafe.sh setup` 与 teardown；环境变量 `FAILSAFE_BRIDGE=rswitch-br`、`FAILSAFE_INTERFACES` | `etc/systemd/rswitch-failsafe.service:1-12` |
| `rswitch-dev.service` | `Type=forking`、主机专属路径、`PIDFile=/run/rswitch/rswitch_loader.pid` | 开发 unit 固定到 `/home/kylecui/dev/rswitch` 与 `all-modules-test.yaml`；不属于生产安装集合 | `etc/systemd/rswitch-dev.service:1-28` |
| `rswitch-dev-deploy.service` | `Type=oneshot`、`After=network-online.target` | 运行 `/opt/rswitch/scripts/rswitch-dev-deploy.sh`；默认 `GRACE_PERIOD=60`、`RSWITCH_REPO=/opt/rswitch-src`、`RSWITCH_BRANCH=dev`、`AUTO_START=true` | `etc/systemd/rswitch-dev-deploy.service:1-19`、`scripts/rswitch-dev-deploy.sh:8-12`、`scripts/rswitch-dev-deploy.sh:51-103` |

### 3.3 管理面与 veth 接口契约

| 项目 | 契约 | 证据 |
|---|---|---|
| `mgmt-br` | Loader 创建宿主侧 veth，写入 `rs_ifindex_to_port_map`、`rs_port_config_map`（ACCESS 管理口）、VLAN Map 与 devmap；按物理口实际生效的 XDP 模式挂载 dispatcher | `user/loader/rswitch_loader.c:2947-3090`、`user/loader/rswitch_loader.c:3163-3194` |
| `mgmt0` | Namespace 侧 veth 移入 `rswitch-mgmt` 并拉起；两端关闭 TX checksum、SG、TSO | `user/loader/rswitch_loader.c:2969-2996` |
| `mgmt0` 上的 XDP_PASS | Loader 加载最小 XDP_PASS，并在 namespace 内挂载，使 veth NAPI 对 devmap redirect 生效 | `user/loader/rswitch_loader.c:2998-3046`、`user/mgmt/mgmt_iface.c:162-198` |
| 地址获取 | `rswitch-mgmtd-start.sh` 运行 `dhcpcd -b --noipv4ll mgmt0` 或 `dhclient -nw mgmt0`；mgmtd 回退运行持久化 `dhcpcd --noipv4ll`；静态模式在 namespace 内配置地址与网关 | `scripts/rswitch-mgmtd-start.sh:162-167`、`user/mgmt/mgmt_iface.c:498-543` |
| Portal 监听 | `http://0.0.0.0:<port>`，默认 8080；设置 `use_namespace` 时 `mgmtd` 先进入 namespace 再调用 `mg_http_listen`；启动 `rswitch.local` mDNS responder | `user/mgmt/mgmtd.c:1535-1550`、`user/mgmt/mgmtd.c:6797-6872` |
| 清理 | Loader 释放 `dhcpcd`，删除 `mgmt-br`，删除 namespace；只有自管理模式下 mgmtd 才销毁 veth | `user/loader/rswitch_loader.c:3826-3841`、`user/mgmt/mgmtd.c:6875-6878` |
| 等待与恢复 | 模板静态 unit 超时 60 秒，安装器写入 10 秒；namespace 未就绪时 mgmtd 自行创建；namespace probe 失败时重建 `mgmt-br` | `etc/systemd/rswitch-mgmtd.service:12`、`scripts/install.sh:540`、`user/mgmt/mgmtd.c:6810-6832`、`user/mgmt/mgmt_iface.c:593-616` |

## 4. 数据结构

### 4.1 部署配置与运行记录

| 结构或字段 | 类型或大小 | 含义 | 证据 |
|---|---|---|---|
| `settings.map_pin_namespace` | `char[64]`，名称长度小于 64 | 非 `rs_` 模块 Map 的可选 pin namespace；仅允许 `[A-Za-z0-9_-]`；`extends` 可继承；CLI `--pin-namespace` 覆盖 | `user/loader/profile_parser.h:136`、`user/loader/profile_parser.c:104-122`、`user/loader/profile_parser.c:284-288`、`user/loader/profile_parser.c:717-735`、`user/loader/rswitch_loader.c:4094-4098` |
| `struct rs_profile_voqd` | 内嵌字段 | `enabled`、`mode`（0/1/2）、`num_ports`、`prio_mask`、`enable_afxdp`、`zero_copy`、ring/frame/batch/poll/busy 字段、`cpu_affinity`、`enable_scheduler`、`use_veth_egress`、`veth_in_ifname`、`enable_sw_queues`、`sw_queue_depth` | `user/loader/profile_parser.h:72-91`、`user/loader/profile_parser.c:153-171`、`user/loader/profile_parser.c:1349-1415` |
| `struct rs_profile_management` | 内嵌字段 | `enabled`、`port`、`web_root`、`use_namespace`、`namespace_name`、`iface_mode`、`static_ip`、`gateway`、`mgmt_vlan`、`auth_enabled`、`auth_user`、`auth_password`、`session_timeout`、限流字段 | `user/loader/profile_parser.h:96-111`、`user/loader/profile_parser.c:172-183`、`user/loader/profile_parser.c:1490-1527` |
| `struct mgmtd_config` | 内存配置 | 默认端口 8080、web root `/usr/share/rswitch/web`、监听 `http://0.0.0.0:8080`、默认关闭认证且密码为空、CORS origin 为空、session 3600 秒、5 次失败与 300 秒锁定 | `user/mgmt/mgmtd.h:12-25`、`user/mgmt/mgmtd.c:1529-1551` |
| `rs_meta[0]` 中的 `struct rs_abi_meta` | `ARRAY` 1 项 | 运行时 ABI major/minor、capability mask、版本字符串；dispatcher 加载后由 loader 写入；失败非致命 | `user/loader/rswitch_loader.c:974-1010`、`user/loader/rswitch_loader.c:4162` |
| Pipeline manifest | JSON 文件，权限 0644 | `schema_version`、`generated_at`、ingress slot/stage/prog ID/xdp mode、egress slot/stage/prog ID、接口 ifindex/name/实际模式；挂载后原子写入 | `user/loader/rswitch_loader.c:3305-3448` |
| Killswitch key 文件 | 两行 64 个 hex 字符 | 第 1 行为 stop key，第 2 行为 reboot key；默认 UDP 端口 19999；由安装器生成并设为 600 | `scripts/install.sh:623-639`、`user/killswitch/rs_killswitch_watchdog.c:73-116`、`sdk/include/rswitch_killswitch.h:18`、`sdk/include/rswitch_killswitch.h:33` |
| VOQd 状态 Map | pinned `voqd_state_map` | mode、prio mask、heartbeat、failover 计数；VOQd 检测模式变化并记录 failover | `user/voqd/state_ctrl.c:79-124`、`user/voqd/state_ctrl.c:314-343`、`scripts/voqd_check.sh:47-57` |
| 生命周期状态 | `/var/lib/rswitch/` | 持久化 MAC 表、路由、ACL 计数、VOQd 状态、元数据与 shutdown flag；在流水线构建前恢复 | `user/lifecycle/lifecycle.c:30-41`、`user/lifecycle/lifecycle.c:764-827`、`user/loader/rswitch_loader.c:3975-3981`、`user/loader/rswitch_loader.c:4200` |

### 4.2 Pin Map 与元数据产物

| 产物 | 路径或范围 | 含义 | 证据 |
|---|---|---|---|
| 核心 pin 根 | `/sys/fs/bpf/rs_*` | Dispatcher 以 `pin_root_path=/sys/fs/bpf` 打开；核心 Map 与 `rs_meta` 平铺 pin | `user/loader/rswitch_loader.c:839-844`、`user/loader/rswitch_loader.c:974-1010` |
| 模块 Map namespace | `/sys/fs/bpf/<namespace>/<name>` | `apply_module_map_pin_namespace` 仅改写非 `rs_` 且不属于 dispatcher 的 Map；核心 `rs_*` Map 保持平铺 | `user/loader/rswitch_loader.c:1269-1321`、`user/loader/rswitch_loader.c:1282-1294` |
| Namespace 读取回退 | 先 namespace 路径，后平铺路径 | `open_pinned_module_map` 对非 `rs_` Map 先尝试 namespace 路径，再回退平铺路径 | `user/loader/rswitch_loader.c:1195-1209` |
| 清理范围 | 平铺 `/sys/fs/bpf` 与 namespace 目录 | Loader 删除具备受管前缀的普通文件，包括 `rs_`、`acl_`、`afxdp_`、`qos_`、`voq_`、`voqd_`、`arp_`、`route_`、`mirror_`、`iface_`、`egress_`、`ingress_`、`veth_egress_`、`xsks_map`、`qdepth_map`，随后删除 namespace 目录 | `user/loader/rswitch_loader.c:3712-3729`、`user/loader/rswitch_loader.c:3769-3784` |
| ABI 协商 | 模块加载阶段 | Loader 协商模块 ABI major/minor 并拒绝不兼容对象；profile 未引用的不兼容模块告警忽略 | `user/loader/rswitch_loader.c:370-402`、`user/loader/rswitch_loader.c:682-696` |

## 5. 配置

### 5.1 前置条件与依赖校验

| 组件 | 要求与校验方式 | 证据 |
|---|---|---|
| Kernel | XDP 与 CO-RE 要求 Linux 5.8+；`install.sh` 检查 kernel major/minor；文档说明管理 Portal 特性需要 5.15+ | `scripts/install.sh:98-108`、`docs/deployment/Installation.md:7-12`、`docs/deployment/Security_Hardening.md:20-23` |
| BTF | 必须存在 `/sys/kernel/btf/vmlinux`；`make vmlinux` 执行 `bpftool btf dump file /sys/kernel/btf/vmlinux format c` | `Makefile:126-131`、`scripts/install.sh:110-114`、`scripts/gen_vmlinux.sh:20-30` |
| 架构 | 文档要求 x86_64；安装器接受 x86_64、aarch64、arm64，其余架构告警 | `docs/deployment/Installation.md:13-17`、`scripts/install.sh:116-126` |
| Clang 与 LLVM | 依赖安装后校验 `clang`、`llvm-strip`、`make`、`gcc`、`pkg-config`；生成 vmlinux 需要 bpftool | `scripts/install.sh:168-177`、`Makefile:4-6` |
| libbpf 与 libxdp | Makefile 链接 `/usr/local/bpf/lib64 -lbpf`，通过 `pkg-config` 检测 libxdp，缺失时回退 `-lxdp`；安装器构建并安装 vendored `external/libbpf/src` | `Makefile:16-23`、`scripts/install.sh:331-346` |
| 用户态库 | Loader 链接 `-lsystemd`；`rswitch-mgmtd` 链接 `-lpthread -lsqlite3 -lcrypto`；apt 列表安装 `libsystemd-dev`、`libsqlite3-dev`、`libelf-dev`、`zlib1g-dev`，但遗漏 `-lcrypto` 头文件所需的 `libssl-dev`；历史文档中的 Fedora/RHEL 命令同样遗漏 OpenSSL 开发包 | `Makefile:199-205`、`Makefile:301-310`、`scripts/install.sh:186-199`、`scripts/install.sh:224-270`、`docs/deployment/Installation.md:51-57` |
| 包管理器 | apt 安装 `dhcpcd5`、`ethtool`、`iproute2`、`git`；dnf 安装 `dhcp-client`、`ethtool`、`iproute`、`git`；yum 安装 `dhclient`、`ethtool`、`iproute`、`git`；apt 仅在可用时安装 `libxdp-dev` | `scripts/install.sh:180-270` |
| bpftool | 优先使用已有二进制；apt 尝试 `linux-tools-$(uname -r)` 与 `linux-tools-common`；最后从 kernel headers 构建 | `scripts/install.sh:272-306`、`scripts/gen_vmlinux.sh:12-18` |
| Python | 安装器不安装；`test-qinq-cli` smoke test 与文档生成脚本需要 | `Makefile:620-624`、`Makefile:662-663` |
| NIC 工具 | init、loader、veth 与管理 namespace 配置依赖 `ethtool` 与 `ip`；工具缺失会产生告警 | `scripts/rswitch-init.sh:47-79`、`user/loader/rswitch_loader.c:3199-3218`、`scripts/install.sh:195-199` |

### 5.2 构建、安装与 SDK 流程

```bash
make vmlinux                 # generate bpf/include/vmlinux.h from BTF
make                         # build loader, tools, daemons, BPF objects
sudo make install            # install to /opt/rswitch
sudo make install-sdk        # install headers, pkg-config, templates to /usr/local
sudo bash scripts/install.sh # full dependency, build, install, unit, profile, start flow
sudo bash scripts/install.sh --fhs -i ens34,ens35 -m eth0
```

| 命令或流程 | 行为 | 证据 |
|---|---|---|
| `make vmlinux` | 仅在缺失时生成 `bpf/include/vmlinux.h`；目标依赖 BTF dump | `Makefile:127-131` |
| `make` | 构建全部二进制与 `build/bpf/*.bpf.o`；提示 AF_XDP 需要 libxdp | `Makefile:92-121` |
| `make install` | 依赖 `all`；复制指定二进制、存在时复制可选二进制、BPF 对象、选定脚本、profile、systemd 模板与 Web；不将 unit 复制到 `/etc/systemd/system`，也不启用；打印的 `rswitch-install` 命令在仓库中无对应脚本 | `Makefile:673-725` |
| `make install-sdk` | 安装 11 个头文件与可选 `vmlinux.h`、`rswitch.pc`、模板、`Makefile.module`；该目标中 `RSWITCH_VERSION` 默认 `2.0.0` | `Makefile:740-772` |
| `make uninstall` | 仅停止 `rswitch-mgmtd` 与 `rswitch`，禁用 4 个 unit，删除 4 个 unit 文件并删除 prefix；遗留 mgmt-sshd 与 killswitch unit 及 CLI 符号链接 | `Makefile:727-738` |
| `scripts/uninstall.sh` | 停止/禁用 6 个 unit，从所有接口卸载 XDP，删除 namespace 与 veth，删除 `rs_*` 与 `rswitch_*` pin，删除 4 个 unit 文件、CLI 符号链接、prefix、`/run/rswitch`；保留 `/var/log/rswitch` 与 `/etc/rswitch/killswitch.key` | `scripts/uninstall.sh:39-93` |
| 安装器生成的卸载脚本 | 停止/禁用全部 6 个 unit，删除 6 个 unit 文件，删除 `10-rswitch-*.network`，移除 `denyinterfaces` 行，重启 DHCP 与 networkd，删除 prefix 与运行文件 | `scripts/install.sh:727-826` |
| 安装器权限 | 不设置全局 `umask`；将脚本设为可执行，killswitch key 设为 600；历史加固指南中的权限模式由运维手工应用，不是安装器默认值 | `scripts/install.sh:376`、`scripts/install.sh:632`、`scripts/install.sh:824`、`Makefile:718`、`docs/deployment/Security_Hardening.md:50-63` |
| Issue #13 DHCP 防护 | `denyinterfaces` 包含交换口、`veth_voq_in`、`veth_voq_out`、`mgmt-br`、`mgmt-ext`；仅当管理 NIC 不是交换口且另一 DHCP 管理器活跃时才拒绝该管理 NIC | `scripts/install.sh:646-673` |
| systemd-networkd 抑制 | 写入 `/etc/systemd/network/10-rswitch-<iface>.network`，设置 `Unmanaged=yes`、`DHCP=no`、`LinkLocalAddressing=no`、`IPv6AcceptRA=no`，重启 networkd | `scripts/install.sh:675-693` |

### 5.3 Profile 与部署场景

| Profile | 流水线与特性 | 场景与说明 | 证据 |
|---|---|---|---|
| `dumb.yaml` | Ingress `lastcall`；egress `egress_final`；无 VLAN、无 MAC learning、无管理面 | Hub/flooding 基线；最小流水线、最快 | `etc/profiles/dumb.yaml:12-32` |
| `l2-unmanaged.yaml` | Ingress `l2learn`、`lastcall`；egress `egress_final`；无 VLAN enforcement、无管理面 | 即插即用 L2 learning switch | `etc/profiles/l2-unmanaged.yaml:12-40` |
| `l2-simple-managed.yaml` | Ingress `vlan`、`dhcp_snoop`、`l2learn`、`lastcall`；egress `egress_vlan`、`egress_final`；管理面启用 8080、namespace `rswitch-mgmt`、DHCP、认证 `admin`/`rswitch`；启用 DHCP snooping | 安装器默认的托管 L2 switch | `etc/profiles/l2-simple-managed.yaml:15-64` |
| `l3-full.yaml` | Ingress `vlan`、`dhcp_snoop`、`acl`、`mirror`、`route`、`l2learn`、`lastcall`；egress `egress_qos`、`egress_vlan`、`egress_final`；管理面启用；启用 DHCP snooping | 生产 L2/L3 路由、ACL、镜像；无 `voqd_config` | `etc/profiles/l3-full.yaml:19-82` |
| `l2-qinq.yaml` | Ingress `vlan`、`qinq`、`acl`、`l2learn`、`lastcall`；egress `egress_vlan`、`egress_qinq`、`egress_final`；端口默认 `vlan_mode: qinq`、S-VLAN 200、C-VLAN 10-199 | 运营商 QinQ profile；第 6 个活跃 profile，安装器选项与过时的 5-profile 清单均遗漏 | `etc/profiles/l2-qinq.yaml:28-66`、`scripts/install.sh:466-486` |
| `all.yaml` | Ingress `killswitch`、`vlan`、`dhcp_snoop`、`arp_learn`、`acl`、`mirror`、`route`、`l2learn`、`afxdp_redirect`、`lastcall`；egress `egress_qos`、`egress_vlan`、`egress_final`；VOQd 启用 active；管理面启用；启用 DHCP snooping | 仅用于开发与全功能验证；同时覆盖 veth egress | `etc/profiles/all.yaml:13-98` |
| 归档 Profile | `etc/profiles/archive/` 下 21 个文件 | 历史场景，包括 QoS、QinQ、实验室与旧版 L2/L3 profile；不作为活跃默认配置 | `etc/profiles/archive/` |

`--ifaces` 始终必填，接收接口名或数字 ifindex，最多 64 项。Profile 有显式 `ports:` 时 loader 配置这些条目；否则 `port_defaults` 应用于每个 `--ifaces` 接口；两节都缺失时 loader 根据 `settings.vlan_enforcement` 选择默认 VLAN 的 ACCESS 或 OFF 模式（`user/loader/rswitch_loader.c:1693-1877`、`user/loader/rswitch_loader.c:3915-3942`、`user/loader/rswitch_loader.c:4100-4110`）。

### 5.4 NIC 配置与 XDP 模式

| 主题 | 契约 | 证据 |
|---|---|---|
| 主挂载模式选择 | Core loader 仅传 `XDP_FLAGS_UPDATE_IF_NOEXIST`，由 kernel 选择模式；挂载后查询每个接口的实际模式并记录 `native` 或 `generic/SKB`（issue #24 实际模式日志） | `user/loader/rswitch_loader.c:162-164`、`user/loader/rswitch_loader.c:3460-3490`、`user/loader/rswitch_loader.c:3163-3189` |
| Aux hook 回退 | Auxiliary XDP `auto` 模式显式先尝试 `XDP_FLAGS_DRV_MODE`，遇到 `EOPNOTSUPP` 回退 `XDP_FLAGS_SKB_MODE`；挂载后记录实际模式 | `user/loader/aux_hooks.c:84-99`、`user/loader/aux_hooks.c:170-182` |
| Veth egress 回退 | `veth_voq_out` 先尝试 DRV 模式，失败回退 SKB 模式，并打印成功模式 | `user/loader/rswitch_loader.c:2904-2919` |
| 实际模式观测 | Manifest 记录每个接口模式，并在任一接口为 generic 时把 ingress 聚合模式记为 `generic`；用 `bpftool net show dev <iface>` 或 `ip -d link show <iface>` 验证 | `user/loader/rswitch_loader.c:3281-3331`、`user/loader/rswitch_loader.c:3401-3418`、`docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:362-374` |
| 混合模式风险 | Ingress 与 redirect/egress 端点必须保持相同实际模式；native ingress 到 generic/SKB egress（或反向）会破坏跨口 devmap 投递，并改变 `pkt_type` 与 `CHECKSUM_PARTIAL` 语义；`mgmt-br` 按物理 port 0 的查询模式挂载 | `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:382`、`user/loader/rswitch_loader.c:3163-3189` |
| 驱动注意点 | `igc` / Intel I226-V 存在现场报告 #112 的 native ingress/reply 黑洞，状态未确认修复；缓解为逐口 generic/SKB 或驱动调优；`vmxnet3`、`e1000e`、`virtio_net` 未复现；`veth` 需要 peer 挂 XDP 程序 | `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:354-360`、`docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:380` |
| veth peer 要求 | Native devmap redirect 到 veth 要求 peer 的 NAPI 已激活；loader 在 `mgmt0` 挂载最小 XDP_PASS；缺失时 devmap 帧被静默释放，只有 `xdp:xdp_devmap_xmit` 与 `tx_dropped` 留有证据 | `user/loader/rswitch_loader.c:2998-3046`、`docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:384` |
| Offload 设置 | Loader 为每个接口开启 promiscuous 并关闭 RX VLAN offload；init 关闭 `rxvlan`、`txvlan`、`gro`、`gso`、`tso`、`lro`、`rx-vlan-filter`；管理 veth 两端关闭 TX checksum、SG、TSO | `user/loader/rswitch_loader.c:3199-3218`、`scripts/rswitch-init.sh:58-78`、`user/loader/rswitch_loader.c:2990-2996`、`scripts/setup_veth_egress.sh:250-257` |
| 队列隔离 | `setup_nic_queues.sh` 要求 4+ combined queue，将 queue 0 IRQ 固定到 AF_XDP CPU；`rswitch-init.sh prepare` 按接口从 CPU 1 开始轮转调用 | `scripts/setup_nic_queues.sh:8-17`、`scripts/setup_nic_queues.sh:61-118`、`scripts/rswitch-init.sh:302-311` |

### 5.5 VOQd 配置与参数

| 配置或参数 | 默认值 | 运行行为 | 证据 |
|---|---|---|---|
| `voqd_config.enabled` | false | 仅 profile 启用时 loader 以子进程启动 VOQd；失败告警并保留 fast path | `user/loader/profile_parser.c:154-155`、`user/loader/rswitch_loader.c:4266-4271` |
| `voqd_config.mode` | `bypass` | `bypass` 不拦截，`shadow` 通过 ringbuf 观察，`active` 将匹配优先级重定向到 AF_XDP；CLI `-m` | `user/loader/profile_parser.c:155-156`、`user/voqd/voqd.c:307-318`、`user/voqd/voqd.c:406-412` |
| `prio_mask` | profile 默认 `0x0C`，独立运行默认 `0x00` | 优先级拦截位图；loader 传 `-P 0x%x` | `user/loader/profile_parser.c:157`、`user/voqd/voqd.c:268-269`、`user/loader/rswitch_loader.c:3546-3556` |
| `num_ports` | 0 表示使用 `num_interfaces` | Loader 传 `-p`；独立默认 4 | `user/loader/profile_parser.c:156`、`user/loader/rswitch_loader.c:3546-3551`、`user/voqd/voqd.c:267` |
| 软件队列 | 关闭，深度 1024 | `-q`、`-Q <depth>`；启用且深度非 1024 时 loader 生成 `-q -Q <depth>` | `user/loader/profile_parser.c:170-171`、`user/loader/rswitch_loader.c:3538-3544`、`user/voqd/voqd.c:338-347` |
| Scheduler 与统计 | scheduler 启用，间隔 10 秒 | `enable_scheduler` 为真时传 `-s -S 10`；独立运行时 `-s` 仅在 AF_XDP 关闭时启动旧 scheduler；日志 `/tmp/rswitch-voqd.log` | `user/loader/profile_parser.c:167`、`user/loader/rswitch_loader.c:3553-3554`、`user/voqd/voqd.c:505-517`、`user/loader/rswitch_loader.c:3573-3577` |
| Zero copy | false | `-z`；需要驱动与独占 queue 支持；profile 为真时 loader 传递 | `user/loader/profile_parser.c:159`、`user/loader/rswitch_loader.c:3555`、`user/voqd/voqd.c:335-337` |
| 数据面调优 | 硬编码 rx 2048、tx 2048、frame 2048、batch 256、poll 100ms、busy_poll false、cpu_affinity 0 | Profile 字段存在且被解析，但 loader 不向 VOQd 传递，VOQd CLI 也无对应参数；当前生效值硬编码在 `voqd_init` | `user/loader/profile_parser.c:159-166`、`user/loader/rswitch_loader.c:3546-3556`、`user/voqd/voqd.c:414-429` |
| veth egress | profile 默认 `use_veth_egress=true`、`veth_in_ifname=veth_voq_in` | 仅当 VOQd 启用、`use_veth_egress` 为真且流水线含 `afxdp_redirect` 时 init 与 loader 创建并挂载 veth pair | `user/loader/profile_parser.c:168-169`、`scripts/rswitch-init.sh:172-244`、`user/loader/rswitch_loader.c:2739-2763`、`user/loader/rswitch_loader.c:2814-2922` |
| 状态与降级 | `voqd_state_map` | VOQd 对比期望模式与 XDP 写入模式，记录 auto-failover 与 failover 计数；帮助文本说明 heartbeat timeout 5s 自动 failover、持续 overload 降级；退出时设为 BYPASS | `user/voqd/state_ctrl.c:79-124`、`user/voqd/state_ctrl.c:314-343`、`user/voqd/voqd.c:369-372`、`user/voqd/voqd.c:564-565` |

### 5.6 安全加固

| 领域 | 当前实现行为 | 运维动作与证据 |
|---|---|---|
| 权限与 capability | 安装器要求 root；service unit 以 root 运行，无 capability bounding 或用户降权；capability 裁剪仅作为未来提案 | 限制访问；测试后再应用 systemd 加固；`scripts/install.sh:92-95`、`etc/systemd/rswitch.service:10-21`、`docs/deployment/Security_Hardening.md:209-230` |
| 锁定内存与文件数 | Loader 调用 `setrlimit(RLIMIT_MEMLOCK, infinity)`；unit 设置 `LimitMEMLOCK=infinity`、`LimitNOFILE=65535`；历史模板使用 65536 | 手动运行时设置等价限制；`user/loader/rswitch_loader.c:256-270`、`etc/systemd/rswitch.service:20-21`、`docs/deployment/Systemd_Integration.md:30-32` |
| Kernel sysctl | 建议关闭 unprivileged BPF、JIT harden 2、关闭内核 IP forwarding、rp_filter、redirects | 应用 `/etc/sysctl.d/99-rswitch.conf`；`docs/deployment/Security_Hardening.md:21-48` |
| 管理认证 | 默认配置关闭认证且密码为空；内置托管 profile 启用认证并设 `admin`/`rswitch`；启动时在 OpenSSL 存在时转换为带随机 salt 的 HMAC-SHA256，否则使用非加密回退混合函数；比较采用 timing-safe 循环 | 生产前修改 profile 密码；`user/mgmt/mgmtd.c:375-475`、`user/mgmt/mgmtd.c:1029-1055`、`user/mgmt/mgmtd.c:1529-1551`、`etc/profiles/l2-simple-managed.yaml:50-59` |
| TLS | mgmtd 监听明文 HTTP `http://0.0.0.0:<port>`；无 TLS CLI 参数或配置字段 | 通过反向代理终止 TLS 或隔离管理网络；`user/mgmt/mgmtd.c:6586-6596`、`user/mgmt/mgmtd.c:6797`、`docs/deployment/Security_Hardening.md:150-169` |
| CORS | `cors_origin` 字段存在，为空时省略 CORS 头；profile parser 不解析 `cors_origin` 键，CLI 也无此选项，因此当前仓库内配置无法从 profile 设置 | 将历史文档中的 `cors_origin` YAML 示例视为过时；`user/mgmt/mgmtd.c:1128-1139`、`user/mgmt/mgmtd.c:1550`、`user/loader/profile_parser.c:1490-1527` |
| 网络暴露 | Portal 在管理 namespace 内监听 8080；Prometheus exporter 默认 9417 且绑定 `INADDR_ANY`；安装器未安装 exporter unit | 用防火墙限制，并把监控 exporter 绑定到需要的位置；`user/mgmt/mgmtd.c:6797`、`user/exporter/prometheus_exporter.h:8`、`user/exporter/prometheus_exporter.c:1018-1030`、`scripts/install.sh:705-710` |
| Secret 与 killswitch | 安装器用 `/dev/urandom` 生成两个 64 hex key，写入 `/etc/rswitch/killswitch.key` 并设为 600；watcher 按精确两行格式读取并写入配置 Map；trigger 脚本向 UDP 端口 19999 发送 | 保护 key 文件与触发端口；`scripts/install.sh:623-639`、`user/killswitch/rs_killswitch_watchdog.c:73-116`、`scripts/rswitch-killswitch-trigger.sh:7-10`、`scripts/rswitch-killswitch-trigger.sh:57-92` |
| 产物来源校验 | 安装器默认克隆 `RSWITCH_BRANCH=dev` 并在本地构建；对拉取源码或二进制无签名、checksum 校验 | 使用 `RSWITCH_SRC` 固定到已审查提交或 tag；`scripts/install.sh:31-34`、`scripts/install.sh:321-329` |
| Pin 清理 | Loader 在干净退出时按受管前缀 unpin；`unload.sh` 删除显式 Map 清单；不同卸载脚本对 unit 与 DHCP 配置的清理范围不一致 | 崩溃后核对无残留 pin；`user/loader/rswitch_loader.c:3712-3784`, `user/loader/rswitch_loader.c:3787-3912`、`scripts/unload.sh:25-44`、`Makefile:727-738`、`scripts/uninstall.sh:39-93` |

### 5.7 性能调优

| 调优项 | 当前默认或约束 | 运维建议 | 证据 |
|---|---|---|---|
| 模块集合 | Profile 选择模块；dumb 与 l2-unmanaged 流水线最小 | 调 ring 或队列前先移除不必要模块 | `etc/profiles/dumb.yaml:16-20`、`etc/profiles/l2-unmanaged.yaml:16-21` |
| NIC 队列与 IRQ affinity | `setup_nic_queues.sh` 要求 4+ queue，并将 queue 0 IRQ 固定到指定 CPU | 按核数匹配 combined queue，控制面避免 CPU 0；文档给出 `ethtool -L`、`ethtool -G` 用法 | `scripts/setup_nic_queues.sh:8-17`、`scripts/setup_nic_queues.sh:61-118`、`docs/operations/Performance_Tuning.md:29-72` |
| CPU 隔离与 NUMA | 未自动化；由运维使用 GRUB/taskset/numactl | 隔离 VOQd 与 NIC IRQ，NIC 与 CPU 保持同一 NUMA 节点 | `docs/operations/Performance_Tuning.md:94-127` |
| Ring 与 batch 调优 | VOQd 生效值硬编码 2048/2048/2048/256/100ms；profile 字段被解析但未传入 | 在 loader 转发字段前，将 profile ring/batch/poll 调优视为未实现；独立 CLI 也无这些参数 | `user/voqd/voqd.c:414-429`、`user/loader/rswitch_loader.c:3546-3556`、`docs/operations/Performance_Tuning.md:163-180` |
| Offload | Loader 与 init 关闭 VLAN/GRO/GSO/TSO/LRO；veth 关闭 checksum/SG/TSO | 保持 VLAN split/RX offload 关闭；可关闭 GRO/LRO 降低延迟 | `user/loader/rswitch_loader.c:3199-3218`、`scripts/rswitch-init.sh:67-71`、`scripts/setup_veth_egress.sh:250-251` |
| Huge page 与 memlock | Unit 与 loader 设置 memlock unlimited；huge page 未自动化 | 文档给出可选 hugepage 与 busy poll sysctl，需验证 kernel 支持 | `user/loader/rswitch_loader.c:256-270`、`docs/operations/Performance_Tuning.md:129-151`、`scripts/setup_nic_queues.sh:143-148` |
| 优先级掩码 | Profile 默认 `0x0C`；独立默认 `0x00` | 只拦截需要排队调度的优先级以降低 AF_XDP 负载 | `user/loader/profile_parser.c:157`、`user/voqd/voqd.c:268-269`、`docs/operations/Performance_Tuning.md:199-215` |

## 6. 生命周期与失败处理

### 6.1 日常运维

| 任务 | 操作步骤 | 证据 |
|---|---|---|
| 启动与状态 | `systemctl start rswitch`；`systemctl status rswitch rswitch-mgmtd`；`rswitch-init.sh status` 显示 loader PID、VOQd 进程、BPF Map、接口 XDP 状态与 veth pair | `scripts/rswitch-init.sh:405-450`、`scripts/install.sh:841-893` |
| 停止 | `systemctl stop rswitch`；init 脚本发送 SIGTERM 后 SIGKILL，停止 VOQd，卸载 BPF，销毁 veth；loader cleanup 卸载 XDP、删除 manifest 与 pin、删除管理 veth | `scripts/rswitch-init.sh:360-390`、`user/loader/rswitch_loader.c:3787-3912`、`etc/systemd/rswitch.service:16` |
| 日志 | `journalctl -u rswitch`、`journalctl -u rswitch-mgmtd`、`journalctl -u rswitch-mgmt-sshd`、`journalctl -u rswitch-killswitch`、`journalctl -u rswitch-watchdog`；init 写入 `/var/log/rswitch/rswitch.log`；VOQd 写入 `/tmp/rswitch-voqd.log` | `scripts/rswitch-init.sh:11-12`、`user/loader/rswitch_loader.c:3573-3577`、`etc/systemd/rswitch-watchdog.service:8-13` |
| 健康检查 | `rswitchctl health` 运行共享 health checker；`show-pipeline` 与 `show-stats` 查看 Map；`scripts/voqd_check.sh` 检查 VOQd 进程、`xsks_map`、`voqd_state_map` 与日志统计 | `user/ctl/rswitchctl.c:1813-1847`、`user/ctl/rswitchctl.c:2211-2227`、`scripts/voqd_check.sh:9-109` |
| Manifest 与元数据 | 读取 `/run/rswitch/pipeline_manifest.json` 查看 slot、stage、program ID 与逐接口模式；dump `/sys/fs/bpf/rs_meta` 查看 ABI 与 capability mask | `user/loader/rswitch_loader.c:3305-3448`、`user/loader/rswitch_loader.c:974-1010` |
| Map 与 pin 检查 | `bpftool prog list`、`bpftool map show`、`bpftool map dump pinned /sys/fs/bpf/rs_progs`、`voqd_state_map`、`rs_meta`；`scripts/verify_pin_paths.sh` 检查必需核心 Map 与可选 Map | `scripts/verify_pin_paths.sh:24-138`、`scripts/voqd_check.sh:30-57` |
| 热重载 | `scripts/hot-reload.sh reload <module>` 查找 `rs_progs`，加载新模块，校验 stage 并原子更新 program array；支持 `-n` dry-run 与 stage verify；不重写 manifest | `scripts/hot-reload.sh:66-87`、`scripts/hot-reload.sh:152-169`、`user/reload/hot_reload.c:312-330`、`user/reload/hot_reload.c:740-770` |
| 升级 | 停止服务，构建新源码，复制 build 与 profile，启动并验证健康与流水线；生命周期状态保存在 `/var/lib/rswitch` 并在流水线构建前恢复 | `docs/operations/Operations_Guide.md:174-198`、`user/lifecycle/lifecycle.c:764-827`、`user/loader/rswitch_loader.c:4200` |
| 回滚 | 停止服务，从备份恢复旧二进制与 profile，重启并验证流水线与统计；不要备份临时 pin | `docs/operations/Operations_Guide.md:211-225`、`docs/operations/Operations_Guide.md:127-140` |
| 卸载与清理 | 使用生成的 `<prefix>/uninstall.sh` 或 `scripts/uninstall.sh`；确认 XDP 卸载、namespace 与 veth 删除、unit 删除、pin 清理；`scripts/unload.sh` 执行手工卸载与 pin 删除 | `scripts/uninstall.sh:39-93`、`scripts/install.sh:727-826`、`scripts/unload.sh:12-46` |

### 6.2 失败与恢复路径

| 失败或事件 | 行为 | 恢复方式 | 证据 |
|---|---|---|---|
| Loader 收到信号或正常停止 | SIGINT、SIGTERM、SIGHUP 设置 shutdown 标志；loader 发送 `STOPPING=1`，保存生命周期状态，执行 cleanup | service stop 或 restart；核对 pin 与 namespace 已清理 | `user/loader/rswitch_loader.c:250-254`、`user/loader/rswitch_loader.c:4127-4130`、`user/loader/rswitch_loader.c:4285-4316` |
| 启动失败 | 挂载或模块失败时执行 cleanup 并以非零退出；systemd `Restart=on-failure` 5 秒后重启；60 秒内 `StartLimitBurst=3` 后触发 `OnFailure=rswitch-failsafe.service` | Failsafe bridge 提供 L2 连通与 DHCP；检查 journal 与 loader 日志 | `etc/systemd/rswitch.service:6-19`、`user/loader/rswitch_loader.c:4156-4249`、`scripts/rswitch-failsafe.sh:39-99` |
| Failsafe 激活 | Failsafe unit 与 rswitch 冲突，移除 XDP，创建 `rswitch-br`，将接口加入 bridge，并在 bridge 启动 `dhcpcd` | 排查 `rswitch`，重启前停止 failsafe；failsafe teardown 删除 bridge 并释放 DHCP | `etc/systemd/rswitch-failsafe.service:1-12`、`scripts/rswitch-failsafe.sh:101-152` |
| Watchdog 健康检查失败 | `rswitch-watchdog -i 10 -r` 检查 dispatcher/egress 程序、必需 Map、VOQd 进程、计数器进展与模块陈旧性；恢复时使用 `RSWITCH_WATCHDOG_IFACES` 和默认 `dumb` 模式尝试启动 loader，重启 `rswitch-voqd`；Map 不可访问需要人工处理 | 接受 profile 恢复能力时启用 watchdog；注意相对路径 `./build` 且 unit 未设置 WorkingDirectory | `user/watchdog/watchdog.c:306-438`、`user/watchdog/watchdog.c:481-557`、`user/watchdog/watchdog.c:568-600`、`etc/systemd/rswitch-watchdog.service:1-16` |
| systemd watchdog ping | Watchdog 启动时发送 `READY=1`，在 `WATCHDOG_USEC` 半周期后发送 `WATCHDOG=1`；unit 设置 `WatchdogSec=30` | 在 systemd 下保持 watchdog 运行；缺失 ping 会使 systemd 重启 unit | `user/watchdog/watchdog.c:675-712`、`user/watchdog/watchdog.c:813-839`、`etc/systemd/rswitch-watchdog.service:8-12` |
| VOQd 进程退出 | Loader 每 10 秒检查子进程，记录死亡，清理启用状态并继续 XDP fast path；VOQd 退出时自身设为 BYPASS | 重启 loader 或手工启动 VOQd；查看 `/tmp/rswitch-voqd.log` 与 `voqd_state_map` | `user/loader/rswitch_loader.c:4297-4311`、`user/voqd/voqd.c:564-565`、`scripts/voqd_check.sh:9-27` |
| VOQd 降级 | VOQd 检测 XDP 或 heartbeat 导致的模式变化，记录状态转换与 failover 计数；模式可降为 BYPASS | 核对 `voqd_state_map` 的 mode 与 `failover_count`；降低负载或恢复 VOQd | `user/voqd/state_ctrl.c:314-343`、`docs/deployment/VOQd_Setup.md:282-301` |
| 管理面失败 | Loader 记录管理 veth 配置失败并继续无管理面运行；mgmtd 包装脚本回退到自管理 namespace；超时后 namespace 仍不存在则走回退 | 检查 `ip netns`、`mgmt0`、DHCP、XDP_PASS、offload 与相关 unit journal | `user/loader/rswitch_loader.c:4259-4262`、`scripts/rswitch-mgmtd-start.sh:149-178`、`docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:399-416` |
| Profile 预设缺失 | 未传 `--profile` 时 loader 尝试 `./etc/profiles/<mode>.yaml`；失败后设 `use_profile=0` 并加载旧版全部模块；显式 `--profile` 失败则退出码 1 | 生产环境始终传显式 profile 路径 | `user/loader/rswitch_loader.c:4058-4092`、`user/loader/rswitch_loader.c:163-164` |
| 经 systemd 热重载 | `ExecReload` 调用 `rswitch-init.sh reload`，后者无参数调用 `hot-reload.sh`；脚本打印用法并以非零退出 | 直接执行 `scripts/hot-reload.sh reload <module>`；当前源码树应视为 systemd reload 不可用 | `etc/systemd/rswitch.service:17`、`scripts/rswitch-init.sh:392-403`、`scripts/hot-reload.sh:20-50` |

## 7. 可观测性

| 信号或命令 | 内容 | 证据 |
|---|---|---|
| `sd_notify` 生命周期 | `STATUS=Loading BPF pipeline...`、带状态的 `READY=1`、`STOPPING=1`；在 `HAVE_SYSTEMD` 下编译 | `user/loader/rswitch_loader.c:143-150`、`user/loader/rswitch_loader.c:4143`、`user/loader/rswitch_loader.c:4273`、`user/loader/rswitch_loader.c:4292` |
| Loader 标准输出与日志 | Loader 打印 profile、接口、模块 stage、Map FD、挂载模式、虚拟接口摘要、VOQd 命令与 manifest 路径；init 将后台 loader 输出重定向到 `/var/log/rswitch/rswitch.log` | `scripts/rswitch-init.sh:21-23`、`scripts/rswitch-init.sh:338-345`、`user/loader/rswitch_loader.c:4264-4279` |
| Manifest | `/run/rswitch/pipeline_manifest.json`：schema 1、生成时间戳、ingress slot 及 stage/program ID/xdp mode、egress slot、接口模式表 | `user/loader/rswitch_loader.c:3353-3445` |
| `rswitchctl health` | 退出码对应总体健康：0 healthy、1 degraded、2 critical；打印 BPF、Map、VOQd、计数器、uptime 与 detail；支持 JSON | `user/ctl/rswitchctl.c:1813-1847`、`user/watchdog/watchdog.c:568-600`、`user/watchdog/watchdog.c:626-670` |
| VOQd 检查脚本 | 进程存在性、CPU 与内存、线程数、`xsks_map` 条目数、`voqd_state_map` dump、日志统计与错误数 | `scripts/voqd_check.sh:9-109` |
| Pin 检查器 | 核心 Map 存在性、可选 Map 提示、旧 `/sys/fs/bpf/rswitch` 告警、`rs_` Map 计数 | `scripts/verify_pin_paths.sh:24-138` |
| Prometheus exporter | 默认端口 9417，绑定所有地址；暴露 port/module/queue/uptime 指标；默认未安装 unit | `user/exporter/prometheus_exporter.h:8`、`user/exporter/prometheus_exporter.c:106-131`、`user/exporter/prometheus_exporter.c:1018-1030` |
| 生命周期状态日志 | 记录 MAC、路由、ACL 与 VOQd 状态的保存与恢复数量；状态目录 `/var/lib/rswitch/` | `user/lifecycle/lifecycle.c:764-827`、`user/loader/rswitch_loader.c:3975-3981` |

## 8. 测试

| 测试 | 范围 | 命令或位置 | 预期结果 |
|---|---|---|---|
| 构建与 BPF 单元测试 | 单元与 BPF 测试二进制 | `make test`；`sudo ./test/unit/run_tests.sh` | 构建测试二进制；runner 需要 root，停止活跃 rswitch 服务，清空 `/sys/fs/bpf/*`，逐个运行模块测试，结束时重启服务；全部通过 |
| QinQ e2e redirect | root 加 veth，独立 unshare network namespace | `make test-qinq-e2e`；`test/integration/run_qinq_e2e.sh` | 构建 harness、egress 对象与 shim；需要 root 执行 unshare netns 与挂载 XDP；所有断言通过；不属于 `make test` |
| QinQ CLI smoke | root 加 bpftool 与 python3，私有 mount/net namespace 与私有 bpffs | `make test-qinq-cli` | 运行 `rsvlanctl` QinQ smoke，不触碰真实 `/sys/fs/bpf` |
| 集成测试套件 | Loader、profile、pipeline、hot reload、VLAN、ACL、route 脚本 | `make integration-test`；`test/integration/run_all.sh` | 运行 7 个 shell 套件，任一套件失败则返回失败 |
| 安装器 profile 测试 | Profile 选择器与 YAML 存在性 | `test/integration/test_install.sh` | 检查 5 个选择器 profile 存在与映射关系；不包含 `l2-qinq` |
| 部署 smoke | 带测试 NIC 的实验室主机 | `rswitch_loader --profile etc/profiles/dumb.yaml --ifaces <if1,if2>`；`bpftool prog list`；`bpftool map show`；`rswitchctl show-pipeline`；`verify_pin_paths.sh` | Loader 挂载并打印模式；核心 pin 存在；流水线与统计可读 |
| Manifest 与元数据检查 | 运行时发现 | `cat /run/rswitch/pipeline_manifest.json`；`bpftool map dump pinned /sys/fs/bpf/rs_meta`；`ip -d link show <iface>` | Manifest 列出预期模块与模式；`rs_meta` 匹配 ABI 2.3 capability；实际 XDP 模式与目标一致 |
| 性能基准 | BPF test-run 基准 | `make benchmark`；`test/benchmark/run_all.sh` | 历史文档中的 `make test-perf` 目标在当前 Makefile 中不存在 |

## 9. 已知限制

- `map_pin_namespace` 只隔离非 `rs_` 模块 Map。核心 `rs_*` Map、dispatcher 所属 Map 与 QinQ `rs_qinq_*` Map 仍平铺在 `/sys/fs/bpf`；同机两个 loader 会在这些 pin 上冲突。Namespace 仅用于非 `rs_` 项目，或在主机或 network namespace 级别隔离实例；cleanup 删除 namespace 目录内受管名称（`user/loader/rswitch_loader.c:1269-1321`、`user/loader/rswitch_loader.c:3712-3784`、`user/loader/rswitch_loader.c:1310-1321`）。
- `verify_pin_paths.sh` 只检查平铺 `/sys/fs/bpf` 路径，因此迁入 `/sys/fs/bpf/<namespace>/` 的可选非 `rs_` Map 不被该脚本校验（`scripts/verify_pin_paths.sh:24-89`）。
- VOQd profile 调优键 `rx_ring_size`、`tx_ring_size`、`frame_size`、`batch_size`、`poll_timeout_ms`、`busy_poll`、`cpu_affinity` 被解析但未转发；生效值来自 `voqd_init` 常量（`user/loader/profile_parser.c:159-166`、`user/loader/rswitch_loader.c:3546-3556`、`user/voqd/voqd.c:414-429`）。
- systemd 模板默认 profile `default.yaml` 在 `etc/profiles/` 中不存在；`install.sh` 会替换为所选 profile，但直接使用模板时若不覆盖 profile 与接口会失败（`etc/systemd/rswitch.service:22-24`、`scripts/install.sh:497-521`）。
- `rswitch-init.sh reload` 无参数调用 `hot-reload.sh`，因此 `systemctl reload rswitch` 以用法错误失败；模块重载必须直接执行 `hot-reload.sh reload <module>`（`scripts/rswitch-init.sh:392-403`、`scripts/hot-reload.sh:20-50`）。
- `install.sh` 启用 `rswitch`、`rswitch-mgmtd`、`rswitch-mgmt-sshd`、`rswitch-killswitch`，但未启用 `rswitch-watchdog` 或 `rswitch-failsafe`；watchdog 恢复使用相对 `./build` 路径且默认模式 `dumb`，因此在任意 systemd 工作目录下无法保证 profile 恢复（`scripts/install.sh:705-710`、`user/watchdog/watchdog.c:481-519`）。
- 安装器 apt 包列表遗漏 `libssl-dev`，Fedora/RHEL 列表也缺少 OpenSSL 开发包，而 `rswitch-mgmtd` 链接 `-lcrypto`；尽管历史 Installation 文档列出 `libssl-dev`，最小主机上安装仍可能失败（`scripts/install.sh:186-199`、`scripts/install.sh:224-270`、`Makefile:301-310`）。
- `install.sh` 不执行镜像、二进制或源码签名校验；未覆盖时默认克隆 `dev` 分支并在本地构建（`scripts/install.sh:31-34`、`scripts/install.sh:321-329`）。
- 实验室脚本 `rswitch_start.sh` 与 `rswitch_diag.sh` 硬编码 `/home/jzzn/dev/rswitch`、`enp3s0` 到 `enp5s0` 与 `rc-local.service`，不是可移植部署工具（`scripts/rswitch_start.sh:13-15`、`scripts/rswitch_diag.sh:36`、`scripts/rswitch_diag.sh:67`）。
- `scripts/load.sh --mode` 标为 XDP 模式，但把 loader `--mode` 当作 profile 预设传入；该 loader CLI 无法选择 XDP 模式（`scripts/load.sh:23`、`scripts/load.sh:47-50`、`scripts/load.sh:103`、`user/loader/rswitch_loader.c:3949-3956`）。

### 源码校正的历史过时说法

| 历史说法 | 当前源码现实 | 证据 |
|---|---|---|
| `Systemd_Integration.md` 称 service 使用 `Type=forking`、`sd_notify` 为规划、watchdog 未实现 | Unit 使用 `Type=notify`；loader 发送 `READY=1` 与 `STOPPING=1`；独立 watchdog unit 使用 `Type=notify` 与 `WatchdogSec=30`，watchdog 发送 `READY=1` 与 `WATCHDOG=1` | `docs/deployment/Systemd_Integration.md:166-176`、`docs/deployment/Systemd_Integration.md:263-296`、`etc/systemd/rswitch.service:11`、`user/loader/rswitch_loader.c:4273`、`etc/systemd/rswitch-watchdog.service:8-10`、`user/watchdog/watchdog.c:816-838` |
| `Systemd_Integration.md` 给出 `Type=simple` service 与 `rswitch-nic.service` | 实际安装 unit 由 `rswitch-init.sh` 流程生成，为 `Type=notify`，带 failsafe pre-stop 与管理、killswitch `Wants`；安装器不安装 `rswitch-nic.service` | `docs/deployment/Systemd_Integration.md:17-40`、`etc/systemd/rswitch.service:1-27`、`scripts/install.sh:497-525` |
| `Operations_Guide.md` 调用 `systemctl status ... rswitch-voqd` 并检查 `expected_voqd_mode` | 不存在 `rswitch-voqd.service`；VOQd 是 loader 子进程，日志写入 `/tmp/rswitch-voqd.log`；状态位于 `voqd_state_map` | `docs/operations/Operations_Guide.md:11`、`docs/operations/Operations_Guide.md:53-59`、`user/loader/rswitch_loader.c:3563-3606` |
| `Security_Hardening.md` 称 SHA-256 哈希、`constant_time_compare`、`explicit_bzero`、可配置 `cors_origin`、9417 仅监听 localhost、`rswitch-voqd` journal | 代码在 OpenSSL 存在时使用带 salt 的 HMAC-SHA256，否则回退，使用 `timing_safe_compare`，未发现 `explicit_bzero`；profile parser 无 `cors_origin` 键；exporter 绑定 `INADDR_ANY`；VOQd 无 unit | `docs/deployment/Security_Hardening.md:92-102`、`docs/deployment/Security_Hardening.md:104-117`、`docs/deployment/Security_Hardening.md:239-270`、`user/mgmt/mgmtd.c:375-475`、`user/mgmt/mgmtd.c:1128-1139`、`user/loader/profile_parser.c:1490-1527`、`user/exporter/prometheus_exporter.c:1018-1030` |
| `VOQd_Setup.md` 暗示完整 YAML ring/CPU 调优以及 profile 字段会转发到 `-q` 软件队列配置 | Loader 只转发 `-i`、`-p`、`-m`、`-P`、`-s -S 10`、`-z`、`-q/-Q`；数据面调优硬编码在 `voqd_init` | `docs/deployment/VOQd_Setup.md:71-85`、`docs/deployment/VOQd_Setup.md:185-230`、`user/loader/rswitch_loader.c:3532-3556`、`user/voqd/voqd.c:414-429` |
| `Physical_Machine_Native_XDP_Deployment.md` 命名 `rswitch-killswitch-watchdog.service` | 实际 unit 名为 `rswitch-killswitch.service` | `docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md:148-162`、`etc/systemd/rswitch-killswitch.service:1-16`、`scripts/install.sh:606-621` |
| 历史 profile 数量称 5 个活跃 Profile 或 18 个 YAML Profile | 活跃目录有 6 个 Profile，包含 `l2-qinq.yaml`；archive 有 21 个文件；安装器选项仍只提供 5 个 | `etc/profiles/l2-qinq.yaml:28-66`、`etc/profiles/archive/`、`scripts/install.sh:466-486`、`docs/spec/SUPERSEDED_MAP.md:29` |
| README 建议 `scripts/unpin_maps.sh`、`scripts/voqd_check.sh` 加手工 `pkill`，调优指南使用 `test-perf` | `unpin_maps.sh` 不存在，loader 在 cleanup 时 unpin；`voqd_check.sh` 存在；`make test-perf` 目标不存在，应使用 `make benchmark` | `README.md:263-277`、`scripts/voqd_check.sh:9-109`、`user/loader/rswitch_loader.c:3787-3912`、`docs/operations/Performance_Tuning.md:282-286`、`Makefile:658-660` |
| `Performance_Tuning.md` 说明 `--xdp-mode skb` | Loader 无 `--xdp-mode` 参数；`--mode` 是 profile 预设，`scripts/load.sh` 的误用也不会设置 XDP 模式 | `docs/operations/Performance_Tuning.md:11-25`、`user/loader/rswitch_loader.c:3947-3956`、`scripts/load.sh:23` |
| `Installation.md` 称安装器选项总是 5 个 Profile，README 限制表称部分已解析 profile 特性仍为 planned | QinQ `l2-qinq.yaml` 活跃但未在安装器选项提供；per-module `config:` 与 optional module 映射已由 parser 与 loader 实现 | `docs/deployment/Installation.md:178-187`、`etc/profiles/l2-qinq.yaml:28-66`、`user/loader/profile_parser.c:504-672`、`user/loader/rswitch_loader.c:2132-2182` |

## 10. 参考

- 本文档取代的历史文档（见 `docs/spec/SUPERSEDED_MAP.md`）：`docs/deployment/Installation.md`、`docs/deployment/NIC_Configuration.md`、`docs/deployment/Systemd_Integration.md`、`docs/deployment/VOQd_Setup.md`、`docs/deployment/Security_Hardening.md`、`docs/operations/Operations_Guide.md`、`docs/operations/Performance_Tuning.md`、`docs/zh-CN/deployment/Physical_Machine_Native_XDP_Deployment.md`。
- 构建与安装源码：`Makefile`、`scripts/install.sh`、`scripts/uninstall.sh`、`scripts/build.sh`、`scripts/load.sh`、`scripts/unload.sh`、`scripts/hot-reload.sh`、`scripts/rswitch-init.sh`、`scripts/setup_veth_egress.sh`、`scripts/rswitch-mgmtd-start.sh`、`scripts/rswitch_start.sh`、`scripts/verify_pin_paths.sh`、`scripts/setup_nic_queues.sh`、`scripts/rswitch-failsafe.sh`、`scripts/rswitch-dev-deploy.sh`、`scripts/rswitch-killswitch-trigger.sh`。
- 服务与配置源码：`etc/systemd/*.service`、`etc/profiles/*.yaml`、`etc/profiles/archive/`。
- 运行时源码：`user/loader/rswitch_loader.c`、`user/loader/profile_parser.c`、`user/loader/aux_hooks.c`、`user/mgmt/mgmtd.c`、`user/mgmt/mgmt_iface.c`、`user/voqd/voqd.c`、`user/voqd/state_ctrl.c`、`user/watchdog/watchdog.c`、`user/killswitch/rs_killswitch_watchdog.c`、`user/exporter/prometheus_exporter.c`、`user/lifecycle/lifecycle.c`、`user/reload/hot_reload.c`。
- 相关规范：[03. ABI 与模块接口](03-ABI-AND-MODULE-INTERFACE.md)、[04. 控制平面 Map 与生命周期](04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md)、[06. 配置与 Profile Schema](06-CONFIGURATION-AND-PROFILE-SCHEMA.md)、[07. 管理、可观测性与工具](07-MANAGEMENT-OBSERVABILITY-TOOLS.md)、[09. 测试与验证](09-TESTING-AND-VERIFICATION.md)、[10. 故障排查与已知问题](10-TROUBLESHOOTING-AND-KNOWN-ISSUES.md)、[11. QinQ 模块](11-QINQ-MODULE.md)、[12. Aux XDP Hook 与扩展机制](12-AUX-XDP-HOOKS-AND-EXTENSIONS.md)。
- 源码维护说明：`docs/development/MAP_PINNING.md`、`docs/development/Platform_Architecture.md`、`docs/deployment/Management_Portal.md`、`README.md`。
