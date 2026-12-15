# 物理机 Native XDP 部署与运维手册（已由 docs/spec/zh-CN/08 取代，见文末说明）

> 适用对象：首次在实体设备上部署 rSwitch 的开发、测试、运维人员。
>
> 强烈建议先读本文，再执行 `systemctl start rswitch`。本文覆盖了这次在 `10.174.1.191` 上实际验证过的关键步骤与坑点。

## 1. 这份文档解决什么问题

本文针对的是这样一类部署：

- 目标是**物理机**，不是普通虚拟机实验环境
- 要求所有前面板口都进入交换面
- 不再预留单独的 management 物理口
- 管理面通过 `mgmt-br <-> mgmt0` veth + `rswitch-mgmt` namespace 提供
- 数据面坚持使用 **native XDP**
- 管理 IP 通过 **DHCP** 自动获取，入口通过 **mDNS / SSH / Web Portal** 暴露

如果你部署的是这类场景，本文不是可选阅读，而是必读材料。

## 2. 最终目标状态

以 `10.174.1.191` 为例，期望状态如下：

- 物理口 `enp2s0` ~ `enp5s0` 全部作为交换端口
- `rswitch.service` 启动后，原本绑在前面板口上的宿主机 IP 会失效，这是**预期行为**
- `mgmt0` 位于 `rswitch-mgmt` namespace 内，通过 DHCP 获得管理 IP
- 管理能力从 `mgmt0` 暴露：
  - SSH
  - Web Portal `:8080`
  - `rswitch.local` mDNS 名称
- killswitch watchdog 正常运行

## 3. 前期准备

### 3.1 系统与内核要求

- Linux kernel 5.8+
- 建议 Ubuntu 22.04+/Debian 12+
- 要有 BTF：

```bash
uname -r
ls /sys/kernel/btf/vmlinux
```

### 3.2 必需软件包

```bash
sudo apt update
sudo apt install -y \
    build-essential \
    cmake \
    clang \
    llvm \
    pkg-config \
    libxdp-dev \
    libbpf-dev \
    libsystemd-dev \
    libssl-dev \
    linux-headers-$(uname -r) \
    linux-tools-$(uname -r) \
    ethtool \
    iproute2 \
    dhcpcd
```

必须特别注意：

- `libsystemd-dev` 缺失会导致相关构建或 systemd 集成不完整
- `dhcpcd` 缺失时，`mgmt0` 不会自动拿到 DHCP 地址
- `ethtool` 缺失时，无法完成本文要求的 offload 检查

### 3.3 网络与现场条件

部署前要先确认：

- DHCP server 在交换网络里真实可达
- 测试人员知道：启动后原本的宿主机 SSH 可能会立即断开
- 最好有**隐藏管理口 / 控制台 / 带外入口**，避免锁死
- 最好准备同一二层网段的辅助测试机，便于验证 killswitch、mDNS、DHCP

## 4. 编译与安装

### 4.1 拉代码与编译

```bash
git clone --recurse-submodules <repo-url>
cd rswitch

make vmlinux
make
```

### 4.2 安装到目标目录

```bash
sudo make install
```

默认安装到：

- `/opt/rswitch/build/`
- `/opt/rswitch/etc/`
- `/opt/rswitch/scripts/`

## 5. 关键部署模型

### 5.1 管理面拓扑

```text
物理交换口(enp2s0~enp5s0)
        |
        v
  XDP ingress/egress pipeline
        |
        +--> mgmt-br (default ns)
                 |
                 | veth pair
                 |
              mgmt0 (rswitch-mgmt ns)
                 |
                 +--> dhcpcd
                 +--> sshd
                 +--> rswitch-mgmtd (:8080)
                 +--> mDNS (rswitch.local)
```

这个模型的关键点：

- `mgmt-br` 不是旁路口，而是**真正加入交换面的逻辑端口**
- `mgmt0` 不是宿主机接口，而是 namespace 内的管理接口
- native XDP 下，管理面能否工作，不取决于“能不能收到包”这一个点，而是取决于**整条收发链路**是否完整

### 5.2 为什么启动后原宿主机 IP 会失联

因为前面板物理口已经交给 rSwitch 数据面了。宿主机原来的 `10.174.1.191` 这类地址如果还绑在 `enp2s0` 上，启动后就不应再作为你的主运维入口。

正确入口应该切换到：

- `mgmt0` 的 DHCP 地址
- `rswitch.local`
- 或者显式配置的静态管理地址

## 6. systemd 服务要求

以下服务必须存在，并且建议 `enable`：

- `rswitch.service`
- `rswitch-mgmtd.service`
- `rswitch-mgmt-sshd.service`
- `rswitch-killswitch-watchdog.service`

建议检查：

```bash
sudo systemctl is-enabled rswitch rswitch-mgmtd rswitch-mgmt-sshd rswitch-killswitch-watchdog
```

推荐同时让 `rswitch.service` 显式 `Wants=` 这些依赖服务，避免只启动主服务却忘了拉起管理面。

```ini
Wants=network-online.target rswitch-mgmtd.service rswitch-mgmt-sshd.service rswitch-killswitch-watchdog.service
```

## 7. 启动前必须确认的事项

### 7.1 不要再给前面板口保留宿主机管理地址

如果目标是“所有端口都进入交换面”，那就不要再把 `enp2s0` 当专用管理口保留。

### 7.2 killswitch key 文件格式

watchdog 当前读取的是**两行纯 hex**：

```text
<stop_key_hex>
<reboot_key_hex>
```

不是：

```text
stop_key=...
reboot_key=...
port=19999
```

后者会导致 watchdog 起不来。

### 7.3 DHCP 客户端必须可用

当前自动启动逻辑会尝试在 `rswitch-mgmt` namespace 内执行：

```bash
dhcpcd -b --noipv4ll mgmt0
```

如果没有 `dhcpcd`，`mgmt0` 不会自动拿到地址。

## 8. 启动流程

```bash
sudo systemctl daemon-reload
sudo systemctl enable rswitch rswitch-mgmtd rswitch-mgmt-sshd rswitch-killswitch-watchdog
sudo systemctl start rswitch
```

启动后不要继续盯着原 IP，要立即转向检查 `mgmt0`：

```bash
sudo ip netns exec rswitch-mgmt ip addr show mgmt0
sudo ip netns exec rswitch-mgmt ip route
sudo ip netns exec rswitch-mgmt ss -tlnp
```

## 9. 启动后如何验证

### 9.1 检查 mgmt0 是否拿到 DHCP

```bash
sudo ip netns exec rswitch-mgmt ip addr show mgmt0
```

预期看到：

- `state UP`
- IPv4 DHCP 地址
- `xdp/id:...`

### 9.2 检查 SSH / Web / mDNS

```bash
ssh <mgmt-ip>
curl http://<mgmt-ip>:8080/
ping rswitch.local
```

### 9.3 检查 XDP_PASS 是否已附着

```bash
sudo bpftool prog list | grep xdp_pass
sudo ip netns exec rswitch-mgmt ip -d link show mgmt0
```

### 9.4 检查 checksum offload 是否真的关闭

```bash
sudo ip netns exec rswitch-mgmt ethtool -k mgmt0 | grep -E 'tx-checksumming|scatter|tcp-seg'
sudo ethtool -k mgmt-br | grep -E 'tx-checksumming|scatter|tcp-seg'
```

预期：

- `tx-checksumming: off`
- `scatter-gather: off`
- `tcp-segmentation-offload: off`

这不是“优化项”，而是**必须项**。

## 10. 这次验证中确认过的必需操作

### 10.1 必须给 mgmt0 挂一个最小 XDP_PASS 程序

原因：native XDP 下，devmap redirect 到 veth peer 时，`mgmt0` 如果没有激活 NAPI，会出现“能创建链路，但完全收不到包”的现象。

### 10.2 必须关闭 mgmt0 / mgmt-br 的 TX checksum / SG / TSO offload

原因：XDP redirect 绕开了你以为会帮你补 checksum 的常规发包路径。典型症状是 SYN-ACK 发出去了，但 checksum 错，对端不 ACK。

### 10.3 必须显式启动 DHCP 客户端

仅仅起 `rswitch-mgmtd` 并不会天然让 `mgmt0` 自动拿到地址。必须确认 namespace 内真实启动了 `dhcpcd`。

## 11. 常用排错命令

```bash
sudo ip netns exec rswitch-mgmt ip addr
sudo ip netns exec rswitch-mgmt ip route
sudo ip netns exec rswitch-mgmt ip neigh
sudo ip netns exec rswitch-mgmt tcpdump -ni mgmt0
sudo ip netns exec rswitch-mgmt tcpdump -ni mgmt0 tcp port 22
sudo journalctl -u rswitch -n 100 --no-pager
sudo journalctl -u rswitch-mgmtd -n 100 --no-pager
sudo journalctl -u rswitch-mgmt-sshd -n 100 --no-pager
sudo journalctl -u rswitch-killswitch-watchdog -n 100 --no-pager
```

## 12. 远程操作安全准则

当你通过 SSH 连接到 rSwitch 管理面（`mgmt0` 的 DHCP IP）进行远程操作时，必须注意以下关键事项：

### 12.1 所有会影响 rswitch 服务的命令必须加 timeout

启动或停止 rswitch 会立即导致 mgmt namespace 消失或重建，你的 SSH 会话会**瞬间断开**。如果命令本身没有超时保护，你的终端（或自动化脚本）会一直挂起等待永远不会到来的返回。

```bash
# 错误：会永久挂起
ssh jzzn@10.174.1.248 "sudo systemctl stop rswitch"

# 正确：加 timeout，预期它会因连接断开而返回非零
timeout 10 ssh jzzn@10.174.1.248 "sudo systemctl stop rswitch" || true
timeout 10 ssh jzzn@10.174.1.248 "sudo systemctl restart rswitch" || true
timeout 10 ssh jzzn@10.174.1.248 "sudo reboot" || true
```

### 12.2 停止 rswitch 后 mgmt IP 会变

rswitch 运行时，管理 IP 是 `mgmt0` 通过 DHCP 获取的地址（例如 `10.174.1.248`）。
停止 rswitch 后，该 namespace 和 veth 被销毁，宿主机的物理口恢复 IP 栈，原始 IP（例如 `10.174.1.191`）重新可用。

因此：
- 停止 rswitch **之前**通过 `mgmt0` IP 操作
- 停止 rswitch **之后**通过宿主机原始 IP 操作
- 重新启动 rswitch **之后**等待 DHCP 分配，再通过新的 `mgmt0` IP 操作

### 12.3 推荐操作流程：远程更新 rswitch

```bash
# 1. 先通过 mgmt IP 停止 rswitch（加 timeout，SSH 会断）
timeout 10 ssh user@<mgmt-ip> "sudo systemctl stop rswitch" || true

# 2. 等几秒让宿主机 IP 恢复
sleep 5

# 3. 通过宿主机 IP 执行部署操作
scp new-binary user@<host-ip>:/opt/rswitch/build/
ssh user@<host-ip> "sudo chmod +x /opt/rswitch/build/new-binary"

# 4. 通过宿主机 IP 启动 rswitch（加 timeout，SSH 会断）
timeout 10 ssh user@<host-ip> "sudo systemctl start rswitch" || true

# 5. 等待 DHCP + 服务就绪
sleep 20

# 6. 通过 mgmt IP 验证
ssh user@<mgmt-ip> "curl -s http://localhost:8080/api/system/health"
```

### 12.4 自动化脚本中的 SSH 选项

远程操作 rSwitch 节点时，SSH 命令建议带上以下参数：

```bash
SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5"
```

- `StrictHostKeyChecking=no` / `UserKnownHostsFile=/dev/null`：mgmt0 每次 DHCP 分配的 IP 可能不同，host key 也不同
- `ConnectTimeout=5`：避免长时间阻塞在不可达的 IP 上

## 13. 网卡驱动兼容性与回退矩阵

rSwitch 的 XDP attach 采用 **native-first** 策略：优先使用 native 模式，只有在内核返回 `EOPNOTSUPP` 时才回退到 generic/SKB。这带来一个常见误区：接口“成功 attach”不等于“跑在 native 模式”，也不等于该驱动在 native 模式下的收发行为都正确。部署时请结合下表逐口确认。

| 驱动 / 设备 | Native XDP | 备注 |
|-------------|-----------|------|
| `igc` / Intel I226-V | 支持，但有已知现场问题 | native 模式下 ingress/reply（`XDP_TX` / redirect）可能出现“黑洞”，见 13.2；状态为未确认修复 |
| `vmxnet3` | 支持 | 未复现 I226-V 的“黑洞”问题 |
| `e1000e` | 支持 | 未复现 I226-V 的“黑洞”问题 |
| `virtio_net` | 支持 | 未复现 I226-V 的“黑洞”问题 |
| `veth` | 支持（6.8+ NAPI 语义完整） | peer 端必须挂最小 `XDP_PASS`，否则 devmap redirect 被静默释放，见 13.2 |

### 13.1 逐口确认实际生效的 XDP 模式

attach 成功不代表模式正确。每个接口都要确认**实际生效**的 XDP 模式，而不是只看 attach 返回值：

```bash
# 查看接口上实际挂载的 XDP 程序与模式（native / generic / offload）
sudo bpftool net show dev enp2s0

# 查看 link 详情中的 xdp / xdpgeneric / xdpoffload 标记
sudo ip -d link show enp2s0
```

issue #24 增加了逐口模式日志，启动后应直接核对这些日志；没有日志时用上面的 `bpftool` / `ip link` 复核。如果目标接口本应是 native，实际却回退到了 generic/SKB，就要先查驱动是否支持 native XDP，而不是继续在转发逻辑上绕圈。

### 13.2 现场坑点

以下问题均来自现场与已验证的排错记录，部署和调优时按需排查。

**Intel igc / I226-V 的 ingress/reply 黑洞。** 现场报告（`jz_sniff_rn#112`）显示，I226-V 在 native 模式下，ingress/reply 路径（`XDP_TX` / redirect）会出现“黑洞”，但同样的逻辑在 `vmxnet3`、`e1000e`、`virtio_net` 上不复现。当前状态为**未确认修复**。缓解手段是强制该口走 generic/SKB 模式，或做驱动侧调优；定位时同时抓取 `xdp:xdp_devmap_xmit` tracepoint、`tx_dropped` 与 per-program counters。不要假设某个具体修复已经解决了它，除非有对应验证。

**混合模式会破坏跨口投递。** 如果一个 native ingress 口 redirect 到一个 generic/SKB 口（或反过来），跨口 devmap 投递会失效，`pkt_type` 与 `CHECKSUM_PARTIAL` 语义也会随之变化。原则是：ingress 与 redirect 目标的 egress 必须保持**相同的有效模式**。

**veth peer 必须挂最小 `XDP_PASS`。** 在 kernel 6.8+（以及 5.15+ 的 NAPI 语义）下，veth 的 `ndo_xdp_xmit` / `bpf_redirect` 进入 veth 时，要求 peer 端已经初始化 XDP/NAPI 状态。给 peer veth 挂一个最小 `XDP_PASS` 程序，否则 devmap redirect 会被静默释放，唯一的证据是 `xdp:xdp_devmap_xmit` tracepoint 和 `tx_dropped`。现有的 `mgmt0` 路径就是这么做的。

**NAT/redirect veth 两端要关闭 TX checksum offload。** 增量改写头部后需要最终 L4 checksum，所以两端都要关闭 TX checksum offload：

```bash
sudo ethtool -K mgmt0 tx off sg off tso off
sudo ethtool -K mgmt-br tx off sg off tso off
```

开着 offload 时会得到 `CHECKSUM_PARTIAL` 和错误的 checksum，典型症状例如 `TcpInCsumErrors` 上升。

### 13.3 计数器不一致时的预期可观测量

当硬件计数器和 BPF 计数器对不上时（例如驱动在进入 XDP 之前就丢了帧），运维很容易把驱动丢包误判成 pipeline 问题。此时应给出明确的观测量：per-program counters、`tx_dropped` 和 health scoring。文档化这些预期之后，现场就能区分“驱动层丢包”与“pipeline 丢包”，而不是笼统地归因到转发面。

## 14. 常见故障与处理

### 故障 A：启动后原 IP 消失，SSH 断开

这通常不是 bug，而是设计结果。不要再等原 IP 恢复，直接转向 `mgmt0` 的 DHCP 地址。

### 故障 B：mgmt0 能看到广播包，但拿不到 DHCP

优先排查：

1. `dhcpcd` 是否真的启动
2. `mgmt0` 是否已在 namespace 内 `UP`
3. DHCP reply 是否真的能回来
4. `mgmt-br` / `mgmt0` 的 XDP 与 offload 状态是否正确

### 故障 C：mgmt0 能收到 SSH SYN，也能发 SYN-ACK，但连接失败

优先排查 TX checksum offload。这个坑已经在 `191` 上实锤过。

### 故障 D：watchdog 不起

先看 `/etc/rswitch/killswitch.key` 格式是否仍是 `key=value` 形式。

### 故障 E：服务存在但没有自动拉起

检查两件事：

```bash
sudo systemctl is-enabled rswitch-mgmtd rswitch-mgmt-sshd rswitch-killswitch-watchdog
sudo systemctl cat rswitch.service
```

## 15. 人工兜底命令

### 14.1 手工申请 DHCP

```bash
sudo ip netns exec rswitch-mgmt dhcpcd -b mgmt0
```

### 14.2 手工起 namespace 内 sshd

```bash
sudo mkdir -p /run/sshd   # 必须先确保存在，否则 sshd 报 privilege separation 错误
sudo ip netns exec rswitch-mgmt /usr/sbin/sshd
```

> **注意**：`/run/sshd` 是 OpenSSH privilege separation 所需目录。`rswitch-mgmt-sshd.service` 已通过 `ExecStartPre=/bin/mkdir -p /run/sshd` 自动处理，但手工启动时需要自行创建。详见[排错复盘 §7A](../development/Native_XDP_Physical_Debugging_Postmortem.md#7a-补充sshd-报-missing-privilege-separation-directory-runsshd)。

### 14.3 手工给静态 IP（只用于临时抢救）

```bash
sudo ip netns exec rswitch-mgmt ip addr add 10.174.1.200/24 dev mgmt0
sudo ip netns exec rswitch-mgmt ip route add default via 10.174.1.254
```

## 16. 建议的现场发布流程

1. 确认依赖齐全，尤其是 `libsystemd-dev`、`dhcpcd`、`ethtool`
2. 确认 profile 与目标口名一致
3. 确认 killswitch key 文件格式正确
4. 确认相关 systemd units 已 `enable`
5. 准备控制台或带外入口
6. `sudo systemctl start rswitch`
7. 立即从控制台检查 `mgmt0`
8. 通过 DHCP 地址验证 SSH / Web / mDNS
9. 验证 killswitch
10. 最后再移除人工临时配置

## 17. 本次物理机验证结论

这次在 `10.174.1.191` 上已经验证：

- native XDP + 全部物理口接管是可行的
- 管理面不需要额外预留单独 management 口
- `mgmt0` 可以通过 DHCP 自动获取地址
- `rswitch.local`、SSH、Web Portal 都可以工作
- 但前提是必须同时满足：
  - `mgmt0` 挂 `XDP_PASS`
  - `mgmt0/mgmt-br` 关闭 TX checksum / SG / TSO offload
  - namespace 内真实启动 DHCP client
  - systemd 依赖服务 wiring 正确

少任何一个条件，现场体验都会非常差，而且容易误判成“转发表错误”或“native XDP 不可用”。

---
> **Superseded / 已取代**: This legacy document is retained for historical reference only. / 本历史文档仅作参考，不再作为权威基线。
> **Authoritative baseline / 权威基线**: [08 EN](../../spec/en/08-DEPLOYMENT-AND-OPERATIONS.md) · [08 中文](../../spec/zh-CN/08-DEPLOYMENT-AND-OPERATIONS.md)
> **Mapping / 映射**: [`docs/spec/SUPERSEDED_MAP.md`](../../spec/SUPERSEDED_MAP.md)
