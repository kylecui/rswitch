# 09. 测试与验证（`2.2.0`）

> **权威基线**：`VERSION = 2.2.0`（`f25a15d`）
> **主要源码边界**：`Makefile`、`test/unit/*`、`test/ci/*`、`test/integration/*`、`test/benchmark/*`、`test/fuzz/*`、`test/smoke_test.sh`、`test/functional_test.sh`、`test/qos_classification_test.c`、`.github/workflows/ci.yml`、`docs/testing/Test_Cases.md`、`docs/development/Performance_Testing.md`、`docs/development/Module_Developer_Guide.md`、`docs/development/QinQ_Module.md`
>
> **唯一数据源**：当前仓库源码（`file:line`）；历史测试文档映射见 `docs/spec/SUPERSEDED_MAP.md`。

---

**证据约定**：源码引用使用行内 `path/to/file.c:123` 或区间 `path/to/file.c:123-145`。每条行为结论都必须可追溯到当前源码树；若代码与历史文档冲突，以源码与本规范为准。

## 1. 概述

2.2 源码树中的验证由多组小型 harness 构成，而不是单一统一 runner。用户态 profile 解析不依赖 root 或 BPF。BPF 模块测试加载单个未 pin 的对象，填充其 Map，通过 `BPF_PROG_TEST_RUN` 执行单个程序，并检查返回值、`rs_ctx` 与 `data_out`。Shell 集成套件驱动 loader、veth 与网络命名空间。QinQ 数据面测试针对不支持的 `xdp/devmap` `BPF_PROG_TEST_RUN` 路径，在 unshared netns 中用真实 `bpf_redirect_map` 完成测试。CI 负责构建与 lint，并草拟了运行时 BPF job，但多个套件仍只在实验室运行，部分 CI 调用关系并未构建其调用的二进制。

| 层级 | 机制 | 范围 | 前置条件 | 证据 |
|---|---|---|---|---|
| 静态编译期 | `_Static_assert` 加编译器 | `rs_abi_meta` 为 48 字节；`rs_ctx.reserved` 是尾部 64 字节并承载 core obs；profile xlate 方向与容量匹配 QinQ UAPI | 宿主机工具链 | `sdk/include/rswitch_abi.h:119`、`sdk/include/rswitch_abi.h:336-339`、`user/loader/profile_parser.c:37-41` |
| 用户态单元 | 自定义 C 断言，无 BPF 依赖 | Profile parser，39 个用例 | 已构建 `test_profile_parser`、`etc/profiles` | `test/unit/test_profile_parser.c:1-9`、`test/unit/test_profile_parser.c:986-1010` |
| 基于 `BPF_PROG_TEST_RUN` 的 BPF 单元 | 加载对象、填充 Map、运行单个程序 | Dispatcher、12 个模块、ACL LPM runner、egress_qinq 加载与 Map 检查 | root、libbpf、内核 BPF | `test/unit/run_tests.sh:57-101`、`test/unit/test_qinq.c:254-289` |
| CI BPF harness | 共享 `rs_test` runner | dispatcher、vlan、route、ACL、性能 baseline | root、已构建对象 | `test/ci/test_dispatcher_bpf.c:43-177`、`test/unit/test_acl_bpf.c:64-136`、`Makefile:637-648` |
| 集成测试 | veth、netns、loader、pin Map、CLI | `run_all.sh` 中 7 个套件、installer 测试、QinQ CLI smoke | root、iproute2、bpftool、tcpdump、python3 | `test/integration/run_all.sh:27-33`、`test/integration/lib.sh:38-100` |
| QinQ devmap 数据面 e2e | AF_PACKET 注入/抓包、devmap redirect、unshared netns | `egress_qinq` 36 个向量 | root、`CONFIG_NET_NS`、veth native XDP、iproute2 | `test/integration/run_qinq_e2e.sh:4-31`、`test/integration/test_qinq_egress_redirect.c:4-68` |
| Smoke、functional、CLI | Shell 与工具检查 | ELF/BTF/metadata、rsvlanctl QinQ、在线 ACL/mirror Map | root、工具、运行中的交换机（functional） | `test/smoke_test.sh:41-169`、`test/functional_test.sh:46-224`、`test/integration/test_rsvlanctl_qinq.sh:121-293` |
| Fuzz | 自定义 xorshift 输入，经 `BPF_PROG_TEST_RUN` 执行 | `acl_filter`，默认 10000 次迭代 | root、ACL 对象 | `test/fuzz/fuzz_modules.c:167-301` |
| 性能 | BPF test-run 延迟与 shell benchmark 骨架 | Dispatcher bypass 延迟；shell benchmark 基本为占位实现 | root、dispatcher 对象 | `test/ci/test_perf_baseline.c:101-249`、`test/benchmark/bench_latency.sh:10-21` |

## 2. 架构

测试树区分三种隔离模型：进程内 BPF test-run 与本地 Map，加载对象或 loader 到 veth/netns 且常使用全局 `/sys/fs/bpf` pin 的 shell 测试，以及在 unshared 网络命名空间内创建全部资源的 QinQ e2e harness。默认单元 runner 会破坏 pinned BPF 状态，因此先停止服务，并在每个分节之间清空 `/sys/fs/bpf`。

```mermaid
flowchart TB
    SRC["bpf/ user/ sdk/ etc/"] --> BUILD["make all: 30 BPF objects + binaries"]
    BUILD --> STATIC["compile-time _Static_assert + lint"]
    BUILD --> UNIT["make test: 14 unit binaries"]
    BUILD --> BPF["make test-bpf / test-ci"]
    BUILD --> INT["make integration-test: 7 suites"]
    BUILD --> E2E["make test-qinq-e2e: netns + veth"]
    BUILD --> CLI["make test-qinq-cli: private bpffs"]
    BUILD --> FUZZ["make fuzz"]
    BUILD --> PERF["test_perf_baseline + make benchmark"]
    UNIT --> RUN["sudo test/unit/run_tests.sh"]
    STATIC --> CI[".github/workflows/ci.yml"]
    BPF --> CI
    PERF --> CI
    RUN --> LAB["target-kernel lab"]
    E2E --> LAB
```

### 2.1 测试布局

| 路径 | 内容 | 证据 |
|---|---|---|
| `test/unit/` | 15 个 `test_*.c`、`rs_test.h`、`rs_test_runner.c`、`test_packets.h`、`run_tests.sh`；共享 helper 不是测试二进制 | `test/unit/run_tests.sh:12-13`、`test/unit/rs_test.h:1-197` |
| `test/ci/` | 4 个 C 文件：dispatcher、vlan、route、性能 baseline；ACL `BPF_PROG_TEST_RUN` 源文件位于 `test/unit/test_acl_bpf.c` | `test/ci/test_dispatcher_bpf.c:1-10`、`test/ci/test_perf_baseline.c:1-18`、`test/unit/test_acl_bpf.c:1-136` |
| `test/integration/` | `lib.sh`、`run_all.sh`（7 个套件）、未被列入的 `test_install.sh`、QinQ e2e harness/shim/runner、rsvlanctl QinQ smoke | `test/integration/run_all.sh:27-33`、`test/integration/test_install.sh:1-75`、`test/integration/run_qinq_e2e.sh:1-31` |
| `test/benchmark/` | `run_all.sh`、throughput 与 latency 脚本、`lib_bench.sh`、3 个 JSON 结果样例 | `test/benchmark/run_all.sh:1-18`、`test/benchmark/lib_bench.sh:1-73` |
| `test/fuzz/` | `fuzz_modules.c`、`rs_fuzz.h`、4 个未被 harness 引用的 corpus seed 文件 | `test/fuzz/fuzz_modules.c:167-234`、`test/fuzz/fuzz_corpus/` |
| 根级 `test/` | `smoke_test.sh`、`functional_test.sh`、`qos_classification_test.c`、历史 `TESTING_REPORT_Week1.md` | `test/smoke_test.sh:1-190`、`test/functional_test.sh:1-255`、`test/qos_classification_test.c:1-333` |
| `.github/workflows/ci.yml` | 单个 workflow，7 个 job，均运行于 `ubuntu-24.04` | `.github/workflows/ci.yml:21-281` |
| `docs/testing/Test_Cases.md` | 庞大的历史用例目录，计数过时；见第 9 节 | `docs/testing/Test_Cases.md:3`、`docs/testing/Test_Cases.md:20-58` |

## 3. 接口

| 命令 | 前置条件 | 契约 | 副作用 / 警告 | 证据 |
|---|---|---|---|---|
| `make vmlinux && make -j$(nproc) all` | clang/llvm、libbpf、libelf、zlib、pkg-config、内核 BTF 与 headers | 按需生成 `bpf/include/vmlinux.h`；构建二进制与 30 个 BPF 对象（2 core 加 28 modules） | 只写入 `build/` 与 `bpf/include/vmlinux.h`；输出 BPF 对象数量 | `Makefile:92-93`、`Makefile:120`、`Makefile:127-150` |
| `make test` | 依赖已构建或可构建 | 构建 14 个单元测试二进制，包含 `test_profile_parser`；不包含 `test_acl_bpf`、CI BPF 测试、fuzz | 不执行测试；打印 `run_tests.sh` 提示 | `Makefile:633-635`、`Makefile:466-486` |
| `sudo ./test/unit/run_tests.sh` | root、已构建单元二进制与 `build/bpf/*.o`；`test_acl_bpf` 可选 | 运行 12 个无条件分节，加上可选 ACL BPF 与 egress_qinq，两者都存在时为 14 节 | 破坏性：停止活动的 `rswitch-mgmtd` 与 `rswitch`，每个分节前后删除 `/sys/fs/bpf/*`，EXIT trap 重启服务 | `test/unit/run_tests.sh:7-10`、`test/unit/run_tests.sh:16-55`、`test/unit/run_tests.sh:57-101` |
| `./build/test_profile_parser` | 已构建二进制、仓库 profile，无需 root/BPF | 运行 25 个 profile parser 用例；向上最多查找 5 层目录定位 `etc/profiles` | 只读；找不到项目根或任一用例失败时退出码为 1 | `test/unit/test_profile_parser.c:8`、`test/unit/test_profile_parser.c:95-122`、`test/unit/test_profile_parser.c:970-1014` |
| `make test-bpf` | root、BPF 对象 | 构建并运行 `test_acl_bpf`、`test_dispatcher_bpf`、`test_vlan_bpf`、`test_route_bpf`；写入 `build/` 下 JUnit XML | 使用 `sudo`；无服务停止或 bpffs 清理包装 | `Makefile:637-642` |
| `make test-ci` | 构建依赖 | 只构建 `test_dispatcher_bpf`、`test_vlan_bpf`、`test_route_bpf`；打印手动运行命令 | 不构建 `test_acl_bpf` 或 `test_perf_baseline`，也不运行任何测试 | `Makefile:644-648` |
| `make fuzz` | root、已构建 ACL 对象 | 构建 `fuzz_modules` 并运行 10000 次 `acl_filter` 迭代 | 加载对象；不是 libFuzzer；出现 crash、无效 retval 或 Map health 错误时退出 1 | `Makefile:650-652`、`test/fuzz/fuzz_modules.c:236-301` |
| `make test-qinq-e2e` | root 或 sudo、`CONFIG_NET_NS`、veth、veth 上的 native XDP、iproute2 | 构建 harness、redirect shim 与 `egress_qinq.bpf.o`；在 unshared netns 中运行 36 个向量 | 隔离：加载前清空 Map pin path，不接触真实 NIC，不写入 `/sys/fs/bpf`，不执行 `rm /sys/fs/bpf/*`；退出码 0/1/2 | `Makefile:596-618`、`test/integration/run_qinq_e2e.sh:4-31`、`test/integration/test_qinq_egress_redirect.c:4-68` |
| `make test-qinq-cli` | root 或 sudo、bpftool、python3、unshare、ip、已构建 rsvlanctl 与 qinq 对象 | 在私有 mount 加 net namespace、新的 bpffs 与一对 veth 中运行 66 项 CLI/Map 检查 | 隔离：不触碰真实 `/sys/fs/bpf`；退出码 0/1/2 | `Makefile:620-624`、`test/integration/test_rsvlanctl_qinq.sh:1-25`、`test/integration/test_rsvlanctl_qinq.sh:121-293` |
| `make integration-test`（`sudo bash test/integration/run_all.sh`） | root、已构建二进制/对象、iproute2、bpftool、tcpdump、python3；scapy 可选 | 运行 7 个 shell 套件：loader、profiles、pipeline、hot-reload、VLAN、ACL、route | 破坏性：`cleanup_bpf` 删除 `/sys/fs/bpf/rs_*`、`acl_*`、`mirror_*`、`rs_test`、`test_progs`；创建 netns、veth 对、pcap；BPF 加载受限时 skip | `Makefile:654-656`、`test/integration/run_all.sh:27-39`、`test/integration/lib.sh:224-230` |
| `bash test/integration/test_install.sh` | 已构建仓库文件；无 root 检查 | 检查 5 个 installer profile、`RSWITCH_PROFILE`、case 映射、fallback、name/ingress 字段 | 未被 `run_all.sh` 调用；未覆盖 `l2-qinq.yaml` | `test/integration/test_install.sh:17-74` |
| `sudo ./test/smoke_test.sh` | root、`build/bpf/*.o`、`rswitchctl`、`tools/inspect_module.py` | 检查 4 个模块对象、BTF、metadata、XDP section、帮助文本、大小、CO-RE 可移植性 | 只读；若 rSwitch 程序已加载会告警 | `test/smoke_test.sh:35-169` |
| `sudo ./test/functional_test.sh` | root、运行中的 loader 与 pinned Map、`rswitchctl` | 对 pinned Map 执行 12 项在线 ACL/mirror 检查 | 修改在线 ACL/mirror 配置；只能对测试实例运行 | `test/functional_test.sh:46-224` |
| `make benchmark`（`bash test/benchmark/run_all.sh`） | bash、`rswitchctl`、已构建 profile；synthetic 模式无需 root | 先运行 throughput synthetic profile validation，再运行 latency 占位脚本 | 在 `test/benchmark/results/` 写 JSON；默认 profile 名已过时并被跳过；latency 未实现 | `Makefile:658-660`、`test/benchmark/run_all.sh:10-16`、`test/benchmark/bench_latency.sh:10-21` |
| `sudo ./build/test_qinq build/bpf/qinq.bpf.o`（直接单元风格） | root、已构建对象 | 直接调用单个单元二进制；多数单元测试以 argv 1 接收对象路径 | 无服务停止或清理包装；完整扫描优先使用 `run_tests.sh` | `test/unit/test_qinq.c:2084-2131`、`test/unit/test_egress_qinq.c:310-331` |

| Harness 接口 | 方向 | 契约 | 证据 |
|---|---|---|---|
| `RS_TEST`、`RS_RUN_TEST`、`RS_ASSERT*` | 测试定义/调用 | 记录测试名、通过/失败、当前失败标志，打印 `[RUN ]`/`[PASS]`/`[FAIL]`，有失败时非零退出 | `test/unit/rs_test.h:16-24`、`test/unit/rs_test.h:79-124`、`test/unit/rs_test.h:165-195` |
| `rs_test_open`、`rs_test_map_insert`、`rs_test_run`、`rs_test_close` | 共享 libbpf harness | 打开并加载对象，插入 Map 值（支持 per-CPU 复制），以 512 字节 `data_out` 运行程序，读取 `rs_ctx_map` | `test/unit/rs_test_runner.c:48-72`、`test/unit/rs_test_runner.c:74-115`、`test/unit/rs_test_runner.c:170-209`、`test/unit/rs_test_runner.c:211-218` |
| 直接调用 `bpf_prog_test_run_opts` 与本地 `run_*` helper | 模块测试 | 传入 `data_in`、`data_out`、可选 ctx 或预置 per-CPU Map；断言 retval、drop/error、metadata、字节内容 | `test/unit/test_dispatcher.c:52-72`、`test/unit/test_qinq.c:104-131`、`test/unit/test_vlan.c:68-141` |
| `check`、`DIE_ENV` | QinQ e2e harness | 累加 pass/fail、格式化 detail；环境阻塞时退出 2，不伪造通过 | `test/integration/test_qinq_egress_redirect.c:219-260`、`test/integration/test_qinq_egress_redirect.c:1311-1345` |
| `pass`、`fail`、`skip`、`assert_forwarded`、`assert_dropped`、`assert_counter` | 集成 shell | 更新计数并打印汇总；skip 不判失败；`assert_counter` 依赖 `bpftool` lookup | `test/integration/lib.sh:19-32`、`test/integration/lib.sh:163-222`、`test/integration/lib.sh:232-250` |
| `check`、`expect_ok`、`expect_fail`、`out_has`、`err_has`、`map_*` | rsvlanctl smoke | 断言 CLI 返回码、stdout/stderr，以及通过 `bpftool -j map dump` 获取的类型化 Map 内容 | `test/integration/test_rsvlanctl_qinq.sh:54-119` |

## 4. 数据结构

| 结构 / fixture | 类型 / 大小 | 含义 | 证据 |
|---|---|---|---|
| `struct test_pkt_*` | packed Ethernet/IPv4/TCP/UDP/ICMP/ARP/VLAN/QinQ 结构 | 测试用固定报文模板 | `test/unit/test_packets.h:12-115` |
| `build_*_pkt` builders | 内联 C 构造器 | 填充头部、默认 MAC、零校验和、VLAN 或 QinQ tag；QinQ 测试另加 TCI helper | `test/unit/test_packets.h:117-259`、`test/unit/test_qinq.c:461-497` |
| `struct rs_test_pkt` | `uint8_t *data`、`uint32_t len` | 共享 runner 测试用堆报文包装；提供 `rs_test_pkt_tcp`、udp、icmp、arp、vlan helper | `test/unit/test_packets.h:106-109`、`test/unit/test_packets.h:310-467` |
| 测试 `struct rs_ctx` 镜像 | 手工复制的 ABI 布局 | 用于填充并检查 per-CPU `rs_ctx_map`；各测试文件也镜像 Map 结构 | `test/unit/rs_test.h:26-65`、`test/unit/test_qinq.c:35-57` |
| `struct qinq_maps`、`qinq_run_out`、`qinq_fix` | Map 指针；256 字节 `data_out`；object/program/maps | 用未 pin 的 Map 与 per-CPU ctx 回读隔离 QinQ 入向程序 | `test/unit/test_qinq.c:74-94`、`test/unit/test_qinq.c:361-365`、`test/unit/test_qinq.c:133-179` |
| `struct tag`、`xlate_spec`、`e2e_vec` | tag 对、xlate 规格、21 项向量表 | 声明输入/输出 tag、ctx prio、端口模式、配置、TPID、xlate 列表、预期结果 | `test/integration/test_qinq_egress_redirect.c:483-529`、`test/integration/test_qinq_egress_redirect.c:531-765` |
| `struct rs_fuzz_ctx`、`fuzz_stats` | object/program 指针；迭代/retval/异常计数 | fuzz 生命周期、合法 XDP retval、Map health 状态 | `test/fuzz/fuzz_modules.c:25-37`、`test/fuzz/fuzz_modules.c:93-165` |
| `struct rs_test_ctx` | object 指针 | 共享 runner 上下文；读取 per-CPU `rs_ctx_map` 并选择被修改的槽位 | `test/unit/rs_test_runner.c:22-24`、`test/unit/rs_test_runner.c:117-167` |
| JUnit XML 报告 | 含 `testcase` 与 `failure` 的 `testsuite` | 传入输出路径时由共享 runner 写出 | `test/unit/rs_test.h:135-163` |
| Benchmark JSON | `timestamp`、`results[]`、`summary.host`、`summary.kernel` | 每行字段：profile、packet_size、pps、latency_p50_us、latency_p99_us、cpu_percent | `test/benchmark/lib_bench.sh:14-38`、`test/benchmark/results/bench_20260311_074741_766593706.json:1-13` |

## 5. 配置

### 5.1 环境与前置条件

| 要求 | 所需套件 | 说明 | 证据 |
|---|---|---|---|
| root 或 CAP_BPF/CAP_SYS_ADMIN | BPF 单元、test-bpf、integration、e2e、rsvlanctl、fuzz、smoke、functional、perf | 单元 runner 检查 `id -u`；e2e 执行 unshare netns；集成 `require_root` 退出 1 | `test/unit/run_tests.sh:7-10`、`test/integration/lib.sh:38-43`、`test/integration/test_qinq_egress_redirect.c:66-68` |
| `/sys/fs/bpf` 上的 bpffs | 单元 runner、integration、loader、pinned-Map 工具 | 单元 runner 与集成在此删除 pin；e2e 与 rsvlanctl 隔离真实 bpffs | `test/unit/run_tests.sh:28-30`、`test/integration/lib.sh:224-230`、`test/integration/test_rsvlanctl_qinq.sh:143-147` |
| Netns、veth、iproute2 | Integration、e2e、rsvlanctl smoke | 使用 `unshare`/`ip netns`；e2e 需要 veth native XDP 与 `CONFIG_NET_NS` | `test/integration/lib.sh:52-100`、`test/integration/test_qinq_egress_redirect.c:66-68` |
| python3、scapy、tcpdump、bpftool | Integration 与 rsvlanctl smoke | Scapy 发送构造报文，tcpdump 抓包，bpftool 加载/转储 Map 与程序；scapy 失败时回退 ping | `test/integration/lib.sh:102-160`、`test/integration/test_rsvlanctl_qinq.sh:121-128` |
| clang/llvm、libbpf、libelf、zlib、内核 headers、BTF | 构建与全部套件 | CI 矩阵使用 clang 16/17/18，并从 submodule 构建 libbpf | `Makefile:134-150`、`.github/workflows/ci.yml:28-48` |
| `BPF_PROG_TEST_RUN` 支持 | 单元与 CI BPF harness | 开发内核不支持 `xdp/devmap`；egress_qinq 已识别并回退到 e2e | `test/unit/test_egress_qinq.c:4-26`、`test/integration/test_qinq_egress_redirect.c:4-9` |
| yamllint、shellcheck、clang-format | CI lint job | ShellCheck 非阻塞；format-check 阻塞 | `.github/workflows/ci.yml:238-281` |

### 5.2 Runner 参数与测试配置

| 参数 | 默认值 / 取值 | 含义 | 证据 |
|---|---|---|---|
| `TEST_DIR`、`BPF_DIR` | `./build`、`./build/bpf` | 单元 runner 的二进制与对象目录 | `test/unit/run_tests.sh:12-13` |
| 服务停止/重启 | 若活动则先停止 `rswitch-mgmtd` 再停止 `rswitch`；EXIT trap 重启 | 保护生产 Map；只在原服务活动时重启 | `test/unit/run_tests.sh:16-44` |
| Profile 根目录查找 | 向上查找 5 层寻找 `etc/profiles` | 支持从仓库根或子目录调用 | `test/unit/test_profile_parser.c:92-127` |
| E2E 等待窗口 | 正向 2000 ms、负向 1500 ms、重复 300 ms | 报文、drop、重复抓包超时 | `test/integration/test_qinq_egress_redirect.c:197-199` |
| Fuzz argv | 对象、程序、迭代数 10000、seed `time(NULL)` | 位置参数覆盖；默认 `./build/bpf/acl.bpf.o` 与 `acl_filter` | `test/fuzz/fuzz_modules.c:236-255` |
| Benchmark 环境变量/参数 | 时长 10、尺寸 `64 512 1518`、profile `l2-dumb l3 l3-acl-lab`、interface 未设置 | 支持 `BENCH_*` 或 `-d/-s/-p/-i`；默认 profile 不在活跃 profile 中 | `test/benchmark/lib_bench.sh:9-12`、`test/benchmark/bench_throughput.sh:6-34` |
| 性能常量 | repeat 10000、rounds 5、阈值 500 ns/pkt、factor 2.0 | 编译期覆盖阈值；回归 factor 仅定义未使用 | `test/ci/test_perf_baseline.c:31-45` |
| CI 触发/并发 | push/PR 到 `main`、`master`、`develop`、`dev`；paths 全部；并发取消 | feature 分支 push 不触发，PR 触发 | `.github/workflows/ci.yml:6-16` |
| CI 矩阵 | clang 16/17/18；内核 headers 6.8、6.5、6.2；runner `ubuntu-24.04` | 构建矩阵与编译兼容矩阵；header 搜索失败回退 runner 内核 | `.github/workflows/ci.yml:23-29`、`.github/workflows/ci.yml:129-171` |

### 5.3 CI 工作流分析

| Job | 触发 / 依赖 | 实际执行的命令 | 覆盖与缺口 | 证据 |
|---|---|---|---|---|
| `build` | Push/PR；clang 16/17/18 矩阵 | 安装依赖、从 submodule 构建 libbpf、`make all`、`make test`、`make test-ci`；clang 18 上传 `build/` | 构建对象与测试二进制；不执行任何测试套件 | `.github/workflows/ci.yml:23-77` |
| `test-bpf` | 依赖 `build` | `make all`、`make test-ci`，随后运行 `test_acl_bpf`、`test_dispatcher_bpf`、`test_vlan_bpf`、`test_route_bpf`；始终上传 JUnit XML | 调用 4 个二进制，但 `make test-ci` 只构建 3 个，不构建 `test_acl_bpf`，只有 `make test-bpf` 会构建；运行时只用宿主机单内核 | `.github/workflows/ci.yml:79-121`、`Makefile:644-648` |
| `kernel-compat` | 内核 headers 矩阵 6.8、6.5、6.2 | 安装 headers（包缺失时告警回退）、解析 header 目录、构建 libbpf、执行 `make -j$(nproc) bpf`，设置 `KERNEL_DIR` 环境变量 | 没有 `bpf` Makefile 目标；已有 `bpf/` 目录使 make 报告无需执行；Makefile 未读取 `KERNEL_DIR` | `.github/workflows/ci.yml:123-188`、`Makefile:134-150` |
| `perf-baseline` | 依赖 `build` | `make all`、`make test-ci`，随后执行 `./build/test_perf_baseline`；上传 JUnit XML | 没有 Makefile 规则构建 `test_perf_baseline`，除非手动构建否则二进制不存在；单 runner 内核 | `.github/workflows/ci.yml:190-236`、`Makefile:466-660` |
| `profiles` | Push/PR | 对 `etc/profiles` YAML 执行 `yamllint -d relaxed` | 同时 lint 活跃与归档 YAML；不运行 parser 或 loader | `.github/workflows/ci.yml:238-249` |
| `shellcheck` | Push/PR | 对全部 `.sh` 执行 `shellcheck --severity=warning`，后接 `|| true` | 非阻塞，始终成功 | `.github/workflows/ci.yml:251-262` |
| `format-check` | Push/PR | 对 `bpf/`、`user/`、`sdk/include/`、`sdk/templates/`、`test/` 执行 `clang-format --dry-run --Werror`，排除 `vmlinux.h` 与 `mongoose` | 阻塞格式门禁 | `.github/workflows/ci.yml:264-281` |

CI 不执行 `test/unit/run_tests.sh`、`test_profile_parser`、`make integration-test`、`make test-qinq-e2e`、`make test-qinq-cli`、`make fuzz`、`make benchmark`、`smoke_test.sh` 或 `functional_test.sh`。运行时覆盖只限单一 OS 镜像与宿主机内核；workflow 注释明确指出运行时多内核对测试需要 virtme-ng 或 self-hosted runner（`.github/workflows/ci.yml:123-128`）。

## 6. 生命周期与失败处理

| 套件 | 初始化 | 失败 / 跳过行为 | 清理 | 证据 |
|---|---|---|---|---|
| 单元 runner | 检查 root、按需停止服务、初始 `cleanup_bpf` | `run_test` 设置全局 `FAIL` 但继续后续分节；任一失败则最终退出 1 | 每个分节后删除 `/sys/fs/bpf/*`；EXIT trap 重启原活动服务 | `test/unit/run_tests.sh:7-10`、`test/unit/run_tests.sh:16-55`、`test/unit/run_tests.sh:57-110` |
| Profile parser | 定位项目根，然后按硬编码顺序运行测试 | 找不到根打印错误并退出 1；断言失败在末尾退出 1 | 无需清理；纯用户态 | `test/unit/test_profile_parser.c:95-122`、`test/unit/test_profile_parser.c:970-1014` |
| BPF 单元二进制 | 打开并加载对象；每个用例填充 Map 并运行程序 | 断言失败设置 `rs_current_test_failed`；任一用例失败则套件退出 1 | 每个测试或 fixture 关闭对象；Map 随对象释放 | `test/unit/rs_test.h:165-195`、`test/unit/test_qinq.c:265-289`、`test/unit/test_qinq.c:367-386` |
| 集成套件 | `require_root`、`require_build`、清理 pin、创建 netns/veth、加载/挂载 | 单个检查可 `skip` 并仍退出 0；缺少 root/build 退出 1；BPF 权限错误通常跳过整个套件 | trap 调用 `cleanup_bpf`、删除 netns/veth、清理临时 pcap 与 pin 目录 | `test/integration/lib.sh:38-50`、`test/integration/lib.sh:224-250`、`test/integration/test_pipeline.sh:15-23` |
| QinQ e2e harness | 检查 root、unshare netns、创建 veth 拓扑、清空 pin path、加载对象、挂载 native XDP、打开 AF_PACKET socket | 环境阻塞时退出 2 并输出信息；断言失败增加 `g_fail` 并退出 1；单个向量失败后继续 | 所有 link 与 XDP 挂载随 netns 消失；Map pin 已清空；不清理 `/sys/fs/bpf` | `test/integration/test_qinq_egress_redirect.c:66-68`、`test/integration/test_qinq_egress_redirect.c:1311-1345`、`test/integration/run_qinq_e2e.sh:4-31` |
| rsvlanctl smoke | 在 `unshare --mount --net` 下重新执行，挂接新 bpffs，创建 veth，用 bpftool 加载 qinq 对象 | 缺少工具或对象退出 2；检查失败退出 1；预期拒绝的 CLI 调用必须失败 | cleanup trap 删除 veth、pin、临时文件；私有 mount 随进程退出消失 | `test/integration/test_rsvlanctl_qinq.sh:32-37`、`test/integration/test_rsvlanctl_qinq.sh:49-52`、`test/integration/test_rsvlanctl_qinq.sh:121-141` |
| 性能 baseline | root，argv 传入对象路径；2 个测试执行 5 轮 | 超过阈值设置失败标志；测试套件非零退出 | 每个测试关闭对象；可选写 JUnit | `test/ci/test_perf_baseline.c:101-249` |
| Fuzz | 打开/加载对象并定位程序 | 初始化失败退出 1；crash、无效 retval 或 Map health 异常计入统计；有异常退出 1 | 关闭对象并打印报告；不保存 crash artifact | `test/fuzz/fuzz_modules.c:236-301` |
| Smoke / functional | Smoke 检查已构建文件；functional 检查 pinned Map 与运行中的 loader | Smoke 检查失败退出 1；functional 缺 Map 或 loader 时 skip；functional 会修改在线 Map | Smoke 只读；functional 保留配置修改 | `test/smoke_test.sh:35-190`、`test/functional_test.sh:46-72`、`test/functional_test.sh:103-224` |

## 7. 可观测性

| 输出通道 | 格式 | 消费位置 | 证据 |
|---|---|---|---|
| 单元测试控制台 | `[RUN ] name`、`[PASS]` 或 `[FAIL] name`、`[ASSERT] file:line: ...`、末尾 `N/M tests passed` | 开发者终端、`run_tests.sh` | `test/unit/rs_test.h:79-97`、`test/unit/rs_test.h:165-195` |
| JUnit XML | `<testsuite name="rswitch-unit" tests="..." failures="...">`，含 `<testcase>` 与 `<failure>` | ACL BPF、CI BPF 测试、传入第三个参数时的 perf baseline；CI 上传 `build/*.junit.xml` | `test/unit/rs_test.h:135-163`、`.github/workflows/ci.yml:116-121`、`.github/workflows/ci.yml:229-236` |
| 单元 runner 汇总 | 服务停止/重启信息、`All BPF unit tests passed` 或 `SOME TESTS FAILED` | 终端日志 | `test/unit/run_tests.sh:21`、`test/unit/run_tests.sh:35-39`、`test/unit/run_tests.sh:103-110` |
| 集成汇总 | 彩色 `PASS`/`FAIL`/`SKIP`，`Passed`、`Failed`、`Skipped` 总数；单套件与总体结果 | 终端日志，CI 未运行 | `test/integration/lib.sh:19-32`、`test/integration/lib.sh:232-250`、`test/integration/run_all.sh:35-39` |
| QinQ e2e 输出 | 每个向量 `[VEC-PASS]` 或 `[VEC-FAIL]` 与断言数、每条断言 `[PASS]`/`[FAIL]`、hexdump、最终总数与 clean 向量数 | 终端日志；退出码 0/1/2 | `test/integration/test_qinq_egress_redirect.c:219-238`、`test/integration/test_qinq_egress_redirect.c:1302-1308`、`test/integration/test_qinq_egress_redirect.c:1474-1479` |
| rsvlanctl smoke 输出 | `[PASS]`/`[FAIL]`/`[BLOCKED]`，末尾 `PASS passed, FAIL failed` | 终端日志；退出码 0/1/2 | `test/integration/test_rsvlanctl_qinq.sh:49-63`、`test/integration/test_rsvlanctl_qinq.sh:289-293` |
| Fuzz 报告 | 对象、程序、seed、完成迭代数、唯一返回值、anomalies | 终端日志；退出码 0/1 | `test/fuzz/fuzz_modules.c:289-301` |
| Benchmark 产物 | `test/benchmark/results/` 下 JSON；CI 中 build 产物保留 1 天、perf 保留 30 天 | 本地结果目录与 CI artifact | `test/benchmark/lib_bench.sh:14-38`、`.github/workflows/ci.yml:70-77`、`.github/workflows/ci.yml:229-236` |
| Profile parser 输出 | `[RUN ]`/`[PASS]`、负向用例的 parser error 日志、`39/39 tests passed` | 终端日志；拒绝类用例中的 error 属于预期 | `test/unit/test_profile_parser.c:77-90`、`test/unit/test_profile_parser.c:1012` |

## 8. 测试

### 8.1 已验证的 2.2 快照

| 快照项 | 2.2 数值 | 验证方式 / 证据 |
|---|---|---|
| 干净构建 | 30 个 BPF 对象（2 core 加 28 modules） | `build/bpf/*.bpf.o` 计数为 30；公式 `Makefile:85-88`、`Makefile:120` |
| 单元套件 | 14 个分节全部通过（12 个无条件分节加可选 ACL BPF 与 egress_qinq） | 近期运行快照；`test/unit/run_tests.sh:57-101`；14 节要求 `build/test_acl_bpf` 存在 |
| Profile parser | 39/39 tests passed | 重新运行 `./build/test_profile_parser`；`test/unit/test_profile_parser.c:986-1010` |
| QinQ e2e redirect | 685 assertions passed、0 failed、36/36 vectors clean（36 个向量） | 重新运行 `make test-qinq-e2e`；向量 `test/integration/test_qinq_egress_redirect.c:531-765`，汇总 `:1474-1479` |
| rsvlanctl QinQ smoke | 66 passed、0 failed | 重新运行 `bash test/integration/test_rsvlanctl_qinq.sh`；`test/integration/test_rsvlanctl_qinq.sh:186-293` |
| 测试清单 | 15 个单元 C 测试文件、4 个 CI C 文件、`run_all.sh` 中 7 个套件、21 个 e2e 向量、4 个 fuzz seed 文件 | `test/unit/test_*.c`、`test/ci/*.c`、`test/integration/run_all.sh:27-33`、`test/fuzz/fuzz_corpus/` |

以上数值是 2.2 快照值；在 ABI、模块、profile 或测试变更后应重新运行。

### 8.2 单元与 BPF 测试清单

| 测试二进制 / 源文件 | 范围 | 断言内容 | 已知缺口 / 说明 | 证据 |
|---|---|---|---|---|
| `test_dispatcher`（`test/unit/test_dispatcher.c`） | Core dispatcher | 4 个用例：unmanaged pass、managed IPv4/TCP tail-call 失败 pass、managed ARP tail-call 失败 pass、minimal packet pass | 不构建带元素的 pipeline 数组；无 stats 断言 | `test/unit/test_dispatcher.c:103-221`、`test/unit/run_tests.sh:57` |
| `test_acl`（`test/unit/test_acl.c`） | ACL | 4 个用例：disabled bypass、无规则时 default pass、5-tuple drop 命中、default drop | 无 LPM、range、wildcard、redirect、priority 测试 | `test/unit/test_acl.c:178-344`、`test/unit/run_tests.sh:60` |
| `test_acl_bpf`（`test/unit/test_acl_bpf.c`） | 共享 runner 的 ACL | 2 个用例：LPM subnet 命中允许、不匹配 drop；插入 default drop 配置 | 在 `run_tests.sh` 中条件运行；由 `make test-bpf` 构建，不在 `make test`/`make test-ci` 依赖中 | `test/unit/test_acl_bpf.c:64-136`、`test/unit/run_tests.sh:66-69`、`Makefile:506-510` |
| `test_vlan`（`test/unit/test_vlan.c`） | VLAN 入向 | 5 个用例：ACCESS untagged 设置 VLAN、ACCESS tagged drop、TRUNK tagged 允许、TRUNK 不允许 drop、mode OFF tail-call 失败 drop | 无 HYBRID、native VLAN、PVID、VLAN Map membership 矩阵 | `test/unit/test_vlan.c:199-465`、`test/unit/run_tests.sh:63` |
| `test_stp`（`test/unit/test_stp.c`） | STP | 5 个用例：BPDU 检测、discarding drop、learning pass、forwarding tail-call drop、无端口状态 forwarding | 无端口状态 aging 或额外 BPDU 计数 | `test/unit/test_stp.c:160-358`、`test/unit/run_tests.sh:71` |
| `test_rate_limiter`（`test/unit/test_rate_limiter.c`） | Rate limiter | 5 个用例：disabled bypass、无 bucket bypass、conform pass、exceed drop、non-IPv4 bypass | 无 remark DSCP 或 token refill 时序用例 | `test/unit/test_rate_limiter.c:196-420`、`test/unit/run_tests.sh:74` |
| `test_source_guard`（`test/unit/test_source_guard.c`） | Source guard | 5 个用例：disabled bypass、port disabled bypass、binding match pass、MAC strict violation drop、strict 无 binding drop | 无单独 IP spoof 或 leak 用例 | `test/unit/test_source_guard.c:166-414`、`test/unit/run_tests.sh:77` |
| `test_conntrack`（`test/unit/test_conntrack.c`） | Conntrack | 4 个用例：disabled bypass、创建新连接、SYN-ACK 建立连接、RST 删除 | 无 timeout、table-full、FIN、状态过期 | `test/unit/test_conntrack.c:216-451`、`test/unit/run_tests.sh:80` |
| `test_arp_learn`（`test/unit/test_arp_learn.c`） | ARP learn | 3 个用例：non-ARP pass-through、request 学习 sender、reply 学习 sender | 无 table-full、aging、iface 校验 | `test/unit/test_arp_learn.c:168-303`、`test/unit/run_tests.sh:83` |
| `test_l2learn`（`test/unit/test_l2learn.c`） | L2 learn | 4 个用例：disabled pass-through、学习新 MAC、已知 destination 设置 egress、broadcast flood | 无 aging 或 table-full 行为 | `test/unit/test_l2learn.c:154-400`、`test/unit/run_tests.sh:86` |
| `test_route`（`test/unit/test_route.c`） | Route | 4 个用例：disabled bypass、TTL exceeded drop、miss drop、hit with ARP | 无 ECMP、metric、longest-prefix 平局用例 | `test/unit/test_route.c:186-425`、`test/unit/run_tests.sh:89` |
| `test_mirror`（`test/unit/test_mirror.c`） | Mirror | 3 个用例：无 port config pass-through、ingress PCAP session、filter mismatch skip | 无 egress mirror 或多 session | `test/unit/test_mirror.c:207-358`、`test/unit/run_tests.sh:92` |
| `test_qinq`（`test/unit/test_qinq.c`） | QinQ 入向 | 36 个用例：I1-I9 double-tag 检查；P1/P1b/P2-P8 push/drop 与 metadata；A1-A8 TPID；B1-B8 translation/range/membership；C1-C2 PCP/DEI/ECN | Map 手工填充；不覆盖 loader profile 路径；断言 `data_out` 字节与 `rs_ctx` | `test/unit/test_qinq.c:499-2082`、`test/unit/test_qinq.c:2094-2129`、`test/unit/run_tests.sh:95` |
| `test_egress_qinq`（`test/unit/test_egress_qinq.c`） | egress_qinq 加载与 Map 契约 | 7 个用例：E0 load、E1 type 与 attach、E2 config Map shape、E3 依赖 Map、E4 test-run 尝试接受 `-EINVAL`、E5 TPID/xlate shape 与容量、E6 round-trip | 不执行 tag rewrite；devmap 不支持 `BPF_PROG_TEST_RUN`；rewrite 由 e2e 覆盖 | `test/unit/test_egress_qinq.c:4-26`、`test/unit/test_egress_qinq.c:70-327`、`test/unit/run_tests.sh:98-99` |
| `test_profile_parser`（`test/unit/test_profile_parser.c`） | 用户态 profile parser | 39 个用例：defaults、null args、5 个旧 profile、l2-qinq profile、port_defaults、VLAN 模式、DHCP snooping、TPID 接受/拒绝/隔离、xlate 合法/引号/畸形/自映射/重复/port_defaults/长行/回滚 | 不被 `run_tests.sh` 运行；无 `extends`、aux hooks、模块映射字段、pin namespace、management、VOQd、`vlans:` 解析；parser 测试位于此处而非 `test/test_profile_parser.c` | `test/unit/test_profile_parser.c:986-1010`、`test/unit/test_profile_parser.c:294-314`、`test/unit/test_profile_parser.c:941-964` |

### 8.3 CI BPF 与性能测试清单

| 测试二进制 / 源文件 | 范围 | 断言内容 | 已知缺口 / 说明 | 证据 |
|---|---|---|---|---|
| `test_dispatcher_bpf`（`test/ci/test_dispatcher_bpf.c`） | Dispatcher bypass | 4 个用例：TCP、UDP、ARP bypass pass；IPv4 TCP ctx 字段已填充 | 由 `make test-ci` 与 `make test-bpf` 构建；单宿主机内核 | `test/ci/test_dispatcher_bpf.c:43-177`、`Makefile:512-516` |
| `test_vlan_bpf`（`test/ci/test_vlan_bpf.c`） | VLAN | 3 个用例：无 ctx drop、无 port config drop、无配置时 tagged packet drop | tail-call 失败使成功与 drop 都返回 `XDP_DROP`，通过 `rs_ctx` error/drop reason 区分 | `test/ci/test_vlan_bpf.c:11-14`、`test/ci/test_vlan_bpf.c:64-199`、`Makefile:518-522` |
| `test_route_bpf`（`test/ci/test_route_bpf.c`） | Route | 4 个用例：disabled pass、non-router pass、TTL drop、no route drop | 仅最小 Map 配置 | `test/ci/test_route_bpf.c:126-285`、`Makefile:524-528` |
| `test_perf_baseline`（`test/ci/test_perf_baseline.c`） | Dispatcher bypass 延迟 | 2 个用例：TCP 与 UDP bypass 延迟，5 轮每轮 10000 次调用，阈值 500 ns/pkt | 无 Makefile 构建规则；CI 直接调用二进制路径；测量循环单次 `rs_test_run` 而非 kernel repeat；回归 factor 未使用 | `test/ci/test_perf_baseline.c:31-45`、`test/ci/test_perf_baseline.c:66-95`、`test/ci/test_perf_baseline.c:101-249`、`.github/workflows/ci.yml:225-227` |

### 8.4 集成、e2e、CLI、smoke、functional 与 fuzz 清单

| 文件 / 二进制 | 范围 | 断言内容 | 已知缺口 / 说明 | 证据 |
|---|---|---|---|---|
| `test/integration/run_all.sh` | 集成编排 | 运行 7 个套件，统计套件 pass/fail，任一失败则非零退出 | `set -e`；不包含 `test_install.sh`、e2e、rsvlanctl smoke | `test/integration/run_all.sh:1-39` |
| `test_loader.sh` | 构建与工具 smoke | 17 个二进制存在、全部 BPF 对象存在且数量 >=10、`.rodata.mod` 与 `.BTF` 存在、loader 帮助、>=3 profile、10 个 CLI 工具打印 usage | 仅启发式检查；不加载 profile 或运行报文 | `test/integration/test_loader.sh:17-103` |
| `test_profiles.sh` | Profile 静态校验 | 每个 `etc/profiles/*.yaml` 有 name、ingress/egress、引用的模块对象存在、ports 语法或 port_defaults 模式 | 仅 shell grep；不调用 parser；只覆盖顶层活跃 profile | `test/integration/test_profiles.sh:36-89` |
| `test_pipeline.sh` | Dispatcher 加载与挂载 | 只加载 dispatcher，检查 6 个 Map，挂载 xdpgeneric 到 veth，执行 ping 探测 | 未构建 tail-call pipeline；BPF 受限时 skip；清理 pin | `test/integration/test_pipeline.sh:15-98` |
| `test_hotreload.sh` | `hot_reload` 二进制 | 二进制存在、帮助/usage 可用、dry-run 路径可达 | 主要为 smoke；无活动 loader 时 dry-run skip | `test/integration/test_hotreload.sh:16-54` |
| `test_vlan_filtering.sh` | VLAN 数据路径 | veth/netns 对、加载 `vlan.bpf.o`、挂载 xdpgeneric、VLAN 100 转发、非成员 VLAN 4094 丢弃 | 使用全局 pin 清理；需要 tcpdump 与 scapy（或 ping 回退）；引用缺失的 `l2.yaml` 归档 profile 并 skip | `test/integration/test_vlan_filtering.sh:19-88` |
| `test_acl_rules.sh` | ACL 数据路径 | 加载 ACL、写入 Map、观察 allow flow、deny flow 丢弃、ACL drop 计数递增 | 引用活跃 profile 中不存在的 `firewall.yaml`；挂载不完整时许多检查 skip | `test/integration/test_acl_rules.sh:33-103` |
| `test_route_forwarding.sh` | Route 数据路径 | 加载 route、启用 route_cfg、route miss 丢弃与计数递增、forwarding 探测 | 引用活跃 profile 中不存在的 `l3.yaml`；forwarding 检查占位可能 skip | `test/integration/test_route_forwarding.sh:33-102` |
| `test_install.sh` | Installer profile chooser | 5 个 installer profile 存在、`RSWITCH_PROFILE` 支持、case 映射、fallback、name/ingress 字段 | 未被 `run_all.sh` 调用；不检查 `l2-qinq.yaml` | `test/integration/test_install.sh:17-75` |
| `test_rsvlanctl_qinq.sh` | rsvlanctl QinQ CLI | 175 条断言：set/show/del-qinq、--outer-tpid、--kind c/s Map、--untagged-* 开通、del-qinq 清理 | 使用隔离 dummy netns/veth 的测试；不在 `make test` 中 | `test/integration/test_rsvlanctl_qinq.sh` |
| `test_qinq_egress_redirect.c` 加 `run_qinq_e2e.sh`、`qinq_redirect_ingress.bpf.c` | `egress_qinq` devmap 数据面 | 36 个向量、685 条断言：覆盖 TPID、C/S 翻译、PCP/DEI 与 routed/stripped 重建；rewrite、TPID、translation、PCP/DEI、ctx metadata、pass-through、fail-closed | 测试 shim 经 devmap redirect；非完整 loader/pipeline；隔离 netns；不在 `run_all.sh` | `test/integration/test_qinq_egress_redirect.c:4-68`、`test/integration/test_qinq_egress_redirect.c:531-765`、`test/integration/qinq_redirect_ingress.bpf.c:1-66` |
| `test_rsvlanctl_qinq.sh` | rsvlanctl QinQ CLI | 66 项检查：set/show/del qinq、outer TPID 取值与拒绝、Map 内容、ingress/egress translation 条目、非法参数、重置 vlan_mode | 私有 mount 与 net namespace；需要 bpftool、python3、unshare；不在 `run_all.sh` | `test/integration/test_rsvlanctl_qinq.sh:1-25`、`test/integration/test_rsvlanctl_qinq.sh:186-293` |
| `test/smoke_test.sh` | 模块产物 smoke | 4 个模块存在、BTF、metadata、sections、rswitchctl 帮助、Map 打开失败时优雅报错、大小检查、CO-RE inspect | 只覆盖 ACL、mirror、VLAN、egress_vlan；不执行报文 | `test/smoke_test.sh:41-190` |
| `test/functional_test.sh` | 在线 ACL/mirror Map | 12 项检查：bpffs、ACL Map、ACL rule add/delete/enable/disable/stats、mirror span/config/enable/stats | 需要运行中的 loader；修改在线 Map；未加载时多数检查 skip | `test/functional_test.sh:46-255` |
| `test/qos_classification_test.c` | VOQd DSCP/priority 解析 | 4 个报文用例：IPv4 EF、IPv4 BE、IPv6 EF、ARP；期望 DSCP 与 priority 映射 | 独立复制的 helper 函数，无 Makefile 目标，未被脚本引用 | `test/qos_classification_test.c:66-133`、`test/qos_classification_test.c:254-333` |
| `test/fuzz/fuzz_modules.c` 加 `rs_fuzz.h` | 随机模块输入 | 4 种输入模式：随机字节、seed 变异、截断、header 破坏；校验返回值，每 256 次检查 Map health | 自定义 xorshift harness，不是 libFuzzer；存在 4 个 corpus seed 文件但代码未加载 | `test/fuzz/fuzz_modules.c:167-234`、`test/fuzz/fuzz_modules.c:265-301`、`Makefile:530-534` |

### 8.5 测试用例设计约定与示例模式

- 隔离 Map：对声明 Map pinning 的对象，在加载前用 `bpf_map__set_pin_path(map, NULL)` 清空 pin path；`test_qinq.c` 与 `test_egress_qinq.c` 这样处理，同时 `run_tests.sh` 也会在每个分节之间删除所有 pin（`test/unit/test_qinq.c:254-280`、`test/unit/test_egress_qinq.c:61-68`、`test/unit/run_tests.sh:55-101`）。
- 填充真实 Map 状态：写入 port config、VLAN membership、QinQ config、TPID 与 xlate 条目，并在可用时使用真实 UAPI 布局；QinQ 测试包含 `sdk/include/rswitch_qinq_uapi.h`，从而能发现 Map 布局漂移（`test/unit/test_qinq.c:13-17`、`test/unit/test_qinq.c:388-430`）。
- 在运行读取 per-CPU 上下文的程序前，填充 `rs_ctx_map` 的每个 per-CPU 槽位，然后定位被程序修改的槽位（`test/unit/test_qinq.c:133-179`、`test/unit/test_qinq.c:452-459`）。
- 通过 `bpf_prog_test_run_opts` 调用目标程序：设置 `data_in`、`data_size_in`、`data_out`、`data_size_out`、`repeat = 1`；检查 `topts.retval` 与 `topts.data_size_out`（`test/unit/test_vlan.c:68-82`、`test/unit/test_qinq.c:104-119`）。
- 考虑空 pipeline：`rs_progs` 为空时，成功的 tail call 会失败，模块返回其失败动作，通常是 `XDP_DROP`；应通过 `rs_ctx` error/drop 字段与 `data_out` 内容确认成功，不能只看 retval（`test/ci/test_vlan_bpf.c:11-14`、`test/unit/test_qinq.c:2094-2129`）。
- 断言所有可观测通道：retval、`rs_ctx`（`ingress_vlan`、`vlan_ids`、`vlan_depth`、`prio`、`ecn`、offsets、drop reason/error）以及 `data_out` 字节或 unchanged/truncated frame（`test/unit/test_qinq.c:248-252`、`test/unit/test_qinq.c:1421-1450`）。

```c
/* Pattern distilled from test/unit/test_vlan.c and test/unit/test_qinq.c */
obj = bpf_object__open_file(g_obj_path, NULL);
clear_all_map_pin_paths(obj);                 /* keep /sys/fs/bpf untouched */
RS_ASSERT_OK(bpf_object__load(obj));
prog = bpf_object__find_program_by_name(obj, "qinq_ingress");
setup_maps(obj, &ifindex, &port, &vlan_members, &qinq_cfg);
seed_percpu_ctx(ctx_map_fd, &ctx);            /* every CPU slot */
struct qinq_run_out out = {0};
LIBBPF_OPTS(bpf_test_run_opts, topts,
    .data_in = &pkt, .data_size_in = sizeof(pkt),
    .data_out = out.data, .data_size_out = sizeof(out.data), .repeat = 1);
RS_ASSERT_OK(bpf_prog_test_run_opts(bpf_program__fd(prog), &topts));
out.retval = topts.retval;
out.data_size_out = topts.data_size_out;
/* empty rs_progs makes the tail call fail, so assert ctx and data_out */
RS_ASSERT_EQ(out.retval, XDP_DROP);
RS_ASSERT_EQ(out.data_size_out, sizeof(pkt) + 4);
assert_pushed_frame(&out, &pkt, 0x88A8, /* S-tag */ 0x0064, /* C-tag */ 0x000a);
```

### 8.6 数据测试矩阵方法

| 维度 | 覆盖变体 | 断言通道 | 证据 |
|---|---|---|---|
| 端口模式与 VLAN 状态 | ACCESS untagged/tagged、TRUNK 允许/不允许、mode OFF、QinQ 与非 QinQ、egress trunk pass-through | retval、`ingress_vlan`、drop/error 字段 | `test/unit/test_vlan.c:199-465`、`test/unit/test_qinq.c:499-1430` |
| QinQ ABI 2.3 用例 | untagged/priority-tag 自动开通、ingress/egress S-VLAN 翻译、按实际剥离数量计算偏移的 routed/stripped 重建、PCP/DEI 向量矩阵 | `data_out` 标签、ctx 偏移、drop reason | `test/unit/test_qinq.c`、`test/integration/test_qinq_egress_redirect.c` |
| Tag 栈与 TPID | 单个 0x8100、双层 0x88A8/0x9100/0x9200、零 TPID 默认、stacked 0x8100、untagged、截断报文 | `data_out` tag 字节、TPID/VID/PCP/DEI、offsets | `test/unit/test_qinq.c:1459-1721`、`test/integration/test_qinq_egress_redirect.c:531-765` |
| C-VLAN range 与 translation | wire 与 internal range 检查、internal membership、identity translation、ingress/egress 方向、错误端口/kind、非法目标 | drop 与 rewrite、`rs_ctx` VLAN 字段 | `test/unit/test_qinq.c:1726-2001`、`test/unit/test_profile_parser.c:607-935` |
| Metadata 透传 | outer PCP 来自 ctx、outer DEI 来自 wire、inner PCP/DEI 来自 wire、ECN 保持、offset 偏移 | per-CPU `rs_ctx` 回读 | `test/unit/test_qinq.c:2007-2082`、`test/integration/test_qinq_egress_redirect.c:1189-1217` |
| 报文形态与错误 | IPv4 TCP/UDP/ICMP、ARP、non-IP、截断、缺失配置、default 与 drop 规则 | retval、drop reason/error、Map 计数 | `test/unit/test_packets.h:74-115`、`test/unit/test_acl.c:178-344`、`test/unit/test_conntrack.c:216-451` |
| 成功与失败通道 | `rs_progs` 为空时 tail-call 失败返回 `XDP_DROP`；通过 `rs_ctx` 与 `data_out` 区分 | retval 与 context/bytes 同时检查 | `test/ci/test_vlan_bpf.c:11-14`、`test/unit/test_qinq.c:104-131` |
| Wire 抓包重建 | AF_PACKET AUX data 重建被内核剥离的 outer 0x88A8 tag；0x9100/0x9200 以 in-band 方式到达；重复报文检查 | 重建后的 wire frame、metadata、无重复帧 | `test/integration/test_qinq_egress_redirect.c:21-29`、`test/integration/test_qinq_egress_redirect.c:1281-1298` |
| Profile parser 输入矩阵 | 合法仓库 profile、null args、defaults、port_defaults、DHCP、TPID 取值/错误、xlate 引号/畸形/自映射/重复/port_defaults/长行/回滚 | 解析后的结构字段、返回码、error 日志 | `test/unit/test_profile_parser.c:986-1010` |

### 8.7 性能基准

| 基准 | 测量内容 | 运行方式 | 注意事项 / 证据 |
|---|---|---|---|
| `test_perf_baseline` | 两个 dispatcher bypass 测试（TCP、UDP），5 轮每轮 10000 次调用；每包 ns 与估算 PPS | 目前没有 Makefile 规则构建；CI 调用 `./build/test_perf_baseline ./build/bpf/dispatcher.bpf.o`；文件顶部有源码用法说明 | 使用壁钟时间测量重复的单次 `rs_test_run` 调用，而非 kernel `repeat` 批处理；包含 syscall 与 harness 开销；阈值 500 ns/pkt；factor 2.0 未使用 |
| 阈值与回归 | 默认 `PERF_THRESHOLD_NS` 500；可选 `-DPERF_THRESHOLD_NS`；定义 `PERF_REGRESSION_FACTOR` 2.0 | 编译期覆盖；未实现 baseline 文件比较 | `test/ci/test_perf_baseline.c:31-45`、`test/ci/test_perf_baseline.c:210-223` |
| `test/benchmark` throughput | synthetic 模式对 `rswitchctl validate-profile` 计时，将耗时微秒写入 `latency_p50_us`；pktgen 路径为 stub | `make benchmark` 或 `bash test/benchmark/run_all.sh` | 不发送报文，pps/cpu 为零；默认 profile `l2-dumb`、`l3`、`l3-acl-lab` 不在活跃 profile 中并被跳过 | `test/benchmark/bench_throughput.sh:48-74`、`test/benchmark/lib_bench.sh:9-12` |
| `test/benchmark` latency | 仅占位 | 同一 run_all 脚本 | 打印 not implemented 并写入空 JSON 结果 | `test/benchmark/bench_latency.sh:10-21` |
| 结果文件 | `test/benchmark/results/` 下 3 个 2026-03-11 样例 JSON | 由 `bench_init`/`bench_record`/`bench_finish` 写出 | 绝对数值依赖 host/runner；样例行显示 synthetic profile load 时间而非流量 | `test/benchmark/lib_bench.sh:14-38`、`test/benchmark/results/bench_20260311_074741_766593706.json:1-13` |
| `docs/development/Performance_Testing.md` 注意事项 | 共享 runner 波动、无运行时多内核、test-run 开销、无完整 pipeline | 仅阅读指南 | 对限制的描述基本准确，但构建/运行声明与 Makefile 及 CI 调用不一致 | `docs/development/Performance_Testing.md:127-134`、`.github/workflows/ci.yml:190-236` |

### 8.8 变更验证清单

| 步骤 | 命令 | 通过标准 | 说明 / 证据 |
|---|---|---|---|
| 1. 干净构建 | `make clean && make vmlinux && make -j$(nproc) all` | 成功；`build/bpf/*.bpf.o` 数量为 30（2 core 加 28 modules） | `Makefile:85-92`、`Makefile:127-150` |
| 2. 构建单元二进制 | `make test` | 构建 14 个单元二进制 | `Makefile:633-635` |
| 3. Profile parser | `./build/test_profile_parser` | `39/39 tests passed` | `test/unit/test_profile_parser.c:986-1014` |
| 4. 单元套件 | `sudo ./test/unit/run_tests.sh` | 所有分节通过；`build/test_acl_bpf` 存在时为 14 节 | 若需 14 节先通过 `make test-bpf` 或直接目标构建 `test_acl_bpf`；破坏 bpffs | `test/unit/run_tests.sh:7-110`、`Makefile:637-642` |
| 5. BPF CI harness | `sudo make test-bpf` | 4 个二进制通过；写出 JUnit 文件 | `Makefile:637-642` |
| 6. QinQ 数据面 | `make test-qinq-e2e` | `685 passed, 0 failed (36/36 vectors clean)` | 隔离 netns；不在 `make test` 中 | `Makefile:616-618`、`test/integration/test_qinq_egress_redirect.c:1474-1479` |
| 7. QinQ CLI | `make test-qinq-cli` | `66 passed, 0 failed` | 私有 mount 加 net namespace；不在 `make test` 中 | `Makefile:622-624`、`test/integration/test_rsvlanctl_qinq.sh:289-293` |
| 8. 集成测试（可选） | `make integration-test` | 7 个套件通过 | 破坏 `/sys/fs/bpf` pin；需要 root 与工具 | `test/integration/run_all.sh:27-39`、`test/integration/lib.sh:224-230` |
| 9. Fuzz（可选） | `make fuzz` | 退出 0，crash、无效 retval、Map health 错误均为零 | 默认对 `acl_filter` 执行 10000 次迭代 | `Makefile:650-652`、`test/fuzz/fuzz_modules.c:289-301` |
| 10. 符号隔离 | `llvm-nm --defined-only build/bpf/<module>.bpf.o` | 仅出现预期的模块入口与 Map 符号；没有非预期的跨模块全局 helper | 仅人工检查；当前无脚本或 Makefile 目标强制 |  |
| 11. 目标内核实验室 | 按目标内核 headers 重新构建，执行 `make all`，然后在实验室主机加载 profile 并运行 smoke/e2e/integration | 在目标内核上编译与加载通过 | CI 为单内核运行时；注释建议 virtme-ng 或 self-hosted runner | `.github/workflows/ci.yml:123-128` |

## 9. 已知限制

### 9.1 覆盖与 Harness 缺口

- 28 个模块中有 16 个没有专属单元测试：`afxdp_redirect`、`core_example`、`dhcp_snoop`、`egress_final`、`egress_qos`、`egress_vlan`、`flow_table`、`killswitch`、`lacp`、`lastcall`、`lldp`、`nat`、`qos_classify`、`sflow`、`tunnel`、`veth_egress`；core 程序中只有 dispatcher 有单元测试（`bpf/modules/*.bpf.c`、`test/unit/run_tests.sh:57-101`）。
- 开发内核上 egress devmap 程序不能在 `BPF_PROG_TEST_RUN` 中执行：`test_egress_qinq` 只验证加载、程序类型、Map 与 UAPI round-trip；e2e redirect 测试覆盖 `egress_qinq`，但不覆盖 `egress_vlan`、`egress_qos`、`egress_final`、`veth_egress`（`test/unit/test_egress_qinq.c:4-26`、`test/integration/test_qinq_egress_redirect.c:4-9`）。
- ABI negotiation 与 `rs_meta` 未被测试：没有测试文件引用 ABI negotiation 或 `rs_meta`（搜索 `test/`），测试文件手工复制 `rs_ctx`、`xdp_md` 与 Map 结构；只有 QinQ 测试包含真实 UAPI header（`test/unit/rs_test.h:26-65`、`test/unit/test_qinq.c:13-17`）。
- `test_profile_parser` 缺少 `extends`、auxiliary hooks、模块映射字段、`map_pin_namespace`、`management`、`voqd_config`、`vlans:` 解析；`test_all_profiles_load_successfully` 只循环 5 个旧 profile，`l2-qinq` 由单独测试覆盖（`test/unit/test_profile_parser.c:294-314`、`test/unit/test_profile_parser.c:986-1010`、`docs/spec/en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md:346`）。
- `run_tests.sh` 不运行 `test_profile_parser`；`test_acl_bpf` 为条件运行且不由 `make test` 构建；`make test-ci` 只构建 3 个 CI BPF 二进制，未构建 `test_acl_bpf` 与 `test_perf_baseline`（`test/unit/run_tests.sh:57-101`、`Makefile:633-648`）。
- `test_install.sh` 不在 `run_all.sh` 中；`qos_classification_test.c` 没有构建目标；fuzz harness 是自定义 xorshift 循环，不是 coverage-guided libFuzzer，且 4 个 seed 文件未被使用；源码树中没有 mutation testing（`test/integration/run_all.sh:27-33`、`Makefile`、`test/fuzz/fuzz_modules.c:167-234`）。
- QinQ e2e 使用测试 redirect shim 与 per-CPU `rs_ctx` 模板，而不是完整 loader 与 pipeline；translation 条目在解析期不校验 range 或 VLAN membership（`test/integration/qinq_redirect_ingress.bpf.c:1-41`、`docs/development/QinQ_Module.md:179`）。

### 9.2 破坏性与 CI 缺口

- `test/unit/run_tests.sh` 会停止 `rswitch` 与 `rswitch-mgmtd`，并在每个分节前后删除 `/sys/fs/bpf/*`；集成 `cleanup_bpf` 删除 `rs_*`、`acl_*`、`mirror_*`、`rs_test`、`test_progs`；`functional_test.sh` 修改在线 ACL/mirror Map。不要对生产交换机运行这些套件（`test/unit/run_tests.sh:16-55`、`test/integration/lib.sh:224-230`、`test/functional_test.sh:103-201`）。
- CI 从不运行单元 runner、parser、integration、e2e、CLI smoke、fuzz、benchmark、smoke 或 functional 套件；只构建测试并执行 lint（`.github/workflows/ci.yml:56-68`、`.github/workflows/ci.yml:21-281`）。
- CI `test-bpf` 调用 `test_acl_bpf`，但 `make test-ci` 不构建它；`perf-baseline` 调用 `test_perf_baseline` 但没有 Makefile 规则；`kernel-compat` 执行 `make bpf` 但没有对应 Makefile 目标且忽略 `KERNEL_DIR`；shellcheck 非阻塞；只覆盖 `ubuntu-24.04` 与 runner 内核（`.github/workflows/ci.yml:102-114`、`.github/workflows/ci.yml:184-188`、`.github/workflows/ci.yml:219-227`、`.github/workflows/ci.yml:260-262`、`Makefile:644-648`）。

### 9.3 过时文档修正

| 过时声明 | 源码核验修正 | 证据 |
|---|---|---|
| `docs/testing/Test_Cases.md:20,26,52-58,76` 写有 25 个模块与过时名称、5 个 profile 与 10 个归档、12 个单元 C 文件、libFuzzer、3 个 CI BPF 测试、全部 17 个模块 | 当前源码树有 28 个模块加 2 个 core 对象、6 个活跃 profile 与 21 个归档文件、15 个单元 C 测试文件、自定义 xorshift fuzz harness，CI 引用 4 个 BPF 测试二进制且包含 `test_acl_bpf` | `bpf/modules/*.bpf.c`、`bpf/core/*.bpf.c`、`etc/profiles/*.yaml`、`etc/profiles/archive/`、`test/unit/test_*.c`、`test/fuzz/fuzz_modules.c:236-301`、`.github/workflows/ci.yml:111-114` |
| `docs/testing/Test_Cases.md:53` 称集成测试有 7 个 shell 脚本 | `run_all.sh` 运行 7 个套件，但 `test/integration/` 还包含 `test_install.sh`、`run_qinq_e2e.sh`、`test_rsvlanctl_qinq.sh` 与 `lib.sh`；并非全部在 run_all 中 | `test/integration/run_all.sh:27-33`、`test/integration/test_install.sh:1-75`、`test/integration/run_qinq_e2e.sh:1-31`、`test/integration/test_rsvlanctl_qinq.sh:1-293` |
| `docs/development/Performance_Testing.md:9,68-80,109-123` 称 baseline 在 CI 运行、`make test-ci` 会构建它，并描述基于 repeat 的测量 | CI job 存在但没有 Makefile 规则构建 `test_perf_baseline`；`make test-ci` 构建 3 个 CI BPF 二进制；`perf_run_batch` 循环 10000 次单次 `rs_test_run`；`perf-baseline` job 按当前写法不可构建 | `test/ci/test_perf_baseline.c:31-45`、`test/ci/test_perf_baseline.c:66-95`、`Makefile:644-648`、`.github/workflows/ci.yml:194-236` |
| `docs/development/Performance_Testing.md:138-167` 给出调用 `perf_run_batch` 的新测试示例；文档未提及独立的 `test/benchmark` shell 骨架及其过时默认 profile | shell 骨架不是 CI baseline；`test/benchmark` 默认使用不存在的 profile 名，并把 profile 校验时间记录为 latency | `test/benchmark/lib_bench.sh:9-12`、`test/benchmark/bench_throughput.sh:48-74` |
| `docs/development/QinQ_Module.md` 与旧 Backlog 备注可能仍在描述 2.3 之前的缺口 | `test_qinq` 现有 53 个用例（I/P/A/B/C/S1-S7 系列），e2e 有 36 个向量 / 685 条断言（含 S-VLAN 翻译与 routed/stripped 重建），profile parser 39/39，`test_rsvlanctl_qinq.sh` 175 条断言 | `test/unit/test_qinq.c`、`test/integration/test_qinq_egress_redirect.c`、`test/unit/test_profile_parser.c`、`test/integration/test_rsvlanctl_qinq.sh` |
| `docs/development/Module_Developer_Guide.md:593-640` 覆盖 debug、Map、程序与 pipeline 检查，但没有单元测试编写流程；第 108 行称不支持 stage override | 补充第 8.5 节的测试模式；loader 会解析并应用 stage override（entry 的 `stage:` 字段） | `docs/development/Module_Developer_Guide.md:593-640`、`docs/development/Module_Developer_Guide.md:108`、`docs/spec/en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md:126-132` |
| `docs/spec/SUPERSEDED_MAP.md:29,45` 仍写 5 个活跃 profile，并在 Test_Cases 行提及旧计数 | 使用本规范与第 8.2 节作为当前计数：6 个活跃 profile、28 个模块、15 个单元测试源文件 | `etc/profiles/*.yaml`、`test/unit/test_*.c`、`docs/spec/en/05-MODULE-CATALOG-AND-STAGES.md:14` |

## 10. 参考

- 相关规范文档：[01. 总体架构](01-OVERALL-ARCHITECTURE.md)、[02. 数据平面与 XDP 流水线](02-DATA-PLANE-XDP-PIPELINE.md)、[03. ABI 与模块接口](03-ABI-AND-MODULE-INTERFACE.md)、[04. 控制平面 Map 与生命周期](04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md)、[05. 模块目录与 Stage 编排](05-MODULE-CATALOG-AND-STAGES.md)、[06. 配置与 Profile Schema](06-CONFIGURATION-AND-PROFILE-SCHEMA.md)、[11. QinQ 模块](11-QINQ-MODULE.md)、[12. Aux XDP Hook 与扩展机制](12-AUX-XDP-HOOKS-AND-EXTENSIONS.md)。
- 历史文档（见 `docs/spec/SUPERSEDED_MAP.md`）：`docs/testing/Test_Cases.md`、`docs/development/Performance_Testing.md`、`docs/development/Module_Developer_Guide.md`、`docs/development/QinQ_Module.md`。
- 源码：`Makefile`、`.github/workflows/ci.yml`、`test/unit/*`、`test/ci/*`、`test/integration/*`、`test/benchmark/*`、`test/fuzz/*`、`test/smoke_test.sh`、`test/functional_test.sh`、`test/qos_classification_test.c`。
- Runner 脚本：`test/unit/run_tests.sh`、`test/integration/run_all.sh`、`test/integration/run_qinq_e2e.sh`、`test/integration/lib.sh`、`test/benchmark/run_all.sh`。
- Profile 与 fixture：`etc/profiles/*.yaml`、`etc/profiles/archive/*.yaml`、`test/unit/test_packets.h`、`test/unit/rs_test.h`、`test/unit/rs_test_runner.c`、`test/fuzz/fuzz_corpus/`。
- Backlog 与流程：`docs/backlog/product-backlog.md`、`docs/backlog/platform-backlog.md`、`docs/development/Contributing.md`。
