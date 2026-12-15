# 09. Testing and Verification (`2.2.0`)

> **Authoritative baseline**: `VERSION = 2.2.0` (`f25a15d`)
> **Source scope**: `Makefile`, `test/unit/*`, `test/ci/*`, `test/integration/*`, `test/benchmark/*`, `test/fuzz/*`, `test/smoke_test.sh`, `test/functional_test.sh`, `test/qos_classification_test.c`, `.github/workflows/ci.yml`, `docs/testing/Test_Cases.md`, `docs/development/Performance_Testing.md`, `docs/development/Module_Developer_Guide.md`, `docs/development/QinQ_Module.md`
>
> **Single source of truth**: repository source (`file:line`); legacy test documents are tracked in `docs/spec/SUPERSEDED_MAP.md`.

---

**Evidence convention**: cite source inline as `path/to/file.c:123` or `path/to/file.c:123-145`. Every behavior statement must trace to the current tree; if code and legacy docs disagree, source code and this spec win.

## 1. Overview

Verification in the 2.2 tree is a collection of small harnesses rather than one unified runner. Userspace profile parsing runs without root or BPF. BPF module tests load one object unpinned, populate its maps, execute one program through `BPF_PROG_TEST_RUN`, and inspect the return value, `rs_ctx`, and `data_out`. Shell integration suites drive loader, veth, and network namespaces. The QinQ data-plane test bypasses the unsupported `xdp/devmap` `BPF_PROG_TEST_RUN` path with a real `bpf_redirect_map` test inside an unshared netns. CI builds and lints, and sketches runtime BPF jobs, but several suites remain lab-only and some CI wiring does not build the binaries it invokes.

| Tier | Mechanism | Scope | Prerequisites | Evidence |
|---|---|---|---|---|
| Static compile-time | `_Static_assert` plus compiler | `rs_abi_meta` is 48 bytes; `rs_ctx.reserved` is the trailing 64 bytes and carries core obs; profile xlate direction and cap match QinQ UAPI | Host toolchain | `sdk/include/rswitch_abi.h:119`, `sdk/include/rswitch_abi.h:336-339`, `user/loader/profile_parser.c:37-41` |
| Userspace unit | Custom C assertions, no BPF deps | Profile parser, 39 cases | Built `test_profile_parser`, `etc/profiles` | `test/unit/test_profile_parser.c:1-9`, `test/unit/test_profile_parser.c:986-1010` |
| BPF unit via `BPF_PROG_TEST_RUN` | Load object, seed maps, run one program | Dispatcher, 12 modules, ACL LPM runner, egress_qinq load/map checks | Root, libbpf, kernel BPF | `test/unit/run_tests.sh:57-101`, `test/unit/test_qinq.c:254-289` |
| CI BPF harnesses | Shared `rs_test` runner | dispatcher, vlan, route, ACL, performance baseline | Root, built objects | `test/ci/test_dispatcher_bpf.c:43-177`, `test/unit/test_acl_bpf.c:64-136`, `Makefile:637-648` |
| Integration | veth, netns, loader, pinned maps, CLI | 7 suites in `run_all.sh`, installer test, QinQ CLI smoke | Root, iproute2, bpftool, tcpdump, python3 | `test/integration/run_all.sh:27-33`, `test/integration/lib.sh:38-100` |
| QinQ devmap data-plane e2e | AF_PACKET inject/capture, devmap redirect, unshared netns | `egress_qinq` 36 vectors | Root, `CONFIG_NET_NS`, veth native XDP, iproute2 | `test/integration/run_qinq_e2e.sh:4-31`, `test/integration/test_qinq_egress_redirect.c:4-68` |
| Smoke, functional, CLI | Shell and tool checks | ELF/BTF/metadata, rsvlanctl QinQ, live ACL/mirror maps | Root, tools, running switch for functional | `test/smoke_test.sh:41-169`, `test/functional_test.sh:46-224`, `test/integration/test_rsvlanctl_qinq.sh:121-293` |
| Fuzz | Custom xorshift inputs over `BPF_PROG_TEST_RUN` | `acl_filter`, default 10000 iterations | Root, ACL object | `test/fuzz/fuzz_modules.c:167-301` |
| Performance | BPF test-run latency plus shell benchmark scaffold | Dispatcher bypass latency; shell benchmark is mostly placeholder | Root, dispatcher object | `test/ci/test_perf_baseline.c:101-249`, `test/benchmark/bench_latency.sh:10-21` |

## 2. Architecture

The test tree separates three isolation models: in-process BPF test-run with locally created maps, shell tests that load objects or the loader into veth/netns and often use global `/sys/fs/bpf` pins, and the QinQ e2e harness that creates everything inside an unshared network namespace. The default unit runner is destructive to pinned BPF state, so it stops services first and clears `/sys/fs/bpf` between sections.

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

### 2.1 Test layout

| Path | Contents | Evidence |
|---|---|---|
| `test/unit/` | 15 `test_*.c` files, `rs_test.h`, `rs_test_runner.c`, `test_packets.h`, `run_tests.sh`; shared helpers are not test binaries | `test/unit/run_tests.sh:12-13`, `test/unit/rs_test.h:1-197` |
| `test/ci/` | 4 C files: dispatcher, vlan, route, performance baseline; the ACL `BPF_PROG_TEST_RUN` source lives in `test/unit/test_acl_bpf.c` | `test/ci/test_dispatcher_bpf.c:1-10`, `test/ci/test_perf_baseline.c:1-18`, `test/unit/test_acl_bpf.c:1-136` |
| `test/integration/` | `lib.sh`, `run_all.sh` (7 suites), unlisted `test_install.sh`, QinQ e2e harness/shim/runner, rsvlanctl QinQ smoke | `test/integration/run_all.sh:27-33`, `test/integration/test_install.sh:1-75`, `test/integration/run_qinq_e2e.sh:1-31` |
| `test/benchmark/` | `run_all.sh`, throughput and latency scripts, `lib_bench.sh`, 3 JSON result samples | `test/benchmark/run_all.sh:1-18`, `test/benchmark/lib_bench.sh:1-73` |
| `test/fuzz/` | `fuzz_modules.c`, `rs_fuzz.h`, 4 corpus seed files not referenced by the harness | `test/fuzz/fuzz_modules.c:167-234`, `test/fuzz/fuzz_corpus/` |
| Root `test/` | `smoke_test.sh`, `functional_test.sh`, `qos_classification_test.c`, historical `TESTING_REPORT_Week1.md` | `test/smoke_test.sh:1-190`, `test/functional_test.sh:1-255`, `test/qos_classification_test.c:1-333` |
| `.github/workflows/ci.yml` | One workflow with 7 jobs on `ubuntu-24.04` | `.github/workflows/ci.yml:21-281` |
| `docs/testing/Test_Cases.md` | Large legacy case catalog, stale counts; see Section 9 | `docs/testing/Test_Cases.md:3`, `docs/testing/Test_Cases.md:20-58` |

## 3. Interfaces

| Command | Prerequisites | Contract | Side effects / warnings | Evidence |
|---|---|---|---|---|
| `make vmlinux && make -j$(nproc) all` | clang/llvm, libbpf, libelf, zlib, pkg-config, kernel BTF and headers | Generates `bpf/include/vmlinux.h` if needed; builds binaries and 30 BPF objects (2 core plus 28 modules) | Writes only under `build/` and `bpf/include/vmlinux.h`; reports BPF object count | `Makefile:92-93`, `Makefile:120`, `Makefile:127-150` |
| `make test` | Dependencies built or buildable | Builds 14 unit test binaries, including `test_profile_parser`; excludes `test_acl_bpf`, CI BPF tests, fuzz | Does not execute tests; prints the `run_tests.sh` hint | `Makefile:633-635`, `Makefile:466-486` |
| `sudo ./test/unit/run_tests.sh` | Root, built unit binaries and `build/bpf/*.o`; `test_acl_bpf` optional | Runs 12 unconditional sections plus optional ACL BPF run and egress_qinq, 14 when both optional binaries exist | Destructive: stops `rswitch-mgmtd` and `rswitch` if active, removes `/sys/fs/bpf/*` before and after every section, restarts services via EXIT trap | `test/unit/run_tests.sh:7-10`, `test/unit/run_tests.sh:16-55`, `test/unit/run_tests.sh:57-101` |
| `./build/test_profile_parser` | Built binary, repo profiles, no root/BPF | Runs 25 profile parser cases; walks up at most 5 directories to find `etc/profiles` | Read-only; fails with exit 1 if project root or any case fails | `test/unit/test_profile_parser.c:8`, `test/unit/test_profile_parser.c:95-122`, `test/unit/test_profile_parser.c:970-1014` |
| `make test-bpf` | Root, BPF objects | Builds and runs `test_acl_bpf`, `test_dispatcher_bpf`, `test_vlan_bpf`, `test_route_bpf`; writes JUnit XML paths in `build/` | Uses `sudo`; no service stop or bpffs cleanup wrapper | `Makefile:637-642` |
| `make test-ci` | Build deps | Builds only `test_dispatcher_bpf`, `test_vlan_bpf`, `test_route_bpf`; prints manual run commands | Does not build `test_acl_bpf` or `test_perf_baseline` and does not run anything | `Makefile:644-648` |
| `make fuzz` | Root, built ACL object | Builds `fuzz_modules` and runs 10000 iterations of `acl_filter` | Loads object; no libFuzzer; exit 1 on crashes, invalid retvals, or map health errors | `Makefile:650-652`, `test/fuzz/fuzz_modules.c:236-301` |
| `make test-qinq-e2e` | Root or sudo, `CONFIG_NET_NS`, veth, native XDP on veth, iproute2 | Builds harness, redirect shim, and `egress_qinq.bpf.o`; runs 36 vectors in unshared netns | Isolated: clears map pin paths before load, no real NIC, no `/sys/fs/bpf` writes, no `rm /sys/fs/bpf/*`; exit 0/1/2 | `Makefile:596-618`, `test/integration/run_qinq_e2e.sh:4-31`, `test/integration/test_qinq_egress_redirect.c:4-68` |
| `make test-qinq-cli` | Root or sudo, bpftool, python3, unshare, ip, built rsvlanctl and qinq object | Runs 66 CLI/map checks in private mount plus net namespace with fresh bpffs and one veth | Isolated: nothing touches real `/sys/fs/bpf`; exit 0/1/2 | `Makefile:620-624`, `test/integration/test_rsvlanctl_qinq.sh:1-25`, `test/integration/test_rsvlanctl_qinq.sh:121-293` |
| `make integration-test` (`sudo bash test/integration/run_all.sh`) | Root, built binaries/objects, iproute2, bpftool, tcpdump, python3; scapy optional | Runs 7 shell suites: loader, profiles, pipeline, hot-reload, VLAN, ACL, route | Destructive: `cleanup_bpf` removes `/sys/fs/bpf/rs_*`, `acl_*`, `mirror_*`, `rs_test`, `test_progs`; creates netns, veth pairs, pcaps; skips when BPF load is denied | `Makefile:654-656`, `test/integration/run_all.sh:27-39`, `test/integration/lib.sh:224-230` |
| `bash test/integration/test_install.sh` | Built repo files; no root check | Checks 5 installer profiles, `RSWITCH_PROFILE`, case mapping, fallback, name/ingress fields | Not invoked by `run_all.sh`; misses `l2-qinq.yaml` | `test/integration/test_install.sh:17-74` |
| `sudo ./test/smoke_test.sh` | Root, `build/bpf/*.o`, `rswitchctl`, `tools/inspect_module.py` | Checks 4 module objects, BTF, metadata, XDP sections, help text, size, CO-RE portability | Read-only; warns if rSwitch programs already loaded | `test/smoke_test.sh:35-169` |
| `sudo ./test/functional_test.sh` | Root, running loader with pinned maps, `rswitchctl` | Exercises 12 live ACL/mirror checks against pinned maps | Mutates live ACL/mirror configuration; run only against a test instance | `test/functional_test.sh:46-224` |
| `make benchmark` (`bash test/benchmark/run_all.sh`) | bash, `rswitchctl`, built profiles; synthetic mode needs no root | Runs throughput synthetic profile validation then latency placeholder | Writes JSON under `test/benchmark/results/`; default profile names are stale and skipped; latency is not implemented | `Makefile:658-660`, `test/benchmark/run_all.sh:10-16`, `test/benchmark/bench_latency.sh:10-21` |
| `sudo ./build/test_qinq build/bpf/qinq.bpf.o` (direct unit style) | Root, built object | Direct invocation for one unit binary; most unit tests take the object path as argv 1 | No service stop or cleanup wrapper; prefer `run_tests.sh` for the full sweep | `test/unit/test_qinq.c:2084-2131`, `test/unit/test_egress_qinq.c:310-331` |

| Harness interface | Direction | Contract | Evidence |
|---|---|---|---|
| `RS_TEST`, `RS_RUN_TEST`, `RS_ASSERT*` | Test definition/call | Records test name, pass/fail, current failure flag, prints `[RUN ]`/`[PASS]`/`[FAIL]` and exits nonzero on failures | `test/unit/rs_test.h:16-24`, `test/unit/rs_test.h:79-124`, `test/unit/rs_test.h:165-195` |
| `rs_test_open`, `rs_test_map_insert`, `rs_test_run`, `rs_test_close` | Shared libbpf harness | Open and load object, insert map value with per-CPU replication, run program with 512-byte `data_out`, read `rs_ctx_map` | `test/unit/rs_test_runner.c:48-72`, `test/unit/rs_test_runner.c:74-115`, `test/unit/rs_test_runner.c:170-209`, `test/unit/rs_test_runner.c:211-218` |
| Direct `bpf_prog_test_run_opts` and local `run_*` helpers | Module tests | Pass `data_in`, `data_out`, optional ctx or seeded per-CPU maps; assert retval, drop/error, metadata, bytes | `test/unit/test_dispatcher.c:52-72`, `test/unit/test_qinq.c:104-131`, `test/unit/test_vlan.c:68-141` |
| `check`, `DIE_ENV` | QinQ e2e harness | Increment pass/fail, format detail; environment block exits 2 instead of faking pass | `test/integration/test_qinq_egress_redirect.c:219-260`, `test/integration/test_qinq_egress_redirect.c:1311-1345` |
| `pass`, `fail`, `skip`, `assert_forwarded`, `assert_dropped`, `assert_counter` | Integration shell | Update counters and print summary; skip does not fail; `assert_counter` requires `bpftool` lookup | `test/integration/lib.sh:19-32`, `test/integration/lib.sh:163-222`, `test/integration/lib.sh:232-250` |
| `check`, `expect_ok`, `expect_fail`, `out_has`, `err_has`, `map_*` | rsvlanctl smoke | Assert CLI return code, stdout/stderr, and typed map content through `bpftool -j map dump` | `test/integration/test_rsvlanctl_qinq.sh:54-119` |

## 4. Data Structures

| Structure / fixture | Type / size | Meaning | Evidence |
|---|---|---|---|
| `struct test_pkt_*` | Packed Ethernet/IPv4/TCP/UDP/ICMP/ARP/VLAN/QinQ structs | Fixed packet templates for tests | `test/unit/test_packets.h:12-115` |
| `build_*_pkt` builders | Inline C constructors | Fill headers with default MACs, zero checksums, VLAN or QinQ tags; QinQ tests add TCI helpers | `test/unit/test_packets.h:117-259`, `test/unit/test_qinq.c:461-497` |
| `struct rs_test_pkt` | `uint8_t *data`, `uint32_t len` | Heap packet wrapper for shared runner tests; `rs_test_pkt_tcp`, udp, icmp, arp, vlan helpers | `test/unit/test_packets.h:106-109`, `test/unit/test_packets.h:310-467` |
| Test `struct rs_ctx` mirror | Hand-copied ABI layout | Used to seed and inspect per-CPU `rs_ctx_map`; each test file also mirrors map structs | `test/unit/rs_test.h:26-65`, `test/unit/test_qinq.c:35-57` |
| `struct qinq_maps`, `qinq_run_out`, `qinq_fix` | Map pointers; 256-byte `data_out`; object/program/maps | Isolates ingress QinQ program with unpinned maps and per-CPU ctx readback | `test/unit/test_qinq.c:74-94`, `test/unit/test_qinq.c:361-365`, `test/unit/test_qinq.c:133-179` |
| `struct tag`, `xlate_spec`, `e2e_vec` | Tag pair, xlate spec, 21-entry vector table | Declares input/output tags, ctx prio, port mode, config, TPID, xlate list, expectation | `test/integration/test_qinq_egress_redirect.c:483-529`, `test/integration/test_qinq_egress_redirect.c:531-765` |
| `struct rs_fuzz_ctx`, `fuzz_stats` | Object/program pointers; iteration/retval/anomaly counters | Fuzz lifecycle, expected XDP retvals, map health state | `test/fuzz/fuzz_modules.c:25-37`, `test/fuzz/fuzz_modules.c:93-165` |
| `struct rs_test_ctx` | Object pointer | Shared runner context; reads per-CPU `rs_ctx_map` and picks modified slot | `test/unit/rs_test_runner.c:22-24`, `test/unit/rs_test_runner.c:117-167` |
| JUnit XML report | `testsuite` with `testcase` and `failure` | Written by shared runner when output path is passed | `test/unit/rs_test.h:135-163` |
| Benchmark JSON | `timestamp`, `results[]`, `summary.host`, `summary.kernel` | Per-profile row fields: profile, packet_size, pps, latency_p50_us, latency_p99_us, cpu_percent | `test/benchmark/lib_bench.sh:14-38`, `test/benchmark/results/bench_20260311_074741_766593706.json:1-13` |

## 5. Configuration

### 5.1 Environment and prerequisites

| Requirement | Needed by | Notes | Evidence |
|---|---|---|---|
| Root or CAP_BPF/CAP_SYS_ADMIN | BPF unit, test-bpf, integration, e2e, rsvlanctl, fuzz, smoke, functional, perf | Unit runner checks `id -u`; e2e unshares netns; integration `require_root` exits 1 | `test/unit/run_tests.sh:7-10`, `test/integration/lib.sh:38-43`, `test/integration/test_qinq_egress_redirect.c:66-68` |
| bpffs at `/sys/fs/bpf` | Unit runner, integration, loader, pinned-map tools | Unit runner and integration delete pins there; e2e and rsvlanctl isolate away from real bpffs | `test/unit/run_tests.sh:28-30`, `test/integration/lib.sh:224-230`, `test/integration/test_rsvlanctl_qinq.sh:143-147` |
| Netns, veth, iproute2 | Integration, e2e, rsvlanctl smoke | `unshare`/`ip netns`; e2e requires veth native XDP and `CONFIG_NET_NS` | `test/integration/lib.sh:52-100`, `test/integration/test_qinq_egress_redirect.c:66-68` |
| python3, scapy, tcpdump, bpftool | Integration and rsvlanctl smoke | Scapy sends crafted frames, tcpdump captures, bpftool loads/dumps maps and programs; scapy failure falls back to ping | `test/integration/lib.sh:102-160`, `test/integration/test_rsvlanctl_qinq.sh:121-128` |
| clang/llvm, libbpf, libelf, zlib, kernel headers, BTF | Build and all suites | CI matrix uses clang 16/17/18 and builds libbpf from submodule | `Makefile:134-150`, `.github/workflows/ci.yml:28-48` |
| `BPF_PROG_TEST_RUN` support | Unit and CI BPF harnesses | Unsupported for `xdp/devmap` on development kernel; egress_qinq knows this and falls back to e2e | `test/unit/test_egress_qinq.c:4-26`, `test/integration/test_qinq_egress_redirect.c:4-9` |
| yamllint, shellcheck, clang-format | CI lint jobs | ShellCheck is non-blocking; format-check is blocking | `.github/workflows/ci.yml:238-281` |

### 5.2 Runner knobs and test configuration

| Knob | Default / value | Meaning | Evidence |
|---|---|---|---|
| `TEST_DIR`, `BPF_DIR` | `./build`, `./build/bpf` | Unit runner binary and object directories | `test/unit/run_tests.sh:12-13` |
| Service stop/restart | Stop `rswitch-mgmtd` then `rswitch` if active; EXIT trap restarts | Preserves production maps; restarts only if services were active | `test/unit/run_tests.sh:16-44` |
| Profile root lookup | Walk up 5 directories to find `etc/profiles` | Allows invocation from repo or subdirectory | `test/unit/test_profile_parser.c:92-127` |
| E2E wait windows | Positive 2000 ms, negative 1500 ms, duplicate 300 ms | Frame, drop, and duplicate capture timeouts | `test/integration/test_qinq_egress_redirect.c:197-199` |
| Fuzz argv | Object, program, iterations 10000, seed `time(NULL)` | Positional overrides; default `./build/bpf/acl.bpf.o` and `acl_filter` | `test/fuzz/fuzz_modules.c:236-255` |
| Benchmark env/flags | Duration 10, sizes `64 512 1518`, profiles `l2-dumb l3 l3-acl-lab`, interface unset | `BENCH_*` env or `-d/-s/-p/-i`; default profiles are not active profiles | `test/benchmark/lib_bench.sh:9-12`, `test/benchmark/bench_throughput.sh:6-34` |
| Performance constants | Repeat 10000, rounds 5, threshold 500 ns/pkt, factor 2.0 | Threshold override at compile time; regression factor is defined but unused | `test/ci/test_perf_baseline.c:31-45` |
| CI triggers/concurrency | push/PR to `main`, `master`, `develop`, `dev`; paths all; cancel in progress | Feature branch pushes do not trigger; PRs do | `.github/workflows/ci.yml:6-16` |
| CI matrices | clang 16/17/18; kernel headers 6.8, 6.5, 6.2; runner `ubuntu-24.04` | Build matrix and compile-compat matrix; header search falls back to runner kernel | `.github/workflows/ci.yml:23-29`, `.github/workflows/ci.yml:129-171` |

### 5.3 CI workflow analysis

| Job | Trigger / needs | Commands that run | Coverage and gaps | Evidence |
|---|---|---|---|---|
| `build` | Push/PR; matrix clang 16/17/18 | Install deps, build libbpf from submodule, `make all`, `make test`, `make test-ci`; upload `build/` for clang 18 | Builds objects and test binaries; runs no test suite | `.github/workflows/ci.yml:23-77` |
| `test-bpf` | Needs `build` | `make all`, `make test-ci`, then runs `test_acl_bpf`, `test_dispatcher_bpf`, `test_vlan_bpf`, `test_route_bpf`; uploads JUnit XML always | Invokes 4 binaries but `make test-ci` builds only 3 and does not build `test_acl_bpf`; only `make test-bpf` builds it; runtime uses one host kernel | `.github/workflows/ci.yml:79-121`, `Makefile:644-648` |
| `kernel-compat` | Matrix kernel headers 6.8, 6.5, 6.2 | Install headers (fallback warning if package missing), resolve header dir, build libbpf, `make -j$(nproc) bpf`, `KERNEL_DIR` env set | There is no `bpf` Makefile target; the existing `bpf/` directory makes make report nothing to do; `KERNEL_DIR` is not read by Makefile | `.github/workflows/ci.yml:123-188`, `Makefile:134-150` |
| `perf-baseline` | Needs `build` | `make all`, `make test-ci`, then executes `./build/test_perf_baseline`; uploads JUnit XML | No Makefile rule builds `test_perf_baseline`, so the binary is absent unless built manually; single runner kernel | `.github/workflows/ci.yml:190-236`, `Makefile:466-660` |
| `profiles` | Push/PR | `yamllint -d relaxed` over `etc/profiles` YAML files | Lints active and archived YAML; does not run the parser or loader | `.github/workflows/ci.yml:238-249` |
| `shellcheck` | Push/PR | `shellcheck --severity=warning` over all `.sh`, followed by `|| true` | Non-blocking, always succeeds | `.github/workflows/ci.yml:251-262` |
| `format-check` | Push/PR | `clang-format --dry-run --Werror` over `bpf/`, `user/`, `sdk/include/`, `sdk/templates/`, `test/`, excluding `vmlinux.h` and `mongoose` | Blocking formatting gate | `.github/workflows/ci.yml:264-281` |

CI does not execute `test/unit/run_tests.sh`, `test_profile_parser`, `make integration-test`, `make test-qinq-e2e`, `make test-qinq-cli`, `make fuzz`, `make benchmark`, `smoke_test.sh`, or `functional_test.sh`. Runtime coverage is limited to one OS image and the host kernel; the workflow comment explicitly notes that runtime multi-kernel testing needs virtme-ng or self-hosted runners (`.github/workflows/ci.yml:123-128`).

## 6. Lifecycle and Failure Handling

| Suite | Setup | Failure / skip behavior | Teardown | Evidence |
|---|---|---|---|---|
| Unit runner | Root check, optional stop of services, initial `cleanup_bpf` | `run_test` sets global `FAIL` but continues remaining sections; final exit 1 if any failed | Removes `/sys/fs/bpf/*` after every section; EXIT trap restarts previously active services | `test/unit/run_tests.sh:7-10`, `test/unit/run_tests.sh:16-55`, `test/unit/run_tests.sh:57-110` |
| Profile parser | Locate project root, then run hardcoded test order | Missing root prints error and exits 1; failed assertions exit 1 at end | None needed; pure userspace | `test/unit/test_profile_parser.c:95-122`, `test/unit/test_profile_parser.c:970-1014` |
| BPF unit binaries | Open object, load; per-case populate maps and run program | Assertion failures set `rs_current_test_failed`; suite exits 1 if any test failed | Object closed per test or per fixture; maps freed with object | `test/unit/rs_test.h:165-195`, `test/unit/test_qinq.c:265-289`, `test/unit/test_qinq.c:367-386` |
| Integration suites | `require_root`, `require_build`, cleanup pins, create netns/veth, load/attach | Individual checks can `skip` and still exit 0; missing root/build exits 1; BPF permission errors often skip whole suite | Trap calls `cleanup_bpf`, deletes netns/veth, removes temp pcaps and pin dirs | `test/integration/lib.sh:38-50`, `test/integration/lib.sh:224-250`, `test/integration/test_pipeline.sh:15-23` |
| QinQ e2e harness | Check root, unshare netns, create veth topology, clear pin paths, load objects, attach native XDP, open AF_PACKET sockets | Environment block exits 2 with message; assertion failure increments `g_fail` and exits 1; vectors fail individually and continue | All links and XDP attachments disappear with netns; map pins cleared; no `/sys/fs/bpf` cleanup | `test/integration/test_qinq_egress_redirect.c:66-68`, `test/integration/test_qinq_egress_redirect.c:1311-1345`, `test/integration/run_qinq_e2e.sh:4-31` |
| rsvlanctl smoke | Re-exec under `unshare --mount --net`, mount fresh bpffs, create veth, load qinq object with bpftool | Missing tools or objects exit 2; check failure exits 1; rejected CLI calls expected to fail | Cleanup trap deletes veth, pins, temp files; private mount disappears on exit | `test/integration/test_rsvlanctl_qinq.sh:32-37`, `test/integration/test_rsvlanctl_qinq.sh:49-52`, `test/integration/test_rsvlanctl_qinq.sh:121-141` |
| Performance baseline | Root, object path argv; two tests over 5 rounds | Threshold exceed sets failure flag; test suite exits nonzero | Object closed per test; optional JUnit written | `test/ci/test_perf_baseline.c:101-249` |
| Fuzz | Open/load object, locate program | Init failure exits 1; crash, invalid retval, or map health anomaly counted; exit 1 if any anomaly | Closes object; prints report; no crash artifact saved | `test/fuzz/fuzz_modules.c:236-301` |
| Smoke / functional | Smoke checks built files; functional checks pinned maps and running loader | Smoke exits 1 on failed checks; functional skips if maps or loader absent; functional mutates live maps | Smoke read-only; functional leaves configuration changed | `test/smoke_test.sh:35-190`, `test/functional_test.sh:46-72`, `test/functional_test.sh:103-224` |

## 7. Observability

| Output channel | Format | Where consumed | Evidence |
|---|---|---|---|
| Unit test console | `[RUN ] name`, `[PASS]` or `[FAIL] name`, `[ASSERT] file:line: ...`, final `N/M tests passed` | Developer terminal, `run_tests.sh` | `test/unit/rs_test.h:79-97`, `test/unit/rs_test.h:165-195` |
| JUnit XML | `<testsuite name="rswitch-unit" tests="..." failures="...">` with `<testcase>` and `<failure>` | ACL BPF, CI BPF tests, perf baseline when third arg supplied; CI uploads `build/*.junit.xml` | `test/unit/rs_test.h:135-163`, `.github/workflows/ci.yml:116-121`, `.github/workflows/ci.yml:229-236` |
| Unit runner summary | Service stop/restart lines, `All BPF unit tests passed` or `SOME TESTS FAILED` | Terminal logs | `test/unit/run_tests.sh:21`, `test/unit/run_tests.sh:35-39`, `test/unit/run_tests.sh:103-110` |
| Integration summary | Colored `PASS`/`FAIL`/`SKIP`, `Passed`, `Failed`, `Skipped` totals; per-suite and overall results | Terminal logs, CI not running it | `test/integration/lib.sh:19-32`, `test/integration/lib.sh:232-250`, `test/integration/run_all.sh:35-39` |
| QinQ e2e output | Per-vector `[VEC-PASS]` or `[VEC-FAIL]` with assertion count, per-assertion `[PASS]`/`[FAIL]`, hexdumps, final totals and vectors clean | Terminal logs; exit code 0/1/2 | `test/integration/test_qinq_egress_redirect.c:219-238`, `test/integration/test_qinq_egress_redirect.c:1302-1308`, `test/integration/test_qinq_egress_redirect.c:1474-1479` |
| rsvlanctl smoke output | `[PASS]`/`[FAIL]`/`[BLOCKED]`, final `PASS passed, FAIL failed` | Terminal logs; exit code 0/1/2 | `test/integration/test_rsvlanctl_qinq.sh:49-63`, `test/integration/test_rsvlanctl_qinq.sh:289-293` |
| Fuzz report | Object, program, seed, iterations completed, unique return values, anomalies | Terminal logs; exit code 0/1 | `test/fuzz/fuzz_modules.c:289-301` |
| Benchmark artifacts | JSON files in `test/benchmark/results/`; build artifact retention 1 day for build, 30 days for perf | Local results dir and CI artifacts | `test/benchmark/lib_bench.sh:14-38`, `.github/workflows/ci.yml:70-77`, `.github/workflows/ci.yml:229-236` |
| Profile parser output | `[RUN ]`/`[PASS]`, parser error logs on negative tests, `39/39 tests passed` | Terminal logs; errors are expected for rejection cases | `test/unit/test_profile_parser.c:77-90`, `test/unit/test_profile_parser.c:1012` |

## 8. Tests

### 8.1 Verified 2.2 snapshot

| Snapshot item | 2.2 value | How verified / evidence |
|---|---|---|
| Clean build | 30 BPF objects (2 core plus 28 modules) | `build/bpf/*.bpf.o` count 30; formula `Makefile:85-88`, `Makefile:120` |
| Unit suite | 14 sections all pass (12 unconditional plus optional ACL BPF run and egress_qinq) | Recent run snapshot; `test/unit/run_tests.sh:57-101`; 14 requires `build/test_acl_bpf` to exist |
| Profile parser | 39/39 tests passed | Re-run `./build/test_profile_parser`; `test/unit/test_profile_parser.c:986-1010` |
| QinQ e2e redirect | 685 assertions passed, 0 failed, 21/36 vectors clean (36 vectors) | Re-run `make test-qinq-e2e`; vectors `test/integration/test_qinq_egress_redirect.c:531-765`, summary `:1474-1479` |
| rsvlanctl QinQ smoke | 66 passed, 0 failed | Re-run `bash test/integration/test_rsvlanctl_qinq.sh`; `test/integration/test_rsvlanctl_qinq.sh:186-293` |
| Test inventory | 15 unit C test files, 4 CI C files, 7 suites in `run_all.sh`, 21 e2e vectors, 4 fuzz seed files | `test/unit/test_*.c`, `test/ci/*.c`, `test/integration/run_all.sh:27-33`, `test/fuzz/fuzz_corpus/` |

These are 2.2 snapshot values; rerun after any ABI, module, profile, or test change.

### 8.2 Unit and BPF test inventory

| Test binary / source | Scope | What it asserts | Known gaps / notes | Evidence |
|---|---|---|---|---|
| `test_dispatcher` (`test/unit/test_dispatcher.c`) | Core dispatcher | 4 cases: unmanaged pass, managed IPv4/TCP tail-call failure pass, managed ARP tail-call failure pass, minimal packet pass | Does not build a populated pipeline array; no stats assertions | `test/unit/test_dispatcher.c:103-221`, `test/unit/run_tests.sh:57` |
| `test_acl` (`test/unit/test_acl.c`) | ACL | 4 cases: disabled bypass, default pass with no rules, 5-tuple drop match, default drop | No LPM, range, wildcard, redirect, or priority tests | `test/unit/test_acl.c:178-344`, `test/unit/run_tests.sh:60` |
| `test_acl_bpf` (`test/unit/test_acl_bpf.c`) | ACL with shared runner | 2 cases: LPM subnet match allows, non-match drops; default drop config inserted | Conditional in `run_tests.sh`; built by `make test-bpf`, not by `make test` or `make test-ci` dependencies | `test/unit/test_acl_bpf.c:64-136`, `test/unit/run_tests.sh:66-69`, `Makefile:506-510` |
| `test_vlan` (`test/unit/test_vlan.c`) | VLAN ingress | 5 cases: ACCESS untagged sets VLAN, ACCESS tagged drops, TRUNK tagged allowed, TRUNK disallowed drops, mode OFF tail-call fail drops | No HYBRID, native VLAN, PVID, or VLAN map membership matrix | `test/unit/test_vlan.c:199-465`, `test/unit/run_tests.sh:63` |
| `test_stp` (`test/unit/test_stp.c`) | STP | 5 cases: BPDU detection, discarding drop, learning pass, forwarding tail-call drop, no port state forwarding | No bridge port state aging or BPDU counters beyond cases | `test/unit/test_stp.c:160-358`, `test/unit/run_tests.sh:71` |
| `test_rate_limiter` (`test/unit/test_rate_limiter.c`) | Rate limiter | 5 cases: disabled bypass, no bucket bypass, conform pass, exceed drop, non-IPv4 bypass | No remark DSCP or token refill timing cases | `test/unit/test_rate_limiter.c:196-420`, `test/unit/run_tests.sh:74` |
| `test_source_guard` (`test/unit/test_source_guard.c`) | Source guard | 5 cases: disabled bypass, port disabled bypass, binding match pass, MAC strict violation drop, strict no binding drop | No separate IP spoof or spoof leak case | `test/unit/test_source_guard.c:166-414`, `test/unit/run_tests.sh:77` |
| `test_conntrack` (`test/unit/test_conntrack.c`) | Conntrack | 4 cases: disabled bypass, new connection created, established on SYN-ACK, RST deletes | No timeout, table-full, FIN, or state expiry | `test/unit/test_conntrack.c:216-451`, `test/unit/run_tests.sh:80` |
| `test_arp_learn` (`test/unit/test_arp_learn.c`) | ARP learn | 3 cases: non-ARP pass-through, request learns sender, reply learns sender | No table-full, aging, or iface validation | `test/unit/test_arp_learn.c:168-303`, `test/unit/run_tests.sh:83` |
| `test_l2learn` (`test/unit/test_l2learn.c`) | L2 learn | 4 cases: disabled pass-through, learns new MAC, known dest sets egress, broadcast floods | No aging or table-full behavior | `test/unit/test_l2learn.c:154-400`, `test/unit/run_tests.sh:86` |
| `test_route` (`test/unit/test_route.c`) | Route | 4 cases: disabled bypass, TTL exceeded drop, miss drop, hit with ARP | No ECMP, metric, or longest-prefix tie tests | `test/unit/test_route.c:186-425`, `test/unit/run_tests.sh:89` |
| `test_mirror` (`test/unit/test_mirror.c`) | Mirror | 3 cases: no port config pass-through, ingress PCAP session, filter mismatch skips | No egress mirror or multi-session case | `test/unit/test_mirror.c:207-358`, `test/unit/run_tests.sh:92` |
| `test_qinq` (`test/unit/test_qinq.c`) | QinQ ingress | 36 cases: I1-I9 double-tag checks; P1/P1b/P2-P8 push/drop and metadata; A1-A8 TPID; B1-B8 translation/range/membership; C1-C2 PCP/DEI/ECN | Maps seeded manually; no loader profile path; asserts `data_out` bytes and `rs_ctx` | `test/unit/test_qinq.c:499-2082`, `test/unit/test_qinq.c:2094-2129`, `test/unit/run_tests.sh:95` |
| `test_egress_qinq` (`test/unit/test_egress_qinq.c`) | egress_qinq load and map contract | 7 cases: E0 load, E1 type and attach, E2 config map shape, E3 dependency maps, E4 test-run attempt accepts `-EINVAL`, E5 TPID/xlate shape and caps, E6 round-trip | Does not execute tag rewrite; `BPF_PROG_TEST_RUN` unsupported for devmap; e2e covers rewrite | `test/unit/test_egress_qinq.c:4-26`, `test/unit/test_egress_qinq.c:70-327`, `test/unit/run_tests.sh:98-99` |
| `test_profile_parser` (`test/unit/test_profile_parser.c`) | Userspace profile parser | 39 cases: defaults, null args, 5 old profiles, l2-qinq profile, port_defaults, VLAN modes, DHCP snooping, TPID accept/reject/isolation, xlate valid/quote/malformed/self/duplicate/port_defaults/long line/rollback | Not run by `run_tests.sh`; no `extends`, aux hooks, module mapping fields, pin namespace, management, VOQd, or `vlans:` parsing; parser test lives here, not `test/test_profile_parser.c` | `test/unit/test_profile_parser.c:986-1010`, `test/unit/test_profile_parser.c:294-314`, `test/unit/test_profile_parser.c:941-964` |

### 8.3 CI BPF and performance test inventory

| Test binary / source | Scope | What it asserts | Known gaps / notes | Evidence |
|---|---|---|---|---|
| `test_dispatcher_bpf` (`test/ci/test_dispatcher_bpf.c`) | Dispatcher bypass | 4 cases: TCP, UDP, ARP bypass pass; IPv4 TCP ctx fields populated | Built by `make test-ci` and `make test-bpf`; one host kernel | `test/ci/test_dispatcher_bpf.c:43-177`, `Makefile:512-516` |
| `test_vlan_bpf` (`test/ci/test_vlan_bpf.c`) | VLAN | 3 cases: no ctx drop, no port config drop, tagged packet drops without config | Tail-call failure makes success and drop both `XDP_DROP`; distinguishes via `rs_ctx` error/drop reason | `test/ci/test_vlan_bpf.c:11-14`, `test/ci/test_vlan_bpf.c:64-199`, `Makefile:518-522` |
| `test_route_bpf` (`test/ci/test_route_bpf.c`) | Route | 4 cases: disabled pass, non-router pass, TTL drop, no route drop | Minimal map setup only | `test/ci/test_route_bpf.c:126-285`, `Makefile:524-528` |
| `test_perf_baseline` (`test/ci/test_perf_baseline.c`) | Dispatcher bypass latency | 2 cases: TCP and UDP bypass latency, 5 rounds of 10000 calls, threshold 500 ns/pkt | No Makefile build rule; CI invokes binary path; measurement loops single `rs_test_run` calls, not kernel repeat; regression factor unused | `test/ci/test_perf_baseline.c:31-45`, `test/ci/test_perf_baseline.c:66-95`, `test/ci/test_perf_baseline.c:101-249`, `.github/workflows/ci.yml:225-227` |

### 8.4 Integration, e2e, CLI, smoke, functional, and fuzz inventory

| File / binary | Scope | What it asserts | Known gaps / notes | Evidence |
|---|---|---|---|---|
| `test/integration/run_all.sh` | Integration orchestrator | Runs 7 suites, counts suite pass/fail, exits nonzero if any failed | `set -e`; excludes `test_install.sh`, e2e, and rsvlanctl smoke | `test/integration/run_all.sh:1-39` |
| `test_loader.sh` | Build and tool smoke | 17 binaries exist, all BPF objects exist and count >=10, `.rodata.mod` and `.BTF` present, loader help, >=3 profiles, 10 CLI tools print usage | Heuristic only; does not load a profile or exercise packets | `test/integration/test_loader.sh:17-103` |
| `test_profiles.sh` | Profile static validation | Every `etc/profiles/*.yaml` has name, ingress/egress, referenced module objects exist, ports syntax or port_defaults mode | Shell grep only; does not invoke parser; includes archived? No, only top-level active profiles | `test/integration/test_profiles.sh:36-89` |
| `test_pipeline.sh` | Dispatcher load and attach | Loads dispatcher only, checks 6 maps, attaches xdpgeneric to veth, ping probe | No tail-call pipeline built; skips if BPF denied; removes pins | `test/integration/test_pipeline.sh:15-98` |
| `test_hotreload.sh` | `hot_reload` binary | Binary exists, help/usage works, dry-run path reachable | Mostly smoke; dry-run skips without active loader state | `test/integration/test_hotreload.sh:16-54` |
| `test_vlan_filtering.sh` | VLAN data path | veth/netns pair, loads `vlan.bpf.o`, attaches xdpgeneric, VLAN 100 forwarded, non-member VLAN 4094 dropped | Uses global pin cleanup; needs tcpdump and scapy (or ping fallback); references missing `l2.yaml` archive profile and skips | `test/integration/test_vlan_filtering.sh:19-88` |
| `test_acl_rules.sh` | ACL data path | Loads ACL, programs maps, allow flow observed, deny flow dropped, ACL drop counter increments | References `firewall.yaml` absent from active profiles; many checks skip if attach incomplete | `test/integration/test_acl_rules.sh:33-103` |
| `test_route_forwarding.sh` | Route data path | Loads route, enables route_cfg, route miss dropped and counter increments, forwarding probe | References `l3.yaml` absent from active profiles; forwarding check placeholder may skip | `test/integration/test_route_forwarding.sh:33-102` |
| `test_install.sh` | Installer profile chooser | 5 installer profiles exist, `RSWITCH_PROFILE` support, case mapping, fallback, name/ingress fields | Not called by `run_all.sh`; does not check `l2-qinq.yaml` | `test/integration/test_install.sh:17-75` |
| `test_rsvlanctl_qinq.sh` | rsvlanctl QinQ CLI | 175 assertions: set/show/del-qinq, --outer-tpid, --kind c/s maps, --untagged-* provisioning, del-qinq cleanup | Isolated test with dummy netns/veth; not in `make test` | `test/integration/test_rsvlanctl_qinq.sh` |
| `test_qinq_egress_redirect.c` plus `run_qinq_e2e.sh`, `qinq_redirect_ingress.bpf.c` | `egress_qinq` devmap data plane | 36 vectors, 685 assertions: TPID, C/S translation, PCP/DEI and routed/stripped rebuild; rewrite, TPID, translation, PCP/DEI, ctx metadata, pass-through, fail-closed | Test shim redirects via devmap; not full loader/pipeline; isolated netns; not in `run_all.sh` | `test/integration/test_qinq_egress_redirect.c:4-68`, `test/integration/test_qinq_egress_redirect.c:531-765`, `test/integration/qinq_redirect_ingress.bpf.c:1-66` |
| `test_rsvlanctl_qinq.sh` | rsvlanctl QinQ CLI | 66 checks: set/show/del qinq, outer TPID values and rejects, map contents, translation ingress/egress entries, invalid args, reset vlan_mode | Private mount and net namespace; requires bpftool, python3, unshare; not in `run_all.sh` | `test/integration/test_rsvlanctl_qinq.sh:1-25`, `test/integration/test_rsvlanctl_qinq.sh:186-293` |
| `test/smoke_test.sh` | Module artifact smoke | 4 modules exist, BTF, metadata, sections, rswitchctl help, graceful map open failure, size sanity, CO-RE inspect | Only covers ACL, mirror, VLAN, egress_vlan; no packet execution | `test/smoke_test.sh:41-190` |
| `test/functional_test.sh` | Live ACL/mirror maps | 12 checks: bpffs, ACL maps, ACL rule add/delete/enable/disable/stats, mirror span/config/enable/stats | Requires running loader; mutates live maps; skips most checks if not loaded | `test/functional_test.sh:46-255` |
| `test/qos_classification_test.c` | VOQd DSCP/priority parsing | 4 packet cases: IPv4 EF, IPv4 BE, IPv6 EF, ARP; expects DSCP and priority mappings | Standalone copied helper functions, no Makefile target, not referenced by scripts | `test/qos_classification_test.c:66-133`, `test/qos_classification_test.c:254-333` |
| `test/fuzz/fuzz_modules.c` plus `rs_fuzz.h` | Randomized module input | 4 input modes: random bytes, seed mutation, truncation, header corruption; validates return values and map health every 256 iterations | Custom xorshift harness, not libFuzzer; 4 corpus seed files present but not loaded by code | `test/fuzz/fuzz_modules.c:167-234`, `test/fuzz/fuzz_modules.c:265-301`, `Makefile:530-534` |

### 8.5 Test-case design conventions and example pattern

- Isolate maps: for objects that declare map pinning, clear pin paths before load with `bpf_map__set_pin_path(map, NULL)`; `test_qinq.c` and `test_egress_qinq.c` do this, while `run_tests.sh` also removes all pins between sections (`test/unit/test_qinq.c:254-280`, `test/unit/test_egress_qinq.c:61-68`, `test/unit/run_tests.sh:55-101`).
- Seed realistic map state: write port config, VLAN membership, QinQ config, TPID, and xlate entries using the real UAPI layout where available; QinQ tests include `sdk/include/rswitch_qinq_uapi.h` so map layout drift is caught (`test/unit/test_qinq.c:13-17`, `test/unit/test_qinq.c:388-430`).
- Seed every per-CPU slot of `rs_ctx_map` before running a program that reads per-CPU context, then find the slot the program modified (`test/unit/test_qinq.c:133-179`, `test/unit/test_qinq.c:452-459`).
- Call the target program with `bpf_prog_test_run_opts`: `data_in`, `data_size_in`, `data_out`, `data_size_out`, `repeat = 1`; inspect `topts.retval` and `topts.data_size_out` (`test/unit/test_vlan.c:68-82`, `test/unit/test_qinq.c:104-119`).
- Account for the empty pipeline: with `rs_progs` empty, a successful tail call fails and the module returns its failure action, often `XDP_DROP`; assert success through `rs_ctx` error/drop fields and `data_out` content, not retval alone (`test/ci/test_vlan_bpf.c:11-14`, `test/unit/test_qinq.c:2094-2129`).
- Assert all observable channels: retval, `rs_ctx` (`ingress_vlan`, `vlan_ids`, `vlan_depth`, `prio`, `ecn`, offsets, drop reason/error), and `data_out` bytes or unchanged/truncated frame (`test/unit/test_qinq.c:248-252`, `test/unit/test_qinq.c:1421-1450`).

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

### 8.6 Data test matrix approaches

| Dimension | Variants exercised | Assertion channel | Evidence |
|---|---|---|---|
| Port mode and VLAN state | ACCESS untagged/tagged, TRUNK allowed/disallowed, mode OFF, QinQ vs non-QinQ, trunk pass-through on egress | retval, `ingress_vlan`, drop/error fields | `test/unit/test_vlan.c:199-465`, `test/unit/test_qinq.c:499-1430` |
| QinQ ABI 2.3 cases | Untagged/priority-tag auto-provision, ingress/egress S-VLAN translation, routed/stripped rebuild with actual-popped offset delta, PCP/DEI vector matrix | `data_out` tags, ctx offsets, drop reasons | `test/unit/test_qinq.c`, `test/integration/test_qinq_egress_redirect.c` |
| Tag stack and TPID | Single 0x8100, double 0x88A8/0x9100/0x9200, zero TPID default, stacked 0x8100, untagged, truncated frames | `data_out` tag bytes, TPID/VID/PCP/DEI, offsets | `test/unit/test_qinq.c:1459-1721`, `test/integration/test_qinq_egress_redirect.c:531-765` |
| C-VLAN range and translation | Wire vs internal range checks, internal membership, identity translation, ingress/egress direction, wrong port/kind, bogus target | drop vs rewrite, `rs_ctx` VLAN fields | `test/unit/test_qinq.c:1726-2001`, `test/unit/test_profile_parser.c:607-935` |
| Metadata carry-through | Outer PCP from ctx, outer DEI from wire, inner PCP/DEI from wire, ECN preserved, offset shifts | per-CPU `rs_ctx` readback | `test/unit/test_qinq.c:2007-2082`, `test/integration/test_qinq_egress_redirect.c:1189-1217` |
| Packet shapes and errors | IPv4 TCP/UDP/ICMP, ARP, non-IP, truncated, missing config, default and drop rules | retval, drop reason/error, map counters | `test/unit/test_packets.h:74-115`, `test/unit/test_acl.c:178-344`, `test/unit/test_conntrack.c:216-451` |
| Success vs failure channel | Tail-call failure with empty `rs_progs` returns `XDP_DROP`; distinguish via `rs_ctx` and `data_out` | both retval and context/bytes | `test/ci/test_vlan_bpf.c:11-14`, `test/unit/test_qinq.c:104-131` |
| Wire capture reconstruction | AF_PACKET AUX data restores outer 0x88A8 tag stripped by kernel; 0x9100/0x9200 arrive in-band; duplicate check | reconstructed wire frame, metadata, no duplicate frame | `test/integration/test_qinq_egress_redirect.c:21-29`, `test/integration/test_qinq_egress_redirect.c:1281-1298` |
| Profile parser input matrix | Valid shipped profiles, null args, defaults, port_defaults, DHCP, TPID values/errors, xlate quoting/malformed/self/duplicate/port_defaults/long line/rollback | parsed struct fields, return codes, error logs | `test/unit/test_profile_parser.c:986-1010` |

### 8.7 Performance benchmarks

| Benchmark | What it measures | How to run | Caveats / evidence |
|---|---|---|---|
| `test_perf_baseline` | Two dispatcher bypass tests (TCP, UDP), 5 rounds of 10000 calls; per-packet ns and estimated PPS | No Makefile rule builds it today; CI invokes `./build/test_perf_baseline ./build/bpf/dispatcher.bpf.o`; source usage block at file top | Measures wall clock around repeated single `rs_test_run` calls, not kernel `repeat` batching; syscall and harness overhead included; threshold 500 ns/pkt; factor 2.0 unused |
| Thresholds and regression | Default `PERF_THRESHOLD_NS` 500; optional `-DPERF_THRESHOLD_NS`; `PERF_REGRESSION_FACTOR` 2.0 defined | Compile-time override; no baseline file compare implemented | `test/ci/test_perf_baseline.c:31-45`, `test/ci/test_perf_baseline.c:210-223` |
| `test/benchmark` throughput | Synthetic mode times `rswitchctl validate-profile` and records elapsed microseconds as `latency_p50_us`; pktgen path stubbed | `make benchmark` or `bash test/benchmark/run_all.sh` | No packets sent, pps/cpu zero; default profiles `l2-dumb`, `l3`, `l3-acl-lab` are not active and skipped | `test/benchmark/bench_throughput.sh:48-74`, `test/benchmark/lib_bench.sh:9-12` |
| `test/benchmark` latency | Placeholder only | Same run_all script | Prints not implemented and writes empty JSON result | `test/benchmark/bench_latency.sh:10-21` |
| Result files | 3 sample JSON files in `test/benchmark/results/` from 2026-03-11 | Written by `bench_init`/`bench_record`/`bench_finish` | Absolute numbers host/runner specific; sample rows show synthetic profile load timings, not traffic | `test/benchmark/lib_bench.sh:14-38`, `test/benchmark/results/bench_20260311_074741_766593706.json:1-13` |
| `docs/development/Performance_Testing.md` caveats | Shared runner variance, no runtime multi-kernel, test-run overhead, no full pipeline | Read-only guidance | Text is mostly accurate on limitations, but build/run claims do not match Makefile and CI wiring | `docs/development/Performance_Testing.md:127-134`, `.github/workflows/ci.yml:190-236` |

### 8.8 Verification checklist for changes

| Step | Command | Pass criterion | Note / evidence |
|---|---|---|---|
| 1. Clean build | `make clean && make vmlinux && make -j$(nproc) all` | Succeeds; `build/bpf/*.bpf.o` count is 30 (2 core plus 28 modules) | `Makefile:85-92`, `Makefile:127-150` |
| 2. Build unit binaries | `make test` | 14 unit binaries built | `Makefile:633-635` |
| 3. Profile parser | `./build/test_profile_parser` | `39/39 tests passed` | `test/unit/test_profile_parser.c:986-1014` |
| 4. Unit suite | `sudo ./test/unit/run_tests.sh` | All sections pass; 14 sections when `build/test_acl_bpf` exists | Build `test_acl_bpf` via `make test-bpf` or direct target first for 14 sections; destructive to bpffs | `test/unit/run_tests.sh:7-110`, `Makefile:637-642` |
| 5. BPF CI harnesses | `sudo make test-bpf` | 4 binaries pass; JUnit files written | `Makefile:637-642` |
| 6. QinQ data plane | `make test-qinq-e2e` | `685 passed, 0 failed (21/36 vectors clean)` | Isolated netns; not in `make test` | `Makefile:616-618`, `test/integration/test_qinq_egress_redirect.c:1474-1479` |
| 7. QinQ CLI | `make test-qinq-cli` | `66 passed, 0 failed` | Private mount plus net namespace; not in `make test` | `Makefile:622-624`, `test/integration/test_rsvlanctl_qinq.sh:289-293` |
| 8. Integration (optional) | `make integration-test` | 7 suites pass | Destructive to `/sys/fs/bpf` pins; requires root and tools | `test/integration/run_all.sh:27-39`, `test/integration/lib.sh:224-230` |
| 9. Fuzz (optional) | `make fuzz` | Exit 0, zero crashes, invalid retvals, map health errors | Default 10000 iterations on `acl_filter` | `Makefile:650-652`, `test/fuzz/fuzz_modules.c:289-301` |
| 10. Symbol isolation | `llvm-nm --defined-only build/bpf/<module>.bpf.o` | Expected module entry and map symbols only; no unintended cross-module global helpers | Manual check only; no script or Makefile target enforces this today |
| 11. Target-kernel lab | Rebuild on target kernel headers, `make all`, then load profile and run smoke/e2e/integration on lab host | Compile and load pass on target kernel | CI is single-kernel runtime; comment calls for virtme-ng or self-hosted runners | `.github/workflows/ci.yml:123-128` |

## 9. Known Limitations

### 9.1 Coverage and harness gaps

- 16 of 28 modules have no dedicated unit test: `afxdp_redirect`, `core_example`, `dhcp_snoop`, `egress_final`, `egress_qos`, `egress_vlan`, `flow_table`, `killswitch`, `lacp`, `lastcall`, `lldp`, `nat`, `qos_classify`, `sflow`, `tunnel`, `veth_egress`; only the dispatcher core is unit tested among core programs (`bpf/modules/*.bpf.c`, `test/unit/run_tests.sh:57-101`).
- Egress devmap programs cannot run under `BPF_PROG_TEST_RUN` on the development kernel: `test_egress_qinq` only verifies load, program type, maps, and UAPI round-trip; the e2e redirect test covers `egress_qinq` but not `egress_vlan`, `egress_qos`, `egress_final`, or `veth_egress` (`test/unit/test_egress_qinq.c:4-26`, `test/integration/test_qinq_egress_redirect.c:4-9`).
- ABI negotiation and `rs_meta` are untested: no test file references ABI negotiation or `rs_meta` (`test/` search), and test files hand-copy `rs_ctx`, `xdp_md`, and map structs; only QinQ tests include the real UAPI header (`test/unit/rs_test.h:26-65`, `test/unit/test_qinq.c:13-17`).
- `test_profile_parser` omits `extends`, auxiliary hooks, module mapping fields, `map_pin_namespace`, `management`, `voqd_config`, and `vlans:` parsing; `test_all_profiles_load_successfully` loops only 5 old profiles, with `l2-qinq` covered by a separate test (`test/unit/test_profile_parser.c:294-314`, `test/unit/test_profile_parser.c:986-1010`, `docs/spec/en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md:346`).
- `run_tests.sh` does not run `test_profile_parser`; `test_acl_bpf` is conditional and not built by `make test`; `make test-ci` builds only 3 CI BPF binaries and leaves `test_acl_bpf` and `test_perf_baseline` unbuilt (`test/unit/run_tests.sh:57-101`, `Makefile:633-648`).
- `test_install.sh` is not in `run_all.sh`; `qos_classification_test.c` has no build target; fuzz harness is a custom xorshift loop, not coverage-guided libFuzzer, and its 4 seed files are unused; no mutation testing exists in tree (`test/integration/run_all.sh:27-33`, `Makefile`, `test/fuzz/fuzz_modules.c:167-234`).
- QinQ e2e uses a test redirect shim and per-CPU `rs_ctx` template rather than the full loader and pipeline; translation entries are not validated against range or VLAN membership at parse time (`test/integration/qinq_redirect_ingress.bpf.c:1-41`, `docs/development/QinQ_Module.md:179`).

### 9.2 Destructiveness and CI gaps

- `test/unit/run_tests.sh` stops `rswitch` and `rswitch-mgmtd` and deletes all `/sys/fs/bpf/*` before and after each section; integration `cleanup_bpf` deletes `rs_*`, `acl_*`, `mirror_*`, `rs_test`, and `test_progs`; `functional_test.sh` mutates live ACL/mirror maps. Never run these against a production switch (`test/unit/run_tests.sh:16-55`, `test/integration/lib.sh:224-230`, `test/functional_test.sh:103-201`).
- CI never runs the unit runner, parser, integration, e2e, CLI smoke, fuzz, benchmark, smoke, or functional suites; it builds tests and lints (`.github/workflows/ci.yml:56-68`, `.github/workflows/ci.yml:21-281`).
- CI `test-bpf` invokes `test_acl_bpf` but `make test-ci` does not build it; `perf-baseline` invokes `test_perf_baseline` with no Makefile rule; `kernel-compat` runs `make bpf` with no Makefile target and ignores `KERNEL_DIR`; shellcheck is non-blocking; only `ubuntu-24.04` and the runner kernel are covered (`.github/workflows/ci.yml:102-114`, `.github/workflows/ci.yml:184-188`, `.github/workflows/ci.yml:219-227`, `.github/workflows/ci.yml:260-262`, `Makefile:644-648`).

### 9.3 Stale documentation corrections

| Stale claim | Source-verified correction | Evidence |
|---|---|---|
| `docs/testing/Test_Cases.md:20,26,52-58,76` lists 25 modules with outdated names, 5 profiles and 10 archived, 12 unit C files, libFuzzer, 3 CI BPF tests, all 17 modules | Current tree has 28 modules plus 2 core objects, 6 active profiles and 21 archived files, 15 unit test C files, custom xorshift fuzz harness, and CI references 4 BPF test binaries including `test_acl_bpf` | `bpf/modules/*.bpf.c`, `bpf/core/*.bpf.c`, `etc/profiles/*.yaml`, `etc/profiles/archive/`, `test/unit/test_*.c`, `test/fuzz/fuzz_modules.c:236-301`, `.github/workflows/ci.yml:111-114` |
| `docs/testing/Test_Cases.md:53` says integration has 7 shell scripts | `run_all.sh` runs 7 suites, but `test/integration/` also contains `test_install.sh`, `run_qinq_e2e.sh`, `test_rsvlanctl_qinq.sh`, and `lib.sh`; not all are in run_all | `test/integration/run_all.sh:27-33`, `test/integration/test_install.sh:1-75`, `test/integration/run_qinq_e2e.sh:1-31`, `test/integration/test_rsvlanctl_qinq.sh:1-293` |
| `docs/development/Performance_Testing.md:9,68-80,109-123` says the baseline runs in CI and `make test-ci` builds it, and describes repeat-based measurement | CI job exists but no Makefile rule builds `test_perf_baseline`; `make test-ci` builds 3 CI BPF binaries; `perf_run_batch` loops 10000 single `rs_test_run` calls; `perf-baseline` job invocation is unbuildable as written | `test/ci/test_perf_baseline.c:31-45`, `test/ci/test_perf_baseline.c:66-95`, `Makefile:644-648`, `.github/workflows/ci.yml:194-236` |
| `docs/development/Performance_Testing.md:138-167` gives a new-test example calling `perf_run_batch`; document omits the separate `test/benchmark` shell scaffold and its stale default profiles | Shell scaffold is not the CI baseline; `test/benchmark` defaults to missing profile names and records profile validation time as latency | `test/benchmark/lib_bench.sh:9-12`, `test/benchmark/bench_throughput.sh:48-74` |
| `docs/development/QinQ_Module.md` and legacy backlog notes may describe pre-2.3 gaps | `test_qinq` now has 53 cases (I/P/A/B/C/S1-S7 series), e2e has 36 vectors / 685 assertions including S-VLAN translation and routed/stripped rebuild, profile parser has 39/39 tests, and `test_rsvlanctl_qinq.sh` has 175 assertions | `test/unit/test_qinq.c`, `test/integration/test_qinq_egress_redirect.c`, `test/unit/test_profile_parser.c`, `test/integration/test_rsvlanctl_qinq.sh` |
| `docs/development/Module_Developer_Guide.md:593-640` covers debug, maps, programs, and pipeline checks but no unit-test authoring workflow; line 108 says stage overrides are unsupported | Add the test pattern from Section 8.5; stage overrides are parsed and applied by loader (`stage:` entry field) | `docs/development/Module_Developer_Guide.md:593-640`, `docs/development/Module_Developer_Guide.md:108`, `docs/spec/en/06-CONFIGURATION-AND-PROFILE-SCHEMA.md:126-132` |
| `docs/spec/SUPERSEDED_MAP.md:29,45` still says 5 active profiles and mentions old counts in the Test_Cases row | Use this spec and Section 8.2 for current counts: 6 active profiles, 28 modules, 15 unit test sources | `etc/profiles/*.yaml`, `test/unit/test_*.c`, `docs/spec/en/05-MODULE-CATALOG-AND-STAGES.md:14` |

## 10. References

- Related specification documents: [01. Overall Architecture](01-OVERALL-ARCHITECTURE.md), [02. Data Plane and XDP Pipeline](02-DATA-PLANE-XDP-PIPELINE.md), [03. ABI and Module Interface](03-ABI-AND-MODULE-INTERFACE.md), [04. Control Plane Maps and Lifecycle](04-CONTROL-PLANE-MAPS-AND-LIFECYCLE.md), [05. Module Catalog and Stages](05-MODULE-CATALOG-AND-STAGES.md), [06. Configuration and Profile Schema](06-CONFIGURATION-AND-PROFILE-SCHEMA.md), [11. QinQ Module](11-QINQ-MODULE.md), [12. Aux XDP Hooks and Extensions](12-AUX-XDP-HOOKS-AND-EXTENSIONS.md).
- Legacy documents (see `docs/spec/SUPERSEDED_MAP.md`): `docs/testing/Test_Cases.md`, `docs/development/Performance_Testing.md`, `docs/development/Module_Developer_Guide.md`, `docs/development/QinQ_Module.md`.
- Source: `Makefile`, `.github/workflows/ci.yml`, `test/unit/*`, `test/ci/*`, `test/integration/*`, `test/benchmark/*`, `test/fuzz/*`, `test/smoke_test.sh`, `test/functional_test.sh`, `test/qos_classification_test.c`.
- Runner scripts: `test/unit/run_tests.sh`, `test/integration/run_all.sh`, `test/integration/run_qinq_e2e.sh`, `test/integration/lib.sh`, `test/benchmark/run_all.sh`.
- Profiles and fixtures: `etc/profiles/*.yaml`, `etc/profiles/archive/*.yaml`, `test/unit/test_packets.h`, `test/unit/rs_test.h`, `test/unit/rs_test_runner.c`, `test/fuzz/fuzz_corpus/`.
- Backlog and process: `docs/backlog/product-backlog.md`, `docs/backlog/platform-backlog.md`, `docs/development/Contributing.md`.
