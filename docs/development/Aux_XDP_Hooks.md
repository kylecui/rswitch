# Auxiliary XDP Hooks (`aux_xdp_hooks`) (Superseded by docs/spec/en/12; see note at end)

`aux_xdp_hooks` is a declarative, profile-driven mechanism in `rswitch_loader` for attaching standalone, non-pipeline XDP programs to named network interfaces (including veth peer ends).

This feature is intended for auxiliary project programs such as veth-peer `XDP_PASS` stubs, return-NAT handlers, service return hooks, or management guards that live outside the rSwitch tail-call pipeline. It is **not** for adding pipeline modules; pipeline modules must use `RS_DECLARE_MODULE` and the `ingress:` / `egress:` sections of a profile.

## Profile Schema

`aux_xdp_hooks` is an optional top-level list in a YAML profile. When omitted, loader behavior is unchanged. Up to `32` (`RS_MAX_AUX_HOOKS`) entries are supported per profile.

```yaml
aux_xdp_hooks:
  - iface: jz-hp0-0p            # required: exact interface name (max IFNAMSIZ-1 chars)
    object: jz_svc_peer.bpf.o   # required: BPF object path
    program: jz_svc_peer_pass   # required: BPF program/function name
    mode: auto                  # optional: auto | native | generic (default: auto)
    disable_offloads: true      # optional: true | false (default: false)
```

### Fields

- `iface` (required): Exact Linux interface name resolved via `if_nametoindex()`.
- `object` (required): Path to the compiled `.bpf.o` object file.
- `program` (required): BPF program/function name passed to `bpf_object__find_program_by_name()`.
- `mode` (optional, default `auto`): XDP attach mode (`auto`, `native`, or `generic`).
- `disable_offloads` (optional, default `false`): When `true`, runs `ethtool -K <iface> tx off sg off tso off` after attaching.

When a profile uses `extends:`, `aux_xdp_hooks` is inherited from the parent profile if the child profile does not define its own `aux_xdp_hooks` list.

## Object Path Resolution

For each hook, `object` is resolved in the following order:

1. If `object` starts with `/`, use it as-is.
2. `<build_root>/<object>` (default `./build/<object>`, or `$RSWITCH_HOME/build/<object>`).
3. `<build_bpf_dir>/<object>` (default `./build/bpf/<object>`, or `$RSWITCH_HOME/build/bpf/<object>`).
4. `<object>` relative to the current working directory.

If no readable file is found, the loader logs a warning and continues with the remaining hooks.

## Attach Mode and Fallback

- `auto`: Attempts `XDP_FLAGS_DRV_MODE` (native). If the kernel returns `-EOPNOTSUPP`, retries with `XDP_FLAGS_SKB_MODE` (generic).
- `native`: Attempts `XDP_FLAGS_DRV_MODE` only.
- `generic`: Attempts `XDP_FLAGS_SKB_MODE` only.

After a successful attach, the loader queries the actual kernel attachment mode via `bpf_xdp_query()` (`skb_prog_id > 0` indicates generic/SKB, otherwise native) and logs the result.

## Offload Handling

When `disable_offloads: true` is set, the loader executes `ethtool -K <iface> tx off sg off tso off` as a best-effort step. If `ethtool` fails or is unavailable, a warning is logged and the hook remains attached.

## Error Isolation and Teardown

- Hooks are processed in list order after the main pipeline attaches and the pipeline manifest is written.
- A failure on one hook (missing interface, missing object, verifier failure, attach failure) logs a warning and continues processing the remaining hooks without aborting `rswitch_loader`.
- Each successfully attached hook is recorded in loader state (`ifindex`, interface name, program name, `struct bpf_object *`).
- On shutdown (`SIGINT`/`SIGTERM`), `rs_aux_hooks_teardown()` detaches each recorded hook via `bpf_xdp_detach(ifindex, 0, NULL)` (best-effort) and closes its `bpf_object`. Interfaces that were not attached by `aux_xdp_hooks` are not touched.

## Examples

### Veth Peer `XDP_PASS`

When redirecting packets across a veth pair in native XDP mode, the peer end typically requires a minimal `XDP_PASS` program so the kernel allocates an XDP RX queue on the peer:

```yaml
aux_xdp_hooks:
  - iface: jz-hp0-0p
    object: jz_svc_peer.bpf.o
    program: jz_svc_peer_pass
    mode: auto
    disable_offloads: true
```

### Return-NAT Hook

```yaml
aux_xdp_hooks:
  - iface: jz-nat-ret
    object: /opt/jz/bpf/nat_return.bpf.o
    program: nat_return_xdp
    mode: native
    disable_offloads: false
```

---
> **Superseded / 已取代**: This legacy document is retained for historical reference only. / 本历史文档仅作参考，不再作为权威基线。
> **Authoritative baseline / 权威基线**: [12 EN](../spec/en/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md) · [12 中文](../spec/zh-CN/12-AUX-XDP-HOOKS-AND-EXTENSIONS.md)
> **Mapping / 映射**: [`docs/spec/SUPERSEDED_MAP.md`](../spec/SUPERSEDED_MAP.md)
