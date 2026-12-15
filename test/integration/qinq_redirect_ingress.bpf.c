// SPDX-License-Identifier: GPL-2.0
/*
 * qinq_redirect_ingress.bpf.c - test-only ingress shim for the egress_qinq
 * data-plane test (test/integration/test_qinq_egress_redirect.c).
 *
 * Why this exists
 * ---------------
 * egress_qinq_xdp is SEC("xdp/devmap") with expected_attach_type
 * BPF_XDP_DEVMAP.  BPF_PROG_TEST_RUN is unsupported for that attach type
 * (bpf_prog_test_run_opts() -> -EINVAL), so the only way to execute the
 * program for real is a bpf_redirect_map() into a DEVMAP entry that carries
 * the egress_qinq program as its cpumap/devmap egress program.  This object
 * is that ingress half: it owns the DEVMAP and unconditionally redirects
 * every frame it sees into entry 0.
 *
 * Topology (all inside the harness's unshared network namespace):
 *
 *   in0 --(AF_PACKET inject)--> in1 [qinq_t_redirect, native XDP]
 *        == bpf_redirect_map(&qinq_t_devmap, 0) ==>
 *   out0 [devmap egress prog = egress_qinq_xdp] --> out1 (AF_PACKET capture)
 *
 * The harness fills the devmap entry with
 *   { .ifindex = ifindex(out0), .bpf_prog.fd = fd(egress_qinq_xdp) }
 * so the kernel runs egress_qinq_xdp on the egress device before transmitting
 * via veth ndo_xdp_xmit().  That is the production path (rswitch_egress is
 * attached to rs_xdp_devmap the same way), not a simulation.
 *
 * Programs
 * --------
 *   qinq_t_redirect  - attached to in1.  Redirects every frame to devmap key 0.
 *   qinq_t_pass      - attached to out1.  veth only services ndo_xdp_xmit()
 *                     (devmap redirect into out0) when NAPI is enabled on the
 *                     receiving side of the pair, which happens when an XDP
 *                     program is attached to it.  Without this, veth_xdp_xmit()
 *                     silently drops every redirected frame.  Frames that arrive
 *                     through xdp_ring bypass the XDP program on out1, so this
 *                     program never touches the frame under test.
 *
 * This file is test scaffolding only; it is not part of the rSwitch build and
 * must not be attached to any non-test interface.
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

/* BPF object names are limited to 15 characters (BPF_OBJ_NAME_LEN - 1). */
struct {
    __uint(type, BPF_MAP_TYPE_DEVMAP);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct bpf_devmap_val);
} qinq_t_devmap SEC(".maps");

SEC("xdp")
int qinq_t_redirect(struct xdp_md *ctx)
{
    return bpf_redirect_map(&qinq_t_devmap, 0, 0);
}

SEC("xdp")
int qinq_t_pass(struct xdp_md *ctx)
{
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
