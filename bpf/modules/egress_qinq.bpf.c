// SPDX-License-Identifier: GPL-2.0

#include "../include/rswitch_common.h"
#include "qinq_map.h"

enum {
    RS_THIS_STAGE_ID  = 185,
    RS_THIS_MODULE_ID = RS_MOD_EGRESS_VLAN,
};

char _license[] SEC("license") = "GPL";

RS_DECLARE_MODULE(
    "egress_qinq",
    RS_HOOK_XDP_EGRESS,
    185,
    RS_FLAG_MODIFIES_PACKET | RS_FLAG_MAY_DROP,
    "QinQ 802.1ad egress double-tag push/pop (optional module)"
);

static __always_inline int egress_remove_vlan_tag(struct xdp_md *ctx)
{
    barrier_var(ctx);
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
        return -1;

    if (bpf_ntohs(eth->h_proto) != ETH_P_8021Q &&
        bpf_ntohs(eth->h_proto) != ETH_P_8021AD)
        return 0;

    if (vlan_tag_pop(ctx, eth) < 0) {
        rs_debug("egress_qinq: Failed to pop VLAN tag");
        return -1;
    }

    rs_debug("egress_qinq: Removed VLAN tag");
    return 0;
}

static __always_inline int egress_packet_is_vlan_tagged(struct xdp_md *ctx)
{
    barrier_var(ctx);
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
        return 0;

    return bpf_ntohs(eth->h_proto) == ETH_P_8021Q ||
           bpf_ntohs(eth->h_proto) == ETH_P_8021AD;
}

static __always_inline int egress_add_vlan_tag_with_tpid(struct xdp_md *ctx,
                                                          __u16 vlan_id,
                                                          __u8 pcp,
                                                          __u16 tpid)
{
    barrier_var(ctx);
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    struct ethhdr eth_cpy;
    struct vlan_hdr *vhdr;
    __u16 tci = ((__u16)(pcp & 0x07) << 13) | (vlan_id & 0x0FFF);

    if ((void *)(eth + 1) > data_end)
        return -1;

    __builtin_memcpy(&eth_cpy, eth, sizeof(eth_cpy));

    if (bpf_xdp_adjust_head(ctx, -4))
        return -1;

    barrier_var(ctx);

    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    eth = data;
    if ((void *)(eth + 1) > data_end)
        return -1;

    __builtin_memcpy(eth, &eth_cpy, sizeof(*eth));

    vhdr = (void *)(eth + 1);
    if ((void *)(vhdr + 1) > data_end)
        return -1;

    vhdr->h_vlan_TCI = bpf_htons(tci);
    vhdr->h_vlan_encapsulated_proto = eth->h_proto;
    eth->h_proto = bpf_htons(tpid);

    return 0;
}

static __always_inline int egress_process_qinq(struct xdp_md *ctx,
                                               struct rs_ctx *rs_ctx,
                                               __u32 egress_ifindex,
                                               __u16 c_vlan)
{
    struct rs_qinq_config *qcfg = bpf_map_lookup_elem(&rs_qinq_config_map, &egress_ifindex);
    __u8 pcp = rs_ctx->prio;

    if (!qcfg)
        return -1;

    if (c_vlan < qcfg->c_vlan_start || c_vlan > qcfg->c_vlan_end)
        return -1;

    if (egress_packet_is_vlan_tagged(ctx)) {
        if (egress_remove_vlan_tag(ctx) < 0)
            return -1;
        if (egress_packet_is_vlan_tagged(ctx)) {
            if (egress_remove_vlan_tag(ctx) < 0)
                return -1;
        }
    }

    if (egress_add_vlan_tag_with_tpid(ctx, c_vlan, pcp, ETH_P_8021Q) < 0)
        return -1;
    if (egress_add_vlan_tag_with_tpid(ctx, qcfg->s_vlan, pcp, ETH_P_8021AD) < 0)
        return -1;

    rs_ctx->layers.vlan_depth = 2;
    rs_ctx->layers.vlan_ids[0] = qcfg->s_vlan;
    rs_ctx->layers.vlan_ids[1] = c_vlan;

    return 0;
}

SEC("xdp/devmap")
int egress_qinq_xdp(struct xdp_md *ctx)
{
    struct rs_ctx *rs_ctx = RS_GET_CTX();
    if (!rs_ctx) {
        rs_debug("egress_qinq: No context, dropping");
        return XDP_DROP;
    }

    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;
    __u32 pkt_len = data_end - data;
    RS_OBS_STAGE_HIT(ctx, rs_ctx, pkt_len);

    __u32 egress_ifindex = ctx->egress_ifindex;
    if (egress_ifindex == 0) {
        rs_debug("egress_qinq: No egress port set in ctx");
        RS_TAIL_CALL_EGRESS(ctx, rs_ctx);
        return XDP_PASS;
    }

    struct rs_port_config *port = rs_get_port_config(egress_ifindex);
    if (!port || port->vlan_mode != RS_VLAN_MODE_QINQ) {
        RS_TAIL_CALL_EGRESS(ctx, rs_ctx);
        return XDP_PASS;
    }

    __u16 egress_vlan = rs_ctx->egress_vlan;
    if (egress_vlan == 0) {
        egress_vlan = rs_ctx->ingress_vlan;
    }

    if (egress_vlan == 0) {
        rs_debug("egress_qinq: No VLAN info, skipping");
        RS_TAIL_CALL_EGRESS(ctx, rs_ctx);
        return XDP_PASS;
    }

    __u8 old_depth = rs_ctx->layers.vlan_depth;
    if (old_depth > 2)
        old_depth = 2;

    if (egress_process_qinq(ctx, rs_ctx, egress_ifindex, egress_vlan) < 0) {
        rs_debug("egress_qinq: QinQ tag processing failed on port %u", egress_ifindex);
        return XDP_DROP;
    }

    int delta = (2 - old_depth) * 4;
    if (delta != 0) {
        if (rs_ctx->layers.l3_offset != 0)
            rs_ctx->layers.l3_offset += delta;
        if (rs_ctx->layers.l4_offset != 0)
            rs_ctx->layers.l4_offset += delta;
    }

    RS_TAIL_CALL_EGRESS(ctx, rs_ctx);
    return XDP_PASS;
}
