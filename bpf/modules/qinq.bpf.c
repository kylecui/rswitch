// SPDX-License-Identifier: GPL-2.0

#include "../include/rswitch_common.h"
#include "qinq_map.h"

enum {
    RS_THIS_STAGE_ID  = 21,
    RS_THIS_MODULE_ID = RS_MOD_VLAN,
};

char _license[] SEC("license") = "GPL";

RS_DECLARE_MODULE(
    "qinq",
    RS_HOOK_XDP_INGRESS,
    21,
    RS_FLAG_NEED_L2L3_PARSE | RS_FLAG_NEED_VLAN_INFO | RS_FLAG_MAY_DROP,
    "QinQ 802.1ad ingress validation (optional module)"
);

static __always_inline int is_port_in_vlan(struct rs_vlan_members *members,
                                           __u32 ifindex,
                                           int tagged)
{
    if (!members)
        return 0;

    __u32 word_idx = ((ifindex - 1) / 64) & 3;
    __u64 bit_mask = 1ULL << ((ifindex - 1) % 64);

    if (tagged)
        return (members->tagged_members[word_idx] & bit_mask) != 0;

    return (members->untagged_members[word_idx] & bit_mask) != 0;
}

static __always_inline int validate_vlan_peers(struct xdp_md *xdp_ctx,
                                               struct rs_ctx *ctx,
                                               __u16 vlan_id)
{
    __u16 vlan_key = vlan_id;
    struct rs_vlan_members *members = bpf_map_lookup_elem(&rs_vlan_map, &vlan_key);

    if (!members) {
        rs_debug("QinQ: VLAN %d not configured on switch", vlan_id);
        ctx->error = RS_ERROR_INVALID_VLAN;
        RS_RECORD_DROP(xdp_ctx, ctx, RS_DROP_VLAN_FILTER);
        return -1;
    }

    if (members->member_count == 0) {
        rs_debug("QinQ: VLAN %d has no members", vlan_id);
        ctx->error = RS_ERROR_INVALID_VLAN;
        RS_RECORD_DROP(xdp_ctx, ctx, RS_DROP_VLAN_FILTER);
        return -1;
    }

    int is_member = is_port_in_vlan(members, ctx->ifindex, 1) ||
                    is_port_in_vlan(members, ctx->ifindex, 0);

    if (!is_member) {
        rs_debug("QinQ: Port %d is not a member of VLAN %d", ctx->ifindex, vlan_id);
        ctx->error = RS_ERROR_INVALID_VLAN;
        RS_RECORD_DROP(xdp_ctx, ctx, RS_DROP_VLAN_FILTER);
        return -1;
    }

    ctx->ingress_vlan = vlan_id;

    return 0;
}

static __always_inline int process_qinq_ingress(struct xdp_md *xdp_ctx,
                                                struct rs_ctx *ctx)
{
    void *data = (void *)(long)xdp_ctx->data;
    void *data_end = (void *)(long)xdp_ctx->data_end;
    struct ethhdr *eth = data;
    struct rs_qinq_config *qinq_cfg;
    __u32 ifindex = ctx->ifindex;

    struct rs_vlan_hdr {
        __be16 h_vlan_TCI;
        __be16 h_vlan_encapsulated_proto;
    };

    if ((void *)(eth + 1) > data_end)
        return XDP_DROP;

    qinq_cfg = bpf_map_lookup_elem(&rs_qinq_config_map, &ifindex);
    if (!qinq_cfg) {
        rs_debug("QinQ mode enabled but no QinQ config for port %d", ctx->ifindex);
        ctx->error = RS_ERROR_INVALID_VLAN;
        RS_RECORD_DROP(xdp_ctx, ctx, RS_DROP_VLAN_FILTER);
        return XDP_DROP;
    }

    if (bpf_ntohs(eth->h_proto) != ETH_P_8021AD) {
        rs_debug("QinQ port %d received non-802.1ad frame", ctx->ifindex);
        ctx->error = RS_ERROR_INVALID_VLAN;
        RS_RECORD_DROP(xdp_ctx, ctx, RS_DROP_VLAN_FILTER);
        return XDP_DROP;
    }

    struct rs_vlan_hdr *outer = (void *)(eth + 1);
    if ((void *)(outer + 1) > data_end)
        return XDP_DROP;

    if (bpf_ntohs(outer->h_vlan_encapsulated_proto) != ETH_P_8021Q) {
        rs_debug("QinQ port %d missing inner 802.1Q tag", ctx->ifindex);
        ctx->error = RS_ERROR_INVALID_VLAN;
        RS_RECORD_DROP(xdp_ctx, ctx, RS_DROP_VLAN_FILTER);
        return XDP_DROP;
    }

    struct rs_vlan_hdr *inner = outer + 1;
    if ((void *)(inner + 1) > data_end)
        return XDP_DROP;

    __u16 outer_tci = bpf_ntohs(outer->h_vlan_TCI);
    __u16 inner_tci = bpf_ntohs(inner->h_vlan_TCI);
    __u16 s_vlan = outer_tci & 0x0FFF;
    __u16 c_vlan = inner_tci & 0x0FFF;

    if (s_vlan != qinq_cfg->s_vlan) {
        rs_debug("QinQ port %d S-VLAN mismatch: got=%u cfg=%u",
                 ctx->ifindex, s_vlan, qinq_cfg->s_vlan);
        ctx->error = RS_ERROR_INVALID_VLAN;
        RS_RECORD_DROP(xdp_ctx, ctx, RS_DROP_VLAN_FILTER);
        return XDP_DROP;
    }

    if (c_vlan < qinq_cfg->c_vlan_start || c_vlan > qinq_cfg->c_vlan_end) {
        rs_debug("QinQ port %d C-VLAN %u outside allowed range %u-%u",
                 ctx->ifindex, c_vlan, qinq_cfg->c_vlan_start, qinq_cfg->c_vlan_end);
        ctx->error = RS_ERROR_INVALID_VLAN;
        RS_RECORD_DROP(xdp_ctx, ctx, RS_DROP_VLAN_FILTER);
        return XDP_DROP;
    }

    if (validate_vlan_peers(xdp_ctx, ctx, c_vlan) < 0)
        return XDP_DROP;

    ctx->ingress_vlan = c_vlan;
    ctx->layers.vlan_ids[0] = s_vlan;
    ctx->layers.vlan_ids[1] = c_vlan;
    ctx->layers.vlan_depth = 2;

    ctx->prio = (outer_tci >> 13) & 0x07;
    ctx->ecn = ((outer_tci >> 12) & 0x01) ? 0x03 : 0x00;

    rs_debug("QinQ ingress pass: port=%d svlan=%u cvlan=%u", ctx->ifindex, s_vlan, c_vlan);

    RS_TAIL_CALL_NEXT(xdp_ctx, ctx);
    return XDP_DROP;
}

SEC("xdp")
int qinq_ingress(struct xdp_md *xdp_ctx)
{
    struct rs_ctx *ctx = RS_GET_CTX();
    if (!ctx) {
        rs_debug("qinq: Failed to get rs_ctx");
        return XDP_DROP;
    }

    void *data_end = (void *)(long)xdp_ctx->data_end;
    void *data = (void *)(long)xdp_ctx->data;
    __u32 pkt_len = data_end - data;
    RS_OBS_STAGE_HIT(xdp_ctx, ctx, pkt_len);

    struct rs_port_config *port = rs_get_port_config(ctx->ifindex);
    if (!port || port->vlan_mode != RS_VLAN_MODE_QINQ) {
        RS_TAIL_CALL_NEXT(xdp_ctx, ctx);
        return XDP_DROP;
    }

    if (!ctx->parsed) {
        rs_debug("qinq: Packet not parsed, cannot process");
        ctx->error = RS_ERROR_PARSE_FAILED;
        RS_RECORD_DROP(xdp_ctx, ctx, RS_DROP_PARSE_ETH);
        return XDP_DROP;
    }

    return process_qinq_ingress(xdp_ctx, ctx);
}
