// SPDX-License-Identifier: GPL-2.0

#include "../include/rswitch_common.h"
#include "qinq_map.h"

enum {
    RS_THIS_STAGE_ID  = 21,
    RS_THIS_MODULE_ID = RS_MOD_VLAN,
};

char _license[] SEC("license") = "GPL";

/*
 * Ingress handling of a QinQ port (vlan_mode == qinq, config in
 * rs_qinq_config_map), keyed on the outer EtherType the dispatcher parsed:
 *
 *   Case A  0x88A8 + 0x8100  (already double-tagged)
 *           Validate S-VLAN, C-VLAN range and C-VLAN membership. The frame is
 *           left untouched; only rs_ctx metadata is filled in.
 *
 *   Case B  exactly one 0x8100 tag (vlan_depth == 1, customer C-tagged)
 *           Same admission checks on the C-VLAN, then an outer S-tag
 *           (TPID 0x88A8, VID = s_vlan) is pushed in front of the existing
 *           C-tag. The C-tag itself is preserved byte-for-byte.
 *
 *   Case C  anything else (untagged, VID-0 priority tag, stacked C-tags,
 *           other EtherTypes)
 *           Dropped as a VLAN filter miss. Untagged customer frames are not
 *           auto-provisioned (no default C-VLAN / no double push yet).
 *
 * Non-QinQ ports are never touched: the module tail-calls to the next stage.
 */
RS_DECLARE_MODULE(
    "qinq",
    RS_HOOK_XDP_INGRESS,
    21,
    RS_FLAG_NEED_L2L3_PARSE | RS_FLAG_NEED_VLAN_INFO | RS_FLAG_MODIFIES_PACKET | RS_FLAG_MAY_DROP,
    "QinQ 802.1ad ingress S-tag push/validate (optional)"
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

/*
 * Case B: the customer frame carries a single 802.1Q tag. After the same
 * admission checks as the double-tag path, an S-tag (TPID 0x88A8, VID =
 * s_vlan) is pushed in front of the C-tag. Technique mirrors
 * egress_add_vlan_tag_with_tpid(): grow headroom by 4, recompute every
 * packet pointer, move the MAC addresses up, write the new tag at 12..15.
 * The C-tag that used to sit at 12..15 now sits at 16..19 and is not touched.
 *
 * PCP of the pushed S-tag is copied from the customer C-tag. That is the
 * 802.1ad default (S-tag priority = received priority) and keeps ctx->prio
 * meaning "outer tag PCP" exactly as in the double-tag path. ctx->prio is
 * NOT used as the source: at this stage it still holds the port default
 * (the vlan module skips QinQ ports), which may be the 0xFF "unclassified"
 * sentinel.
 *
 * ctx->modified is deliberately left alone: egress_vlan treats modified==1
 * as "routed by the route module" and then skips the VLAN isolation check.
 */
static __always_inline int qinq_push_stag(struct xdp_md *xdp_ctx,
                                          struct rs_ctx *ctx,
                                          struct rs_qinq_config *qinq_cfg)
{
    void *data = (void *)(long)xdp_ctx->data;
    void *data_end = (void *)(long)xdp_ctx->data_end;
    unsigned char *p;
    __u16 c_vlan, c_tci, s_tci;
    __u8 pcp;
    int i;

    /* Ethernet header (14) + the complete C-tag (4) must be on board. */
    if (data + 18 > data_end)
        return XDP_DROP;

    c_vlan = ctx->layers.vlan_ids[0];

    if (c_vlan < qinq_cfg->c_vlan_start || c_vlan > qinq_cfg->c_vlan_end) {
        rs_debug("QinQ port %d C-VLAN %u outside allowed range %u-%u",
                 ctx->ifindex, c_vlan, qinq_cfg->c_vlan_start, qinq_cfg->c_vlan_end);
        ctx->error = RS_ERROR_INVALID_VLAN;
        RS_RECORD_DROP(xdp_ctx, ctx, RS_DROP_VLAN_FILTER);
        return XDP_DROP;
    }

    if (validate_vlan_peers(xdp_ctx, ctx, c_vlan) < 0)
        return XDP_DROP;

    /* C-tag TCI sits at offset 14 of the unmodified frame, right behind the
     * 0x8100 EtherType at 12. Must be read before the frame is rewritten. */
    c_tci = bpf_ntohs(*(__be16 *)(data + 14));
    pcp = (c_tci >> 13) & 0x07;
    s_tci = (((__u16)pcp) << 13) | (qinq_cfg->s_vlan & 0x0FFF);

    if (bpf_xdp_adjust_head(xdp_ctx, -4))
        return XDP_DROP;

    /* The buffer moved: every packet pointer computed before the adjust is
     * stale. Recompute data/data_end from xdp_ctx before touching anything. */
    data = (void *)(long)xdp_ctx->data;
    data_end = (void *)(long)xdp_ctx->data_end;

    /* Need MACs (12) + new S-tag (4) + preserved C-tag (4). */
    if (data + 20 > data_end)
        return XDP_DROP;

    p = data;

    /* Shift dst+src MAC 4 bytes up to free 12..15 for the S-tag. Forward
     * copy is safe because src > dst: p[i + 4] is read before the iteration
     * that writes index i + 4 has run. */
    #pragma unroll
    for (i = 0; i < 12; i++)
        p[i] = p[i + 4];

    *(__u16 *)(p + 12) = bpf_htons(ETH_P_8021AD);
    *(__u16 *)(p + 14) = bpf_htons(s_tci);

    ctx->ingress_vlan = c_vlan;
    ctx->layers.vlan_ids[0] = qinq_cfg->s_vlan;
    ctx->layers.vlan_ids[1] = c_vlan;
    ctx->layers.vlan_depth = 2;
    ctx->prio = pcp;

    /* Everything behind the new tag moved 4 bytes up. An offset of 0 means
     * "not parsed" and is kept at 0 (same rule as egress_vlan/egress_qinq). */
    if (ctx->layers.l3_offset != 0)
        ctx->layers.l3_offset += 4;
    if (ctx->layers.l4_offset != 0)
        ctx->layers.l4_offset += 4;
    if (ctx->layers.payload_offset != 0)
        ctx->layers.payload_offset += 4;

    rs_debug("QinQ ingress push: port=%d svlan=%u cvlan=%u pcp=%u",
             ctx->ifindex, qinq_cfg->s_vlan, c_vlan, pcp);

    RS_TAIL_CALL_NEXT(xdp_ctx, ctx);
    return XDP_DROP;
}

static __always_inline int process_qinq_ingress(struct xdp_md *xdp_ctx,
                                                struct rs_ctx *ctx)
{
    void *data = (void *)(long)xdp_ctx->data;
    void *data_end = (void *)(long)xdp_ctx->data_end;
    struct ethhdr *eth = data;
    struct rs_qinq_config *qinq_cfg;
    __u32 ifindex = ctx->ifindex;
    __u16 eth_proto;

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

    eth_proto = bpf_ntohs(eth->h_proto);

    /* Case B: exactly one 802.1Q tag = customer C-tagged frame. */
    if (eth_proto == ETH_P_8021Q && ctx->layers.vlan_depth == 1)
        return qinq_push_stag(xdp_ctx, ctx, qinq_cfg);

    /* Case C: untagged, VID-0 priority tag, stacked C-tags or any other
     * EtherType. Only pre-tagged 0x88A8 frames continue to Case A. */
    if (eth_proto != ETH_P_8021AD) {
        rs_debug("QinQ port %d received untagged/non-802.1ad frame", ctx->ifindex);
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
