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
 * rs_qinq_config_map), keyed on the outer EtherType the dispatcher parsed.
 * The accepted outer TPID is per port (rs_qinq_tpid_map[ifindex], default
 * 0x88A8), and both paths run the ingress C-VLAN translation
 * (rs_qinq_xlate_map, wire -> internal, identity when there is no entry):
 *
 *   Case A  configured-TPID S-tag + 0x8100 C-tag  (already double-tagged)
 *           Validate S-VLAN and the wire C-VLAN range, translate the C-VLAN,
 *           validate membership of the internal C-VLAN. A translated inner
 *           VID is rewritten in place; its PCP/DEI bits are kept.
 *
 *   Case B  exactly one 0x8100 tag (vlan_depth == 1, customer C-tagged)
 *           Same admission checks on the C-VLAN, then an outer S-tag
 *           (configured TPID, VID = s_vlan) is pushed in front of the existing
 *           C-tag. The C-tag PCP/DEI are preserved; only a translated VID
 *           is rewritten.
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

/* Per-port outer (S-tag) TPID. No entry or outer_tpid == 0 means 0x88A8. */
static __always_inline __u16 qinq_port_tpid(__u32 ifindex)
{
    struct rs_qinq_tpid_cfg *cfg = bpf_map_lookup_elem(&rs_qinq_tpid_map, &ifindex);

    if (!cfg || cfg->outer_tpid == 0)
        return RS_QINQ_TPID_DEFAULT;
    return cfg->outer_tpid;
}

/* Ingress C-VLAN translation, wire -> internal. No entry means identity. */
static __always_inline __u16 qinq_ingress_xlate_c(__u32 ifindex, __u16 wire_c)
{
    struct rs_qinq_xlate_key key = {
        .ifindex = ifindex,
        .vid     = wire_c,
        .dir     = RS_QINQ_XLATE_INGRESS,
        .kind    = RS_QINQ_XLATE_C,
    };
    struct rs_qinq_xlate_val *val = bpf_map_lookup_elem(&rs_qinq_xlate_map, &key);

    if (!val)
        return wire_c;
    return val->new_vid;
}

/* New TCI for a tag whose VID becomes new_vid; PCP/DEI (bits 15..12) kept. */
static __always_inline __be16 qinq_tci_with_vid(__u16 tci, __u16 new_vid)
{
    return bpf_htons((__u16)((tci & 0xF000) | (new_vid & 0x0FFF)));
}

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
 * admission checks as the double-tag path (range on the wire C-VLAN,
 * membership on the internal C-VLAN), an S-tag (per-port TPID, VID =
 * s_vlan) is pushed in front of the C-tag. Technique mirrors
 * egress_add_vlan_tag_with_tpid(): grow headroom by 4, recompute every
 * packet pointer, move the MAC addresses up, write the new tag at 12..15.
 * The C-tag that used to sit at 12..15 now sits at 16..19 and is left alone
 * except for a translated VID (bits 11..0 of its TCI at offset 18).
 *
 * PCP of the pushed S-tag is copied from the customer C-tag. That is the
 * 802.1ad default (S-tag priority = received priority) and keeps ctx->prio
 * meaning "outer tag PCP" exactly as in the double-tag path. ctx->prio is
 * NOT used as the source: at this stage it still holds the port default
 * (the vlan module skips QinQ ports), which may be the 0xFF "unclassified"
 * sentinel. ctx->ecn is left untouched: it keeps the dispatcher's IP ECN.
 *
 * ctx->modified is deliberately left alone: egress_vlan treats modified==1
 * as "routed by the route module" and then skips the VLAN isolation check.
 */
static __always_inline int qinq_push_stag(struct xdp_md *xdp_ctx,
                                           struct rs_ctx *ctx,
                                           struct rs_qinq_config *qinq_cfg,
                                           __u16 tpid)
{
    void *data = (void *)(long)xdp_ctx->data;
    void *data_end = (void *)(long)xdp_ctx->data_end;
    unsigned char *p;
    __u16 c_vlan, internal_c, c_tci, s_tci;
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

    internal_c = qinq_ingress_xlate_c(ctx->ifindex, c_vlan);

    if (validate_vlan_peers(xdp_ctx, ctx, internal_c) < 0)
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

    *(__u16 *)(p + 12) = bpf_htons(tpid);
    *(__u16 *)(p + 14) = bpf_htons(s_tci);

    if (internal_c != c_vlan)
        *(__be16 *)(p + 18) = qinq_tci_with_vid(c_tci, internal_c);

    ctx->ingress_vlan = internal_c;
    ctx->layers.vlan_ids[0] = qinq_cfg->s_vlan;
    ctx->layers.vlan_ids[1] = internal_c;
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

    rs_debug("QinQ ingress push: port=%d tpid=0x%04x svlan=%u cvlan=%u->%u pcp=%u",
             ctx->ifindex, tpid, qinq_cfg->s_vlan, c_vlan, internal_c, pcp);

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
    __u16 eth_proto, tpid;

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

    tpid = qinq_port_tpid(ifindex);
    eth_proto = bpf_ntohs(eth->h_proto);

    /* Case B: exactly one 802.1Q tag = customer C-tagged frame. */
    if (eth_proto == ETH_P_8021Q && ctx->layers.vlan_depth == 1)
        return qinq_push_stag(xdp_ctx, ctx, qinq_cfg, tpid);

    /* Case C: untagged, VID-0 priority tag, stacked C-tags or any other
     * EtherType. Only pre-tagged frames carrying the port's S-TPID continue
     * to Case A. */
    if (eth_proto != tpid) {
        rs_debug("QinQ port %d received frame with outer proto 0x%04x, expected S-TPID 0x%04x",
                 ctx->ifindex, eth_proto, tpid);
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
    __u16 wire_c = inner_tci & 0x0FFF;

    if (s_vlan != qinq_cfg->s_vlan) {
        rs_debug("QinQ port %d S-VLAN mismatch: got=%u cfg=%u",
                 ctx->ifindex, s_vlan, qinq_cfg->s_vlan);
        ctx->error = RS_ERROR_INVALID_VLAN;
        RS_RECORD_DROP(xdp_ctx, ctx, RS_DROP_VLAN_FILTER);
        return XDP_DROP;
    }

    /* The C-VLAN range is checked on the wire VID. */
    if (wire_c < qinq_cfg->c_vlan_start || wire_c > qinq_cfg->c_vlan_end) {
        rs_debug("QinQ port %d C-VLAN %u outside allowed range %u-%u",
                 ctx->ifindex, wire_c, qinq_cfg->c_vlan_start, qinq_cfg->c_vlan_end);
        ctx->error = RS_ERROR_INVALID_VLAN;
        RS_RECORD_DROP(xdp_ctx, ctx, RS_DROP_VLAN_FILTER);
        return XDP_DROP;
    }

    /* Membership is checked on the internal (translated) C-VLAN. */
    __u16 internal_c = qinq_ingress_xlate_c(ifindex, wire_c);

    if (validate_vlan_peers(xdp_ctx, ctx, internal_c) < 0)
        return XDP_DROP;

    if (internal_c != wire_c)
        inner->h_vlan_TCI = qinq_tci_with_vid(inner_tci, internal_c);

    ctx->ingress_vlan = internal_c;
    ctx->layers.vlan_ids[0] = s_vlan;
    ctx->layers.vlan_ids[1] = internal_c;
    ctx->layers.vlan_depth = 2;

    ctx->prio = (outer_tci >> 13) & 0x07;

    rs_debug("QinQ ingress pass: port=%d tpid=0x%04x svlan=%u cvlan=%u->%u",
             ctx->ifindex, tpid, s_vlan, wire_c, internal_c);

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
