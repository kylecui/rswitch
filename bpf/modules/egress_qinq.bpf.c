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

/* Wire tags as found before the pop, for PCP/DEI carry-through. */
struct rs_qinq_wire_tags {
    __u16 inner_tci;      /* TCI of the innermost tag; valid when inner_present */
    __u8  inner_present;
    __u8  outer_dei;      /* DEI of the outer tag, 0 when untagged */
};

/* Per-port outer (S-tag) TPID. No entry or outer_tpid == 0 means 0x88A8. */
static __always_inline __u16 egress_qinq_tpid(__u32 egress_ifindex)
{
    struct rs_qinq_tpid_cfg *cfg = bpf_map_lookup_elem(&rs_qinq_tpid_map, &egress_ifindex);

    if (!cfg || cfg->outer_tpid == 0)
        return RS_QINQ_TPID_DEFAULT;
    return cfg->outer_tpid;
}

/* Egress VLAN translation, internal -> wire, for one tag kind
 * (RS_QINQ_XLATE_C or RS_QINQ_XLATE_S). No entry means identity. */
static __always_inline __u16 egress_qinq_xlate(__u8 kind, __u32 egress_ifindex, __u16 internal_vid)
{
    struct rs_qinq_xlate_key key = {
        .ifindex = egress_ifindex,
        .vid     = internal_vid,
        .dir     = RS_QINQ_XLATE_EGRESS,
        .kind    = kind,
    };
    struct rs_qinq_xlate_val *val = bpf_map_lookup_elem(&rs_qinq_xlate_map, &key);

    if (!val)
        return internal_vid;
    return val->new_vid;
}

/*
 * Snapshot the tags on the wire before anything is popped:
 *   12: ethertype   14: tag1 TCI   16: tag1 encapsulated proto   18: tag2 TCI
 * A lone 0x8100 tag is a customer C-tag (the inner tag); a lone S-TPID tag
 * has no inner tag. Returns -1 on a truncated tag, which the pop would
 * reject as well.
 */
static __always_inline int egress_snapshot_tags(struct xdp_md *ctx,
                                                 struct rs_qinq_wire_tags *tags)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __be16 outer_proto, tag1_proto;
    __u16 tag1_tci;

    tags->inner_tci = 0;
    tags->inner_present = 0;
    tags->outer_dei = 0;

    if (data + 14 > data_end)
        return -1;

    outer_proto = *(__be16 *)(data + 12);
    if (!proto_is_vlan(outer_proto))
        return 0;

    if (data + 18 > data_end)
        return -1;

    tag1_tci = bpf_ntohs(*(__be16 *)(data + 14));
    tag1_proto = *(__be16 *)(data + 16);

    if (!proto_is_vlan(tag1_proto)) {
        if (outer_proto == bpf_htons(ETH_P_8021Q)) {
            tags->inner_tci = tag1_tci;
            tags->inner_present = 1;
        } else {
            tags->outer_dei = (tag1_tci >> 12) & 0x01;
        }
        return 0;
    }

    if (data + 20 > data_end)
        return -1;

    tags->inner_tci = bpf_ntohs(*(__be16 *)(data + 18));
    tags->inner_present = 1;
    tags->outer_dei = (tag1_tci >> 12) & 0x01;
    return 0;
}

static __always_inline int egress_remove_vlan_tag(struct xdp_md *ctx)
{
    barrier_var(ctx);
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
        return -1;

    if (!proto_is_vlan(eth->h_proto))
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

    return proto_is_vlan(eth->h_proto);
}

/* TCI = [PCP:3][DEI:1][VID:12] under the given TPID. */
static __always_inline int egress_add_vlan_tag_with_tpid(struct xdp_md *ctx,
                                                           __u16 vlan_id,
                                                           __u8 pcp,
                                                           __u8 dei,
                                                           __u16 tpid)
{
    barrier_var(ctx);
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    struct ethhdr eth_cpy;
    struct vlan_hdr *vhdr;
    __u16 tci = ((__u16)(pcp & 0x07) << 13) | ((__u16)(dei & 0x01) << 12) | (vlan_id & 0x0FFF);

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

/*
 * Rebuild the frame as S+C. *popped receives the number of tags that were
 * really on the wire (0, 1 or 2) so the caller derives the header growth from
 * it rather than from rs_ctx->layers.vlan_depth, which a routed frame (tags
 * stripped by another module) leaves stale.
 *
 * With no tag on the wire both tags are rebuilt from rs_ctx: C-VLAN from
 * egress_vlan/ingress_vlan, PCP = prio, DEI = 0. The inner PCP/DEI of the
 * stripped tags are lost; rs_ctx has no field for them and none is repurposed.
 */
static __always_inline int egress_process_qinq(struct xdp_md *ctx,
                                                struct rs_ctx *rs_ctx,
                                                __u32 egress_ifindex,
                                                __u16 c_vlan,
                                                int *popped)
{
    struct rs_qinq_config *qcfg = bpf_map_lookup_elem(&rs_qinq_config_map, &egress_ifindex);
    struct rs_qinq_wire_tags tags;
    __u8 pcp = rs_ctx->prio & 0x07;
    __u8 inner_pcp, inner_dei;
    __u16 tpid, wire_c, wire_s;
    int npopped = 0;

    *popped = 0;

    if (!qcfg)
        return -1;

    if (egress_snapshot_tags(ctx, &tags) < 0)
        return -1;

    tpid = egress_qinq_tpid(egress_ifindex);

    /* The C-VLAN range applies to the wire VID, i.e. after translation. */
    wire_c = egress_qinq_xlate(RS_QINQ_XLATE_C, egress_ifindex, c_vlan);
    if (wire_c < qcfg->c_vlan_start || wire_c > qcfg->c_vlan_end)
        return -1;

    /* S-VLAN translation, internal (s_vlan) -> wire. */
    wire_s = egress_qinq_xlate(RS_QINQ_XLATE_S, egress_ifindex, qcfg->s_vlan);
    if (wire_s == 0 || wire_s > 4094)
        return -1;

    if (egress_packet_is_vlan_tagged(ctx)) {
        if (egress_remove_vlan_tag(ctx) < 0)
            return -1;
        npopped = 1;
        if (egress_packet_is_vlan_tagged(ctx)) {
            if (egress_remove_vlan_tag(ctx) < 0)
                return -1;
            npopped = 2;
        }
    }
    *popped = npopped;

    /* The inner C-tag carries the customer PCP/DEI when the frame had an
     * inner tag; otherwise its PCP follows the packet priority, DEI = 0. */
    inner_pcp = tags.inner_present ? ((tags.inner_tci >> 13) & 0x07) : (pcp & 0x07);
    inner_dei = tags.inner_present ? ((tags.inner_tci >> 12) & 0x01) : 0;

    if (egress_add_vlan_tag_with_tpid(ctx, wire_c, inner_pcp, inner_dei, ETH_P_8021Q) < 0)
        return -1;
    if (egress_add_vlan_tag_with_tpid(ctx, wire_s, pcp, tags.outer_dei, tpid) < 0)
        return -1;

    rs_ctx->layers.vlan_depth = 2;
    rs_ctx->layers.vlan_ids[0] = wire_s;
    rs_ctx->layers.vlan_ids[1] = wire_c;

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

    int popped = 0;

    if (egress_process_qinq(ctx, rs_ctx, egress_ifindex, egress_vlan, &popped) < 0) {
        rs_debug("egress_qinq: QinQ tag processing failed on port %u", egress_ifindex);
        return XDP_DROP;
    }

    /* Two tags pushed, `popped` removed: the frame's real growth (see
     * egress_process_qinq for why this is not layers.vlan_depth). */
    int delta = (2 - popped) * 4;
    if (delta != 0) {
        if (rs_ctx->layers.l3_offset != 0)
            rs_ctx->layers.l3_offset += delta;
        if (rs_ctx->layers.l4_offset != 0)
            rs_ctx->layers.l4_offset += delta;
        if (rs_ctx->layers.payload_offset != 0)
            rs_ctx->layers.payload_offset += delta;
    }

    RS_TAIL_CALL_EGRESS(ctx, rs_ctx);
    return XDP_PASS;
}
