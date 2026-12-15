#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <linux/bpf.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "../../user/common/rs_log.h"

#include "rs_test.h"
#include "test_packets.h"

enum rs_vlan_mode {
    RS_VLAN_MODE_OFF    = 0,
    RS_VLAN_MODE_ACCESS = 1,
    RS_VLAN_MODE_TRUNK  = 2,
    RS_VLAN_MODE_HYBRID = 3,
    RS_VLAN_MODE_QINQ   = 4,
};

#define RS_ERROR_INVALID_VLAN 2
#define RS_DROP_VLAN_FILTER   16

struct rs_port_config {
    __u32 ifindex;
    __u8 enabled;
    __u8 mgmt_type;
    __u8 vlan_mode;
    __u8 learning;
    __u16 pvid;
    __u16 native_vlan;
    __u16 access_vlan;
    __u16 allowed_vlan_count;
    __u16 allowed_vlans[128];
    __u16 tagged_vlan_count;
    __u16 tagged_vlans[64];
    __u16 untagged_vlan_count;
    __u16 untagged_vlans[64];
    __u8 default_prio;
    __u8 trust_dscp;
    __u16 rate_limit_kbps;
    __u8 port_security;
    __u8 max_macs;
    __u16 reserved;
    __u32 reserved2[4];
};

struct rs_vlan_members {
    __u16 vlan_id;
    __u16 member_count;
    __u64 tagged_members[4];
    __u64 untagged_members[4];
    __u32 reserved[4];
};

struct rs_qinq_config {
    __u16 s_vlan;
    __u16 c_vlan_start;
    __u16 c_vlan_end;
    __u16 pad;
};

struct qinq_maps {
    struct bpf_map *ctx_map;
    struct bpf_map *port_map;
    struct bpf_map *vlan_map;
    struct bpf_map *qinq_map;
};

static const char *g_obj_path;

#define QINQ_OUT_MAX 256

/* Packet as it looks when the program returns. BPF_PROG_TEST_RUN hands the
 * modified frame back in data_out/data_size_out, which is the only way to
 * observe a tag the program pushed while running in isolation. */
struct qinq_run_out {
    __u32 retval;
    __u32 data_size_out;
    unsigned char data[QINQ_OUT_MAX];
};

static int get_ncpus(void)
{
    long n = sysconf(_SC_NPROCESSORS_CONF);
    if (n < 1)
        return 1;
    return (int)n;
}

static int run_qinq_out(struct bpf_program *prog, const void *pkt, __u32 pkt_len,
                        struct qinq_run_out *out)
{
    LIBBPF_OPTS(bpf_test_run_opts, topts,
        .data_in = pkt,
        .data_size_in = pkt_len,
        .data_out = out->data,
        .data_size_out = sizeof(out->data),
        .repeat = 1,
    );
    int err = bpf_prog_test_run_opts(bpf_program__fd(prog), &topts);

    out->retval = topts.retval;
    out->data_size_out = topts.data_size_out;
    return err;
}

static int run_qinq(struct bpf_program *prog, const void *pkt, __u32 pkt_len, __u32 *retval)
{
    struct qinq_run_out out;

    memset(&out, 0, sizeof(out));
    int err = run_qinq_out(prog, pkt, pkt_len, &out);

    if (retval)
        *retval = out.retval;
    return err;
}

static int update_percpu_ctx(int map_fd, const struct rs_ctx *ctx)
{
    int ncpus = get_ncpus();
    struct rs_ctx *vals = calloc((size_t)ncpus, sizeof(struct rs_ctx));
    __u32 key = 0;
    int i;
    int ret;

    if (!vals)
        return -ENOMEM;

    for (i = 0; i < ncpus; i++)
        vals[i] = *ctx;

    ret = bpf_map_update_elem(map_fd, &key, vals, BPF_ANY);
    free(vals);
    return ret;
}

/* The BPF program runs on an arbitrary CPU, so locate the per-CPU slot
 * that differs from the value written before the run. */
static int lookup_percpu_ctx_modified(int map_fd, const struct rs_ctx *initial, struct rs_ctx *out)
{
    int ncpus = get_ncpus();
    struct rs_ctx *vals = calloc((size_t)ncpus, sizeof(struct rs_ctx));
    __u32 key = 0;
    int i;
    int ret;

    if (!vals)
        return -ENOMEM;

    ret = bpf_map_lookup_elem(map_fd, &key, vals);
    if (ret == 0) {
        for (i = 0; i < ncpus; i++) {
            if (memcmp(&vals[i], initial, sizeof(struct rs_ctx)) != 0) {
                *out = vals[i];
                free(vals);
                return 0;
            }
        }
        *out = vals[0];
    }

    free(vals);
    return ret;
}

static void prep_ctx(struct rs_ctx *ctx, __u32 ifindex)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->ifindex = ifindex;
    ctx->parsed = 1;
    ctx->layers.eth_proto = 0x0800;
    ctx->layers.ip_proto = 6;
    ctx->layers.sport = htons(12345);
    ctx->layers.dport = htons(80);
}

static void prep_vlan_members(struct rs_vlan_members *members, __u16 vlan_id, __u32 ifindex)
{
    __u32 word_idx = ((ifindex - 1U) / 64U) & 3U;
    __u32 bit_idx = (ifindex - 1U) % 64U;

    memset(members, 0, sizeof(*members));
    members->vlan_id = vlan_id;
    members->member_count = 1;
    members->tagged_members[word_idx] |= 1ULL << bit_idx;
    members->untagged_members[word_idx] |= 1ULL << bit_idx;
}

/* Offsets the dispatcher records for a single 802.1Q-tagged IPv4/TCP frame:
 * eth(14)+tag(4)=18 -> L3, +20 -> L4, +20 -> payload. */
#define CTAG_L3_OFF  18
#define CTAG_L4_OFF  38
#define CTAG_PL_OFF  58

/* Untagged IPv4/TCP: L3 at 14, L4 at 34, payload at 54. */
#define UNTAG_L3_OFF 14
#define UNTAG_L4_OFF 34
#define UNTAG_PL_OFF 54

static void prep_ctx_single_ctag(struct rs_ctx *ctx, __u32 ifindex, __u16 c_vlan)
{
    prep_ctx(ctx, ifindex);
    ctx->layers.vlan_depth = 1;
    ctx->layers.vlan_ids[0] = c_vlan;
    ctx->layers.l3_offset = CTAG_L3_OFF;
    ctx->layers.l4_offset = CTAG_L4_OFF;
    ctx->layers.payload_offset = CTAG_PL_OFF;
}

static void prep_ctx_untagged(struct rs_ctx *ctx, __u32 ifindex)
{
    prep_ctx(ctx, ifindex);
    ctx->layers.vlan_depth = 0;
    ctx->layers.l3_offset = UNTAG_L3_OFF;
    ctx->layers.l4_offset = UNTAG_L4_OFF;
    ctx->layers.payload_offset = UNTAG_PL_OFF;
}

static void build_ctag_pkt(struct test_pkt_vlan_ipv4_tcp *pkt, __u16 c_vlan, __u8 c_prio)
{
    build_vlan_ipv4_tcp_pkt(pkt, c_vlan, 0x0a000001U, 0x0a000002U, 12345, 80);
    pkt->vlan.tci = htons((((uint16_t)(c_prio & 0x07)) << 13) | (c_vlan & 0x0fff));
}

static __u16 rd_be16(const unsigned char *p)
{
    uint16_t v;

    memcpy(&v, p, sizeof(v));
    return ntohs(v);
}

static void assert_packet_unchanged(const struct qinq_run_out *out, const void *pkt, __u32 pkt_len)
{
    RS_ASSERT_EQ(out->data_size_out, pkt_len);
    RS_ASSERT(memcmp(out->data, pkt, pkt_len) == 0);
}

/* Maps in qinq.bpf.o declare LIBBPF_PIN_BY_NAME; clearing pin paths keeps
 * the unit test from touching the production /sys/fs/bpf namespace. */
static void clear_all_map_pin_paths(struct bpf_object *obj)
{
    struct bpf_map *map;

    bpf_object__for_each_map(map, obj) {
        RS_ASSERT_OK(bpf_map__set_pin_path(map, NULL));
    }
}

static struct bpf_object *open_qinq_obj(struct bpf_program **prog_out)
{
    struct bpf_object *obj = bpf_object__open_file(g_obj_path, NULL);

    RS_ASSERT(obj != NULL);
    if (!obj)
        return NULL;

    clear_all_map_pin_paths(obj);

    if (bpf_object__load(obj) != 0) {
        RS_ASSERT_OK(-1);
        bpf_object__close(obj);
        return NULL;
    }

    *prog_out = bpf_object__find_program_by_name(obj, "qinq_ingress");
    RS_ASSERT(*prog_out != NULL);
    if (!*prog_out) {
        bpf_object__close(obj);
        return NULL;
    }

    return obj;
}

static int find_qinq_maps(struct bpf_object *obj, struct qinq_maps *m)
{
    m->ctx_map = bpf_object__find_map_by_name(obj, "rs_ctx_map");
    m->port_map = bpf_object__find_map_by_name(obj, "rs_port_config_map");
    m->vlan_map = bpf_object__find_map_by_name(obj, "rs_vlan_map");
    m->qinq_map = bpf_object__find_map_by_name(obj, "rs_qinq_config_map");

    RS_ASSERT(m->ctx_map != NULL);
    RS_ASSERT(m->port_map != NULL);
    RS_ASSERT(m->vlan_map != NULL);
    RS_ASSERT(m->qinq_map != NULL);

    return (m->ctx_map && m->port_map && m->vlan_map && m->qinq_map) ? 0 : -1;
}

static void setup_qinq_port(const struct qinq_maps *m,
                            __u32 ifindex,
                            __u8 vlan_mode,
                            const struct rs_qinq_config *qcfg)
{
    struct rs_port_config port;

    memset(&port, 0, sizeof(port));
    port.ifindex = ifindex;
    port.enabled = 1;
    port.mgmt_type = 1;
    port.vlan_mode = vlan_mode;
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(m->port_map), &ifindex, &port, BPF_ANY));

    if (qcfg) {
        RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(m->qinq_map), &ifindex, qcfg, BPF_ANY));
    }
}

RS_TEST(test_i1_valid_double_tag)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct rs_ctx ctx, out_ctx;
    struct rs_qinq_config qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };
    struct rs_vlan_members members;
    struct test_pkt_qinq_ipv4_tcp pkt;
    __u32 ifindex = 5;
    __u16 s_vlan = 200;
    __u16 c_vlan = 50;
    __u8 s_prio = 5;
    __u32 retval = 0;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    prep_ctx(&ctx, ifindex);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    setup_qinq_port(&maps, ifindex, RS_VLAN_MODE_QINQ, &qcfg);

    prep_vlan_members(&members, c_vlan, ifindex);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(maps.vlan_map), &c_vlan, &members, BPF_ANY));

    build_qinq_ipv4_tcp_pkt(&pkt, s_vlan, s_prio, c_vlan, 2, 0x0a000001U, 0x0a000002U, 12345, 80);
    RS_ASSERT_OK(run_qinq(prog, &pkt, sizeof(pkt), &retval));
    /* rs_progs is empty in isolation, so the tail call to the next stage
     * fails and the program falls through to its XDP_DROP return. */
    RS_ASSERT_EQ(retval, XDP_DROP);

    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.layers.vlan_ids[0], s_vlan);
    RS_ASSERT_EQ(out_ctx.layers.vlan_ids[1], c_vlan);
    RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 2);
    RS_ASSERT_EQ(out_ctx.ingress_vlan, c_vlan);
    RS_ASSERT_EQ(out_ctx.prio, s_prio);
    RS_ASSERT_NE(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, 0);
    RS_ASSERT_EQ(out_ctx.call_depth, 1);

    bpf_object__close(obj);
}

/* Frame is 0x8100 over 0x8100 (two C-tags), which is not a single customer
 * C-tag, so it still drops now that a lone 0x8100 tag gets an S-tag pushed. */
RS_TEST(test_i2_outer_not_8021ad_drop)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct rs_ctx ctx, out_ctx;
    struct rs_qinq_config qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };
    struct rs_vlan_members members;
    struct test_pkt_qinq_ipv4_tcp pkt;
    __u32 ifindex = 5;
    __u16 c_vlan = 50;
    __u32 retval = 0;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    prep_ctx(&ctx, ifindex);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    setup_qinq_port(&maps, ifindex, RS_VLAN_MODE_QINQ, &qcfg);

    prep_vlan_members(&members, c_vlan, ifindex);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(maps.vlan_map), &c_vlan, &members, BPF_ANY));

    build_qinq_ipv4_tcp_pkt(&pkt, 200, 0, c_vlan, 0, 0x0a000001U, 0x0a000002U, 12345, 80);
    pkt.eth.proto = htons(0x8100);

    RS_ASSERT_OK(run_qinq(prog, &pkt, sizeof(pkt), &retval));
    RS_ASSERT_EQ(retval, XDP_DROP);

    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, RS_ERROR_INVALID_VLAN);

    bpf_object__close(obj);
}

RS_TEST(test_i3_inner_not_8021q_drop)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct rs_ctx ctx, out_ctx;
    struct rs_qinq_config qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };
    struct rs_vlan_members members;
    struct test_pkt_qinq_ipv4_tcp pkt;
    __u32 ifindex = 5;
    __u16 c_vlan = 50;
    __u32 retval = 0;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    prep_ctx(&ctx, ifindex);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    setup_qinq_port(&maps, ifindex, RS_VLAN_MODE_QINQ, &qcfg);

    prep_vlan_members(&members, c_vlan, ifindex);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(maps.vlan_map), &c_vlan, &members, BPF_ANY));

    build_qinq_ipv4_tcp_pkt(&pkt, 200, 0, c_vlan, 0, 0x0a000001U, 0x0a000002U, 12345, 80);
    pkt.outer_vlan.encap_proto = htons(0x0800);

    RS_ASSERT_OK(run_qinq(prog, &pkt, sizeof(pkt), &retval));
    RS_ASSERT_EQ(retval, XDP_DROP);

    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, RS_ERROR_INVALID_VLAN);

    bpf_object__close(obj);
}

RS_TEST(test_i4_svlan_mismatch_drop)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct rs_ctx ctx, out_ctx;
    struct rs_qinq_config qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };
    struct rs_vlan_members members;
    struct test_pkt_qinq_ipv4_tcp pkt;
    __u32 ifindex = 5;
    __u16 c_vlan = 50;
    __u32 retval = 0;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    prep_ctx(&ctx, ifindex);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    setup_qinq_port(&maps, ifindex, RS_VLAN_MODE_QINQ, &qcfg);

    prep_vlan_members(&members, c_vlan, ifindex);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(maps.vlan_map), &c_vlan, &members, BPF_ANY));

    build_qinq_ipv4_tcp_pkt(&pkt, 300, 0, c_vlan, 0, 0x0a000001U, 0x0a000002U, 12345, 80);

    RS_ASSERT_OK(run_qinq(prog, &pkt, sizeof(pkt), &retval));
    RS_ASSERT_EQ(retval, XDP_DROP);

    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, RS_ERROR_INVALID_VLAN);

    bpf_object__close(obj);
}

RS_TEST(test_i5_cvlan_out_of_range_drop)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct rs_ctx ctx, out_ctx;
    struct rs_qinq_config qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };
    struct rs_vlan_members members;
    struct test_pkt_qinq_ipv4_tcp pkt;
    __u32 ifindex = 5;
    __u16 low_cvlan = 5;
    __u16 high_cvlan = 250;
    __u32 retval = 0;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    setup_qinq_port(&maps, ifindex, RS_VLAN_MODE_QINQ, &qcfg);

    prep_vlan_members(&members, low_cvlan, ifindex);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(maps.vlan_map), &low_cvlan, &members, BPF_ANY));
    prep_vlan_members(&members, high_cvlan, ifindex);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(maps.vlan_map), &high_cvlan, &members, BPF_ANY));

    prep_ctx(&ctx, ifindex);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    build_qinq_ipv4_tcp_pkt(&pkt, 200, 0, low_cvlan, 0, 0x0a000001U, 0x0a000002U, 12345, 80);
    RS_ASSERT_OK(run_qinq(prog, &pkt, sizeof(pkt), &retval));
    RS_ASSERT_EQ(retval, XDP_DROP);
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, RS_ERROR_INVALID_VLAN);

    prep_ctx(&ctx, ifindex);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    build_qinq_ipv4_tcp_pkt(&pkt, 200, 0, high_cvlan, 0, 0x0a000001U, 0x0a000002U, 12345, 80);
    RS_ASSERT_OK(run_qinq(prog, &pkt, sizeof(pkt), &retval));
    RS_ASSERT_EQ(retval, XDP_DROP);
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, RS_ERROR_INVALID_VLAN);

    bpf_object__close(obj);
}

RS_TEST(test_i6_no_qinq_config_drop)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct rs_ctx ctx, out_ctx;
    struct rs_vlan_members members;
    struct test_pkt_qinq_ipv4_tcp pkt;
    __u32 ifindex = 5;
    __u16 c_vlan = 50;
    __u32 retval = 0;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    prep_ctx(&ctx, ifindex);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    setup_qinq_port(&maps, ifindex, RS_VLAN_MODE_QINQ, NULL);

    prep_vlan_members(&members, c_vlan, ifindex);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(maps.vlan_map), &c_vlan, &members, BPF_ANY));

    build_qinq_ipv4_tcp_pkt(&pkt, 200, 0, c_vlan, 0, 0x0a000001U, 0x0a000002U, 12345, 80);
    RS_ASSERT_OK(run_qinq(prog, &pkt, sizeof(pkt), &retval));
    RS_ASSERT_EQ(retval, XDP_DROP);

    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, RS_ERROR_INVALID_VLAN);

    bpf_object__close(obj);
}

RS_TEST(test_i7_cvlan_not_in_vlan_map_drop)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct rs_ctx ctx, out_ctx;
    struct rs_qinq_config qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };
    struct rs_vlan_members members;
    struct test_pkt_qinq_ipv4_tcp pkt;
    __u32 ifindex = 5;
    __u16 c_vlan = 50;
    __u32 retval = 0;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    setup_qinq_port(&maps, ifindex, RS_VLAN_MODE_QINQ, &qcfg);
    build_qinq_ipv4_tcp_pkt(&pkt, 200, 0, c_vlan, 0, 0x0a000001U, 0x0a000002U, 12345, 80);

    prep_ctx(&ctx, ifindex);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    RS_ASSERT_OK(run_qinq(prog, &pkt, sizeof(pkt), &retval));
    RS_ASSERT_EQ(retval, XDP_DROP);
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, RS_ERROR_INVALID_VLAN);

    prep_vlan_members(&members, c_vlan, 6);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(maps.vlan_map), &c_vlan, &members, BPF_ANY));

    prep_ctx(&ctx, ifindex);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    RS_ASSERT_OK(run_qinq(prog, &pkt, sizeof(pkt), &retval));
    RS_ASSERT_EQ(retval, XDP_DROP);
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, RS_ERROR_INVALID_VLAN);

    bpf_object__close(obj);
}

RS_TEST(test_i8_non_qinq_port_passthrough)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct rs_ctx ctx, out_ctx;
    struct test_pkt_ipv4_tcp pkt;
    __u32 ifindex = 5;
    __u32 retval = 0;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    prep_ctx(&ctx, ifindex);
    ctx.layers.vlan_depth = 1;
    ctx.layers.vlan_ids[0] = 100;
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));

    setup_qinq_port(&maps, ifindex, RS_VLAN_MODE_ACCESS, NULL);

    build_ipv4_tcp_pkt(&pkt, 0x0a000001U, 0x0a000002U, 12345, 80, 0);
    RS_ASSERT_OK(run_qinq(prog, &pkt, sizeof(pkt), &retval));
    RS_ASSERT_EQ(retval, XDP_DROP);

    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_NE(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, 0);
    RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 1);
    RS_ASSERT_EQ(out_ctx.layers.vlan_ids[0], 100);
    RS_ASSERT_EQ(out_ctx.call_depth, 1);

    bpf_object__close(obj);
}

RS_TEST(test_i9_truncated_packet_drop)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct rs_ctx ctx, out_ctx;
    struct rs_qinq_config qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };
    struct test_pkt_qinq_ipv4_tcp pkt;
    __u32 ifindex = 5;
    __u32 retval = 0;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    setup_qinq_port(&maps, ifindex, RS_VLAN_MODE_QINQ, &qcfg);
    build_qinq_ipv4_tcp_pkt(&pkt, 200, 0, 50, 0, 0x0a000001U, 0x0a000002U, 12345, 80);

    prep_ctx(&ctx, ifindex);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    RS_ASSERT_OK(run_qinq(prog, &pkt, sizeof(struct test_eth_hdr), &retval));
    RS_ASSERT_EQ(retval, XDP_DROP);
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.ingress_vlan, 0);
    RS_ASSERT_EQ(out_ctx.drop_reason, 0);

    prep_ctx(&ctx, ifindex);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    RS_ASSERT_OK(run_qinq(prog, &pkt, sizeof(struct test_eth_hdr) + sizeof(struct test_vlan_hdr), &retval));
    RS_ASSERT_EQ(retval, XDP_DROP);
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.ingress_vlan, 0);
    RS_ASSERT_EQ(out_ctx.drop_reason, 0);

    bpf_object__close(obj);
}

/* P1: single 802.1Q C-tag on a QinQ port -> outer S-tag pushed, C-tag kept. */
RS_TEST(test_p1_single_ctag_pushes_stag)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct qinq_run_out out;
    struct rs_ctx ctx, out_ctx;
    struct rs_qinq_config qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };
    struct rs_vlan_members members;
    struct test_pkt_vlan_ipv4_tcp pkt;
    __u32 ifindex = 5;
    __u16 s_vlan = 200;
    __u16 c_vlan = 50;
    __u8 c_prio = 3;
    __u16 s_tci, c_tci;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    setup_qinq_port(&maps, ifindex, RS_VLAN_MODE_QINQ, &qcfg);
    prep_vlan_members(&members, c_vlan, ifindex);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(maps.vlan_map), &c_vlan, &members, BPF_ANY));

    prep_ctx_single_ctag(&ctx, ifindex, c_vlan);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));

    build_ctag_pkt(&pkt, c_vlan, c_prio);

    memset(&out, 0, sizeof(out));
    RS_ASSERT_OK(run_qinq_out(prog, &pkt, sizeof(pkt), &out));
    /* rs_progs is empty in isolation: the tail call to the next stage fails
     * and the program falls through to XDP_DROP. data_out is the frame the
     * next stage would have received. */
    RS_ASSERT_EQ(out.retval, XDP_DROP);

    RS_ASSERT_EQ(out.data_size_out, (__u32)sizeof(pkt) + 4);

    RS_ASSERT(memcmp(out.data, pkt.eth.dst, TEST_ETH_ALEN) == 0);
    RS_ASSERT(memcmp(out.data + TEST_ETH_ALEN, pkt.eth.src, TEST_ETH_ALEN) == 0);

    RS_ASSERT_EQ(rd_be16(out.data + 12), 0x88A8);
    s_tci = rd_be16(out.data + 14);
    RS_ASSERT_EQ(s_tci & 0x0FFF, s_vlan);
    RS_ASSERT_EQ((s_tci >> 13) & 0x07, c_prio);
    RS_ASSERT_EQ((s_tci >> 12) & 0x01, 0);

    RS_ASSERT_EQ(rd_be16(out.data + 16), 0x8100);
    c_tci = rd_be16(out.data + 18);
    RS_ASSERT_EQ(c_tci & 0x0FFF, c_vlan);
    RS_ASSERT_EQ((c_tci >> 13) & 0x07, c_prio);
    RS_ASSERT_EQ(rd_be16(out.data + 20), 0x0800);
    RS_ASSERT(memcmp(out.data + 16, (const unsigned char *)&pkt + 12, sizeof(pkt) - 12) == 0);

    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.layers.vlan_ids[0], s_vlan);
    RS_ASSERT_EQ(out_ctx.layers.vlan_ids[1], c_vlan);
    RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 2);
    RS_ASSERT_EQ(out_ctx.ingress_vlan, c_vlan);
    RS_ASSERT_EQ(out_ctx.prio, c_prio);
    RS_ASSERT_EQ(out_ctx.error, 0);
    RS_ASSERT_EQ(out_ctx.drop_reason, 0);
    RS_ASSERT_EQ(out_ctx.call_depth, 1);
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, ctx.layers.l3_offset + 4);
    RS_ASSERT_EQ(out_ctx.layers.l4_offset, ctx.layers.l4_offset + 4);
    RS_ASSERT_EQ(out_ctx.layers.payload_offset, ctx.layers.payload_offset + 4);
    /* Must stay 0: egress_vlan reads modified==1 as "routed" and then skips
     * its VLAN isolation check. */
    RS_ASSERT_EQ(out_ctx.modified, 0);

    bpf_object__close(obj);
}

/* P1b: S-tag PCP follows the customer C-tag PCP (7 here), not a constant. */
RS_TEST(test_p1b_single_ctag_pcp7)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct qinq_run_out out;
    struct rs_ctx ctx, out_ctx;
    struct rs_qinq_config qcfg = { .s_vlan = 300, .c_vlan_start = 100, .c_vlan_end = 199, .pad = 0 };
    struct rs_vlan_members members;
    struct test_pkt_vlan_ipv4_tcp pkt;
    __u32 ifindex = 7;
    __u16 c_vlan = 120;
    __u8 c_prio = 7;
    __u16 s_tci;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    setup_qinq_port(&maps, ifindex, RS_VLAN_MODE_QINQ, &qcfg);
    prep_vlan_members(&members, c_vlan, ifindex);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(maps.vlan_map), &c_vlan, &members, BPF_ANY));

    prep_ctx_single_ctag(&ctx, ifindex, c_vlan);
    /* Port default priority left in ctx (0xFF sentinel) must not leak into
     * the pushed tag. */
    ctx.prio = 0xFF;
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));

    build_ctag_pkt(&pkt, c_vlan, c_prio);

    memset(&out, 0, sizeof(out));
    RS_ASSERT_OK(run_qinq_out(prog, &pkt, sizeof(pkt), &out));
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    RS_ASSERT_EQ(out.data_size_out, (__u32)sizeof(pkt) + 4);

    RS_ASSERT_EQ(rd_be16(out.data + 12), 0x88A8);
    s_tci = rd_be16(out.data + 14);
    RS_ASSERT_EQ(s_tci & 0x0FFF, qcfg.s_vlan);
    RS_ASSERT_EQ((s_tci >> 13) & 0x07, c_prio);
    RS_ASSERT(memcmp(out.data + 16, (const unsigned char *)&pkt + 12, sizeof(pkt) - 12) == 0);

    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.prio, c_prio);
    RS_ASSERT_EQ(out_ctx.layers.vlan_ids[0], qcfg.s_vlan);
    RS_ASSERT_EQ(out_ctx.layers.vlan_ids[1], c_vlan);
    RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 2);
    RS_ASSERT_EQ(out_ctx.error, 0);

    bpf_object__close(obj);
}

/* P2: single C-tag outside the configured range -> drop before any push. */
RS_TEST(test_p2_single_ctag_out_of_range_drop)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct qinq_run_out out;
    struct rs_ctx ctx, out_ctx;
    struct rs_qinq_config qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };
    struct rs_vlan_members members;
    struct test_pkt_vlan_ipv4_tcp pkt;
    __u32 ifindex = 5;
    __u16 low_cvlan = 5;
    __u16 high_cvlan = 250;
    __u16 zero_cvlan = 0;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    setup_qinq_port(&maps, ifindex, RS_VLAN_MODE_QINQ, &qcfg);
    prep_vlan_members(&members, low_cvlan, ifindex);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(maps.vlan_map), &low_cvlan, &members, BPF_ANY));
    prep_vlan_members(&members, high_cvlan, ifindex);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(maps.vlan_map), &high_cvlan, &members, BPF_ANY));

    prep_ctx_single_ctag(&ctx, ifindex, low_cvlan);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    build_ctag_pkt(&pkt, low_cvlan, 0);
    memset(&out, 0, sizeof(out));
    RS_ASSERT_OK(run_qinq_out(prog, &pkt, sizeof(pkt), &out));
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, RS_ERROR_INVALID_VLAN);
    RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 1);
    RS_ASSERT_EQ(out_ctx.layers.vlan_ids[0], low_cvlan);
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, CTAG_L3_OFF);

    prep_ctx_single_ctag(&ctx, ifindex, high_cvlan);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    build_ctag_pkt(&pkt, high_cvlan, 0);
    memset(&out, 0, sizeof(out));
    RS_ASSERT_OK(run_qinq_out(prog, &pkt, sizeof(pkt), &out));
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, RS_ERROR_INVALID_VLAN);

    prep_ctx_single_ctag(&ctx, ifindex, zero_cvlan);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    build_ctag_pkt(&pkt, zero_cvlan, 0);
    memset(&out, 0, sizeof(out));
    RS_ASSERT_OK(run_qinq_out(prog, &pkt, sizeof(pkt), &out));
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, RS_ERROR_INVALID_VLAN);

    bpf_object__close(obj);
}

/* P3: single C-tag in range but the port is not a member of the C-VLAN
 * (VLAN unknown, or known with another port as member) -> drop, no push. */
RS_TEST(test_p3_single_ctag_not_member_drop)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct qinq_run_out out;
    struct rs_ctx ctx, out_ctx;
    struct rs_qinq_config qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };
    struct rs_vlan_members members;
    struct test_pkt_vlan_ipv4_tcp pkt;
    __u32 ifindex = 5;
    __u16 c_vlan = 50;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    setup_qinq_port(&maps, ifindex, RS_VLAN_MODE_QINQ, &qcfg);
    build_ctag_pkt(&pkt, c_vlan, 0);

    prep_ctx_single_ctag(&ctx, ifindex, c_vlan);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    memset(&out, 0, sizeof(out));
    RS_ASSERT_OK(run_qinq_out(prog, &pkt, sizeof(pkt), &out));
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, RS_ERROR_INVALID_VLAN);
    RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 1);

    prep_vlan_members(&members, c_vlan, 6);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(maps.vlan_map), &c_vlan, &members, BPF_ANY));

    prep_ctx_single_ctag(&ctx, ifindex, c_vlan);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    memset(&out, 0, sizeof(out));
    RS_ASSERT_OK(run_qinq_out(prog, &pkt, sizeof(pkt), &out));
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, RS_ERROR_INVALID_VLAN);
    RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 1);
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, CTAG_L3_OFF);

    bpf_object__close(obj);
}

/* P4: untagged (and other EtherType) frames on a QinQ port -> drop; untagged
 * customer frames are not auto-provisioned. */
RS_TEST(test_p4_untagged_on_qinq_port_drop)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct qinq_run_out out;
    struct rs_ctx ctx, out_ctx;
    struct rs_qinq_config qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };
    struct test_pkt_ipv4_tcp pkt;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    setup_qinq_port(&maps, 5, RS_VLAN_MODE_QINQ, &qcfg);

    prep_ctx_untagged(&ctx, 5);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    build_ipv4_tcp_pkt(&pkt, 0x0a000001U, 0x0a000002U, 12345, 80, 0);
    memset(&out, 0, sizeof(out));
    RS_ASSERT_OK(run_qinq_out(prog, &pkt, sizeof(pkt), &out));
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, RS_ERROR_INVALID_VLAN);
    RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 0);
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, UNTAG_L3_OFF);

    prep_ctx_untagged(&ctx, 5);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    pkt.eth.proto = htons(0x9100);
    memset(&out, 0, sizeof(out));
    RS_ASSERT_OK(run_qinq_out(prog, &pkt, sizeof(pkt), &out));
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, RS_ERROR_INVALID_VLAN);

    bpf_object__close(obj);
}

/* P5: already double-tagged and valid -> accepted without touching the frame
 * (regression guard for the pre-push behaviour covered by I1). */
RS_TEST(test_p5_double_tagged_unchanged)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct qinq_run_out out;
    struct rs_ctx ctx, out_ctx;
    struct rs_qinq_config qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };
    struct rs_vlan_members members;
    struct test_pkt_qinq_ipv4_tcp pkt;
    __u32 ifindex = 5;
    __u16 s_vlan = 200;
    __u16 c_vlan = 50;
    __u8 s_prio = 5;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    setup_qinq_port(&maps, ifindex, RS_VLAN_MODE_QINQ, &qcfg);
    prep_vlan_members(&members, c_vlan, ifindex);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(maps.vlan_map), &c_vlan, &members, BPF_ANY));

    prep_ctx(&ctx, ifindex);
    ctx.layers.vlan_depth = 2;
    ctx.layers.vlan_ids[0] = s_vlan;
    ctx.layers.vlan_ids[1] = c_vlan;
    ctx.layers.l3_offset = 22;
    ctx.layers.l4_offset = 42;
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));

    build_qinq_ipv4_tcp_pkt(&pkt, s_vlan, s_prio, c_vlan, 2, 0x0a000001U, 0x0a000002U, 12345, 80);

    memset(&out, 0, sizeof(out));
    RS_ASSERT_OK(run_qinq_out(prog, &pkt, sizeof(pkt), &out));
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));

    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.layers.vlan_ids[0], s_vlan);
    RS_ASSERT_EQ(out_ctx.layers.vlan_ids[1], c_vlan);
    RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 2);
    RS_ASSERT_EQ(out_ctx.ingress_vlan, c_vlan);
    RS_ASSERT_EQ(out_ctx.prio, s_prio);
    RS_ASSERT_EQ(out_ctx.error, 0);
    RS_ASSERT_EQ(out_ctx.drop_reason, 0);
    RS_ASSERT_EQ(out_ctx.call_depth, 1);
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, ctx.layers.l3_offset);
    RS_ASSERT_EQ(out_ctx.layers.l4_offset, ctx.layers.l4_offset);

    bpf_object__close(obj);
}

/* P6: non-QinQ port -> pass-through, no S-tag pushed even if a QinQ config
 * entry is still present for the port. */
RS_TEST(test_p6_non_qinq_port_no_push)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct qinq_run_out out;
    struct rs_ctx ctx, out_ctx;
    struct rs_qinq_config qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };
    struct test_pkt_vlan_ipv4_tcp pkt;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    setup_qinq_port(&maps, 5, RS_VLAN_MODE_ACCESS, NULL);
    prep_ctx_single_ctag(&ctx, 5, 100);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    build_ctag_pkt(&pkt, 100, 3);
    memset(&out, 0, sizeof(out));
    RS_ASSERT_OK(run_qinq_out(prog, &pkt, sizeof(pkt), &out));
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.error, 0);
    RS_ASSERT_EQ(out_ctx.drop_reason, 0);
    RS_ASSERT_EQ(out_ctx.call_depth, 1);
    RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 1);
    RS_ASSERT_EQ(out_ctx.layers.vlan_ids[0], 100);
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, CTAG_L3_OFF);

    setup_qinq_port(&maps, 5, RS_VLAN_MODE_TRUNK, &qcfg);
    prep_ctx_single_ctag(&ctx, 5, 100);
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
    memset(&out, 0, sizeof(out));
    RS_ASSERT_OK(run_qinq_out(prog, &pkt, sizeof(pkt), &out));
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.error, 0);
    RS_ASSERT_EQ(out_ctx.call_depth, 1);
    RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 1);

    bpf_object__close(obj);
}

/* P7: 0x8100 outer tag with two stacked C-tags (dispatcher depth 2) is not a
 * single customer tag -> drop, nothing pushed. */
RS_TEST(test_p7_stacked_ctags_drop)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct qinq_run_out out;
    struct rs_ctx ctx, out_ctx;
    struct rs_qinq_config qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };
    struct rs_vlan_members members;
    struct test_pkt_qinq_ipv4_tcp pkt;
    __u16 c1 = 50, c2 = 60;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    setup_qinq_port(&maps, 5, RS_VLAN_MODE_QINQ, &qcfg);
    prep_vlan_members(&members, c1, 5);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(maps.vlan_map), &c1, &members, BPF_ANY));

    build_qinq_ipv4_tcp_pkt(&pkt, c1, 0, c2, 0, 0x0a000001U, 0x0a000002U, 12345, 80);
    pkt.eth.proto = htons(0x8100);

    prep_ctx(&ctx, 5);
    ctx.layers.vlan_depth = 2;
    ctx.layers.vlan_ids[0] = c1;
    ctx.layers.vlan_ids[1] = c2;
    ctx.layers.l3_offset = 22;
    ctx.layers.l4_offset = 42;
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));

    memset(&out, 0, sizeof(out));
    RS_ASSERT_OK(run_qinq_out(prog, &pkt, sizeof(pkt), &out));
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
    RS_ASSERT_EQ(out_ctx.drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx.error, RS_ERROR_INVALID_VLAN);
    RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 2);
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, ctx.layers.l3_offset);

    bpf_object__close(obj);
}

/* P8: truncated single-tag frame (dispatcher says depth 1, tag bytes cut) ->
 * drop without a push, same silent-drop convention as I9. */
RS_TEST(test_p8_truncated_single_ctag_drop)
{
    struct bpf_object *obj;
    struct bpf_program *prog = NULL;
    struct qinq_maps maps;
    struct qinq_run_out out;
    struct rs_ctx ctx, out_ctx;
    struct rs_qinq_config qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };
    struct rs_vlan_members members;
    struct test_pkt_vlan_ipv4_tcp pkt;
    __u16 c_vlan = 50;
    __u32 len;

    obj = open_qinq_obj(&prog);
    if (!obj)
        return;

    if (find_qinq_maps(obj, &maps) != 0) {
        bpf_object__close(obj);
        return;
    }

    setup_qinq_port(&maps, 5, RS_VLAN_MODE_QINQ, &qcfg);
    prep_vlan_members(&members, c_vlan, 5);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(maps.vlan_map), &c_vlan, &members, BPF_ANY));
    build_ctag_pkt(&pkt, c_vlan, 0);

    /* BPF_PROG_TEST_RUN refuses XDP inputs shorter than the Ethernet header,
     * so the cuts start at 14: every truncation inside the C-tag. */
    for (len = sizeof(struct test_eth_hdr); len < CTAG_L3_OFF; len++) {
        prep_ctx_single_ctag(&ctx, 5, c_vlan);
        RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(maps.ctx_map), &ctx));
        memset(&out, 0, sizeof(out));
        RS_ASSERT_OK(run_qinq_out(prog, &pkt, len, &out));
        RS_ASSERT_EQ(out.retval, XDP_DROP);
        assert_packet_unchanged(&out, &pkt, len);
        RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(maps.ctx_map), &ctx, &out_ctx));
        RS_ASSERT_EQ(out_ctx.drop_reason, 0);
        RS_ASSERT_EQ(out_ctx.error, 0);
        RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 1);
        RS_ASSERT_EQ(out_ctx.layers.l3_offset, CTAG_L3_OFF);
    }

    bpf_object__close(obj);
}

RS_TEST_SUITE_BEGIN()
    ;
    if (argc < 2) {
        printf("Usage: %s <path_to_qinq.bpf.o>\n", argv[0]);
        return 1;
    }

    g_obj_path = argv[1];
    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

    RS_RUN_TEST(test_i1_valid_double_tag);
    RS_RUN_TEST(test_i2_outer_not_8021ad_drop);
    RS_RUN_TEST(test_i3_inner_not_8021q_drop);
    RS_RUN_TEST(test_i4_svlan_mismatch_drop);
    RS_RUN_TEST(test_i5_cvlan_out_of_range_drop);
    RS_RUN_TEST(test_i6_no_qinq_config_drop);
    RS_RUN_TEST(test_i7_cvlan_not_in_vlan_map_drop);
    RS_RUN_TEST(test_i8_non_qinq_port_passthrough);
    RS_RUN_TEST(test_i9_truncated_packet_drop);
    RS_RUN_TEST(test_p1_single_ctag_pushes_stag);
    RS_RUN_TEST(test_p1b_single_ctag_pcp7);
    RS_RUN_TEST(test_p2_single_ctag_out_of_range_drop);
    RS_RUN_TEST(test_p3_single_ctag_not_member_drop);
    RS_RUN_TEST(test_p4_untagged_on_qinq_port_drop);
    RS_RUN_TEST(test_p5_double_tagged_unchanged);
    RS_RUN_TEST(test_p6_non_qinq_port_no_push);
    RS_RUN_TEST(test_p7_stacked_ctags_drop);
    RS_RUN_TEST(test_p8_truncated_single_ctag_drop);

RS_TEST_SUITE_END()
