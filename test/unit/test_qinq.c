#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <linux/bpf.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

/* Real UAPI of the G3 maps (sdk/include is on the test include path): the
 * key/value layouts below are what qinq.bpf.o actually declares, so a drift
 * between the header and the BPF object fails the map shape assertions
 * instead of silently populating garbage. */
#include <rswitch_qinq_uapi.h>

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
    struct bpf_map *tpid_map;   /* rs_qinq_tpid_map: ifindex -> outer S-tag TPID */
    struct bpf_map *xlate_map;  /* rs_qinq_xlate_map: {ifindex, vid, dir, kind} -> new_vid */
    struct bpf_map *untag_map;  /* rs_qinq_untag_map: ifindex -> untagged provisioning (ABI 2.3) */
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

/* The dispatcher counts a tag in vlan_depth only when its VID is > 0, so a
 * VID-0 priority tag leaves depth 0 while still shifting the offsets by 4. */
static void prep_ctx_prio_tag(struct rs_ctx *ctx, __u32 ifindex)
{
    prep_ctx(ctx, ifindex);
    ctx->layers.vlan_depth = 0;
    ctx->layers.l3_offset = CTAG_L3_OFF;
    ctx->layers.l4_offset = CTAG_L4_OFF;
    ctx->layers.payload_offset = CTAG_PL_OFF;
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

static void assert_map_shape(struct bpf_map *map, enum bpf_map_type type,
                             __u32 key_size, __u32 value_size)
{
    struct bpf_map_info info;
    __u32 info_len = sizeof(info);

    RS_ASSERT(map != NULL);
    if (!map)
        return;

    memset(&info, 0, sizeof(info));
    RS_ASSERT_OK(bpf_obj_get_info_by_fd(bpf_map__fd(map), &info, &info_len));
    RS_ASSERT_EQ(info.type, type);
    RS_ASSERT_EQ(info.key_size, key_size);
    RS_ASSERT_EQ(info.value_size, value_size);
}

static int find_qinq_maps(struct bpf_object *obj, struct qinq_maps *m)
{
    m->ctx_map = bpf_object__find_map_by_name(obj, "rs_ctx_map");
    m->port_map = bpf_object__find_map_by_name(obj, "rs_port_config_map");
    m->vlan_map = bpf_object__find_map_by_name(obj, "rs_vlan_map");
    m->qinq_map = bpf_object__find_map_by_name(obj, "rs_qinq_config_map");
    m->tpid_map = bpf_object__find_map_by_name(obj, "rs_qinq_tpid_map");
    m->xlate_map = bpf_object__find_map_by_name(obj, "rs_qinq_xlate_map");
    m->untag_map = bpf_object__find_map_by_name(obj, "rs_qinq_untag_map");

    RS_ASSERT(m->ctx_map != NULL);
    RS_ASSERT(m->port_map != NULL);
    RS_ASSERT(m->vlan_map != NULL);
    RS_ASSERT(m->qinq_map != NULL);
    RS_ASSERT(m->tpid_map != NULL);
    RS_ASSERT(m->xlate_map != NULL);
    /* qinq owns rs_qinq_untag_map (it is the only object that defines it). */
    RS_ASSERT(m->untag_map != NULL);

    /* The G3 maps must match the shared UAPI layout the test writes. */
    assert_map_shape(m->qinq_map, BPF_MAP_TYPE_HASH, sizeof(__u32), sizeof(struct rs_qinq_config));
    assert_map_shape(m->tpid_map, BPF_MAP_TYPE_HASH, sizeof(__u32), sizeof(struct rs_qinq_tpid_cfg));
    assert_map_shape(m->xlate_map, BPF_MAP_TYPE_HASH, sizeof(struct rs_qinq_xlate_key),
                     sizeof(struct rs_qinq_xlate_val));
    assert_map_shape(m->untag_map, BPF_MAP_TYPE_HASH, sizeof(__u32), sizeof(struct rs_qinq_untag_cfg));

    return (m->ctx_map && m->port_map && m->vlan_map && m->qinq_map &&
            m->tpid_map && m->xlate_map && m->untag_map) ? 0 : -1;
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

/* ── G3 fixture: per-port outer TPID, ingress C-VLAN translation, ECN/PCP ──
 *
 * Every G3 test opens its own object, so the tpid/xlate maps start empty and
 * nothing leaks between cases. */

/* Default G3 QinQ config: S-VLAN 200, customer range 10..199. */
static const struct rs_qinq_config g3_qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };

struct qinq_fix {
    struct bpf_object *obj;
    struct bpf_program *prog;
    struct qinq_maps maps;
};

static int fix_open(struct qinq_fix *f)
{
    memset(f, 0, sizeof(*f));
    f->obj = open_qinq_obj(&f->prog);
    if (!f->obj)
        return -1;
    if (find_qinq_maps(f->obj, &f->maps) != 0) {
        bpf_object__close(f->obj);
        f->obj = NULL;
        return -1;
    }
    return 0;
}

static void fix_close(struct qinq_fix *f)
{
    if (f->obj)
        bpf_object__close(f->obj);
    f->obj = NULL;
}

static void fix_member(const struct qinq_fix *f, __u16 vlan_id, __u32 ifindex)
{
    struct rs_vlan_members members;

    prep_vlan_members(&members, vlan_id, ifindex);
    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(f->maps.vlan_map), &vlan_id, &members, BPF_ANY));
}

/* Adds a port to a VLAN that already has members (rs_vlan_map holds one
 * entry per VLAN, so fix_member() alone would drop the earlier ports). */
static void fix_member_add(const struct qinq_fix *f, __u16 vlan_id, __u32 ifindex)
{
    struct rs_vlan_members members;
    __u32 word_idx = ((ifindex - 1U) / 64U) & 3U;
    __u32 bit_idx = (ifindex - 1U) % 64U;
    int fd = bpf_map__fd(f->maps.vlan_map);

    memset(&members, 0, sizeof(members));
    if (bpf_map_lookup_elem(fd, &vlan_id, &members) != 0) {
        members.vlan_id = vlan_id;
        members.member_count = 0;
    }
    members.member_count++;
    members.tagged_members[word_idx] |= 1ULL << bit_idx;
    members.untagged_members[word_idx] |= 1ULL << bit_idx;
    RS_ASSERT_OK(bpf_map_update_elem(fd, &vlan_id, &members, BPF_ANY));
}

static void fix_tpid(const struct qinq_fix *f, __u32 ifindex, __u16 outer_tpid)
{
    struct rs_qinq_tpid_cfg cfg = { .outer_tpid = outer_tpid, .reserved = 0 };

    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(f->maps.tpid_map), &ifindex, &cfg, BPF_ANY));
}

static void fix_xlate(const struct qinq_fix *f, __u32 ifindex, __u16 vid, __u8 dir, __u8 kind,
                      __u16 new_vid)
{
    struct rs_qinq_xlate_key key = {
        .ifindex = ifindex,
        .vid     = vid,
        .dir     = dir,
        .kind    = kind,
    };
    struct rs_qinq_xlate_val val = { .new_vid = new_vid, .reserved = 0 };

    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(f->maps.xlate_map), &key, &val, BPF_ANY));
}

static void fix_untag(const struct qinq_fix *f, __u32 ifindex, __u16 c_vlan, __u8 pcp, __u8 dei)
{
    struct rs_qinq_untag_cfg cfg = { .c_vlan = c_vlan, .pcp = pcp, .dei = dei, .reserved = 0 };

    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(f->maps.untag_map), &ifindex, &cfg, BPF_ANY));
}

/* Offsets the dispatcher records for an 802.1ad frame: eth(14)+2 tags(8)=22
 * -> L3, +20 -> L4, +20 -> payload. */
static void prep_ctx_double_tag(struct rs_ctx *ctx, __u32 ifindex, __u16 s_vlan, __u16 c_vlan)
{
    prep_ctx(ctx, ifindex);
    ctx->layers.vlan_depth = 2;
    ctx->layers.vlan_ids[0] = s_vlan;
    ctx->layers.vlan_ids[1] = c_vlan;
    ctx->layers.l3_offset = 22;
    ctx->layers.l4_offset = 42;
    ctx->layers.payload_offset = 62;
}

/* Seeds every per-CPU ctx with *ctx, runs the program and hands back the
 * resulting frame plus the per-CPU ctx slot the program modified. */
static void fix_run(const struct qinq_fix *f, const struct rs_ctx *ctx,
                    const void *pkt, __u32 len, struct qinq_run_out *out, struct rs_ctx *out_ctx)
{
    memset(out, 0, sizeof(*out));
    RS_ASSERT_OK(update_percpu_ctx(bpf_map__fd(f->maps.ctx_map), ctx));
    RS_ASSERT_OK(run_qinq_out(f->prog, pkt, len, out));
    RS_ASSERT_OK(lookup_percpu_ctx_modified(bpf_map__fd(f->maps.ctx_map), ctx, out_ctx));
}

static __u16 qinq_tci(__u8 pcp, __u8 dei, __u16 vid)
{
    return (__u16)(((__u16)(pcp & 7) << 13) | ((__u16)(dei & 1) << 12) | (vid & 0x0fff));
}

static __u8 tci_pcp(__u16 tci)
{
    return (__u8)((tci >> 13) & 7);
}

static __u8 tci_dei(__u16 tci)
{
    return (__u8)((tci >> 12) & 1);
}

static __u16 tci_vid(__u16 tci)
{
    return (__u16)(tci & 0x0fff);
}

/* Double-tagged frame with an arbitrary outer TPID and explicit PCP/DEI. */
static void build_qinq_pkt_tci(struct test_pkt_qinq_ipv4_tcp *pkt, __u16 outer_tpid,
                               __u16 s_vlan, __u8 s_pcp, __u8 s_dei,
                               __u16 c_vlan, __u8 c_pcp, __u8 c_dei)
{
    build_qinq_ipv4_tcp_pkt(pkt, s_vlan, s_pcp, c_vlan, c_pcp, 0x0a000001U, 0x0a000002U, 12345, 80);
    pkt->eth.proto = htons(outer_tpid);
    pkt->outer_vlan.tci = htons(qinq_tci(s_pcp, s_dei, s_vlan));
    pkt->inner_vlan.tci = htons(qinq_tci(c_pcp, c_dei, c_vlan));
}

/* Single 802.1Q C-tag with explicit PCP/DEI. */
static void build_ctag_pkt_tci(struct test_pkt_vlan_ipv4_tcp *pkt, __u16 c_vlan, __u8 c_pcp, __u8 c_dei)
{
    build_vlan_ipv4_tcp_pkt(pkt, c_vlan, 0x0a000001U, 0x0a000002U, 12345, 80);
    pkt->vlan.tci = htons(qinq_tci(c_pcp, c_dei, c_vlan));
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

/* P4: untagged (and other EtherType) frames on a QinQ port without an
 * rs_qinq_untag_map entry -> drop; provisioning is opt-in per port (U1). */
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

/* Frame Case B hands to the next stage: MACs, pushed S-tag [tpid, s_tci], the
 * customer tag [0x8100, c_tci], then the input from its encapsulated proto on. */
static void assert_pushed_frame(const struct qinq_run_out *out,
                                const struct test_pkt_vlan_ipv4_tcp *pkt,
                                __u16 tpid, __u16 s_tci, __u16 c_tci)
{
    RS_ASSERT_EQ(out->data_size_out, (__u32)sizeof(*pkt) + 4);
    RS_ASSERT(memcmp(out->data, pkt->eth.dst, TEST_ETH_ALEN) == 0);
    RS_ASSERT(memcmp(out->data + TEST_ETH_ALEN, pkt->eth.src, TEST_ETH_ALEN) == 0);
    RS_ASSERT_EQ(rd_be16(out->data + 12), tpid);
    RS_ASSERT_EQ(rd_be16(out->data + 14), s_tci);
    RS_ASSERT_EQ(rd_be16(out->data + 16), 0x8100);
    RS_ASSERT_EQ(rd_be16(out->data + 18), c_tci);
    RS_ASSERT(memcmp(out->data + 20, (const unsigned char *)pkt + 16, sizeof(*pkt) - 16) == 0);
}

static void assert_accepted_double_tag(const struct rs_ctx *out_ctx, __u16 s_vlan, __u16 c_vlan,
                                       __u8 prio)
{
    RS_ASSERT_EQ(out_ctx->error, 0);
    RS_ASSERT_EQ(out_ctx->drop_reason, 0);
    RS_ASSERT_EQ(out_ctx->layers.vlan_depth, 2);
    RS_ASSERT_EQ(out_ctx->layers.vlan_ids[0], s_vlan);
    RS_ASSERT_EQ(out_ctx->layers.vlan_ids[1], c_vlan);
    RS_ASSERT_EQ(out_ctx->ingress_vlan, c_vlan);
    RS_ASSERT_EQ(out_ctx->prio, prio);
    RS_ASSERT_EQ(out_ctx->call_depth, 1);
}

static void assert_vlan_filter_drop(const struct rs_ctx *out_ctx)
{
    RS_ASSERT_EQ(out_ctx->drop_reason, RS_DROP_VLAN_FILTER);
    RS_ASSERT_EQ(out_ctx->error, RS_ERROR_INVALID_VLAN);
    RS_ASSERT_EQ(out_ctx->ingress_vlan, 0);
}

/* ── G3-A: per-port outer TPID (rs_qinq_tpid_map) ──────────────────────── */

/* A1: no rs_qinq_tpid_map entry => 0x88A8 only: a 0x9100+0x8100 frame is a
 * VLAN filter miss, the same frame with 0x88A8 is accepted. */
RS_TEST(test_a1_default_tpid_rejects_9100)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 50, 5);
    prep_ctx_double_tag(&ctx, 5, 200, 50);

    build_qinq_pkt_tci(&pkt, 0x9100, 200, 5, 0, 50, 2, 0);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);
    RS_ASSERT_EQ(out_ctx.prio, 0);

    build_qinq_pkt_tci(&pkt, 0x88A8, 200, 5, 0, 50, 2, 0);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_accepted_double_tag(&out_ctx, 200, 50, 5);

    fix_close(&f);
}

/* A2: rs_qinq_tpid_map[port] = 0x9100 => Case A accepts 0x9100+0x8100 and
 * rejects the 0x88A8+0x8100 frame the default would take. */
RS_TEST(test_a2_tpid_9100_case_a_accept_and_reject)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 50, 5);
    fix_tpid(&f, 5, RS_QINQ_TPID_9100);
    prep_ctx_double_tag(&ctx, 5, 200, 50);

    build_qinq_pkt_tci(&pkt, 0x9100, 200, 5, 1, 50, 2, 0);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_accepted_double_tag(&out_ctx, 200, 50, 5);

    build_qinq_pkt_tci(&pkt, 0x88A8, 200, 5, 1, 50, 2, 0);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);
    RS_ASSERT_EQ(out_ctx.prio, 0);

    fix_close(&f);
}

/* A3: configured 0x9200 => Case A accepts 0x9200+0x8100 only (0x9100 and
 * 0x88A8 outers are rejected), S-VID/C-VID checks unchanged. */
RS_TEST(test_a3_tpid_9200_case_a_accept_and_reject)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 50, 5);
    fix_tpid(&f, 5, RS_QINQ_TPID_9200);
    prep_ctx_double_tag(&ctx, 5, 200, 50);

    build_qinq_pkt_tci(&pkt, 0x9200, 200, 4, 0, 50, 2, 0);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_accepted_double_tag(&out_ctx, 200, 50, 4);

    build_qinq_pkt_tci(&pkt, 0x9100, 200, 4, 0, 50, 2, 0);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    build_qinq_pkt_tci(&pkt, 0x88A8, 200, 4, 0, 50, 2, 0);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    /* The S-VID / inner-TPID / range checks still apply under 0x9200. */
    build_qinq_pkt_tci(&pkt, 0x9200, 300, 4, 0, 50, 2, 0);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    build_qinq_pkt_tci(&pkt, 0x9200, 200, 4, 0, 50, 2, 0);
    pkt.outer_vlan.encap_proto = htons(0x88A8);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    fix_close(&f);
}

/* Case B with rs_qinq_tpid_map[port] = tpid: the pushed outer tag carries
 * that TPID, the customer tag stays 0x8100 with its PCP/DEI, S PCP = C PCP. */
static void check_case_b_push_tpid(struct qinq_fix *f, __u16 tpid)
{
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_vlan_ipv4_tcp pkt;

    build_ctag_pkt_tci(&pkt, 10, 3, 1);
    prep_ctx_single_ctag(&ctx, 5, 10);
    ctx.prio = 0xFF;
    fix_run(f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);

    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_pushed_frame(&out, &pkt, tpid, qinq_tci(3, 0, 200), qinq_tci(3, 1, 10));
    RS_ASSERT_EQ(out_ctx.prio, 3);
    assert_accepted_double_tag(&out_ctx, 200, 10, 3);
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, ctx.layers.l3_offset + 4);
    RS_ASSERT_EQ(out_ctx.modified, 0);
}

/* A4: configured 0x9100 => Case B pushes an outer 0x9100 tag before the
 * unchanged 0x8100 customer tag. */
RS_TEST(test_a4_case_b_pushes_9100)
{
    struct qinq_fix f;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 10, 5);
    fix_tpid(&f, 5, RS_QINQ_TPID_9100);
    check_case_b_push_tpid(&f, RS_QINQ_TPID_9100);
    fix_close(&f);
}

/* A5: configured 0x9200 => Case B pushes an outer 0x9200 tag. */
RS_TEST(test_a5_case_b_pushes_9200)
{
    struct qinq_fix f;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 10, 5);
    fix_tpid(&f, 5, RS_QINQ_TPID_9200);
    check_case_b_push_tpid(&f, RS_QINQ_TPID_9200);
    fix_close(&f);
}

/* A6: an entry with outer_tpid == 0 means the 0x88A8 default, not "reject
 * everything": Case A takes 0x88A8 and drops 0x9100, Case B pushes 0x88A8. */
RS_TEST(test_a6_tpid_zero_entry_means_default)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 10, 5);
    fix_member(&f, 50, 5);
    fix_tpid(&f, 5, 0);
    prep_ctx_double_tag(&ctx, 5, 200, 50);

    build_qinq_pkt_tci(&pkt, 0x88A8, 200, 5, 0, 50, 2, 0);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_accepted_double_tag(&out_ctx, 200, 50, 5);

    build_qinq_pkt_tci(&pkt, 0x9100, 200, 5, 0, 50, 2, 0);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    check_case_b_push_tpid(&f, RS_QINQ_TPID_DEFAULT);
    fix_close(&f);
}

/* A7: the TPID is per port: port 5 on 0x9100, port 6 left at the default
 * rejects the 0x9100 frame and takes 0x88A8. */
RS_TEST(test_a7_tpid_is_per_port)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    setup_qinq_port(&f.maps, 6, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 50, 5);
    fix_member_add(&f, 50, 6);
    fix_tpid(&f, 5, RS_QINQ_TPID_9100);
    prep_ctx_double_tag(&ctx, 6, 200, 50);

    build_qinq_pkt_tci(&pkt, 0x9100, 200, 5, 0, 50, 2, 0);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    build_qinq_pkt_tci(&pkt, 0x88A8, 200, 5, 0, 50, 2, 0);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_accepted_double_tag(&out_ctx, 200, 50, 5);
    RS_ASSERT_EQ(out_ctx.ifindex, 6);

    fix_close(&f);
}

/* A8: with a configured 0x9100 TPID, every cut inside the outer (14..17) or
 * inner (18..21) tag drops silently: no filter-miss telemetry, no ctx update
 * and the frame handed back untouched. */
RS_TEST(test_a8_truncated_custom_tpid_drops_safely)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt;
    __u32 len;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 50, 5);
    fix_tpid(&f, 5, RS_QINQ_TPID_9100);
    build_qinq_pkt_tci(&pkt, 0x9100, 200, 5, 0, 50, 2, 0);

    for (len = sizeof(struct test_eth_hdr); len < 22; len++) {
        prep_ctx_double_tag(&ctx, 5, 200, 50);
        fix_run(&f, &ctx, &pkt, len, &out, &out_ctx);
        RS_ASSERT_EQ(out.retval, XDP_DROP);
        assert_packet_unchanged(&out, &pkt, len);
        RS_ASSERT_EQ(out_ctx.drop_reason, 0);
        RS_ASSERT_EQ(out_ctx.error, 0);
        RS_ASSERT_EQ(out_ctx.ingress_vlan, 0);
        RS_ASSERT_EQ(out_ctx.prio, 0);
        RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 2);
        RS_ASSERT_EQ(out_ctx.layers.l3_offset, ctx.layers.l3_offset);
    }

    fix_close(&f);
}

/* ── G3-B: ingress C-VLAN translation (rs_qinq_xlate_map, INGRESS dir) ─── */

/* B1: no entry => identity: Case A keeps the inner VID, Case B pushes with
 * the wire VID. */
RS_TEST(test_b1_no_xlate_entry_is_identity)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt_a;
    struct test_pkt_vlan_ipv4_tcp pkt_b;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 10, 5);

    build_qinq_pkt_tci(&pkt_a, 0x88A8, 200, 5, 0, 10, 3, 1);
    prep_ctx_double_tag(&ctx, 5, 200, 10);
    fix_run(&f, &ctx, &pkt_a, sizeof(pkt_a), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt_a, sizeof(pkt_a));
    assert_accepted_double_tag(&out_ctx, 200, 10, 5);

    build_ctag_pkt_tci(&pkt_b, 10, 3, 1);
    prep_ctx_single_ctag(&ctx, 5, 10);
    fix_run(&f, &ctx, &pkt_b, sizeof(pkt_b), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_pushed_frame(&out, &pkt_b, 0x88A8, qinq_tci(3, 0, 200), qinq_tci(3, 1, 10));
    assert_accepted_double_tag(&out_ctx, 200, 10, 3);

    fix_close(&f);
}

/* B2: Case B with 10->100: the S-tag is pushed, the customer VID becomes 100
 * with its PCP/DEI kept, and the ctx records the internal VID. */
RS_TEST(test_b2_case_b_translate_rewrites_c_vid)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_vlan_ipv4_tcp pkt;
    __u16 c_tci;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 100, 5);
    fix_xlate(&f, 5, 10, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C, 100);

    build_ctag_pkt_tci(&pkt, 10, 2, 1);
    prep_ctx_single_ctag(&ctx, 5, 10);
    ctx.prio = 0xFF;
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);

    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_pushed_frame(&out, &pkt, 0x88A8, qinq_tci(2, 0, 200), qinq_tci(2, 1, 100));
    c_tci = rd_be16(out.data + 18);
    RS_ASSERT_EQ(tci_vid(c_tci), 100);
    RS_ASSERT_EQ(tci_pcp(c_tci), 2);
    RS_ASSERT_EQ(tci_dei(c_tci), 1);
    RS_ASSERT_NE(c_tci, ntohs(pkt.vlan.tci));
    assert_accepted_double_tag(&out_ctx, 200, 100, 2);
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, ctx.layers.l3_offset + 4);

    fix_close(&f);
}

/* B3: Case A with 10->100: only the inner VID is rewritten (in place, PCP
 * 3/DEI 1 kept); outer tag and payload are byte-identical to the input. */
RS_TEST(test_b3_case_a_translate_rewrites_inner_vid)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt;
    __u16 c_tci;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 100, 5);
    fix_xlate(&f, 5, 10, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C, 100);

    build_qinq_pkt_tci(&pkt, 0x88A8, 200, 5, 1, 10, 3, 1);
    prep_ctx_double_tag(&ctx, 5, 200, 10);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);

    RS_ASSERT_EQ(out.retval, XDP_DROP);
    RS_ASSERT_EQ(out.data_size_out, (__u32)sizeof(pkt));
    /* Everything up to the inner TCI (offset 18) is untouched. */
    RS_ASSERT(memcmp(out.data, &pkt, 18) == 0);
    c_tci = rd_be16(out.data + 18);
    RS_ASSERT_EQ(tci_vid(c_tci), 100);
    RS_ASSERT_EQ(tci_pcp(c_tci), 3);
    RS_ASSERT_EQ(tci_dei(c_tci), 1);
    RS_ASSERT(memcmp(out.data + 20, (const unsigned char *)&pkt + 20, sizeof(pkt) - 20) == 0);
    assert_accepted_double_tag(&out_ctx, 200, 100, 5);
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, ctx.layers.l3_offset);

    fix_close(&f);
}

/* B4: membership is checked on the internal VID: with 10->100 and only VLAN
 * 10 configured, both cases drop; configuring VLAN 100 admits them. */
RS_TEST(test_b4_membership_checked_on_internal_vid)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt_a;
    struct test_pkt_vlan_ipv4_tcp pkt_b;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 10, 5);
    fix_xlate(&f, 5, 10, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C, 100);
    build_qinq_pkt_tci(&pkt_a, 0x88A8, 200, 5, 0, 10, 3, 1);
    build_ctag_pkt_tci(&pkt_b, 10, 3, 1);

    prep_ctx_double_tag(&ctx, 5, 200, 10);
    fix_run(&f, &ctx, &pkt_a, sizeof(pkt_a), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt_a, sizeof(pkt_a));
    assert_vlan_filter_drop(&out_ctx);
    RS_ASSERT(memcmp(out.data, &pkt_a, sizeof(pkt_a)) == 0);

    prep_ctx_single_ctag(&ctx, 5, 10);
    fix_run(&f, &ctx, &pkt_b, sizeof(pkt_b), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt_b, sizeof(pkt_b));
    assert_vlan_filter_drop(&out_ctx);

    fix_member(&f, 100, 5);

    prep_ctx_double_tag(&ctx, 5, 200, 10);
    fix_run(&f, &ctx, &pkt_a, sizeof(pkt_a), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_accepted_double_tag(&out_ctx, 200, 100, 5);
    RS_ASSERT_EQ(rd_be16(out.data + 18), qinq_tci(3, 1, 100));

    prep_ctx_single_ctag(&ctx, 5, 10);
    fix_run(&f, &ctx, &pkt_b, sizeof(pkt_b), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_pushed_frame(&out, &pkt_b, 0x88A8, qinq_tci(3, 0, 200), qinq_tci(3, 1, 100));
    assert_accepted_double_tag(&out_ctx, 200, 100, 3);

    fix_close(&f);
}

/* B5: the C-range is checked on the wire VID before translation: 5->100
 * with VLAN 100 configured still drops because wire VID 5 is below 10. */
RS_TEST(test_b5_range_checked_on_wire_vid)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt_a;
    struct test_pkt_vlan_ipv4_tcp pkt_b;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 100, 5);
    fix_xlate(&f, 5, 5, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C, 100);
    build_qinq_pkt_tci(&pkt_a, 0x88A8, 200, 5, 0, 5, 3, 1);
    build_ctag_pkt_tci(&pkt_b, 5, 3, 1);

    prep_ctx_double_tag(&ctx, 5, 200, 5);
    fix_run(&f, &ctx, &pkt_a, sizeof(pkt_a), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt_a, sizeof(pkt_a));
    assert_vlan_filter_drop(&out_ctx);

    prep_ctx_single_ctag(&ctx, 5, 5);
    fix_run(&f, &ctx, &pkt_b, sizeof(pkt_b), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt_b, sizeof(pkt_b));
    assert_vlan_filter_drop(&out_ctx);

    fix_close(&f);
}

/* B6: an in-range wire VID translated to a VID outside the C-range is
 * admitted when the port is a member of the internal VLAN: the range applies
 * to the wire VID only (see B5), membership is the only internal check. */
RS_TEST(test_b6_internal_vid_outside_range_admitted_with_membership)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_vlan_ipv4_tcp pkt;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 250, 5);
    fix_xlate(&f, 5, 150, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C, 250);

    build_ctag_pkt_tci(&pkt, 150, 0, 0);
    prep_ctx_single_ctag(&ctx, 5, 150);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);

    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_pushed_frame(&out, &pkt, 0x88A8, qinq_tci(0, 0, 200), qinq_tci(0, 0, 250));
    assert_accepted_double_tag(&out_ctx, 200, 250, 0);

    fix_close(&f);
}

/* B7: the lookup is keyed on ifindex, dir and kind: an EGRESS entry for this
 * port, an INGRESS entry of another port and a non-C kind never apply. */
RS_TEST(test_b7_xlate_lookup_keyed_on_dir_ifindex_kind)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt_a;
    struct test_pkt_vlan_ipv4_tcp pkt_b;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    setup_qinq_port(&f.maps, 6, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 10, 5);
    fix_member_add(&f, 10, 6);
    fix_xlate(&f, 5, 10, RS_QINQ_XLATE_EGRESS, RS_QINQ_XLATE_C, 777);
    fix_xlate(&f, 6, 10, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C, 888);
    fix_xlate(&f, 5, 10, RS_QINQ_XLATE_INGRESS, 1, 999);
    build_qinq_pkt_tci(&pkt_a, 0x88A8, 200, 5, 0, 10, 3, 1);
    build_ctag_pkt_tci(&pkt_b, 10, 3, 1);

    prep_ctx_double_tag(&ctx, 5, 200, 10);
    fix_run(&f, &ctx, &pkt_a, sizeof(pkt_a), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt_a, sizeof(pkt_a));
    assert_accepted_double_tag(&out_ctx, 200, 10, 5);

    prep_ctx_single_ctag(&ctx, 5, 10);
    fix_run(&f, &ctx, &pkt_b, sizeof(pkt_b), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_pushed_frame(&out, &pkt_b, 0x88A8, qinq_tci(3, 0, 200), qinq_tci(3, 1, 10));
    assert_accepted_double_tag(&out_ctx, 200, 10, 3);

    fix_close(&f);
}

/* B8: a new_vid no port can be a member of (0, 4095) fails closed through
 * the membership lookup instead of admitting the frame. */
RS_TEST(test_b8_bogus_new_vid_drops)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_vlan_ipv4_tcp pkt;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 10, 5);
    build_ctag_pkt_tci(&pkt, 10, 3, 1);

    fix_xlate(&f, 5, 10, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C, 0);
    prep_ctx_single_ctag(&ctx, 5, 10);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    fix_xlate(&f, 5, 10, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C, 4095);
    prep_ctx_single_ctag(&ctx, 5, 10);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    fix_close(&f);
}

/* ── G3-C: ctx->prio / ctx->ecn ────────────────────────────────────────── */

/* C1: Case A with outer PCP 5/DEI 1 over a dispatcher-set ctx (prio = 0xFF
 * sentinel, IP ECN 2): prio becomes the outer PCP, ECN/DSCP are untouched
 * and so is the frame. */
RS_TEST(test_c1_case_a_outer_prio_ecn_kept)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 50, 5);

    build_qinq_pkt_tci(&pkt, 0x88A8, 200, 5, 1, 50, 0, 0);
    prep_ctx_double_tag(&ctx, 5, 200, 50);
    ctx.prio = 0xFF;
    ctx.ecn = 2;
    ctx.dscp = 0x2A;
    ctx.traffic_class = 3;
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);

    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_accepted_double_tag(&out_ctx, 200, 50, 5);
    RS_ASSERT_EQ(out_ctx.ecn, 2);
    RS_ASSERT_EQ(out_ctx.dscp, 0x2A);
    RS_ASSERT_EQ(out_ctx.traffic_class, 3);

    fix_close(&f);
}

/* C2: Case B with C PCP 2/DEI 1 over ctx prio 0xFF / ECN 2: S-tag gets PCP 2
 * / DEI 0, the C-tag keeps 2/1, ctx->prio is 2 and ECN stays 2. */
RS_TEST(test_c2_case_b_c_prio_to_s_prio_ecn_kept)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_vlan_ipv4_tcp pkt;
    __u16 s_tci, c_tci;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 10, 5);

    build_ctag_pkt_tci(&pkt, 10, 2, 1);
    prep_ctx_single_ctag(&ctx, 5, 10);
    ctx.prio = 0xFF;
    ctx.ecn = 2;
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);

    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_pushed_frame(&out, &pkt, 0x88A8, qinq_tci(2, 0, 200), qinq_tci(2, 1, 10));
    s_tci = rd_be16(out.data + 14);
    c_tci = rd_be16(out.data + 18);
    RS_ASSERT_EQ(tci_pcp(s_tci), 2);
    RS_ASSERT_EQ(tci_dei(s_tci), 0);
    RS_ASSERT_EQ(tci_pcp(c_tci), 2);
    RS_ASSERT_EQ(tci_dei(c_tci), 1);
    assert_accepted_double_tag(&out_ctx, 200, 10, 2);
    RS_ASSERT_EQ(out_ctx.ecn, 2);

    /* C PCP 0 must yield S PCP 0 and ctx->prio 0, never the 0xFF sentinel
     * (which would read as PCP 7 once masked). */
    build_ctag_pkt_tci(&pkt, 10, 0, 0);
    prep_ctx_single_ctag(&ctx, 5, 10);
    ctx.prio = 0xFF;
    ctx.ecn = 2;
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_pushed_frame(&out, &pkt, 0x88A8, qinq_tci(0, 0, 200), qinq_tci(0, 0, 10));
    assert_accepted_double_tag(&out_ctx, 200, 10, 0);
    RS_ASSERT_EQ(out_ctx.ecn, 2);

    fix_close(&f);
}

/* ── G5: untagged / VID-0 priority-tag provisioning (rs_qinq_untag_map) ── */

/* Config of the U tests: S-VLAN 200, customer range 10..99. */
static const struct rs_qinq_config u_qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 99, .pad = 0 };

/* Untagged frame as Case U hands it on: MACs, [tpid, s_tci], the built C-tag
 * [0x8100, c_tci, original EtherType], then the input from its EtherType
 * field on (8 bytes more than the input). */
static void assert_provisioned_frame(const struct qinq_run_out *out,
                                     const unsigned char *pkt, __u32 pkt_len,
                                     __u16 tpid, __u16 s_tci, __u16 c_tci)
{
    RS_ASSERT_EQ(out->data_size_out, pkt_len + 8);
    RS_ASSERT(memcmp(out->data, pkt, 2 * TEST_ETH_ALEN) == 0);
    RS_ASSERT_EQ(rd_be16(out->data + 12), tpid);
    RS_ASSERT_EQ(rd_be16(out->data + 14), s_tci);
    RS_ASSERT_EQ(rd_be16(out->data + 16), 0x8100);
    RS_ASSERT_EQ(rd_be16(out->data + 18), c_tci);
    RS_ASSERT_EQ(rd_be16(out->data + 20), rd_be16(pkt + 12));
    RS_ASSERT(memcmp(out->data + 22, pkt + 14, pkt_len - 14) == 0);
}

/* Port 5 provisioned with (c_vlan, pcp, dei) receives an untagged IPv4/TCP
 * frame over a dispatcher-like ctx with the 0xFF priority sentinel: the
 * frame must come back double-tagged with the S-tag [tpid, s_vlan, pcp, 0]
 * and the C-tag [0x8100, exp_c_vid, pcp, dei]. */
static void check_untagged_provision(struct qinq_fix *f, __u16 s_vlan, __u16 c_vlan,
                                     __u8 pcp, __u8 dei, __u16 tpid, __u16 exp_c_vid)
{
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_ipv4_tcp pkt;

    fix_untag(f, 5, c_vlan, pcp, dei);
    build_ipv4_tcp_pkt(&pkt, 0x0a000001U, 0x0a000002U, 12345, 80, 0);
    prep_ctx_untagged(&ctx, 5);
    ctx.prio = 0xFF;
    ctx.ecn = 2;
    fix_run(f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);

    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_provisioned_frame(&out, (const unsigned char *)&pkt, sizeof(pkt), tpid,
                             qinq_tci(pcp, 0, s_vlan), qinq_tci(pcp, dei, exp_c_vid));
    assert_accepted_double_tag(&out_ctx, s_vlan, exp_c_vid, pcp);
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, UNTAG_L3_OFF + 8);
    RS_ASSERT_EQ(out_ctx.layers.l4_offset, UNTAG_L4_OFF + 8);
    RS_ASSERT_EQ(out_ctx.layers.payload_offset, UNTAG_PL_OFF + 8);
    RS_ASSERT_EQ(out_ctx.modified, 0);
    RS_ASSERT_EQ(out_ctx.ecn, 2);
}

/* Port 5 provisioned with (c_vlan, pcp, dei) receives a VID-0 priority tag
 * carrying (pcp, dei): the received tag is reused as the C-tag (VID becomes
 * exp_c_vid, PCP/DEI stay) and an S-tag with PCP = pcp / DEI = 0 is pushed;
 * the entry's PCP/DEI never reach the frame. */
static void check_priority_tag_provision(struct qinq_fix *f, __u16 s_vlan, __u16 c_vlan,
                                         __u8 pcp, __u8 dei, __u16 tpid, __u16 exp_c_vid)
{
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_vlan_ipv4_tcp pkt;

    fix_untag(f, 5, c_vlan, 3, 1);
    build_ctag_pkt_tci(&pkt, 0, pcp, dei);
    prep_ctx_prio_tag(&ctx, 5);
    ctx.prio = 0xFF;
    fix_run(f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);

    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_pushed_frame(&out, &pkt, tpid, qinq_tci(pcp, 0, s_vlan), qinq_tci(pcp, dei, exp_c_vid));
    assert_accepted_double_tag(&out_ctx, s_vlan, exp_c_vid, pcp);
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, ctx.layers.l3_offset + 4);
    RS_ASSERT_EQ(out_ctx.layers.l4_offset, ctx.layers.l4_offset + 4);
    RS_ASSERT_EQ(out_ctx.layers.payload_offset, ctx.layers.payload_offset + 4);
    RS_ASSERT_EQ(out_ctx.modified, 0);
}

/* Case U frames (untagged and VID-0 priority-tagged) that are not provisioned
 * take the default path: VLAN filter miss, frame and ctx left untouched. */
static void check_untagged_still_drops(struct qinq_fix *f, __u32 ifindex,
                                       const struct test_pkt_ipv4_tcp *pkt_untagged,
                                       const struct test_pkt_vlan_ipv4_tcp *pkt_prio)
{
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;

    prep_ctx_untagged(&ctx, ifindex);
    fix_run(f, &ctx, pkt_untagged, sizeof(*pkt_untagged), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, pkt_untagged, sizeof(*pkt_untagged));
    assert_vlan_filter_drop(&out_ctx);
    RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 0);
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, UNTAG_L3_OFF);

    prep_ctx_prio_tag(&ctx, ifindex);
    fix_run(f, &ctx, pkt_prio, sizeof(*pkt_prio), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, pkt_prio, sizeof(*pkt_prio));
    assert_vlan_filter_drop(&out_ctx);
    RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 0);
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, CTAG_L3_OFF);
}

/* U1: untagged IPv4 frame on a provisioned port -> double-tagged: S-tag
 * (default 0x88A8, VID = s_vlan, PCP = the entry's PCP, DEI = 0) in front of
 * a new 0x8100 C-tag (VID = the entry's C-VLAN, PCP/DEI = the entry's);
 * EtherType and payload untouched, ctx records both tags and offsets +8. */
RS_TEST(test_u1_untagged_provisioned_double_tag)
{
    struct qinq_fix f;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &u_qcfg);
    fix_member(&f, 10, 5);
    check_untagged_provision(&f, 200, 10, 3, 1, RS_QINQ_TPID_DEFAULT, 10);
    fix_close(&f);
}

/* U2: the frame carries no PCP/DEI, so both come from the entry, including
 * 0/0 (the 0xFF ctx sentinel must not surface as PCP 7) and 7/1. */
RS_TEST(test_u2_untagged_pcp_dei_from_entry)
{
    struct qinq_fix f;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &u_qcfg);
    fix_member(&f, 20, 5);
    check_untagged_provision(&f, 200, 20, 0, 0, RS_QINQ_TPID_DEFAULT, 20);
    check_untagged_provision(&f, 200, 20, 7, 1, RS_QINQ_TPID_DEFAULT, 20);
    fix_close(&f);
}

/* U3: the pushed S-tag carries the per-port TPID (rs_qinq_tpid_map), and an
 * entry of 0 means the 0x88A8 default. */
RS_TEST(test_u3_untagged_uses_port_tpid)
{
    struct qinq_fix f;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &u_qcfg);
    fix_member(&f, 10, 5);

    fix_tpid(&f, 5, RS_QINQ_TPID_9100);
    check_untagged_provision(&f, 200, 10, 3, 1, RS_QINQ_TPID_9100, 10);
    fix_tpid(&f, 5, RS_QINQ_TPID_9200);
    check_untagged_provision(&f, 200, 10, 3, 1, RS_QINQ_TPID_9200, 10);
    fix_tpid(&f, 5, 0);
    check_untagged_provision(&f, 200, 10, 3, 1, RS_QINQ_TPID_DEFAULT, 10);
    fix_close(&f);
}

/* U4: VID-0 priority tag on a provisioned port: received PCP/DEI are kept on
 * the C-tag and the PCP is copied to the pushed S-tag (DEI 0); the entry's
 * PCP/DEI (3/1) do not override them. PCP 0 stays 0, never the sentinel. */
RS_TEST(test_u4_priority_tag_keeps_received_pcp_dei)
{
    struct qinq_fix f;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &u_qcfg);
    fix_member(&f, 10, 5);

    check_priority_tag_provision(&f, 200, 10, 5, 1, RS_QINQ_TPID_DEFAULT, 10);
    check_priority_tag_provision(&f, 200, 10, 0, 0, RS_QINQ_TPID_DEFAULT, 10);
    check_priority_tag_provision(&f, 200, 10, 7, 0, RS_QINQ_TPID_DEFAULT, 10);
    fix_tpid(&f, 5, RS_QINQ_TPID_9100);
    check_priority_tag_provision(&f, 200, 10, 5, 1, RS_QINQ_TPID_9100, 10);
    fix_close(&f);
}

/* U5: Case U is not limited to IPv4: an untagged ARP frame is provisioned the
 * same way and its EtherType becomes the C-tag's encapsulated proto. The
 * dispatcher leaves the l4/payload offsets at 0 for ARP; 0 stays 0. */
RS_TEST(test_u5_untagged_arp_ethertype_preserved)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_arp pkt;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &u_qcfg);
    fix_member(&f, 10, 5);
    fix_untag(&f, 5, 10, 3, 1);

    build_arp_pkt(&pkt, 0x0a000001U, 0x0a000002U);
    prep_ctx_untagged(&ctx, 5);
    ctx.layers.eth_proto = htons(0x0806);
    ctx.layers.ip_proto = 0;
    ctx.layers.sport = 0;
    ctx.layers.dport = 0;
    ctx.layers.l4_offset = 0;
    ctx.layers.payload_offset = 0;
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);

    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_provisioned_frame(&out, (const unsigned char *)&pkt, sizeof(pkt), RS_QINQ_TPID_DEFAULT,
                             qinq_tci(3, 0, 200), qinq_tci(3, 1, 10));
    assert_accepted_double_tag(&out_ctx, 200, 10, 3);
    RS_ASSERT_EQ(out_ctx.layers.eth_proto, htons(0x0806));
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, UNTAG_L3_OFF + 8);
    RS_ASSERT_EQ(out_ctx.layers.l4_offset, 0);
    RS_ASSERT_EQ(out_ctx.layers.payload_offset, 0);

    fix_close(&f);
}

/* U6: without an rs_qinq_untag_map entry, with c_vlan == 0, or with the entry
 * on another port only, untagged and priority-tagged frames still drop as a
 * VLAN filter miss; the provisioned port takes them. */
RS_TEST(test_u6_no_entry_or_disabled_still_drops)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_ipv4_tcp pkt;
    struct test_pkt_vlan_ipv4_tcp pkt_prio;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &u_qcfg);
    setup_qinq_port(&f.maps, 6, RS_VLAN_MODE_QINQ, &u_qcfg);
    fix_member(&f, 10, 5);
    fix_member_add(&f, 10, 6);
    build_ipv4_tcp_pkt(&pkt, 0x0a000001U, 0x0a000002U, 12345, 80, 0);
    build_ctag_pkt_tci(&pkt_prio, 0, 5, 1);

    check_untagged_still_drops(&f, 5, &pkt, &pkt_prio);

    fix_untag(&f, 5, 0, 3, 1);
    check_untagged_still_drops(&f, 5, &pkt, &pkt_prio);

    fix_untag(&f, 6, 10, 3, 1);
    check_untagged_still_drops(&f, 5, &pkt, &pkt_prio);

    prep_ctx_untagged(&ctx, 6);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_provisioned_frame(&out, (const unsigned char *)&pkt, sizeof(pkt), RS_QINQ_TPID_DEFAULT,
                             qinq_tci(3, 0, 200), qinq_tci(3, 1, 10));
    assert_accepted_double_tag(&out_ctx, 200, 10, 3);
    RS_ASSERT_EQ(out_ctx.ifindex, 6);

    fix_close(&f);
}

/* U7: the provisioned C-VLAN is range-checked like a wire VID: below or above
 * c_vlan_start..c_vlan_end drops (even with membership configured), inside
 * is admitted. */
RS_TEST(test_u7_provisioned_cvlan_outside_range_drops)
{
    struct qinq_fix f;
    struct test_pkt_ipv4_tcp pkt;
    struct test_pkt_vlan_ipv4_tcp pkt_prio;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &u_qcfg);
    fix_member(&f, 5, 5);
    fix_member(&f, 10, 5);
    fix_member(&f, 100, 5);
    build_ipv4_tcp_pkt(&pkt, 0x0a000001U, 0x0a000002U, 12345, 80, 0);
    build_ctag_pkt_tci(&pkt_prio, 0, 5, 1);

    fix_untag(&f, 5, 5, 3, 1);
    check_untagged_still_drops(&f, 5, &pkt, &pkt_prio);

    fix_untag(&f, 5, 100, 3, 1);
    check_untagged_still_drops(&f, 5, &pkt, &pkt_prio);

    fix_untag(&f, 5, 10, 3, 1);
    check_untagged_provision(&f, 200, 10, 3, 1, RS_QINQ_TPID_DEFAULT, 10);
    check_priority_tag_provision(&f, 200, 10, 5, 1, RS_QINQ_TPID_DEFAULT, 10);

    fix_close(&f);
}

/* U8: the provisioned VID goes through the ingress C-VLAN translation:
 * with 10->100 the membership check is on the internal VID 100, so a port
 * that is only a member of VLAN 10 drops, and one that is a member of 100
 * is admitted with the inner C-tag VID rewritten to 100. */
RS_TEST(test_u8_provisioned_cvlan_translated_membership_on_internal)
{
    struct qinq_fix f;
    struct test_pkt_ipv4_tcp pkt;
    struct test_pkt_vlan_ipv4_tcp pkt_prio;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &u_qcfg);
    fix_member(&f, 10, 5);
    fix_xlate(&f, 5, 10, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C, 100);
    build_ipv4_tcp_pkt(&pkt, 0x0a000001U, 0x0a000002U, 12345, 80, 0);
    build_ctag_pkt_tci(&pkt_prio, 0, 5, 1);

    fix_untag(&f, 5, 10, 3, 1);
    check_untagged_still_drops(&f, 5, &pkt, &pkt_prio);

    fix_member(&f, 100, 5);
    check_untagged_provision(&f, 200, 10, 3, 1, RS_QINQ_TPID_DEFAULT, 100);
    check_priority_tag_provision(&f, 200, 10, 5, 1, RS_QINQ_TPID_DEFAULT, 100);

    fix_close(&f);
}

/* U9: the C-range applies to the provisioned (wire) VID only: 5->100 drops
 * because 5 is below the range, and 150->250 is admitted with VLAN 250
 * configured although 250 is above the range (the mirror of B5/B6). */
RS_TEST(test_u9_provisioned_range_checked_on_wire_vid)
{
    struct qinq_fix f;
    struct test_pkt_ipv4_tcp pkt;
    struct test_pkt_vlan_ipv4_tcp pkt_prio;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &g3_qcfg);
    fix_member(&f, 100, 5);
    fix_member(&f, 250, 5);
    build_ipv4_tcp_pkt(&pkt, 0x0a000001U, 0x0a000002U, 12345, 80, 0);
    build_ctag_pkt_tci(&pkt_prio, 0, 5, 1);

    fix_xlate(&f, 5, 5, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C, 100);
    fix_untag(&f, 5, 5, 3, 1);
    check_untagged_still_drops(&f, 5, &pkt, &pkt_prio);

    fix_xlate(&f, 5, 150, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C, 250);
    check_untagged_provision(&f, 200, 150, 3, 1, RS_QINQ_TPID_DEFAULT, 250);
    check_priority_tag_provision(&f, 200, 150, 5, 1, RS_QINQ_TPID_DEFAULT, 250);

    fix_close(&f);
}

/* U10: a 0x8100 frame whose tag is cut is not a priority tag: nothing is
 * provisioned and the frame drops silently, like P8/A8. */
RS_TEST(test_u10_truncated_priority_tag_not_provisioned)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_vlan_ipv4_tcp pkt;
    __u32 len;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &u_qcfg);
    fix_member(&f, 10, 5);
    fix_untag(&f, 5, 10, 3, 1);
    build_ctag_pkt_tci(&pkt, 0, 5, 1);

    for (len = sizeof(struct test_eth_hdr); len < CTAG_L3_OFF; len++) {
        prep_ctx_single_ctag(&ctx, 5, 0);
        fix_run(&f, &ctx, &pkt, len, &out, &out_ctx);
        RS_ASSERT_EQ(out.retval, XDP_DROP);
        assert_packet_unchanged(&out, &pkt, len);
        RS_ASSERT_EQ(out_ctx.drop_reason, 0);
        RS_ASSERT_EQ(out_ctx.error, 0);
        RS_ASSERT_EQ(out_ctx.ingress_vlan, 0);
        RS_ASSERT_EQ(out_ctx.layers.vlan_depth, 1);
        RS_ASSERT_EQ(out_ctx.layers.l3_offset, CTAG_L3_OFF);
    }

    fix_close(&f);
}

/* ── G5: ingress S-VLAN translation (rs_qinq_xlate_map, INGRESS dir, kind S) ── */

/* Config of the S tests: S-VLAN 300, customer range 10..199. */
static const struct rs_qinq_config s_qcfg = { .s_vlan = 300, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };

/* Case A frame with wire S-VLAN 500 (PCP 6 / DEI 1) over C-VLAN 50 (PCP 2 /
 * DEI 0) on port 5. */
static void build_wire_s500_pkt(struct test_pkt_qinq_ipv4_tcp *pkt, __u16 tpid, __u16 c_vlan)
{
    build_qinq_pkt_tci(pkt, tpid, 500, 6, 1, c_vlan, 2, 0);
}

/* S1: Case A with an INGRESS/S entry 500 -> 300: the outer VID is rewritten
 * in place to the port's s_vlan with its PCP/DEI kept; everything else is
 * byte-identical and the ctx records the internal S-VLAN. */
RS_TEST(test_s1_case_a_svlan_translated_rewrites_outer_vid)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &s_qcfg);
    fix_member(&f, 50, 5);
    fix_xlate(&f, 5, 500, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_S, 300);

    build_wire_s500_pkt(&pkt, 0x88A8, 50);
    prep_ctx_double_tag(&ctx, 5, 500, 50);
    ctx.prio = 0xFF;
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);

    RS_ASSERT_EQ(out.retval, XDP_DROP);
    RS_ASSERT_EQ(out.data_size_out, (__u32)sizeof(pkt));
    RS_ASSERT(memcmp(out.data, &pkt, 14) == 0);
    RS_ASSERT_EQ(rd_be16(out.data + 14), qinq_tci(6, 1, 300));
    RS_ASSERT(memcmp(out.data + 16, (const unsigned char *)&pkt + 16, sizeof(pkt) - 16) == 0);
    assert_accepted_double_tag(&out_ctx, 300, 50, 6);
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, ctx.layers.l3_offset);
    RS_ASSERT_EQ(out_ctx.layers.l4_offset, ctx.layers.l4_offset);
    RS_ASSERT_EQ(out_ctx.modified, 0);

    /* Same translation under a configured 0x9100 S-TPID. */
    fix_tpid(&f, 5, RS_QINQ_TPID_9100);
    build_wire_s500_pkt(&pkt, RS_QINQ_TPID_9100, 50);
    prep_ctx_double_tag(&ctx, 5, 500, 50);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    RS_ASSERT_EQ(rd_be16(out.data + 12), RS_QINQ_TPID_9100);
    RS_ASSERT_EQ(rd_be16(out.data + 14), qinq_tci(6, 1, 300));
    assert_accepted_double_tag(&out_ctx, 300, 50, 6);

    fix_close(&f);
}

/* S2: wire S-VLAN 500 on a port with s_vlan 300 drops without an S entry,
 * with an S entry to a different internal VID, and - with the right S entry
 * - when the C-VLAN fails its own range or membership check. */
RS_TEST(test_s2_case_a_svlan_mismatch_drops)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &s_qcfg);
    fix_member(&f, 50, 5);

    build_wire_s500_pkt(&pkt, 0x88A8, 50);
    prep_ctx_double_tag(&ctx, 5, 500, 50);

    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    fix_xlate(&f, 5, 500, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_S, 400);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    fix_xlate(&f, 5, 500, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_S, 300);

    build_wire_s500_pkt(&pkt, 0x88A8, 5);
    prep_ctx_double_tag(&ctx, 5, 500, 5);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    build_wire_s500_pkt(&pkt, 0x88A8, 60);
    prep_ctx_double_tag(&ctx, 5, 500, 60);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    fix_close(&f);
}

/* S3: the S lookup is keyed on ifindex, dir and kind: an EGRESS entry for
 * this port, an INGRESS entry of kind C and an entry of another port never
 * translate the wire S-VLAN; the matching INGRESS/S entry does. */
RS_TEST(test_s3_svlan_xlate_keyed_on_kind_dir_port)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &s_qcfg);
    setup_qinq_port(&f.maps, 6, RS_VLAN_MODE_QINQ, &s_qcfg);
    fix_member(&f, 50, 5);
    fix_member_add(&f, 50, 6);
    build_wire_s500_pkt(&pkt, 0x88A8, 50);

    prep_ctx_double_tag(&ctx, 5, 500, 50);

    fix_xlate(&f, 5, 500, RS_QINQ_XLATE_EGRESS, RS_QINQ_XLATE_S, 300);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    fix_xlate(&f, 5, 500, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C, 300);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    fix_xlate(&f, 6, 500, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_S, 300);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    fix_xlate(&f, 5, 500, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_S, 300);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    RS_ASSERT_EQ(rd_be16(out.data + 14), qinq_tci(6, 1, 300));
    assert_accepted_double_tag(&out_ctx, 300, 50, 6);
    RS_ASSERT_EQ(out_ctx.ifindex, 5);

    prep_ctx_double_tag(&ctx, 6, 500, 50);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    RS_ASSERT_EQ(rd_be16(out.data + 14), qinq_tci(6, 1, 300));
    assert_accepted_double_tag(&out_ctx, 300, 50, 6);
    RS_ASSERT_EQ(out_ctx.ifindex, 6);

    fix_close(&f);
}

/* S4: S and C translations compose: 500 -> 300 on the outer and 50 -> 60 on
 * the inner tag, each rewritten in place with its PCP/DEI kept. */
RS_TEST(test_s4_case_a_svlan_and_cvlan_translated_together)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &s_qcfg);
    fix_member(&f, 60, 5);
    fix_xlate(&f, 5, 500, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_S, 300);
    fix_xlate(&f, 5, 50, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_C, 60);

    build_wire_s500_pkt(&pkt, 0x88A8, 50);
    prep_ctx_double_tag(&ctx, 5, 500, 50);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);

    RS_ASSERT_EQ(out.retval, XDP_DROP);
    RS_ASSERT_EQ(out.data_size_out, (__u32)sizeof(pkt));
    RS_ASSERT(memcmp(out.data, &pkt, 14) == 0);
    RS_ASSERT_EQ(rd_be16(out.data + 14), qinq_tci(6, 1, 300));
    RS_ASSERT_EQ(rd_be16(out.data + 16), 0x8100);
    RS_ASSERT_EQ(rd_be16(out.data + 18), qinq_tci(2, 0, 60));
    RS_ASSERT(memcmp(out.data + 20, (const unsigned char *)&pkt + 20, sizeof(pkt) - 20) == 0);
    assert_accepted_double_tag(&out_ctx, 300, 60, 6);
    RS_ASSERT_EQ(out_ctx.layers.l3_offset, ctx.layers.l3_offset);

    fix_close(&f);
}

/* S5: Cases B and U push cfg->s_vlan directly: INGRESS/S entries keyed by
 * the pushed VID or by the customer VID never touch the pushed tags, and a
 * kind S entry is not applied to a C-tag either. */
RS_TEST(test_s5_case_b_pushes_configured_svlan_ignores_s_entries)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_vlan_ipv4_tcp pkt;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &s_qcfg);
    fix_member(&f, 50, 5);
    fix_xlate(&f, 5, 300, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_S, 999);
    fix_xlate(&f, 5, 50, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_S, 999);

    build_ctag_pkt_tci(&pkt, 50, 3, 1);
    prep_ctx_single_ctag(&ctx, 5, 50);
    ctx.prio = 0xFF;
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);

    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_pushed_frame(&out, &pkt, 0x88A8, qinq_tci(3, 0, 300), qinq_tci(3, 1, 50));
    assert_accepted_double_tag(&out_ctx, 300, 50, 3);

    fix_close(&f);
}

RS_TEST(test_s6_untagged_provision_ignores_s_entries)
{
    struct qinq_fix f;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &u_qcfg);
    fix_member(&f, 10, 5);
    fix_xlate(&f, 5, 200, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_S, 999);
    fix_xlate(&f, 5, 10, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_S, 999);

    check_untagged_provision(&f, 200, 10, 3, 1, RS_QINQ_TPID_DEFAULT, 10);

    fix_close(&f);
}

/* S7: an S entry to a VID no port can use as S-VLAN (0, 4095) fails closed:
 * it can never equal cfg->s_vlan, so the frame is dropped. */
RS_TEST(test_s7_bogus_svlan_translation_drops)
{
    struct qinq_fix f;
    struct rs_ctx ctx, out_ctx;
    struct qinq_run_out out;
    struct test_pkt_qinq_ipv4_tcp pkt;

    if (fix_open(&f) != 0)
        return;
    setup_qinq_port(&f.maps, 5, RS_VLAN_MODE_QINQ, &s_qcfg);
    fix_member(&f, 50, 5);
    build_wire_s500_pkt(&pkt, 0x88A8, 50);
    prep_ctx_double_tag(&ctx, 5, 500, 50);

    fix_xlate(&f, 5, 500, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_S, 0);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    fix_xlate(&f, 5, 500, RS_QINQ_XLATE_INGRESS, RS_QINQ_XLATE_S, 4095);
    fix_run(&f, &ctx, &pkt, sizeof(pkt), &out, &out_ctx);
    RS_ASSERT_EQ(out.retval, XDP_DROP);
    assert_packet_unchanged(&out, &pkt, sizeof(pkt));
    assert_vlan_filter_drop(&out_ctx);

    fix_close(&f);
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
    RS_RUN_TEST(test_a1_default_tpid_rejects_9100);
    RS_RUN_TEST(test_a2_tpid_9100_case_a_accept_and_reject);
    RS_RUN_TEST(test_a3_tpid_9200_case_a_accept_and_reject);
    RS_RUN_TEST(test_a4_case_b_pushes_9100);
    RS_RUN_TEST(test_a5_case_b_pushes_9200);
    RS_RUN_TEST(test_a6_tpid_zero_entry_means_default);
    RS_RUN_TEST(test_a7_tpid_is_per_port);
    RS_RUN_TEST(test_a8_truncated_custom_tpid_drops_safely);
    RS_RUN_TEST(test_b1_no_xlate_entry_is_identity);
    RS_RUN_TEST(test_b2_case_b_translate_rewrites_c_vid);
    RS_RUN_TEST(test_b3_case_a_translate_rewrites_inner_vid);
    RS_RUN_TEST(test_b4_membership_checked_on_internal_vid);
    RS_RUN_TEST(test_b5_range_checked_on_wire_vid);
    RS_RUN_TEST(test_b6_internal_vid_outside_range_admitted_with_membership);
    RS_RUN_TEST(test_b7_xlate_lookup_keyed_on_dir_ifindex_kind);
    RS_RUN_TEST(test_b8_bogus_new_vid_drops);
    RS_RUN_TEST(test_c1_case_a_outer_prio_ecn_kept);
    RS_RUN_TEST(test_c2_case_b_c_prio_to_s_prio_ecn_kept);
    RS_RUN_TEST(test_u1_untagged_provisioned_double_tag);
    RS_RUN_TEST(test_u2_untagged_pcp_dei_from_entry);
    RS_RUN_TEST(test_u3_untagged_uses_port_tpid);
    RS_RUN_TEST(test_u4_priority_tag_keeps_received_pcp_dei);
    RS_RUN_TEST(test_u5_untagged_arp_ethertype_preserved);
    RS_RUN_TEST(test_u6_no_entry_or_disabled_still_drops);
    RS_RUN_TEST(test_u7_provisioned_cvlan_outside_range_drops);
    RS_RUN_TEST(test_u8_provisioned_cvlan_translated_membership_on_internal);
    RS_RUN_TEST(test_u9_provisioned_range_checked_on_wire_vid);
    RS_RUN_TEST(test_u10_truncated_priority_tag_not_provisioned);
    RS_RUN_TEST(test_s1_case_a_svlan_translated_rewrites_outer_vid);
    RS_RUN_TEST(test_s2_case_a_svlan_mismatch_drops);
    RS_RUN_TEST(test_s3_svlan_xlate_keyed_on_kind_dir_port);
    RS_RUN_TEST(test_s4_case_a_svlan_and_cvlan_translated_together);
    RS_RUN_TEST(test_s5_case_b_pushes_configured_svlan_ignores_s_entries);
    RS_RUN_TEST(test_s6_untagged_provision_ignores_s_entries);
    RS_RUN_TEST(test_s7_bogus_svlan_translation_drops);

RS_TEST_SUITE_END()
