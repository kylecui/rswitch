/*
 * test_qinq_egress_redirect.c - real data-plane test for egress_qinq (stage 185)
 *
 * WHY THIS TEST EXISTS
 * --------------------
 * egress_qinq_xdp is SEC("xdp/devmap") with expected_attach_type
 * BPF_XDP_DEVMAP.  BPF_PROG_TEST_RUN is unsupported for that attach type on
 * this kernel (bpf_prog_test_run_opts() -> -EINVAL), so
 * test/unit/test_egress_qinq.c can only check that the object loads.  The
 * runtime tag rewrite is therefore exercised here with a real frame:
 *
 *   in0 --(AF_PACKET inject)--> in1 [qinq_t_redirect, native XDP]
 *        == bpf_redirect_map(&qinq_t_devmap, 0) ==>
 *   out0 [devmap egress prog = egress_qinq_xdp] --> out1 (AF_PACKET capture)
 *
 * All four interfaces are veth pairs inside an unshared network namespace,
 * so no real NIC is ever touched.  Every map in egress_qinq.bpf.o declares
 * LIBBPF_PIN_BY_NAME; all pin paths are cleared before load, so nothing is
 * ever written to /sys/fs/bpf.
 *
 * CAPTURE CAVEAT: __netif_receive_skb_core() runs skb_vlan_untag() on in-band
 * 802.1Q/802.1ad frames before the ptype_all (AF_PACKET) taps, so a 0x88A8
 * outer tag never appears in the captured bytes.  The capture socket therefore
 * enables PACKET_AUXDATA and the test asserts on the reconstructed wire frame
 * (in-band bytes + tp_vlan_tpid/tp_vlan_tci).  Plain recvfrom() sees
 * [eth][0x8100 50][IPv4] and would wrongly report a missing S-tag.  A 0x9100 /
 * 0x9200 outer tag is NOT lifted on this kernel: the tap sees the whole wire
 * frame in-band and no auxdata tag.  The reconstruction handles both forms and
 * every assertion is made on the reconstructed wire frame.
 *
 * TEST VECTORS (deterministic, see g_vecs[])
 * ------------------------------------------
 * Every vector injects one frame on in0 with a per-CPU rs_ctx template and
 * the egress maps programmed for out0:
 *   rs_ctx (all CPUs):       egress_ifindex=out0, ingress_vlan=<internal
 *                            C-VLAN>, egress_vlan=0, vlan_depth/ids and
 *                            l3/l4 offsets as the dispatcher records them for
 *                            the injected frame, prio=<vector>
 *   rs_port_config_map[out0] vlan_mode=QINQ (TRUNK for the pass-through vector)
 *   rs_qinq_config_map[out0] s_vlan=300, c_vlan=10..99 unless stated
 *   rs_qinq_tpid_map[out0]   outer TPID, absent unless stated (=> 0x88A8)
 *   rs_qinq_xlate_map        EGRESS translations of out0, none unless stated
 *                            (=> identity): kind C entries remap the C-VLAN,
 *                            kind S entries map s_vlan -> wire S-VLAN
 *
 * The module always re-emits [outer TPID, S-VLAN, ctx->prio PCP, wire outer
 * DEI][0x8100, wire C-VLAN, wire inner PCP/DEI] followed by the untouched
 * L3 payload:
 *   outer TPID   per port (rs_qinq_tpid_map), 0x88A8 when absent or 0
 *   outer VID    EGRESS/S translation of rs_qinq_config_map[out0].s_vlan,
 *                identity by default
 *   outer PCP    rs_ctx->prio
 *   outer DEI    DEI of the outer tag found on the wire before the pop
 *                (0 when the frame had no outer tag)
 *   inner VID    EGRESS/C translation of the internal C-VLAN (egress_vlan,
 *                else ingress_vlan), identity by default; the C-range is
 *                checked on the resulting wire VID
 *   inner PCP/DEI  taken from the wire inner (0x8100) tag before the pop;
 *                without an inner tag: PCP = rs_ctx->prio, DEI = 0
 * The pop accepts 0x8100 / 0x88A8 / 0x9100 / 0x9200 outer TPIDs.
 *
 * Routed / stripped frames (section R): the tags were popped by another
 * module, which leaves rs_ctx->layers.vlan_depth stale. The l3/l4/payload
 * offsets are shifted by (2 - tags really on the wire) * 4, never by
 * (2 - vlan_depth) * 4, and both tags are rebuilt from rs_ctx.
 *
 * HOW TO RUN
 * ----------
 *   make test-qinq-e2e                 # builds + runs via sudo (not in `make test`)
 *   test/integration/run_qinq_e2e.sh   # same, without going through make
 *   sudo build/test_qinq_egress_redirect \
 *          build/bpf/egress_qinq.bpf.o build/qinq_redirect_ingress.bpf.o
 *
 * Requires: root, CONFIG_NET_NS (unshare(CLONE_NEWNET)), veth module, veth
 * native XDP support, iproute2 `ip`.  Exit codes: 0 all assertions passed,
 * 1 assertion failed, 2 environment blocked the test (nothing faked).
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/sched.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <rswitch_qinq_uapi.h>

#include "../unit/test_packets.h"

/* Replicated ABI: must match bpf/core/uapi.h and bpf/core/map_defs.h.  Sizes
 * are checked against the loaded maps' value_size before anything is written,
 * so a layout drift fails loudly instead of populating garbage.
 * (rswitch_abi.h defines struct rs_ctx itself, so it cannot be included next
 * to these copies.) */
struct rs_layers {
    __u16 eth_proto;
    __u16 vlan_ids[2];
    __u8 vlan_depth;
    __u8 ip_proto;
    __u8 pad[2];
    __be32 saddr;
    __be32 daddr;
    __be16 sport;
    __be16 dport;
    __u16 l2_offset;
    __u16 l3_offset;
    __u16 l4_offset;
    __u16 payload_offset;
    __u32 payload_len;
};

struct rs_ctx {
    __u32 ifindex;
    __u32 timestamp;
    __u8 parsed;
    __u8 modified;
    __u8 pad[2];
    struct rs_layers layers;
    __u16 ingress_vlan;
    __u16 egress_vlan;
    __u8 prio;
    __u8 dscp;
    __u8 ecn;
    __u8 traffic_class;
    __u32 egress_ifindex;
    __u8 action;
    __u8 mirror;
    __u16 mirror_port;
    __u32 error;
    __u32 drop_reason;
    __u32 next_prog_id;
    __u32 call_depth;
    __u32 reserved[16];
};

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

struct rs_qinq_config {
    __u16 s_vlan;
    __u16 c_vlan_start;
    __u16 c_vlan_end;
    __u16 pad;
};

#define RS_VLAN_MODE_TRUNK 2
#define RS_VLAN_MODE_QINQ  4

#define T_S_VLAN_IN     200
#define T_C_VLAN        50
#define T_S_VLAN_OUT    300
#define T_S_WIRE_OUT    700     /* s_vlan 300 after an EGRESS/S translation */
#define T_C_RANGE_LO    10
#define T_C_RANGE_HI    99
#define T_C_NEG_LO      60
#define T_C_NEG_HI      99
#define T_IN_PCP        1
#define T_PRIO          1
#define T_PRIO_ALT      5
#define T_PAYLOAD       "QINQ-E2E-PAYLOAD"
#define T_PAYLOAD_LEN   16

#define TPID_8021AD     0x88A8
#define TPID_8021Q      0x8100
#define TPID_9100       0x9100
#define TPID_9200       0x9200

#define POS_TIMEOUT_MS  2000
#define NEG_TIMEOUT_MS  1500
#define DUP_TIMEOUT_MS  300

static const unsigned char T_DST[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02};
static const unsigned char T_SRC[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};

#define XDP_ATTACH_FLAGS (XDP_FLAGS_DRV_MODE | XDP_FLAGS_UPDATE_IF_NOEXIST)

static struct bpf_object *g_egress_obj;
static struct bpf_object *g_shim_obj;
static int g_tx_fd = -1;
static int g_rx_fd = -1;
static unsigned g_in0_idx, g_in1_idx, g_out0_idx, g_out1_idx;
static int g_redirect_prog_fd = -1;
static int g_pass_prog_fd = -1;
static int g_links_created;
static const char *g_ip = "ip";
static volatile sig_atomic_t g_interrupted;
static int g_pass, g_fail;
static int g_vec_total, g_vec_failed;

static void check(int ok, const char *what, const char *fmt, ...)
{
    char extra[256];
    va_list ap;

    extra[0] = '\0';
    va_start(ap, fmt);
    vsnprintf(extra, sizeof(extra), fmt, ap);
    va_end(ap);

    if (ok) {
        g_pass++;
        printf("[PASS] %s (%s)\n", what, extra);
    } else {
        g_fail++;
        printf("[FAIL] %s (%s)\n", what, extra);
    }
}

static void info(const char *fmt, ...)
{
    va_list ap;

    fputs("[INFO] ", stdout);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
}

#define DIE_ENV(...) do {                                               \
    fprintf(stderr, "[BLOCKED] " __VA_ARGS__);                          \
    fputc('\n', stderr);                                                \
    exit(2);                                                            \
} while (0)

static void hexdump(const unsigned char *buf, size_t len)
{
    size_t i;

    for (i = 0; i < len; i += 16) {
        size_t j;
        size_t n = (len - i < 16) ? len - i : 16;

        printf("        %04zx: ", i);
        for (j = 0; j < 16; j++)
            printf(j < n ? "%02x " : "   ", buf[i + j]);
        printf("  ");
        for (j = 0; j < n; j++)
            putchar(buf[i + j] >= 0x20 && buf[i + j] < 0x7f ? buf[i + j] : '.');
        putchar('\n');
    }
}

static unsigned rd_be16(const unsigned char *p)
{
    return ((unsigned)p[0] << 8) | p[1];
}

static void wr_be16(unsigned char *p, unsigned v)
{
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)(v & 0xff);
}

#define TCI(pcp, dei, vid) ((((pcp) & 7) << 13) | (((dei) & 1) << 12) | ((vid) & 0x0fff))

static int run_cmd(const char *fmt, ...)
{
    char cmd[512];
    va_list ap;
    int rc;

    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);

    rc = system(cmd);
    if (rc != 0)
        fprintf(stderr, "[ERROR] command failed (rc=%d): %s\n", rc, cmd);
    return rc == 0 ? 0 : -1;
}

static const char *find_ip(void)
{
    static const char *const cands[] = {"/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip",
                                         "/bin/ip", "ip", NULL};
    int i;

    for (i = 0; cands[i]; i++) {
        if (access(cands[i], X_OK) == 0)
            return cands[i];
    }
    return "ip";
}

static void xdp_detach_besteffort(unsigned ifindex, const char *ifname, int prog_fd)
{
    if (prog_fd < 0 || ifindex == 0)
        return;
    if (bpf_xdp_detach(ifindex, XDP_FLAGS_DRV_MODE, NULL) < 0) {
        int err = errno;

        if (bpf_xdp_detach(ifindex, XDP_ATTACH_FLAGS, NULL) < 0)
            fprintf(stderr, "[WARN] XDP detach on %s failed: %s\n", ifname, strerror(err));
    }
}

static void cleanup(void)
{
    xdp_detach_besteffort(g_in1_idx, "in1", g_redirect_prog_fd);
    xdp_detach_besteffort(g_out1_idx, "out1", g_pass_prog_fd);
    g_redirect_prog_fd = -1;
    g_pass_prog_fd = -1;
    if (g_tx_fd >= 0) {
        close(g_tx_fd);
        g_tx_fd = -1;
    }
    if (g_rx_fd >= 0) {
        close(g_rx_fd);
        g_rx_fd = -1;
    }
    if (g_links_created) {
        run_cmd("%s link del out0 2>/dev/null", g_ip);
        run_cmd("%s link del in0 2>/dev/null", g_ip);
        g_links_created = 0;
    }
    if (g_egress_obj) {
        bpf_object__close(g_egress_obj);
        g_egress_obj = NULL;
    }
    if (g_shim_obj) {
        bpf_object__close(g_shim_obj);
        g_shim_obj = NULL;
    }
}

static void on_signal(int sig)
{
    (void)sig;
    g_interrupted = 1;
}

/* Maps in the module objects declare LIBBPF_PIN_BY_NAME; clearing pin paths
 * before load keeps the test out of the production /sys/fs/bpf namespace. */
static struct bpf_object *load_unpinned(const char *path)
{
    struct bpf_object *obj;
    struct bpf_map *map;
    int pinned = 0;

    obj = bpf_object__open_file(path, NULL);
    if (!obj) {
        fprintf(stderr, "[ERROR] cannot open %s: %s\n", path, strerror(errno));
        return NULL;
    }

    bpf_object__for_each_map(map, obj) {
        if (bpf_map__set_pin_path(map, NULL)) {
            fprintf(stderr, "[ERROR] cannot clear pin path on map %s: %s\n",
                    bpf_map__name(map), strerror(errno));
            bpf_object__close(obj);
            return NULL;
        }
    }

    if (bpf_object__load(obj)) {
        fprintf(stderr, "[ERROR] load %s failed: %s\n", path, strerror(errno));
        bpf_object__close(obj);
        return NULL;
    }

    bpf_object__for_each_map(map, obj) {
        if (bpf_map__pin_path(map))
            pinned++;
    }
    if (pinned) {
        fprintf(stderr, "[ERROR] %d map(s) in %s still have a pin path\n", pinned, path);
        bpf_object__close(obj);
        return NULL;
    }
    return obj;
}

static struct bpf_map *must_map(struct bpf_object *obj, const char *name, __u32 key_sz,
                                 __u32 value_sz)
{
    struct bpf_map *map = bpf_object__find_map_by_name(obj, name);
    __u32 ks, vs;

    if (!map)
        DIE_ENV("map %s not found in object", name);
    ks = bpf_map__key_size(map);
    vs = bpf_map__value_size(map);
    if (ks != key_sz || (value_sz && vs != value_sz))
        DIE_ENV("map %s shape mismatch: key=%u/%u value=%u/%u "
                "(replicated struct layout drifted from the BPF object)",
                name, ks, key_sz, vs, value_sz);
    return map;
}

static int populate_ctx_all_cpus(int map_fd, __u32 value_size, const struct rs_ctx *tmpl)
{
    int ncpus = libbpf_num_possible_cpus();
    size_t stride = (size_t)((value_size + 7U) & ~7U);
    unsigned char *vals;
    __u32 key = 0;
    int i, ret;

    if (ncpus < 1)
        ncpus = 1;
    vals = calloc((size_t)ncpus, stride);
    if (!vals)
        return -ENOMEM;
    for (i = 0; i < ncpus; i++)
        memcpy(vals + (size_t)i * stride, tmpl, sizeof(*tmpl));
    ret = bpf_map_update_elem(map_fd, &key, vals, BPF_ANY);
    free(vals);
    return ret;
}

/* The devmap egress program runs on one CPU: find the per-CPU rs_ctx slot
 * that no longer equals the template (0 found, -1 none / error). */
static int lookup_modified_ctx(int map_fd, __u32 value_size, const struct rs_ctx *tmpl,
                               struct rs_ctx *out)
{
    int ncpus = libbpf_num_possible_cpus();
    size_t stride = (size_t)((value_size + 7U) & ~7U);
    unsigned char *vals;
    __u32 key = 0;
    int i, found = -1;

    if (ncpus < 1)
        ncpus = 1;
    vals = calloc((size_t)ncpus, stride);
    if (!vals)
        return -1;
    if (bpf_map_lookup_elem(map_fd, &key, vals) == 0) {
        for (i = 0; i < ncpus; i++) {
            if (memcmp(vals + (size_t)i * stride, tmpl, sizeof(*tmpl)) != 0) {
                memcpy(out, vals + (size_t)i * stride, sizeof(*out));
                found = 0;
                break;
            }
        }
    }
    free(vals);
    return found;
}

static unsigned short ipv4_csum(const unsigned char *ip, size_t len)
{
    unsigned int sum = 0;
    size_t i;

    for (i = 0; i < len; i += 2)
        sum += ((unsigned)ip[i] << 8) | ip[i + 1];
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (unsigned short)(~sum & 0xffff);
}

/* ── test vectors ──────────────────────────────────────────────────────── */

/* A VLAN tag on the wire; tpid == 0 means the tag is absent. */
struct tag {
    unsigned tpid;
    unsigned tci;
};

#define TAG(tpid_, pcp_, dei_, vid_) { (tpid_), TCI((pcp_), (dei_), (vid_)) }
#define NO_TAG { 0, 0 }

/* rs_qinq_xlate_map entry.  port: 0 = out0 (the egress port under test),
 * 1 = another interface (in1).  dir: RS_QINQ_XLATE_EGRESS / _INGRESS.
 * kind: RS_QINQ_XLATE_C (customer C-VLAN, the default) or RS_QINQ_XLATE_S
 * (service S-VLAN). */
struct xlate_spec {
    __u16 from;
    __u16 to;
    __u8 dir;
    __u8 port;
    __u8 kind;
};

#define XL_OUT0  0
#define XL_OTHER 1
#define XL_END   { 0, 0, 0, 0, 0 }

enum vec_expect {
    EXPECT_UNSET = 0,
    EXPECT_FRAME,
    EXPECT_DROP,
};

struct e2e_vec {
    const char *title;
    const char *why;
    struct tag in_outer;
    struct tag in_inner;
    __u8 ctx_prio;               /* rs_ctx->prio */
    __u16 ctx_c_vlan;            /* rs_ctx->ingress_vlan (internal C-VLAN); 0 = T_C_VLAN */
    __u16 ctx_egress_vlan;       /* rs_ctx->egress_vlan; 0 = unset (wins over ingress_vlan when set) */
    __u8 no_ctx_vlan;            /* 1 = ingress_vlan = egress_vlan = 0: no VLAN info in rs_ctx */
    __u8 ctx_modified;           /* 1 = rs_ctx->modified (routed by the route module) */
    __u8 ctx_depth_is_stale;     /* 1 = write ctx_depth_value to layers.vlan_depth instead of the real tag count */
    __u8 ctx_depth_value;
    __u8 port_mode;              /* out0 vlan_mode; 0 = QINQ */
    __u8 no_qcfg;                /* 1 = no rs_qinq_config_map entry for out0 */
    __u16 s_vlan;                /* 0 = T_S_VLAN_OUT */
    __u16 c_lo, c_hi;            /* 0 = T_C_RANGE_LO / T_C_RANGE_HI */
    __u16 egress_tpid;           /* rs_qinq_tpid_map[out0].outer_tpid; 0 = no entry */
    __u8 tpid_zero_entry;        /* 1 = entry present with outer_tpid == 0 */
    struct xlate_spec xlates[4]; /* XL_END terminated */
    enum vec_expect expect;
    __u8 passthrough;            /* 1 = expected wire frame == injected frame */
    struct tag exp_outer;
    struct tag exp_inner;
    __u16 exp_outer_vid;         /* emitted outer VID; 0 = the configured s_vlan (identity) */
};

static const struct e2e_vec g_vecs[] = {
    /* ── base: the pre-existing rewrite that must keep working ── */
    {
        .title = "case 1: positive - S-VLAN 200 rewritten to 300, C-VLAN 50 kept",
        .why = "pop 2 / push 2 with the default maps",
        .in_outer = TAG(TPID_8021AD, T_IN_PCP, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .ctx_prio = T_PRIO,
        .exp_outer = TAG(TPID_8021AD, T_PRIO, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "case 2: negative - C-VLAN 50 outside c_vlan range 60..99",
        .why = "wire C-VLAN 50 is outside rs_qinq_config_map[out0].c_vlan",
        .in_outer = TAG(TPID_8021AD, T_IN_PCP, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .ctx_prio = T_PRIO,
        .c_lo = T_C_NEG_LO,
        .c_hi = T_C_NEG_HI,
        .expect = EXPECT_DROP,
    },
    {
        .title = "case 3: ctx->prio=5 => outer PCP 5, inner PCP stays 1 (wire tag)",
        .why = "inner PCP/DEI come from the wire inner tag, only the outer PCP follows rs_ctx->prio",
        .in_outer = TAG(TPID_8021AD, T_IN_PCP, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .ctx_prio = T_PRIO_ALT,
        .exp_outer = TAG(TPID_8021AD, T_PRIO_ALT, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },

    /* ── A: per-port outer TPID (rs_qinq_tpid_map) ── */
    {
        .title = "A1: egress TPID 0x9100 => outer tag emitted as 0x9100, inner stays 0x8100",
        .why = "rs_qinq_tpid_map[out0].outer_tpid = 0x9100 selects the pushed outer TPID",
        .in_outer = TAG(TPID_8021AD, T_IN_PCP, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .ctx_prio = T_PRIO,
        .egress_tpid = TPID_9100,
        .exp_outer = TAG(TPID_9100, T_PRIO, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "A2: egress TPID 0x9200 => outer tag emitted as 0x9200",
        .why = "0x9200 is the other accepted outer TPID",
        .in_outer = TAG(TPID_8021AD, T_IN_PCP, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .ctx_prio = T_PRIO,
        .egress_tpid = TPID_9200,
        .exp_outer = TAG(TPID_9200, T_PRIO, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "A3: input outer TPID 0x9100 (pop accepts it), egress default => re-emitted as 0x88A8",
        .why = "the pop accepts 0x9100; no rs_qinq_tpid_map entry means 0x88A8 on the push",
        .in_outer = TAG(TPID_9100, 3, 1, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, 6, 0, T_C_VLAN),
        .ctx_prio = 2,
        .exp_outer = TAG(TPID_8021AD, 2, 1, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, 6, 0, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "A4: input outer TPID 0x9200 accepted, egress TPID 0x9100 => re-emitted as 0x9100",
        .why = "pop side takes 0x9200, push side uses the configured 0x9100",
        .in_outer = TAG(TPID_9200, 3, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, 6, 1, T_C_VLAN),
        .ctx_prio = 4,
        .egress_tpid = TPID_9100,
        .exp_outer = TAG(TPID_9100, 4, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, 6, 1, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "A5: rs_qinq_tpid_map entry with outer_tpid 0 => default 0x88A8",
        .why = "an entry of 0 is the documented 'use the default', not an error",
        .in_outer = TAG(TPID_8021AD, T_IN_PCP, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .ctx_prio = T_PRIO,
        .tpid_zero_entry = 1,
        .exp_outer = TAG(TPID_8021AD, T_PRIO, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "A6: input and egress both on 0x9100 => outer TPID/TCI rewritten in place",
        .why = "0x9100 in, 0x9100 out: S-VLAN 200 -> 300 is the only outer change",
        .in_outer = TAG(TPID_9100, 3, 1, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, 2, 0, T_C_VLAN),
        .ctx_prio = 3,
        .egress_tpid = TPID_9100,
        .exp_outer = TAG(TPID_9100, 3, 1, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, 2, 0, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },

    /* ── B: egress C-VLAN translation (rs_qinq_xlate_map, EGRESS dir) ── */
    {
        .title = "B1: egress C-VLAN translation 100 -> 1000 (range 10..1999)",
        .why = "internal VID 100 is looked up EGRESS/C and emitted as wire VID 1000; PCP/DEI kept",
        .in_outer = TAG(TPID_8021AD, 3, 1, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, 6, 1, 100),
        .ctx_prio = 5,
        .ctx_c_vlan = 100,
        .c_hi = 1999,
        .xlates = { { 100, 1000, RS_QINQ_XLATE_EGRESS, XL_OUT0 }, XL_END },
        .exp_outer = TAG(TPID_8021AD, 5, 1, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, 6, 1, 1000),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "B2: negative - egress translation 50 -> 250 lands outside c_vlan range 10..99",
        .why = "the C-range is checked on the wire VID after translation",
        .in_outer = TAG(TPID_8021AD, T_IN_PCP, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .ctx_prio = T_PRIO,
        .xlates = { { 50, 250, RS_QINQ_XLATE_EGRESS, XL_OUT0 }, XL_END },
        .expect = EXPECT_DROP,
    },
    {
        .title = "B3: entries of another port or the INGRESS direction do not apply",
        .why = "rs_qinq_xlate_map is keyed on {ifindex, vid, dir, kind}: inner VID stays 50",
        .in_outer = TAG(TPID_8021AD, T_IN_PCP, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .ctx_prio = T_PRIO,
        .xlates = { { 50, 1000, RS_QINQ_XLATE_EGRESS, XL_OTHER },
                    { 50, 777, RS_QINQ_XLATE_INGRESS, XL_OUT0 }, XL_END },
        .exp_outer = TAG(TPID_8021AD, T_PRIO, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "B4: translation 50 -> 60 keeps inner PCP 0 / DEI 0",
        .why = "only the VID changes; inner PCP/DEI are copied from the wire inner tag",
        .in_outer = TAG(TPID_8021AD, 3, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, 0, 0, T_C_VLAN),
        .ctx_prio = T_PRIO_ALT,
        .xlates = { { 50, 60, RS_QINQ_XLATE_EGRESS, XL_OUT0 }, XL_END },
        .exp_outer = TAG(TPID_8021AD, T_PRIO_ALT, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, 0, 0, 60),
        .expect = EXPECT_FRAME,
    },

    /* ── C: outer PCP = rs_ctx->prio, inner PCP/DEI from the wire ── */
    {
        .title = "C1: outer 3/1, inner 6/1, ctx->prio=5 => outer 5/1, inner 6/1",
        .why = "outer PCP from rs_ctx, outer DEI and inner PCP/DEI from the wire before the pop",
        .in_outer = TAG(TPID_8021AD, 3, 1, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, 6, 1, T_C_VLAN),
        .ctx_prio = 5,
        .exp_outer = TAG(TPID_8021AD, 5, 1, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, 6, 1, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "C2: single C-tag PCP 4/DEI 1 => inner 4/1 kept, outer 0x88A8 PCP 5/DEI 0",
        .why = "no wire outer tag: outer PCP = ctx->prio, outer DEI = 0; frame grows by one tag",
        .in_outer = NO_TAG,
        .in_inner = TAG(TPID_8021Q, 4, 1, T_C_VLAN),
        .ctx_prio = T_PRIO_ALT,
        .exp_outer = TAG(TPID_8021AD, T_PRIO_ALT, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, 4, 1, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "C3: untagged frame => both tags from ctx->prio: PCP 5 / DEI 0",
        .why = "no wire inner tag either: inner PCP = ctx->prio, DEI = 0; frame grows by two tags",
        .in_outer = NO_TAG,
        .in_inner = NO_TAG,
        .ctx_prio = T_PRIO_ALT,
        .exp_outer = TAG(TPID_8021AD, T_PRIO_ALT, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, T_PRIO_ALT, 0, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "C4: inner 0/0 stays 0/0 while the outer PCP follows ctx->prio=5",
        .why = "an inner PCP of 0 is a value, not 'unset'",
        .in_outer = TAG(TPID_8021AD, 3, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, 0, 0, T_C_VLAN),
        .ctx_prio = T_PRIO_ALT,
        .exp_outer = TAG(TPID_8021AD, T_PRIO_ALT, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, 0, 0, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "C5: lone S-tag with outer DEI 1 => outer DEI kept, inner falls back to ctx->prio/0",
        .why = "a frame without a 0x8100 tag has no inner PCP/DEI to carry",
        .in_outer = TAG(TPID_8021AD, 3, 1, T_S_VLAN_IN),
        .in_inner = NO_TAG,
        .ctx_prio = T_PRIO_ALT,
        .exp_outer = TAG(TPID_8021AD, T_PRIO_ALT, 1, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, T_PRIO_ALT, 0, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "C6: combo - egress TPID 0x9100 + translation 50 -> 1000 + inner 6/1, outer 3/1",
        .why = "TPID, translation and PCP/DEI carry-through compose",
        .in_outer = TAG(TPID_8021AD, 3, 1, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, 6, 1, T_C_VLAN),
        .ctx_prio = T_PRIO_ALT,
        .egress_tpid = TPID_9100,
        .c_hi = 1999,
        .xlates = { { 50, 1000, RS_QINQ_XLATE_EGRESS, XL_OUT0 }, XL_END },
        .exp_outer = TAG(TPID_9100, T_PRIO_ALT, 1, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, 6, 1, 1000),
        .expect = EXPECT_FRAME,
    },

    /* ── pass-through and fail-closed ── */
    {
        .title = "N1: egress port in trunk mode => frame passes through untouched",
        .why = "egress_qinq only touches QinQ ports",
        .in_outer = TAG(TPID_8021AD, 3, 1, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, 6, 1, T_C_VLAN),
        .ctx_prio = 5,
        .port_mode = RS_VLAN_MODE_TRUNK,
        .exp_outer = TAG(TPID_8021AD, 3, 1, T_S_VLAN_IN),
        .exp_inner = TAG(TPID_8021Q, 6, 1, T_C_VLAN),
        .expect = EXPECT_FRAME,
        .passthrough = 1,
    },
    {
        .title = "N2: negative - QinQ port without rs_qinq_config_map entry => drop",
        .why = "no S-VLAN to push: the frame is dropped instead of leaving half-tagged",
        .in_outer = TAG(TPID_8021AD, T_IN_PCP, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .ctx_prio = T_PRIO,
        .no_qcfg = 1,
        .expect = EXPECT_DROP,
    },

    /* ── S: egress S-VLAN translation (rs_qinq_xlate_map, EGRESS dir, kind S) ── */
    {
        .title = "S1: egress S-VLAN translation 300 -> 700 => outer tag emitted with VID 700",
        .why = "s_vlan 300 is looked up EGRESS/S and emitted as wire S-VLAN 700 (no C-range check on S); inner tag and PCP/DEI unchanged",
        .in_outer = TAG(TPID_8021AD, T_IN_PCP, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .ctx_prio = T_PRIO,
        .xlates = { { 300, 700, RS_QINQ_XLATE_EGRESS, XL_OUT0, RS_QINQ_XLATE_S }, XL_END },
        .exp_outer = TAG(TPID_8021AD, T_PRIO, 0, T_S_WIRE_OUT),
        .exp_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .exp_outer_vid = T_S_WIRE_OUT,
        .expect = EXPECT_FRAME,
    },
    {
        .title = "S2: no matching S entry => identity (outer VID stays s_vlan 300)",
        .why = "an entry for another internal S-VLAN (301 -> 701) does not apply",
        .in_outer = TAG(TPID_8021AD, T_IN_PCP, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .ctx_prio = T_PRIO,
        .xlates = { { 301, 701, RS_QINQ_XLATE_EGRESS, XL_OUT0, RS_QINQ_XLATE_S }, XL_END },
        .exp_outer = TAG(TPID_8021AD, T_PRIO, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "S3: kind C, INGRESS-direction and other-port entries for VID 300 do not translate the S-VLAN",
        .why = "rs_qinq_xlate_map is keyed on {ifindex, vid, dir, kind}: outer VID stays 300, inner VID stays 50",
        .in_outer = TAG(TPID_8021AD, T_IN_PCP, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .ctx_prio = T_PRIO,
        .xlates = { { 300, 900, RS_QINQ_XLATE_EGRESS, XL_OUT0, RS_QINQ_XLATE_C },
                    { 300, 901, RS_QINQ_XLATE_INGRESS, XL_OUT0, RS_QINQ_XLATE_S },
                    { 300, 902, RS_QINQ_XLATE_EGRESS, XL_OTHER, RS_QINQ_XLATE_S }, XL_END },
        .exp_outer = TAG(TPID_8021AD, T_PRIO, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "S4: negative - S-VLAN translation 300 -> 4095 rejected",
        .why = "the translated wire S-VLAN must be 1..4094",
        .in_outer = TAG(TPID_8021AD, T_IN_PCP, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .ctx_prio = T_PRIO,
        .xlates = { { 300, 4095, RS_QINQ_XLATE_EGRESS, XL_OUT0, RS_QINQ_XLATE_S }, XL_END },
        .expect = EXPECT_DROP,
    },
    {
        .title = "S5: negative - S-VLAN translation 300 -> 0 rejected",
        .why = "VID 0 is not a wire S-VLAN either",
        .in_outer = TAG(TPID_8021AD, T_IN_PCP, 0, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, T_IN_PCP, 0, T_C_VLAN),
        .ctx_prio = T_PRIO,
        .xlates = { { 300, 0, RS_QINQ_XLATE_EGRESS, XL_OUT0, RS_QINQ_XLATE_S }, XL_END },
        .expect = EXPECT_DROP,
    },
    {
        .title = "S6: combo - egress TPID 0x9100 + S 300 -> 700 + C 50 -> 1000, outer DEI 1 and inner 6/1 kept",
        .why = "TPID, S translation, C translation and PCP/DEI carry-through compose",
        .in_outer = TAG(TPID_8021AD, 3, 1, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, 6, 1, T_C_VLAN),
        .ctx_prio = T_PRIO_ALT,
        .egress_tpid = TPID_9100,
        .c_hi = 1999,
        .xlates = { { 300, 700, RS_QINQ_XLATE_EGRESS, XL_OUT0, RS_QINQ_XLATE_S },
                    { 50, 1000, RS_QINQ_XLATE_EGRESS, XL_OUT0, RS_QINQ_XLATE_C }, XL_END },
        .exp_outer = TAG(TPID_9100, T_PRIO_ALT, 1, T_S_WIRE_OUT),
        .exp_inner = TAG(TPID_8021Q, 6, 1, 1000),
        .exp_outer_vid = T_S_WIRE_OUT,
        .expect = EXPECT_FRAME,
    },

    /* ── R: routed / stripped frames (tags popped elsewhere, vlan_depth stale) ── */
    {
        .title = "R1: routed untagged frame, stale vlan_depth=2 => C+S rebuilt, offsets +8 (0 tags really popped)",
        .why = "delta = (2 - tags on the wire) * 4 = 8, not (2 - stale depth 2) * 4 = 0; PCP = rs_ctx->prio on both tags, DEI 0",
        .in_outer = NO_TAG,
        .in_inner = NO_TAG,
        .ctx_prio = 4,
        .ctx_modified = 1,
        .ctx_depth_is_stale = 1,
        .ctx_depth_value = 2,
        .exp_outer = TAG(TPID_8021AD, 4, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, 4, 0, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "R2: routed untagged frame, consistent vlan_depth=0 => same C+S, offsets +8",
        .why = "non-stale case: depth 0 matches the frame",
        .in_outer = NO_TAG,
        .in_inner = NO_TAG,
        .ctx_prio = 4,
        .ctx_modified = 1,
        .exp_outer = TAG(TPID_8021AD, 4, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, 4, 0, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "R3: routed untagged frame, stale vlan_depth=1, C 50 -> 60 and S 300 -> 700 => rebuilt from the translated VIDs",
        .why = "the rebuilt tags use the EGRESS translations of ingress_vlan and s_vlan; offsets +8",
        .in_outer = NO_TAG,
        .in_inner = NO_TAG,
        .ctx_prio = 4,
        .ctx_modified = 1,
        .ctx_depth_is_stale = 1,
        .ctx_depth_value = 1,
        .xlates = { { 50, 60, RS_QINQ_XLATE_EGRESS, XL_OUT0, RS_QINQ_XLATE_C },
                    { 300, 700, RS_QINQ_XLATE_EGRESS, XL_OUT0, RS_QINQ_XLATE_S }, XL_END },
        .exp_outer = TAG(TPID_8021AD, 4, 0, T_S_WIRE_OUT),
        .exp_inner = TAG(TPID_8021Q, 4, 0, 60),
        .exp_outer_vid = T_S_WIRE_OUT,
        .expect = EXPECT_FRAME,
    },
    {
        .title = "R4: routed frame with one C-tag left on the wire, stale vlan_depth=2 => 1 tag popped, offsets +4",
        .why = "the wire inner PCP/DEI (2/1) are carried to the rebuilt C-tag; delta = (2 - 1) * 4",
        .in_outer = NO_TAG,
        .in_inner = TAG(TPID_8021Q, 2, 1, T_C_VLAN),
        .ctx_prio = 4,
        .ctx_modified = 1,
        .ctx_depth_is_stale = 1,
        .ctx_depth_value = 2,
        .exp_outer = TAG(TPID_8021AD, 4, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, 2, 1, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "R5: routed double-tagged frame (modified=1), consistent depth 2 => 2 popped, offsets unchanged",
        .why = "wire tags present: inner 6/1 and outer DEI 1 preserved, outer PCP = rs_ctx->prio, delta = 0",
        .in_outer = TAG(TPID_8021AD, 3, 1, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, 6, 1, T_C_VLAN),
        .ctx_prio = 4,
        .ctx_modified = 1,
        .exp_outer = TAG(TPID_8021AD, 4, 1, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, 6, 1, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "R6: routed double-tagged frame, stale vlan_depth=0 => 2 tags really popped, offsets unchanged",
        .why = "delta = (2 - 2) * 4 = 0, not (2 - stale depth 0) * 4 = 8; depth is corrected to 2",
        .in_outer = TAG(TPID_8021AD, 3, 1, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, 6, 1, T_C_VLAN),
        .ctx_prio = 4,
        .ctx_modified = 1,
        .ctx_depth_is_stale = 1,
        .ctx_depth_value = 0,
        .exp_outer = TAG(TPID_8021AD, 4, 1, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, 6, 1, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "R7: routed untagged frame with egress_vlan=60 set => C-tag rebuilt from egress_vlan, not ingress_vlan 50",
        .why = "c = egress_vlan ?: ingress_vlan; offsets +8 under a stale depth 2",
        .in_outer = NO_TAG,
        .in_inner = NO_TAG,
        .ctx_prio = 4,
        .ctx_egress_vlan = 60,
        .ctx_modified = 1,
        .ctx_depth_is_stale = 1,
        .ctx_depth_value = 2,
        .exp_outer = TAG(TPID_8021AD, 4, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, 4, 0, 60),
        .expect = EXPECT_FRAME,
    },
    {
        .title = "R8: routed untagged frame, rs_ctx->prio=0 => PCP 0 / DEI 0 on both tags (0 is a value)",
        .why = "the rebuilt tags take PCP = prio & 7 with no 'unset' special case",
        .in_outer = NO_TAG,
        .in_inner = NO_TAG,
        .ctx_prio = 0,
        .ctx_modified = 1,
        .ctx_depth_is_stale = 1,
        .ctx_depth_value = 2,
        .exp_outer = TAG(TPID_8021AD, 0, 0, T_S_VLAN_OUT),
        .exp_inner = TAG(TPID_8021Q, 0, 0, T_C_VLAN),
        .expect = EXPECT_FRAME,
    },

    /* ── more pass-through and fail-closed ── */
    {
        .title = "N3: no VLAN info in rs_ctx (ingress_vlan = egress_vlan = 0) => frame passes through untouched",
        .why = "without a C-VLAN nothing can be rebuilt: the module tail-calls on instead of dropping",
        .in_outer = TAG(TPID_8021AD, 3, 1, T_S_VLAN_IN),
        .in_inner = TAG(TPID_8021Q, 6, 1, T_C_VLAN),
        .ctx_prio = 5,
        .no_ctx_vlan = 1,
        .exp_outer = TAG(TPID_8021AD, 3, 1, T_S_VLAN_IN),
        .exp_inner = TAG(TPID_8021Q, 6, 1, T_C_VLAN),
        .expect = EXPECT_FRAME,
        .passthrough = 1,
    },
};

static unsigned vec_s_vlan(const struct e2e_vec *v);
static unsigned vec_wire_tags(const struct e2e_vec *v);

static void validate_vectors(void)
{
    size_t i;

    for (i = 0; i < sizeof(g_vecs) / sizeof(g_vecs[0]); i++) {
        const struct e2e_vec *v = &g_vecs[i];

        if (v->expect == EXPECT_UNSET)
            DIE_ENV("vector %zu ('%s') has no .expect", i, v->title);
        if (v->passthrough && (v->expect != EXPECT_FRAME ||
                               v->exp_outer.tpid != v->in_outer.tpid ||
                               v->exp_outer.tci != v->in_outer.tci ||
                               v->exp_inner.tpid != v->in_inner.tpid ||
                               v->exp_inner.tci != v->in_inner.tci))
            DIE_ENV("vector %zu ('%s'): pass-through expects the injected frame back", i, v->title);
        if (v->expect == EXPECT_FRAME && v->xlates[0].from == 0 && v->in_inner.tpid != 0 &&
            v->exp_inner.tpid != TPID_8021Q)
            DIE_ENV("vector %zu ('%s'): the inner tag is always re-pushed as 0x8100", i, v->title);
        if (v->ctx_depth_is_stale && v->ctx_depth_value == vec_wire_tags(v))
            DIE_ENV("vector %zu ('%s'): ctx_depth_value %u equals the real tag count, so the depth is not stale",
                    i, v->title, v->ctx_depth_value);
        if (v->no_ctx_vlan && !v->passthrough)
            DIE_ENV("vector %zu ('%s'): without a C-VLAN the frame can only pass through", i, v->title);
        if (v->ctx_egress_vlan && v->no_ctx_vlan)
            DIE_ENV("vector %zu ('%s'): egress_vlan and no_ctx_vlan exclude each other", i, v->title);
        if (v->exp_outer_vid == 0 && v->exp_outer.tpid && !v->passthrough &&
            (v->exp_outer.tci & 0x0fff) != vec_s_vlan(v))
            DIE_ENV("vector %zu ('%s'): the outer VID %u differs from s_vlan %u but exp_outer_vid is unset",
                    i, v->title, v->exp_outer.tci & 0x0fff, vec_s_vlan(v));
    }
}

static unsigned vec_s_vlan(const struct e2e_vec *v)
{
    return v->s_vlan ? v->s_vlan : T_S_VLAN_OUT;
}

static unsigned vec_c_vlan(const struct e2e_vec *v)
{
    return v->ctx_c_vlan ? v->ctx_c_vlan : T_C_VLAN;
}

/* Ethernet + up to two tags + IPv4/TCP + payload.  A tag is TPID(2) in the
 * ethertype slot followed by TCI(2); the last tag's "encapsulated proto"
 * slot carries 0x0800.  Returns the frame length, *l3_off the offset of the
 * IPv4 header (14 + 4 * tags). */
static size_t build_frame(unsigned char *buf, size_t buflen, struct tag outer, struct tag inner,
                          size_t *l3_off)
{
    struct test_pkt_ipv4_tcp pkt;
    struct test_ipv4_hdr *ip;
    size_t ntags = (outer.tpid ? 1 : 0) + (inner.tpid ? 1 : 0);
    size_t off = 14 + 4 * ntags;
    size_t len;

    len = off + sizeof(pkt.ip) + sizeof(pkt.tcp) + T_PAYLOAD_LEN;
    if (buflen < len)
        DIE_ENV("frame buffer too small");

    build_ipv4_tcp_pkt(&pkt, 0x0a000001U, 0x0a000002U, 12345, 80, 0);
    memcpy(buf, T_DST, 6);
    memcpy(buf + 6, T_SRC, 6);
    if (outer.tpid) {
        wr_be16(buf + 12, outer.tpid);
        wr_be16(buf + 14, outer.tci);
        wr_be16(buf + 16, inner.tpid ? inner.tpid : ETH_P_IP);
    } else {
        wr_be16(buf + 12, inner.tpid ? inner.tpid : ETH_P_IP);
    }
    if (inner.tpid) {
        size_t o = outer.tpid ? 18 : 14;

        wr_be16(buf + o, inner.tci);
        wr_be16(buf + o + 2, ETH_P_IP);
    }
    memcpy(buf + off, &pkt.ip, sizeof(pkt.ip));
    memcpy(buf + off + sizeof(pkt.ip), &pkt.tcp, sizeof(pkt.tcp));
    memcpy(buf + off + sizeof(pkt.ip) + sizeof(pkt.tcp), T_PAYLOAD, T_PAYLOAD_LEN);

    ip = (struct test_ipv4_hdr *)(buf + off);
    ip->tot_len = htons(sizeof(pkt.ip) + sizeof(pkt.tcp) + T_PAYLOAD_LEN);
    ip->check = 0;
    ip->check = htons(ipv4_csum((const unsigned char *)ip, sizeof(*ip)));

    *l3_off = off;
    return len;
}

/* The frame out0 is expected to transmit: MACs, [outer][inner] tags, then
 * everything of *in from the encapsulated 0x0800 in front of its IPv4 header
 * on (two bytes before *l3_off). */
static size_t build_expected_frame(unsigned char *buf, const unsigned char *in, size_t in_len,
                                   size_t in_l3_off, struct tag outer, struct tag inner)
{
    memcpy(buf, in, 12);
    wr_be16(buf + 12, outer.tpid);
    wr_be16(buf + 14, outer.tci);
    wr_be16(buf + 16, inner.tpid);
    wr_be16(buf + 18, inner.tci);
    memcpy(buf + 20, in + in_l3_off - 2, in_len - in_l3_off + 2);
    return 22 + in_len - in_l3_off;
}

static int open_packet_sock(unsigned ifindex)
{
    struct sockaddr_ll sll;
    int fd, sz = 1 << 20;

    fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, htons(ETH_P_ALL));
    if (fd < 0)
        return -1;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = (int)ifindex;
    sll.sll_protocol = htons(ETH_P_ALL);
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        close(fd);
        return -1;
    }
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
    return fd;
}

static int is_test_frame(const unsigned char *buf, ssize_t len)
{
    return len >= 14 && memcmp(buf, T_DST, 6) == 0 && memcmp(buf + 6, T_SRC, 6) == 0;
}

struct rx_meta {
    ssize_t len;
    struct sockaddr_ll from;
    int has_vlan_tag;
    __u16 vlan_tci;
    __u16 vlan_tpid;
};

/* __netif_receive_skb_core() calls skb_vlan_untag() on any in-band 802.1Q /
 * 802.1ad frame BEFORE delivering to the ptype_all (AF_PACKET) taps, so the
 * capture socket never sees an outer VLAN tag in the data.  The kernel hands
 * the stripped tag to the socket as PACKET_AUXDATA (how tcpdump prints
 * "802.1ad vid N"), so collect it and re-attach it to reconstruct the frame
 * as it left out0. */
static ssize_t recv_frame(int fd, unsigned char *buf, size_t buflen, struct rx_meta *m)
{
    char ctl[CMSG_SPACE(sizeof(struct tpacket_auxdata))];
    struct iovec iov = { .iov_base = buf, .iov_len = buflen };
    struct msghdr msg;
    struct cmsghdr *cmsg;
    ssize_t n;

    memset(&msg, 0, sizeof(msg));
    memset(&ctl, 0, sizeof(ctl));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_name = &m->from;
    msg.msg_namelen = sizeof(m->from);
    msg.msg_control = ctl;
    msg.msg_controllen = sizeof(ctl);

    m->has_vlan_tag = 0;
    m->vlan_tci = 0;
    m->vlan_tpid = 0;
    do {
        n = recvmsg(fd, &msg, MSG_DONTWAIT);
    } while (n < 0 && errno == EINTR);
    m->len = n;

    for (cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        struct tpacket_auxdata *aux;

        if (cmsg->cmsg_level != SOL_PACKET || cmsg->cmsg_type != PACKET_AUXDATA)
            continue;
        aux = (struct tpacket_auxdata *)CMSG_DATA(cmsg);
        if (aux->tp_status & (TP_STATUS_VLAN_VALID | TP_STATUS_VLAN_TPID_VALID)) {
            m->has_vlan_tag = 1;
            m->vlan_tci = aux->tp_vlan_tci;
            m->vlan_tpid = aux->tp_vlan_tpid;
        }
    }
    return n;
}

/* Waits up to timeout_ms for a frame carrying the test signature.  Unrelated
 * traffic on the capture device (e.g. IPv6 ND) is counted in *ignored.
 * Returns 1 found, 0 timeout, -1 error. */
static int wait_frame(int fd, int timeout_ms, unsigned char *buf, size_t buflen,
                       struct rx_meta *m, int *ignored)
{
    int waited = 0;

    *ignored = 0;
    while (waited < timeout_ms) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int r = poll(&pfd, 1, timeout_ms - waited);

        if (g_interrupted)
            return -1;
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            break;
        waited += 1;
        for (;;) {
            if (recv_frame(fd, buf, buflen, m) < 0)
                break;
            if (is_test_frame(buf, m->len))
                return 1;
            (*ignored)++;
        }
    }
    return 0;
}

/* Rebuilds the frame as transmitted by out0: Ethernet address fields (12
 * bytes), the stripped outer tag (from auxdata), then everything the tap saw
 * from its own ethertype field onward (inner tag, payload).  Without auxdata
 * (tag not lifted) the in-band bytes are already the wire frame. */
static size_t reconstruct_wire_frame(unsigned char *wire, const unsigned char *rx,
                                      size_t rxlen, const struct rx_meta *m)
{
    if (!m->has_vlan_tag || rxlen < 14) {
        memcpy(wire, rx, rxlen);
        return rxlen;
    }

    memcpy(wire, rx, 12);
    wire[12] = m->vlan_tpid >> 8;
    wire[13] = m->vlan_tpid & 0xff;
    wire[14] = m->vlan_tci >> 8;
    wire[15] = m->vlan_tci & 0xff;
    memcpy(wire + 16, rx + 12, rxlen - 12);
    return rxlen + 4;
}

static int send_frame(int fd, const unsigned char *frame, size_t len)
{
    ssize_t n;

    do {
        n = sendto(fd, frame, len, 0, NULL, 0);
    } while (n < 0 && errno == EINTR);
    return n == (ssize_t)len ? 0 : -1;
}

static void drain(int fd)
{
    unsigned char buf[4096];

    while (recv(fd, buf, sizeof(buf), MSG_DONTWAIT) > 0)
        ;
}

struct qinq_maps {
    int ctx_fd;
    int port_fd;
    int qinq_fd;
    int tpid_fd;
    int xlate_fd;
    __u32 ctx_value_size;
};

/* Drop every translation entry so each vector starts from identity. */
static void clear_xlate_map(int fd)
{
    struct rs_qinq_xlate_key next;

    while (bpf_map_get_next_key(fd, NULL, &next) == 0) {
        if (bpf_map_delete_elem(fd, &next))
            DIE_ENV("rs_qinq_xlate_map delete failed: %s", strerror(errno));
    }
}

/* Programs rs_qinq_config_map / rs_qinq_tpid_map / rs_qinq_xlate_map for
 * out0 according to the vector. */
static void configure_maps(const struct qinq_maps *m, const struct e2e_vec *v)
{
    struct rs_qinq_config qcfg = {
        .s_vlan = (__u16)vec_s_vlan(v),
        .c_vlan_start = v->c_lo ? v->c_lo : T_C_RANGE_LO,
        .c_vlan_end = v->c_hi ? v->c_hi : T_C_RANGE_HI,
        .pad = 0,
    };
    struct rs_qinq_tpid_cfg tcfg = { .outer_tpid = v->egress_tpid, .reserved = 0 };
    const struct xlate_spec *x;
    char xdesc[128], qdesc[64], tdesc[32];
    size_t used = 0;

    if (v->no_qcfg) {
        if (bpf_map_delete_elem(m->qinq_fd, &g_out0_idx) && errno != ENOENT)
            DIE_ENV("rs_qinq_config_map delete failed: %s", strerror(errno));
    } else if (bpf_map_update_elem(m->qinq_fd, &g_out0_idx, &qcfg, BPF_ANY)) {
        DIE_ENV("rs_qinq_config_map update failed: %s", strerror(errno));
    }

    if (v->egress_tpid || v->tpid_zero_entry) {
        if (bpf_map_update_elem(m->tpid_fd, &g_out0_idx, &tcfg, BPF_ANY))
            DIE_ENV("rs_qinq_tpid_map update failed: %s", strerror(errno));
    } else if (bpf_map_delete_elem(m->tpid_fd, &g_out0_idx) && errno != ENOENT) {
        DIE_ENV("rs_qinq_tpid_map delete failed: %s", strerror(errno));
    }

    clear_xlate_map(m->xlate_fd);
    for (x = v->xlates; x->from; x++) {
        struct rs_qinq_xlate_key key = {
            .ifindex = x->port == XL_OTHER ? g_in1_idx : g_out0_idx,
            .vid = x->from,
            .dir = x->dir,
            .kind = x->kind,
        };
        struct rs_qinq_xlate_val val = { .new_vid = x->to, .reserved = 0 };

        if (bpf_map_update_elem(m->xlate_fd, &key, &val, BPF_ANY))
            DIE_ENV("rs_qinq_xlate_map update failed: %s", strerror(errno));
        used += (size_t)snprintf(xdesc + used, sizeof(xdesc) - used, "%s%u->%u/%s/%s@%s",
                                 used ? ", " : "", x->from, x->to,
                                 x->dir == RS_QINQ_XLATE_EGRESS ? "egress" : "ingress",
                                 x->kind == RS_QINQ_XLATE_S ? "S" : "C",
                                 x->port == XL_OTHER ? "in1" : "out0");
    }
    if (!used)
        snprintf(xdesc, sizeof(xdesc), "none");

    info("maps[out0]: qcfg=%s, tpid=%s, xlate=%s",
         v->no_qcfg ? "none" :
         (snprintf(qdesc, sizeof(qdesc), "{s_vlan=%u, c_vlan=%u..%u}", qcfg.s_vlan,
                   qcfg.c_vlan_start, qcfg.c_vlan_end), qdesc),
         v->tpid_zero_entry ? "entry 0x0000 (default)" :
         v->egress_tpid ? (snprintf(tdesc, sizeof(tdesc), "entry 0x%04X", v->egress_tpid), tdesc) :
                          "no entry (default 0x88A8)",
         xdesc);
}

/* rs_ctx as the dispatcher would have left it for the injected frame; a
 * routed vector adds what the stripping module leaves behind (modified=1,
 * vlan_depth stale) while the offsets keep describing the real frame. */
static void fill_ctx_from_vec(struct rs_ctx *c, const struct e2e_vec *v, size_t l3_off)
{
    unsigned ntags = (v->in_outer.tpid ? 1 : 0) + (v->in_inner.tpid ? 1 : 0);

    memset(c, 0, sizeof(*c));
    c->ifindex = g_in1_idx;
    c->parsed = 1;
    c->modified = v->ctx_modified;
    c->layers.eth_proto = htons(0x0800);
    c->layers.ip_proto = 6;
    c->layers.vlan_depth = v->ctx_depth_is_stale ? v->ctx_depth_value : (__u8)ntags;
    if (v->in_outer.tpid)
        c->layers.vlan_ids[0] = (__u16)(v->in_outer.tci & 0x0fff);
    if (v->in_inner.tpid)
        c->layers.vlan_ids[v->in_outer.tpid ? 1 : 0] = (__u16)(v->in_inner.tci & 0x0fff);
    c->layers.l3_offset = (__u16)l3_off;
    c->layers.l4_offset = (__u16)(l3_off + 20);
    c->layers.payload_offset = (__u16)(l3_off + 40);
    c->layers.payload_len = T_PAYLOAD_LEN;
    c->ingress_vlan = v->no_ctx_vlan ? 0 : (__u16)vec_c_vlan(v);
    c->egress_vlan = v->ctx_egress_vlan;
    c->prio = v->ctx_prio;
    c->egress_ifindex = g_out0_idx;
}

/* Number of tags the injected frame really carries (what the pop removes). */
static unsigned vec_wire_tags(const struct e2e_vec *v)
{
    return (v->in_outer.tpid ? 1 : 0) + (v->in_inner.tpid ? 1 : 0);
}

/* Emitted outer VID: the EGRESS/S translation of s_vlan when the vector
 * names one, else s_vlan itself. */
static unsigned vec_outer_vid(const struct e2e_vec *v)
{
    return v->exp_outer_vid ? v->exp_outer_vid : vec_s_vlan(v);
}

/* Field-by-field assertions on the reconstructed wire frame. */
static void assert_wire_frame(const struct e2e_vec *v, const unsigned char *wire, size_t wire_len,
                              size_t rxlen, const struct rx_meta *m,
                              const unsigned char *in, size_t in_l3_off,
                              const unsigned char *exp, size_t exp_len)
{
    unsigned s_tci = rd_be16(wire + 14);
    unsigned c_tci = rd_be16(wire + 18);
    const char *outer_src = v->passthrough ? "wire outer tag, pass-through" :
                            v->in_outer.tpid ? "rs_ctx->prio" : "rs_ctx->prio (no wire outer tag)";
    const char *outer_dei_src = v->passthrough ? "wire outer tag, pass-through" :
                                v->in_outer.tpid ? "wire outer tag before the pop" :
                                                   "0 (no wire outer tag)";
    const char *inner_src = v->passthrough ? "wire inner tag, pass-through" :
                            v->in_inner.tpid ? "wire inner tag before the pop" :
                                               "rs_ctx->prio / DEI 0 (no wire inner tag)";

    /* Capture form (see the file header): a 0x88A8 outer tag is lifted into
     * PACKET_AUXDATA; on this kernel a 0x9100/0x9200 outer tag stays in-band
     * and the tap sees the whole wire frame.  Either way the reconstruction
     * below yields the wire frame, so only the content assertions matter. */
    if (v->exp_outer.tpid == TPID_8021AD) {
        check(m->has_vlan_tag,
              "0x88A8 outer tag delivered via PACKET_AUXDATA (kernel untags it before the tap)",
              "tp_vlan_tpid=0x%04X tp_vlan_tci=0x%04X", m->vlan_tpid, m->vlan_tci);
    } else if (m->has_vlan_tag) {
        info("capture form: kernel lifted the 0x%04X outer tag into auxdata", v->exp_outer.tpid);
    } else {
        info("capture form: kernel leaves the 0x%04X outer tag in-band (tap sees the whole wire frame)",
             v->exp_outer.tpid);
    }
    check(!m->has_vlan_tag || (m->vlan_tpid == v->exp_outer.tpid && m->vlan_tci == s_tci),
          "auxdata tag (when present) == reconstructed outer tag", "tpid=0x%04X tci=0x%04X",
          m->vlan_tpid, m->vlan_tci);
    check(rxlen + (m->has_vlan_tag ? 4 : 0) == wire_len,
          "in-band length + lifted tag == wire length", "rx=%zu wire=%zu lifted=%d",
          rxlen, wire_len, m->has_vlan_tag ? 4 : 0);

    check(memcmp(wire, T_DST, 6) == 0 && memcmp(wire + 6, T_SRC, 6) == 0,
          "dst/src MAC preserved", "dst=%02x:%02x:%02x:%02x:%02x:%02x",
          wire[0], wire[1], wire[2], wire[3], wire[4], wire[5]);

    check(rd_be16(wire + 12) == v->exp_outer.tpid, "outer TPID", "tpid=0x%04X expected=0x%04X",
          rd_be16(wire + 12), v->exp_outer.tpid);
    check((s_tci & 0x0fff) == (v->exp_outer.tci & 0x0fff), "outer VID", "VID=%u expected=%u",
          s_tci & 0x0fff, v->exp_outer.tci & 0x0fff);
    check(((s_tci >> 13) & 7) == ((v->exp_outer.tci >> 13) & 7), "outer PCP", "PCP=%u expected=%u (%s)",
          (s_tci >> 13) & 7, (v->exp_outer.tci >> 13) & 7, outer_src);
    check(((s_tci >> 12) & 1) == ((v->exp_outer.tci >> 12) & 1), "outer DEI", "DEI=%u expected=%u (%s)",
          (s_tci >> 12) & 1, (v->exp_outer.tci >> 12) & 1, outer_dei_src);
    check(rd_be16(wire + 16) == v->exp_inner.tpid, "outer encapsulated proto == inner TPID",
          "proto=0x%04X expected=0x%04X", rd_be16(wire + 16), v->exp_inner.tpid);

    check((c_tci & 0x0fff) == (v->exp_inner.tci & 0x0fff), "inner VID", "VID=%u expected=%u",
          c_tci & 0x0fff, v->exp_inner.tci & 0x0fff);
    check(((c_tci >> 13) & 7) == ((v->exp_inner.tci >> 13) & 7), "inner PCP", "PCP=%u expected=%u (%s)",
          (c_tci >> 13) & 7, (v->exp_inner.tci >> 13) & 7, inner_src);
    check(((c_tci >> 12) & 1) == ((v->exp_inner.tci >> 12) & 1), "inner DEI", "DEI=%u expected=%u (%s)",
          (c_tci >> 12) & 1, (v->exp_inner.tci >> 12) & 1, inner_src);
    check(rd_be16(wire + 20) == 0x0800, "inner encapsulated proto == 0x0800", "proto=0x%04X",
          rd_be16(wire + 20));
    check(wire_len >= 22 + 20 + 20 && memcmp(wire + 22, in + in_l3_off, wire_len - 22) == 0,
          "IPv4/TCP/payload byte-identical to the injected frame",
          "compared %zu bytes from offset %d", wire_len - 22, 22);

    check(wire_len == exp_len && memcmp(wire, exp, exp_len) == 0,
          "whole wire frame matches the expected vector",
          "expected outer 0x%04X tci=0x%04X inner 0x%04X tci=0x%04X len=%zu got len=%zu",
          v->exp_outer.tpid, v->exp_outer.tci, v->exp_inner.tpid, v->exp_inner.tci,
          exp_len, wire_len);
}

/* rs_ctx bookkeeping after a rewrite: depth 2, the emitted VIDs, and l3/l4
 * shifted by (2 - tags really on the wire) * 4, which equals the frame's
 * growth whatever a routed frame left in layers.vlan_depth. */
static void assert_ctx_after(const struct qinq_maps *m, const struct e2e_vec *v,
                             const struct rs_ctx *tmpl)
{
    struct rs_ctx c;
    unsigned exp_delta = (2 - vec_wire_tags(v)) * 4;

    if (lookup_modified_ctx(m->ctx_fd, m->ctx_value_size, tmpl, &c) != 0) {
        check(0, "per-CPU rs_ctx slot the program ran on is found", "no slot differs from the template");
        return;
    }
    check(1, "per-CPU rs_ctx slot the program ran on is found", "cpu slot differs from the template");

    check(c.layers.vlan_depth == 2 && c.layers.vlan_ids[0] == vec_outer_vid(v) &&
              c.layers.vlan_ids[1] == (v->exp_inner.tci & 0x0fff),
          "rs_ctx layers record the emitted tags", "depth=%u ids=%u/%u expected depth=2 ids=%u/%u",
          c.layers.vlan_depth, c.layers.vlan_ids[0], c.layers.vlan_ids[1],
          vec_outer_vid(v), v->exp_inner.tci & 0x0fff);
    check(c.layers.l3_offset == tmpl->layers.l3_offset + exp_delta &&
              c.layers.l4_offset == tmpl->layers.l4_offset + exp_delta,
          "rs_ctx l3/l4 offsets shift with the tag count",
          "l3=%u l4=%u expected l3=%u l4=%u (delta=%u from %u wire tag%s, ctx depth was %u)",
          c.layers.l3_offset, c.layers.l4_offset,
          tmpl->layers.l3_offset + exp_delta, tmpl->layers.l4_offset + exp_delta,
          exp_delta, vec_wire_tags(v), vec_wire_tags(v) == 1 ? "" : "s", tmpl->layers.vlan_depth);
    check(c.prio == tmpl->prio && c.egress_ifindex == g_out0_idx &&
              c.ingress_vlan == tmpl->ingress_vlan && c.egress_vlan == tmpl->egress_vlan,
          "rs_ctx prio / egress port / internal C-VLAN left as set",
          "prio=%u egress_ifindex=%u ingress_vlan=%u egress_vlan=%u",
          c.prio, c.egress_ifindex, c.ingress_vlan, c.egress_vlan);

    /* Routed / stripped vectors: the payload offset follows the same real
     * tag count and the "routed" marker is not touched. */
    if (v->ctx_modified || v->ctx_depth_is_stale)
        check(c.layers.payload_offset == tmpl->layers.payload_offset + exp_delta &&
                  c.modified == tmpl->modified,
              "routed frame: payload offset shifts with the real tag count, modified left as set",
              "payload=%u expected=%u (delta=%u) modified=%u",
              c.layers.payload_offset, tmpl->layers.payload_offset + exp_delta, exp_delta, c.modified);
}

static void run_vector(const struct qinq_maps *m, const struct e2e_vec *v)
{
    unsigned char frame[2048], exp[2048];
    unsigned char rx[2048], wire[2048];
    struct rx_meta meta;
    struct rs_ctx tmpl;
    struct rs_port_config port;
    size_t flen, l3_off = 0, exp_len = 0, wire_len = 0;
    int ignored = 0, got, extra_ignored = 0;
    int pass_before = g_pass, fail_before = g_fail;

    printf("\n=== %s ===\n", v->title);
    info("checks: %s", v->why);

    memset(&port, 0, sizeof(port));
    port.ifindex = g_out0_idx;
    port.enabled = 1;
    port.mgmt_type = 1;
    port.vlan_mode = v->port_mode ? v->port_mode : RS_VLAN_MODE_QINQ;
    if (bpf_map_update_elem(m->port_fd, &g_out0_idx, &port, BPF_ANY))
        DIE_ENV("rs_port_config_map update failed: %s", strerror(errno));
    configure_maps(m, v);

    flen = build_frame(frame, sizeof(frame), v->in_outer, v->in_inner, &l3_off);
    if (v->expect == EXPECT_FRAME)
        exp_len = build_expected_frame(exp, frame, flen, l3_off, v->exp_outer, v->exp_inner);
    fill_ctx_from_vec(&tmpl, v, l3_off);
    if (populate_ctx_all_cpus(m->ctx_fd, m->ctx_value_size, &tmpl))
        DIE_ENV("rs_ctx_map update failed: %s", strerror(errno));

    drain(g_rx_fd);
    if (send_frame(g_tx_fd, frame, flen))
        DIE_ENV("AF_PACKET send on in0 failed: %s", strerror(errno));
    info("injected %zu bytes on in0 (tags below), payload %zu bytes; rs_ctx->prio=%u "
         "ingress_vlan=%u egress_vlan=%u depth=%u%s modified=%u",
         flen, (size_t)T_PAYLOAD_LEN, v->ctx_prio, tmpl.ingress_vlan, tmpl.egress_vlan,
         tmpl.layers.vlan_depth, v->ctx_depth_is_stale ? " (stale)" : "", tmpl.modified);
    if (v->in_outer.tpid)
        info("  injected outer: tpid=0x%04X VID=%u PCP=%u DEI=%u", v->in_outer.tpid,
             v->in_outer.tci & 0x0fff, (v->in_outer.tci >> 13) & 7, (v->in_outer.tci >> 12) & 1);
    else
        info("  injected outer: (none)");
    if (v->in_inner.tpid)
        info("  injected inner: tpid=0x%04X VID=%u PCP=%u DEI=%u", v->in_inner.tpid,
             v->in_inner.tci & 0x0fff, (v->in_inner.tci >> 13) & 7, (v->in_inner.tci >> 12) & 1);
    else
        info("  injected inner: (none)");

    got = wait_frame(g_rx_fd, v->expect == EXPECT_FRAME ? POS_TIMEOUT_MS : NEG_TIMEOUT_MS,
                     rx, sizeof(rx), &meta, &ignored);
    if (got < 0)
        DIE_ENV("capture on out1 failed: %s", strerror(errno));

    if (v->expect == EXPECT_DROP) {
        check(got == 0, "no frame on out1 (XDP_DROP)", "waited %d ms, matching frames=%d, %s; other frames ignored=%d",
              NEG_TIMEOUT_MS, got, v->why, ignored);
        if (got == 1) {
            info("unexpected frame (%zd bytes):", meta.len);
            hexdump(rx, (size_t)(meta.len > 0 ? meta.len : 0));
        }
    } else {
        check(got == 1, "frame received on out1", "received=%d within %d ms, other frames ignored=%d",
              got, POS_TIMEOUT_MS, ignored);
        if (got == 1) {
            check(meta.from.sll_ifindex == (int)g_out1_idx, "frame arrived on out1",
                  "sll_ifindex=%d pkttype=%d", meta.from.sll_ifindex, meta.from.sll_pkttype);
            info("AF_PACKET tap saw %zd in-band bytes (outer tag via auxdata: present=%d tpid=0x%04X tci=0x%04X)",
                 meta.len, meta.has_vlan_tag, meta.vlan_tpid, meta.vlan_tci);
            if (meta.len >= 14) {
                wire_len = reconstruct_wire_frame(wire, rx, (size_t)meta.len, &meta);
                hexdump(wire, wire_len);
                assert_wire_frame(v, wire, wire_len, (size_t)meta.len, &meta, frame, l3_off,
                                  exp, exp_len);
                if (!v->passthrough)
                    assert_ctx_after(m, v, &tmpl);
            } else {
                check(0, "captured frame is long enough to inspect", "len=%zd", meta.len);
            }
            got = wait_frame(g_rx_fd, DUP_TIMEOUT_MS, rx, sizeof(rx), &meta, &extra_ignored);
            check(got == 0, "no duplicate frame on out1", "extra matching frames within %d ms=%d",
                  DUP_TIMEOUT_MS, got);
        }
    }

    g_vec_total++;
    if (g_fail != fail_before) {
        g_vec_failed++;
        printf("[VEC-FAIL] %s (%d assertions failed)\n", v->title, g_fail - fail_before);
    } else {
        printf("[VEC-PASS] %s (%d assertions)\n", v->title, g_pass - pass_before);
    }
}

int main(int argc, char **argv)
{
    const char *egress_obj_path, *shim_obj_path;
    struct bpf_program *egress_prog, *redirect_prog, *pass_prog;
    struct bpf_map *ctx_map, *port_map, *qinq_map, *devmap, *tpid_map, *xlate_map;
    struct qinq_maps maps;
    struct bpf_devmap_val dval;
    __u32 key = 0, prog_id = 0;
    size_t i, nvecs, n_frames, n_drops;
    struct sigaction sa;
    int ncpus;

    if (argc < 3) {
        fprintf(stderr, "Usage: %s <egress_qinq.bpf.o> <qinq_redirect_ingress.bpf.o>\n", argv[0]);
        return 2;
    }
    egress_obj_path = argv[1];
    shim_obj_path = argv[2];

    setvbuf(stdout, NULL, _IOLBF, 0);
    if (geteuid() != 0)
        DIE_ENV("must run as root (unshare(CLONE_NEWNET), veth, XDP attach); use sudo or %s",
                "test/integration/run_qinq_e2e.sh");

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    atexit(cleanup);

    if (unshare(CLONE_NEWNET) < 0)
        DIE_ENV("unshare(CLONE_NEWNET) failed: errno=%d (%s) - needs CAP_SYS_ADMIN and a "
                "container/host that allows network namespaces", errno, strerror(errno));
    info("unshared network namespace established (all links below are created inside it)");

    /* No IPv6 on the test links: keeps ND/MLD noise off the capture socket. */
    run_cmd("echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null");

    g_ip = find_ip();
    if (run_cmd("%s link set lo up", g_ip) ||
        run_cmd("%s link add in0 type veth peer name in1", g_ip) ||
        run_cmd("%s link add out0 type veth peer name out1", g_ip))
        DIE_ENV("veth creation failed (is the veth module loaded?)");
    g_links_created = 1;
    if (run_cmd("%s link set in0 up", g_ip) || run_cmd("%s link set in1 up", g_ip) ||
        run_cmd("%s link set out0 up", g_ip) || run_cmd("%s link set out1 up", g_ip))
        DIE_ENV("bringing test links up failed");

    g_in0_idx = if_nametoindex("in0");
    g_in1_idx = if_nametoindex("in1");
    g_out0_idx = if_nametoindex("out0");
    g_out1_idx = if_nametoindex("out1");
    if (!g_in0_idx || !g_in1_idx || !g_out0_idx || !g_out1_idx)
        DIE_ENV("if_nametoindex failed for test links");
    info("veth: in0=%u <-> in1=%u, out0=%u <-> out1=%u", g_in0_idx, g_in1_idx, g_out0_idx, g_out1_idx);

    g_egress_obj = load_unpinned(egress_obj_path);
    if (!g_egress_obj)
        DIE_ENV("cannot load %s (verifier rejected it or libbpf failed; see libbpf output above)",
                egress_obj_path);
    g_shim_obj = load_unpinned(shim_obj_path);
    if (!g_shim_obj)
        DIE_ENV("cannot load %s", shim_obj_path);

    egress_prog = bpf_object__find_program_by_name(g_egress_obj, "egress_qinq_xdp");
    if (!egress_prog)
        DIE_ENV("program egress_qinq_xdp not found in %s", egress_obj_path);
    if (bpf_program__type(egress_prog) != BPF_PROG_TYPE_XDP ||
        bpf_program__expected_attach_type(egress_prog) != BPF_XDP_DEVMAP)
        DIE_ENV("egress_qinq_xdp is not an xdp/devmap program");
    redirect_prog = bpf_object__find_program_by_name(g_shim_obj, "qinq_t_redirect");
    pass_prog = bpf_object__find_program_by_name(g_shim_obj, "qinq_t_pass");
    devmap = bpf_object__find_map_by_name(g_shim_obj, "qinq_t_devmap");
    if (!redirect_prog || !pass_prog || !devmap)
        DIE_ENV("test shim object is missing qinq_t_redirect/qinq_t_pass/qinq_t_devmap");

    ctx_map = must_map(g_egress_obj, "rs_ctx_map", sizeof(__u32), sizeof(struct rs_ctx));
    port_map = must_map(g_egress_obj, "rs_port_config_map", sizeof(__u32),
                        sizeof(struct rs_port_config));
    qinq_map = must_map(g_egress_obj, "rs_qinq_config_map", sizeof(__u32),
                        sizeof(struct rs_qinq_config));
    maps.ctx_fd = bpf_map__fd(ctx_map);
    maps.port_fd = bpf_map__fd(port_map);
    maps.qinq_fd = bpf_map__fd(qinq_map);
    maps.ctx_value_size = bpf_map__value_size(ctx_map);
    if (bpf_map__type(ctx_map) != BPF_MAP_TYPE_PERCPU_ARRAY)
        DIE_ENV("rs_ctx_map is not a PERCPU_ARRAY");

    /* G3 maps: a missing or reshaped map is a regression, not a blocked
     * environment, so it counts as a failed assertion. */
    tpid_map = bpf_object__find_map_by_name(g_egress_obj, "rs_qinq_tpid_map");
    xlate_map = bpf_object__find_map_by_name(g_egress_obj, "rs_qinq_xlate_map");
    check(tpid_map != NULL, "egress_qinq.bpf.o declares rs_qinq_tpid_map", "");
    check(xlate_map != NULL, "egress_qinq.bpf.o declares rs_qinq_xlate_map", "");
    if (tpid_map)
        check(bpf_map__type(tpid_map) == BPF_MAP_TYPE_HASH &&
                  bpf_map__key_size(tpid_map) == sizeof(__u32) &&
                  bpf_map__value_size(tpid_map) == sizeof(struct rs_qinq_tpid_cfg),
              "rs_qinq_tpid_map shape matches the UAPI", "type=%d key=%u value=%u",
              (int)bpf_map__type(tpid_map), bpf_map__key_size(tpid_map), bpf_map__value_size(tpid_map));
    if (xlate_map)
        check(bpf_map__type(xlate_map) == BPF_MAP_TYPE_HASH &&
                  bpf_map__key_size(xlate_map) == sizeof(struct rs_qinq_xlate_key) &&
                  bpf_map__value_size(xlate_map) == sizeof(struct rs_qinq_xlate_val),
              "rs_qinq_xlate_map shape matches the UAPI", "type=%d key=%u value=%u",
              (int)bpf_map__type(xlate_map), bpf_map__key_size(xlate_map), bpf_map__value_size(xlate_map));
    if (!tpid_map || !xlate_map) {
        printf("\n=========================================\n");
        printf("egress_qinq devmap redirect data-plane test: %d passed, %d failed\n", g_pass, g_fail);
        printf("=========================================\n");
        return 1;
    }
    maps.tpid_fd = bpf_map__fd(tpid_map);
    maps.xlate_fd = bpf_map__fd(xlate_map);

    ncpus = libbpf_num_possible_cpus();
    info("egress_qinq_xdp fd=%d; rs_ctx_map=%d (value_size=%u, %d CPUs), port_map=%d, qinq_map=%d, "
         "tpid_map=%d, xlate_map=%d",
         bpf_program__fd(egress_prog), maps.ctx_fd, maps.ctx_value_size, ncpus,
         maps.port_fd, maps.qinq_fd, maps.tpid_fd, maps.xlate_fd);

    memset(&dval, 0, sizeof(dval));
    dval.ifindex = g_out0_idx;
    dval.bpf_prog.fd = bpf_program__fd(egress_prog);
    if (bpf_map_update_elem(bpf_map__fd(devmap), &key, &dval, BPF_ANY))
        DIE_ENV("devmap entry 0 -> out0 + egress_qinq_xdp failed: errno=%d (%s)",
                errno, strerror(errno));
    info("devmap[0] = {ifindex=%u (out0), bpf_prog.fd=%d (egress_qinq_xdp)}",
         g_out0_idx, dval.bpf_prog.fd);

    g_redirect_prog_fd = bpf_program__fd(redirect_prog);
    g_pass_prog_fd = bpf_program__fd(pass_prog);
    if (bpf_xdp_attach(g_in1_idx, g_redirect_prog_fd, XDP_ATTACH_FLAGS, NULL))
        DIE_ENV("native XDP attach of qinq_t_redirect to in1 failed: errno=%d (%s)",
                errno, strerror(errno));
    if (bpf_xdp_attach(g_out1_idx, g_pass_prog_fd, XDP_ATTACH_FLAGS, NULL))
        DIE_ENV("native XDP attach of qinq_t_pass to out1 failed: errno=%d (%s)",
                errno, strerror(errno));
    bpf_xdp_query_id(g_in1_idx, XDP_FLAGS_DRV_MODE, &prog_id);
    info("native XDP attached: in1 <- qinq_t_redirect (prog_id=%u)", prog_id);
    bpf_xdp_query_id(g_out1_idx, XDP_FLAGS_DRV_MODE, &prog_id);
    info("native XDP attached: out1 <- qinq_t_pass (prog_id=%u, enables NAPI for devmap redirect "
         "into out0)", prog_id);

    g_tx_fd = open_packet_sock(g_in0_idx);
    g_rx_fd = open_packet_sock(g_out1_idx);
    if (g_tx_fd < 0 || g_rx_fd < 0)
        DIE_ENV("AF_PACKET socket on in0/out1 failed: %s", strerror(errno));
    if (setsockopt(g_rx_fd, SOL_PACKET, PACKET_AUXDATA, &(int){1}, sizeof(int)))
        DIE_ENV("setsockopt(PACKET_AUXDATA) on out1 capture socket failed: %s", strerror(errno));

    validate_vectors();
    nvecs = sizeof(g_vecs) / sizeof(g_vecs[0]);
    n_frames = n_drops = 0;
    for (i = 0; i < nvecs; i++) {
        n_frames += g_vecs[i].expect == EXPECT_FRAME;
        n_drops += g_vecs[i].expect == EXPECT_DROP;
    }
    info("%zu vectors (%zu expecting a frame, %zu expecting a drop)", nvecs, n_frames, n_drops);

    for (i = 0; i < nvecs; i++)
        run_vector(&maps, &g_vecs[i]);

    printf("\n=========================================\n");
    printf("egress_qinq devmap redirect data-plane test: %d passed, %d failed "
           "(%d/%d vectors clean)\n",
           g_pass, g_fail, g_vec_total - g_vec_failed, g_vec_total);
    printf("=========================================\n");
    return g_fail ? 1 : 0;
}
