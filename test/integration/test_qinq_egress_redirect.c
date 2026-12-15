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
 * 802.1Q/802.1ad frames before the ptype_all (AF_PACKET) taps, so the outer
 * tag never appears in the captured bytes.  The capture socket therefore
 * enables PACKET_AUXDATA and the test asserts on the reconstructed wire frame
 * (in-band bytes + tp_vlan_tpid/tp_vlan_tci).  Plain recvfrom() sees
 * [eth][0x8100 50][IPv4] and would wrongly report a missing S-tag.
 *
 * TEST VECTOR (deterministic)
 * ---------------------------
 *   rs_ctx (per-CPU, every CPU):   egress_ifindex=out0, ingress_vlan=50,
 *                                  egress_vlan=0, vlan_depth=2,
 *                                  vlan_ids[0]=200, vlan_ids[1]=50,
 *                                  l3_offset=22, l4_offset=42, prio=1
 *   rs_port_config_map[out0]:      enabled=1, vlan_mode=QINQ(4)
 *   rs_qinq_config_map[out0]:      s_vlan=300, c_vlan_start=10, c_vlan_end=99
 *   injected frame:                dst|src|0x88A8 (1<<13)|200|0x8100 (1<<13)|50|IPv4|TCP|payload
 *   expected on out1:              dst|src|0x88A8 (1<<13)|300|0x8100 (1<<13)|50|IPv4|TCP|payload
 *                                  (same length: pop 2 + push 2; S-VLAN replaced
 *                                  by the egress config, C-VLAN and PCP as the
 *                                  module writes them, payload byte-identical)
 *   negative:                      c_vlan range 60..99 -> C-VLAN 50 out of
 *                                  range -> XDP_DROP, no frame on out1
 *   pcp source:                    same frame, ctx->prio=5 -> both tags PCP 5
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

#include "../unit/test_packets.h"

/* Replicated ABI: must match bpf/core/uapi.h and bpf/core/map_defs.h.  Sizes
 * are checked against the loaded maps' value_size before anything is written,
 * so a layout drift fails loudly instead of populating garbage. */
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

#define RS_VLAN_MODE_QINQ 4

#define T_S_VLAN_IN     200
#define T_C_VLAN        50
#define T_S_VLAN_OUT    300
#define T_C_RANGE_LO    10
#define T_C_RANGE_HI    99
#define T_C_NEG_LO      60
#define T_C_NEG_HI      99
#define T_IN_PCP        1
#define T_PRIO          1
#define T_PRIO_ALT      5
#define T_L3_OFFSET     22
#define T_L4_OFFSET     42
#define T_PAYLOAD       "QINQ-E2E-PAYLOAD"
#define T_PAYLOAD_LEN   16

#define TPID_8021AD     0x88A8
#define TPID_8021Q      0x8100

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

static void fill_ctx(struct rs_ctx *c, __u8 prio)
{
    memset(c, 0, sizeof(*c));
    c->ifindex = g_in1_idx;
    c->parsed = 1;
    c->layers.eth_proto = htons(0x0800);
    c->layers.ip_proto = 6;
    c->layers.vlan_depth = 2;
    c->layers.vlan_ids[0] = T_S_VLAN_IN;
    c->layers.vlan_ids[1] = T_C_VLAN;
    c->layers.l3_offset = T_L3_OFFSET;
    c->layers.l4_offset = T_L4_OFFSET;
    c->layers.payload_offset = T_L4_OFFSET + 20;
    c->layers.payload_len = T_PAYLOAD_LEN;
    c->ingress_vlan = T_C_VLAN;
    c->egress_vlan = 0;
    c->prio = prio;
    c->egress_ifindex = g_out0_idx;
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

static size_t build_injected_frame(unsigned char *buf, size_t buflen)
{
    struct test_pkt_qinq_ipv4_tcp pkt;
    size_t len = sizeof(pkt) + T_PAYLOAD_LEN;
    struct test_ipv4_hdr *ip;

    if (buflen < len)
        DIE_ENV("frame buffer too small");

    build_qinq_ipv4_tcp_pkt(&pkt, T_S_VLAN_IN, T_IN_PCP, T_C_VLAN, T_IN_PCP,
                            0x0a000001U, 0x0a000002U, 12345, 80);
    memcpy(pkt.eth.dst, T_DST, sizeof(T_DST));
    memcpy(pkt.eth.src, T_SRC, sizeof(T_SRC));
    memcpy(buf, &pkt, sizeof(pkt));
    memcpy(buf + sizeof(pkt), T_PAYLOAD, T_PAYLOAD_LEN);

    ip = (struct test_ipv4_hdr *)(buf + T_L3_OFFSET);
    ip->tot_len = htons(sizeof(struct test_ipv4_hdr) + sizeof(struct test_tcp_hdr) + T_PAYLOAD_LEN);
    ip->check = 0;
    ip->check = htons(ipv4_csum((const unsigned char *)ip, sizeof(*ip)));
    return len;
}

static void build_expected_frame(unsigned char *buf, const unsigned char *in, size_t len,
                                 __u8 pcp)
{
    __u16 s_tci = (__u16)((pcp & 7) << 13) | T_S_VLAN_OUT;
    __u16 c_tci = (__u16)((pcp & 7) << 13) | T_C_VLAN;

    memcpy(buf, in, 14);
    buf[12] = TPID_8021AD >> 8;
    buf[13] = TPID_8021AD & 0xff;
    buf[14] = s_tci >> 8;
    buf[15] = s_tci & 0xff;
    buf[16] = TPID_8021Q >> 8;
    buf[17] = TPID_8021Q & 0xff;
    buf[18] = c_tci >> 8;
    buf[19] = c_tci & 0xff;
    memcpy(buf + 20, in + 20, len - 20);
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
    memset(ctl, 0, sizeof(ctl));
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
 * from its own ethertype field onward (inner tag, payload). */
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
    __u32 ctx_value_size;
};

static void set_qinq_cfg(const struct qinq_maps *m, __u16 s_vlan, __u16 lo, __u16 hi)
{
    struct rs_qinq_config qcfg = { .s_vlan = s_vlan, .c_vlan_start = lo, .c_vlan_end = hi, .pad = 0 };

    if (bpf_map_update_elem(m->qinq_fd, &g_out0_idx, &qcfg, BPF_ANY))
        DIE_ENV("rs_qinq_config_map update failed: %s", strerror(errno));
}

/* Asserts on the wire frame (in-band bytes + auxdata tag).  rxlen is the
 * in-band length seen by the AF_PACKET tap, wire_len the reconstructed one. */
static void assert_frame(const unsigned char *wire, size_t wire_len, size_t rxlen,
                         const struct rx_meta *m, const unsigned char *in,
                         size_t len, __u8 ctx_prio)
{
    unsigned char exp[2048];
    __u16 s_tci = (__u16)rd_be16(wire + 14);
    __u16 c_tci = (__u16)rd_be16(wire + 18);

    check(m->has_vlan_tag, "outer tag delivered via PACKET_AUXDATA (kernel untags 802.1ad before the tap)",
          "tp_vlan_tpid=0x%04X tp_vlan_tci=0x%04X", m->vlan_tpid, m->vlan_tci);
    check(m->vlan_tpid == TPID_8021AD && m->vlan_tci == s_tci,
          "auxdata tag matches reconstructed outer tag", "tpid=0x%04X tci=0x%04X",
          m->vlan_tpid, m->vlan_tci);
    check(rxlen + 4 == len, "in-band length == injected length - 4 (one tag lifted to auxdata)",
          "rx=%zu expected=%zu", rxlen, len);

    check(memcmp(wire, T_DST, 6) == 0 && memcmp(wire + 6, T_SRC, 6) == 0,
          "dst/src MAC preserved", "dst=%02x:%02x:%02x:%02x:%02x:%02x",
          wire[0], wire[1], wire[2], wire[3], wire[4], wire[5]);

    check(rd_be16(wire + 12) == TPID_8021AD, "outer TPID == 0x88A8", "outer=0x%04X", rd_be16(wire + 12));
    check((s_tci & 0x0fff) == T_S_VLAN_OUT, "outer VID == 300 (S-VLAN replaced by egress cfg)",
          "VID=%u", s_tci & 0x0fff);
    check(((s_tci >> 13) & 7) == ctx_prio, "outer PCP == rs_ctx->prio", "PCP=%u expected=%u",
          (s_tci >> 13) & 7, ctx_prio);
    check(((s_tci >> 12) & 1) == 0, "outer DEI == 0", "DEI=%u", (s_tci >> 12) & 1);
    check(rd_be16(wire + 16) == TPID_8021Q, "outer encapsulated proto == 0x8100", "proto=0x%04X",
          rd_be16(wire + 16));

    check((c_tci & 0x0fff) == T_C_VLAN, "inner VID == 50 (C-VLAN preserved)", "VID=%u",
          c_tci & 0x0fff);
    check(((c_tci >> 13) & 7) == ctx_prio, "inner PCP == rs_ctx->prio", "PCP=%u expected=%u",
          (c_tci >> 13) & 7, ctx_prio);
    check(((c_tci >> 12) & 1) == 0, "inner DEI == 0", "DEI=%u", (c_tci >> 12) & 1);
    check(rd_be16(wire + 20) == 0x0800, "inner encapsulated proto == 0x0800", "proto=0x%04X",
          rd_be16(wire + 20));

    check(wire_len >= (size_t)(T_L3_OFFSET + T_PAYLOAD_LEN) &&
              memcmp(wire + T_L3_OFFSET, in + T_L3_OFFSET, wire_len - T_L3_OFFSET) == 0,
          "IPv4/TCP/payload byte-identical to the injected frame",
          "compared %zu bytes from offset %d", wire_len - T_L3_OFFSET, T_L3_OFFSET);

    build_expected_frame(exp, in, len, ctx_prio);
    check(wire_len == len && memcmp(wire, exp, len) == 0,
          "whole wire frame matches expected vector", "expected outer TCI=0x%04X inner TCI=0x%04X",
          (unsigned)((ctx_prio & 7) << 13) | T_S_VLAN_OUT,
          (unsigned)((ctx_prio & 7) << 13) | T_C_VLAN);
}

static void run_case(const struct qinq_maps *m, const unsigned char *in, size_t len,
                     const char *title, __u8 ctx_prio, int expect_frame)
{
    unsigned char rx[2048];
    unsigned char wire[2048];
    struct rx_meta meta;
    struct rs_ctx tmpl;
    size_t wire_len = 0;
    int ignored = 0, got, extra_ignored = 0;

    printf("\n=== %s ===\n", title);

    fill_ctx(&tmpl, ctx_prio);
    if (populate_ctx_all_cpus(m->ctx_fd, m->ctx_value_size, &tmpl))
        DIE_ENV("rs_ctx_map update failed: %s", strerror(errno));

    drain(g_rx_fd);
    if (send_frame(g_tx_fd, in, len))
        DIE_ENV("AF_PACKET send on in0 failed: %s", strerror(errno));
    info("injected %zu bytes on in0: outer 0x%04X VID=%u PCP=%u, inner 0x%04X VID=%u PCP=%u, payload %zu bytes",
         len, rd_be16(in + 12), rd_be16(in + 14) & 0x0fff, (rd_be16(in + 14) >> 13) & 7,
         rd_be16(in + 16), rd_be16(in + 18) & 0x0fff, (rd_be16(in + 18) >> 13) & 7,
         (size_t)T_PAYLOAD_LEN);

    got = wait_frame(g_rx_fd, expect_frame ? POS_TIMEOUT_MS : NEG_TIMEOUT_MS,
                     rx, sizeof(rx), &meta, &ignored);
    if (got < 0)
        DIE_ENV("capture on out1 failed: %s", strerror(errno));

    if (!expect_frame) {
        check(got == 0, "no frame on out1 (C-VLAN 50 outside c_vlan range 60..99 -> XDP_DROP)",
              "waited %d ms, matching frames=%d, other frames ignored=%d",
              NEG_TIMEOUT_MS, got, ignored);
        if (got == 1) {
            info("unexpected frame (%zd bytes):", meta.len);
            hexdump(rx, (size_t)(meta.len > 0 ? meta.len : 0));
        }
        return;
    }

    check(got == 1, "frame received on out1", "received=%d within %d ms, other frames ignored=%d",
          got, POS_TIMEOUT_MS, ignored);
    if (got != 1)
        return;

    check(meta.from.sll_ifindex == (int)g_out1_idx, "frame arrived on out1",
          "sll_ifindex=%d pkttype=%d", meta.from.sll_ifindex, meta.from.sll_pkttype);
    info("AF_PACKET tap saw %zd in-band bytes (outer tag reported via auxdata: tpid=0x%04X tci=0x%04X):",
         meta.len, meta.vlan_tpid, meta.vlan_tci);
    hexdump(rx, (size_t)(meta.len > 0 ? meta.len : 0));
    info("wire frame as transmitted by out0 (%zu bytes):", meta.len > 0 && meta.has_vlan_tag ? (size_t)meta.len + 4 : (size_t)(meta.len > 0 ? meta.len : 0));

    if (meta.len >= 14) {
        wire_len = reconstruct_wire_frame(wire, rx, (size_t)meta.len, &meta);
        hexdump(wire, wire_len);
        check(wire_len == len, "L2 length unchanged (pop 2 + push 2)", "wire=%zu expected=%zu",
              wire_len, len);
        assert_frame(wire, wire_len, (size_t)meta.len, &meta, in, len, ctx_prio);
    }

    got = wait_frame(g_rx_fd, DUP_TIMEOUT_MS, rx, sizeof(rx), &meta, &extra_ignored);
    check(got == 0, "no duplicate frame on out1", "extra matching frames within %d ms=%d",
          DUP_TIMEOUT_MS, got);
}

int main(int argc, char **argv)
{
    const char *egress_obj_path, *shim_obj_path;
    struct bpf_program *egress_prog, *redirect_prog, *pass_prog;
    struct bpf_map *ctx_map, *port_map, *qinq_map, *devmap;
    struct qinq_maps maps;
    struct bpf_devmap_val dval;
    struct rs_port_config port;
    unsigned char frame[2048];
    size_t flen;
    struct sigaction sa;
    __u32 key = 0, prog_id = 0;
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
    ncpus = libbpf_num_possible_cpus();
    info("egress_qinq_xdp fd=%d; rs_ctx_map=%d (value_size=%u, %d CPUs), port_map=%d, qinq_map=%d",
         bpf_program__fd(egress_prog), maps.ctx_fd, maps.ctx_value_size, ncpus,
         maps.port_fd, maps.qinq_fd);

    memset(&port, 0, sizeof(port));
    port.ifindex = g_out0_idx;
    port.enabled = 1;
    port.mgmt_type = 1;
    port.vlan_mode = RS_VLAN_MODE_QINQ;
    if (bpf_map_update_elem(maps.port_fd, &g_out0_idx, &port, BPF_ANY))
        DIE_ENV("rs_port_config_map update failed: %s", strerror(errno));
    set_qinq_cfg(&maps, T_S_VLAN_OUT, T_C_RANGE_LO, T_C_RANGE_HI);
    info("rs_port_config_map[%u] = {enabled=1, vlan_mode=QINQ}; rs_qinq_config_map[%u] = "
         "{s_vlan=%u, c_vlan=%u..%u}",
         g_out0_idx, g_out0_idx, T_S_VLAN_OUT, T_C_RANGE_LO, T_C_RANGE_HI);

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

    flen = build_injected_frame(frame, sizeof(frame));
    info("test frame: %zu bytes, S-VLAN %u -> expected %u, C-VLAN %u, ctx->prio=%u",
         flen, T_S_VLAN_IN, T_S_VLAN_OUT, T_C_VLAN, T_PRIO);

    run_case(&maps, frame, flen, "case 1: positive - S-VLAN 200 rewritten to 300, C-VLAN 50 kept",
             T_PRIO, 1);
    set_qinq_cfg(&maps, T_S_VLAN_OUT, T_C_NEG_LO, T_C_NEG_HI);
    info("rs_qinq_config_map[%u] = {s_vlan=%u, c_vlan=%u..%u}",
         g_out0_idx, T_S_VLAN_OUT, T_C_NEG_LO, T_C_NEG_HI);
    run_case(&maps, frame, flen, "case 2: negative - C-VLAN 50 outside c_vlan range 60..99",
             T_PRIO, 0);
    set_qinq_cfg(&maps, T_S_VLAN_OUT, T_C_RANGE_LO, T_C_RANGE_HI);
    run_case(&maps, frame, flen, "case 3: positive again, ctx->prio=5 (PCP must follow rs_ctx)",
             T_PRIO_ALT, 1);

    printf("\n=========================================\n");
    printf("egress_qinq devmap redirect data-plane test: %d passed, %d failed\n", g_pass, g_fail);
    printf("=========================================\n");
    return g_fail ? 1 : 0;
}
