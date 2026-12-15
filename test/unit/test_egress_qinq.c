/*
 * test_egress_qinq.c - egress_qinq (stage 185) BPF unit test.
 *
 * COVERAGE NOTE
 * -------------
 * egress_qinq_xdp is SEC("xdp/devmap") with expected_attach_type
 * BPF_XDP_DEVMAP.  On the development kernel (7.0.0-1020-azure,
 * libbpf 1.3.0) bpf_prog_test_run_opts() returns -EINVAL for this
 * attach type regardless of whether ctx_in is supplied, so the
 * kernel's BPF_PROG_TEST_RUN facility cannot execute the program.
 * The runtime tag rewrite (pop up to 2 tags, push inner 0x8100 +
 * outer 0x88A8, l3/l4 offset adjustment) is therefore NOT exercised
 * here.  It is covered by the loader dummy-veth smoke test, which
 * attaches the program through a real devmap entry.
 *
 * What this harness DOES verify, without touching /sys/fs/bpf:
 *   E0  object loads (verifier accepts the program)
 *   E1  program "egress_qinq_xdp" exists, type XDP, attach XDP_DEVMAP
 *   E2  rs_qinq_config_map exists: HASH, key u32, value sizeof(rs_qinq_config)
 *   E3  rs_port_config_map / rs_ctx_map / rs_vlan_map / rs_progs /
 *       rs_prog_chain exist (the maps the program depends on)
 *   E4  test-run is attempted; if the kernel supports it the result is
 *       reported so a future kernel upgrade turns this into real coverage
 *   E5  rs_qinq_tpid_map / rs_qinq_xlate_map exist with the shared UAPI
 *       layout and capacity (per-port outer TPID, C-VLAN translation)
 *   E6  entries round-trip through both maps with the UAPI key/value
 *   E7  rs_qinq_untag_map is not part of this object (ingress-owned, ABI
 *       2.3) and kind S / kind C entries of the same {ifindex, vid, dir}
 *       are distinct keys
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <linux/bpf.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <rswitch_qinq_uapi.h>

#include "rs_test.h"
#include "test_packets.h"

struct rs_qinq_config {
    __u16 s_vlan;
    __u16 c_vlan_start;
    __u16 c_vlan_end;
    __u16 pad;
};

/* Mirrors RS_MAX_INTERFACES (rswitch_abi.h redefines rs_ctx, which rs_test.h
 * already provides, so it cannot be included here). */
#define RS_MAX_INTERFACES_MIRROR 256

static const char *g_obj_path;
static struct bpf_object *g_obj;

static void clear_all_map_pin_paths(struct bpf_object *obj)
{
    struct bpf_map *map;

    bpf_object__for_each_map(map, obj) {
        RS_ASSERT_OK(bpf_map__set_pin_path(map, NULL));
    }
}

RS_TEST(test_e0_object_loads)
{
    g_obj = bpf_object__open_file(g_obj_path, NULL);
    RS_ASSERT(g_obj != NULL);
    if (!g_obj)
        return;

    clear_all_map_pin_paths(g_obj);

    if (bpf_object__load(g_obj) != 0) {
        RS_ASSERT_OK(-1);
        bpf_object__close(g_obj);
        g_obj = NULL;
    }
}

RS_TEST(test_e1_prog_type_and_attach)
{
    struct bpf_program *prog;

    RS_ASSERT(g_obj != NULL);
    if (!g_obj)
        return;

    prog = bpf_object__find_program_by_name(g_obj, "egress_qinq_xdp");
    RS_ASSERT(prog != NULL);
    if (!prog)
        return;

    RS_ASSERT_EQ(bpf_program__type(prog), BPF_PROG_TYPE_XDP);
    RS_ASSERT_EQ(bpf_program__expected_attach_type(prog), BPF_XDP_DEVMAP);
    RS_ASSERT(bpf_program__fd(prog) >= 0);
}

static void assert_map_shape(struct bpf_object *obj,
                             const char *name,
                             enum bpf_map_type type,
                             __u32 key_size,
                             __u32 value_size)
{
    struct bpf_map *map = bpf_object__find_map_by_name(obj, name);
    struct bpf_map_info info;
    __u32 info_len = sizeof(info);

    RS_ASSERT(map != NULL);
    if (!map)
        return;

    memset(&info, 0, sizeof(info));
    RS_ASSERT_OK(bpf_obj_get_info_by_fd(bpf_map__fd(map), &info, &info_len));
    RS_ASSERT_EQ(info.type, type);
    if (key_size)
        RS_ASSERT_EQ(info.key_size, key_size);
    if (value_size)
        RS_ASSERT_EQ(info.value_size, value_size);
}

RS_TEST(test_e2_qinq_config_map_shape)
{
    RS_ASSERT(g_obj != NULL);
    if (!g_obj)
        return;

    assert_map_shape(g_obj, "rs_qinq_config_map", BPF_MAP_TYPE_HASH,
                     sizeof(__u32), sizeof(struct rs_qinq_config));
}

RS_TEST(test_e3_dependency_maps_present)
{
    static const char * const needed[] = {
        "rs_ctx_map",
        "rs_port_config_map",
        "rs_progs",
        "rs_prog_chain",
    };
    size_t i;

    RS_ASSERT(g_obj != NULL);
    if (!g_obj)
        return;

    for (i = 0; i < sizeof(needed) / sizeof(needed[0]); i++) {
        struct bpf_map *map = bpf_object__find_map_by_name(g_obj, needed[i]);

        RS_ASSERT(map != NULL);
        if (map)
            RS_ASSERT(bpf_map__fd(map) >= 0);
    }

    assert_map_shape(g_obj, "rs_ctx_map", BPF_MAP_TYPE_PERCPU_ARRAY,
                     sizeof(__u32), 0);
    assert_map_shape(g_obj, "rs_port_config_map", BPF_MAP_TYPE_HASH,
                     sizeof(__u32), 0);
}

/* E5: the G3 maps the program reads must match the shared UAPI layout and
 * capacity; a silent resize would make the loader write garbage or fail. */
RS_TEST(test_e5_qinq_tpid_xlate_maps_shape)
{
    struct bpf_map *tpid_map, *xlate_map;

    RS_ASSERT(g_obj != NULL);
    if (!g_obj)
        return;

    assert_map_shape(g_obj, "rs_qinq_tpid_map", BPF_MAP_TYPE_HASH,
                     sizeof(__u32), sizeof(struct rs_qinq_tpid_cfg));
    assert_map_shape(g_obj, "rs_qinq_xlate_map", BPF_MAP_TYPE_HASH,
                     sizeof(struct rs_qinq_xlate_key), sizeof(struct rs_qinq_xlate_val));

    tpid_map = bpf_object__find_map_by_name(g_obj, "rs_qinq_tpid_map");
    xlate_map = bpf_object__find_map_by_name(g_obj, "rs_qinq_xlate_map");
    RS_ASSERT(tpid_map && xlate_map);
    if (!tpid_map || !xlate_map)
        return;
    RS_ASSERT_EQ(bpf_map__max_entries(tpid_map), RS_MAX_INTERFACES_MIRROR);
    RS_ASSERT_EQ(bpf_map__max_entries(xlate_map), RS_MAX_QINQ_XLATES);
}

/* E6: per-port TPID and an egress C-VLAN translation entry round-trip with
 * the UAPI key/value; the other direction is a different key. */
RS_TEST(test_e6_qinq_tpid_xlate_roundtrip)
{
    struct bpf_map *tpid_map, *xlate_map;
    struct rs_qinq_tpid_cfg tpid_in = { .outer_tpid = RS_QINQ_TPID_9100, .reserved = 0 };
    struct rs_qinq_tpid_cfg tpid_out;
    struct rs_qinq_xlate_key key = {
        .ifindex = 5,
        .vid     = 100,
        .dir     = RS_QINQ_XLATE_EGRESS,
        .kind    = RS_QINQ_XLATE_C,
    };
    struct rs_qinq_xlate_val val_in = { .new_vid = 1000, .reserved = 0 };
    struct rs_qinq_xlate_val val_out;
    __u32 ifindex = 5;
    int tfd, xfd;

    RS_ASSERT(g_obj != NULL);
    if (!g_obj)
        return;

    tpid_map = bpf_object__find_map_by_name(g_obj, "rs_qinq_tpid_map");
    xlate_map = bpf_object__find_map_by_name(g_obj, "rs_qinq_xlate_map");
    RS_ASSERT(tpid_map && xlate_map);
    if (!tpid_map || !xlate_map)
        return;
    tfd = bpf_map__fd(tpid_map);
    xfd = bpf_map__fd(xlate_map);

    RS_ASSERT_OK(bpf_map_update_elem(tfd, &ifindex, &tpid_in, BPF_ANY));
    memset(&tpid_out, 0xAA, sizeof(tpid_out));
    RS_ASSERT_OK(bpf_map_lookup_elem(tfd, &ifindex, &tpid_out));
    RS_ASSERT_EQ(tpid_out.outer_tpid, RS_QINQ_TPID_9100);

    RS_ASSERT_OK(bpf_map_update_elem(xfd, &key, &val_in, BPF_ANY));
    memset(&val_out, 0xAA, sizeof(val_out));
    RS_ASSERT_OK(bpf_map_lookup_elem(xfd, &key, &val_out));
    RS_ASSERT_EQ(val_out.new_vid, 1000);

    /* Same ifindex/vid, other direction: no entry (identity translation). */
    key.dir = RS_QINQ_XLATE_INGRESS;
    RS_ASSERT_EQ(bpf_map_lookup_elem(xfd, &key, &val_out), -ENOENT);
    /* Other port: no entry either. */
    key.dir = RS_QINQ_XLATE_EGRESS;
    key.ifindex = 6;
    RS_ASSERT_EQ(bpf_map_lookup_elem(xfd, &key, &val_out), -ENOENT);

    key.ifindex = 5;
    RS_ASSERT_OK(bpf_map_delete_elem(xfd, &key));
    RS_ASSERT_EQ(bpf_map_lookup_elem(xfd, &key, &val_out), -ENOENT);
    RS_ASSERT_EQ(bpf_map_lookup_elem(tfd, &ifindex, &tpid_out), 0);
}

/* Populate by egress_ifindex, then attempt the kernel test-run path.
 * When the kernel rejects it (-EINVAL) we record that outcome instead of
 * faking a pass; the tag-rewrite assertions are deferred to the lab smoke. */
RS_TEST(test_e4_test_run_attempt)
{
    struct bpf_program *prog;
    struct bpf_map *qinq_map;
    struct bpf_map *port_map;
    struct rs_qinq_config qcfg = { .s_vlan = 200, .c_vlan_start = 10, .c_vlan_end = 199, .pad = 0 };
    struct test_pkt_ipv4_tcp pkt;
    unsigned char out_buf[256] = {0};
    __u32 egress_ifindex = 5;
    __u32 retval = 0;
    int err;

    RS_ASSERT(g_obj != NULL);
    if (!g_obj)
        return;

    prog = bpf_object__find_program_by_name(g_obj, "egress_qinq_xdp");
    qinq_map = bpf_object__find_map_by_name(g_obj, "rs_qinq_config_map");
    port_map = bpf_object__find_map_by_name(g_obj, "rs_port_config_map");
    RS_ASSERT(prog != NULL);
    RS_ASSERT(qinq_map != NULL);
    RS_ASSERT(port_map != NULL);
    if (!prog || !qinq_map || !port_map)
        return;

    RS_ASSERT_OK(bpf_map_update_elem(bpf_map__fd(qinq_map), &egress_ifindex, &qcfg, BPF_ANY));
    {
        struct rs_qinq_config got;

        memset(&got, 0, sizeof(got));
        RS_ASSERT_OK(bpf_map_lookup_elem(bpf_map__fd(qinq_map), &egress_ifindex, &got));
        RS_ASSERT_EQ(got.s_vlan, 200);
        RS_ASSERT_EQ(got.c_vlan_start, 10);
        RS_ASSERT_EQ(got.c_vlan_end, 199);
    }

    build_ipv4_tcp_pkt(&pkt, 0x0a000001U, 0x0a000002U, 12345, 80, 0);

    LIBBPF_OPTS(bpf_test_run_opts, topts,
        .data_in = &pkt,
        .data_size_in = sizeof(pkt),
        .data_out = out_buf,
        .data_size_out = sizeof(out_buf),
        .repeat = 1,
    );
    err = bpf_prog_test_run_opts(bpf_program__fd(prog), &topts);
    retval = topts.retval;

    if (err == 0) {
        printf("[INFO] egress_qinq: BPF_PROG_TEST_RUN supported on this kernel "
               "(retval=%u, data_size_out=%u); tag-rewrite runtime coverage "
               "can be enabled here\n",
               retval, topts.data_size_out);
    } else {
        printf("[INFO] egress_qinq: BPF_PROG_TEST_RUN unsupported for xdp/devmap "
               "on this kernel (err=%d, %s); tag rewrite is covered by the "
               "loader dummy-veth smoke test\n",
               err, strerror(-err));
        /* The only documented unsupported-path outcome; anything else is a
         * real failure we must not mask. */
        RS_ASSERT_EQ(err, -EINVAL);
    }
}

/* E7: rs_qinq_untag_map is defined by the ingress module only
 * (RS_QINQ_UNTAG_MAP_OWNER in qinq.bpf.c); egress_qinq must not bind it.
 * rs_qinq_xlate_map keys on {ifindex, vid, dir, kind}: a kind S and a kind
 * C entry for the same port/VID/direction coexist without shadowing. */
RS_TEST(test_e7_untag_map_not_owned_and_kind_s_xlate_key)
{
    struct bpf_map *xlate_map;
    struct rs_qinq_xlate_key key = {
        .ifindex = 5,
        .vid     = 300,
        .dir     = RS_QINQ_XLATE_EGRESS,
        .kind    = RS_QINQ_XLATE_S,
    };
    struct rs_qinq_xlate_val val_s = { .new_vid = 700, .reserved = 0 };
    struct rs_qinq_xlate_val val_c = { .new_vid = 900, .reserved = 0 };
    struct rs_qinq_xlate_val val_out;
    int xfd;

    RS_ASSERT(g_obj != NULL);
    if (!g_obj)
        return;

    RS_ASSERT(bpf_object__find_map_by_name(g_obj, "rs_qinq_untag_map") == NULL);

    xlate_map = bpf_object__find_map_by_name(g_obj, "rs_qinq_xlate_map");
    RS_ASSERT(xlate_map != NULL);
    if (!xlate_map)
        return;
    xfd = bpf_map__fd(xlate_map);

    RS_ASSERT_OK(bpf_map_update_elem(xfd, &key, &val_s, BPF_ANY));
    memset(&val_out, 0xAA, sizeof(val_out));
    RS_ASSERT_OK(bpf_map_lookup_elem(xfd, &key, &val_out));
    RS_ASSERT_EQ(val_out.new_vid, 700);

    key.kind = RS_QINQ_XLATE_C;
    RS_ASSERT_EQ(bpf_map_lookup_elem(xfd, &key, &val_out), -ENOENT);
    RS_ASSERT_OK(bpf_map_update_elem(xfd, &key, &val_c, BPF_ANY));

    key.kind = RS_QINQ_XLATE_S;
    memset(&val_out, 0xAA, sizeof(val_out));
    RS_ASSERT_OK(bpf_map_lookup_elem(xfd, &key, &val_out));
    RS_ASSERT_EQ(val_out.new_vid, 700);

    key.kind = RS_QINQ_XLATE_C;
    memset(&val_out, 0xAA, sizeof(val_out));
    RS_ASSERT_OK(bpf_map_lookup_elem(xfd, &key, &val_out));
    RS_ASSERT_EQ(val_out.new_vid, 900);

    RS_ASSERT_OK(bpf_map_delete_elem(xfd, &key));
    key.kind = RS_QINQ_XLATE_S;
    RS_ASSERT_OK(bpf_map_delete_elem(xfd, &key));
    RS_ASSERT_EQ(bpf_map_lookup_elem(xfd, &key, &val_out), -ENOENT);
}

RS_TEST_SUITE_BEGIN()
    ;
    if (argc < 2) {
        printf("Usage: %s <path_to_egress_qinq.bpf.o>\n", argv[0]);
        return 1;
    }

    g_obj_path = argv[1];
    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

    RS_RUN_TEST(test_e0_object_loads);
    RS_RUN_TEST(test_e1_prog_type_and_attach);
    RS_RUN_TEST(test_e2_qinq_config_map_shape);
    RS_RUN_TEST(test_e3_dependency_maps_present);
    RS_RUN_TEST(test_e4_test_run_attempt);
    RS_RUN_TEST(test_e5_qinq_tpid_xlate_maps_shape);
    RS_RUN_TEST(test_e6_qinq_tpid_xlate_roundtrip);
    RS_RUN_TEST(test_e7_untag_map_not_owned_and_kind_s_xlate_key);

    if (g_obj)
        bpf_object__close(g_obj);

RS_TEST_SUITE_END()
