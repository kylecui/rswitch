// SPDX-License-Identifier: GPL-2.0
/*
 * Unit tests for profile_parser.c
 *
 * Tests parse_port_defaults(), profile_load(), and related functions
 * by loading actual YAML profile files and verifying parsed struct values.
 *
 * Does NOT require BPF or root — pure user-space parsing tests.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>

#include <linux/types.h>
#include <rswitch_qinq_uapi.h>

#include "../../user/loader/profile_parser.h"

/* Minimal test framework (subset of rs_test.h without BPF deps) */
static int rs_tests_run;
static int rs_tests_passed;
static int rs_tests_failed;
static int rs_current_test_failed;

#define RS_TEST(name) static void name(void)

#define RS_ASSERT(cond)                                                         \
    do {                                                                        \
        if (!(cond)) {                                                          \
            printf("[ASSERT] %s:%d: condition failed: %s\n",                    \
                   __FILE__, __LINE__, #cond);                                  \
            rs_current_test_failed = 1;                                         \
        }                                                                       \
    } while (0)

#define RS_ASSERT_EQ(a, b)                                                      \
    do {                                                                        \
        long long __a = (long long)(a);                                         \
        long long __b = (long long)(b);                                         \
        if (__a != __b) {                                                       \
            printf("[ASSERT] %s:%d: expected %s == %s (actual: %lld vs %lld)\n",\
                   __FILE__, __LINE__, #a, #b, __a, __b);                       \
            rs_current_test_failed = 1;                                         \
        }                                                                       \
    } while (0)

#define RS_ASSERT_OK(ret)                                                       \
    do {                                                                        \
        int __ret = (int)(ret);                                                 \
        if (__ret != 0) {                                                       \
            printf("[ASSERT] %s:%d: expected %s == 0 (actual: %d)\n",           \
                   __FILE__, __LINE__, #ret, __ret);                            \
            rs_current_test_failed = 1;                                         \
        }                                                                       \
    } while (0)

#define RS_ASSERT_STR_EQ(a, b)                                                  \
    do {                                                                        \
        if (strcmp((a), (b)) != 0) {                                            \
            printf("[ASSERT] %s:%d: expected \"%s\" == \"%s\"\n",               \
                   __FILE__, __LINE__, (a), (b));                               \
            rs_current_test_failed = 1;                                         \
        }                                                                       \
    } while (0)

#define RS_ASSERT_NE(a, b)                                                      \
    do {                                                                        \
        long long __a = (long long)(a);                                         \
        long long __b = (long long)(b);                                         \
        if (__a == __b) {                                                       \
            printf("[ASSERT] %s:%d: expected %s != %s (actual: %lld)\n",        \
                   __FILE__, __LINE__, #a, #b, __a);                            \
            rs_current_test_failed = 1;                                         \
        }                                                                       \
    } while (0)

#define RS_RUN_TEST(name)                                                       \
    do {                                                                        \
        rs_tests_run++;                                                         \
        rs_current_test_failed = 0;                                             \
        printf("[RUN ] %s\n", #name);                                           \
        name();                                                                 \
        if (rs_current_test_failed) {                                           \
            rs_tests_failed++;                                                  \
            printf("[FAIL] %s\n", #name);                                       \
        } else {                                                                \
            rs_tests_passed++;                                                  \
            printf("[PASS] %s\n", #name);                                       \
        }                                                                       \
    } while (0)

/* Helper: resolve profile path relative to project root */
static const char *project_root = NULL;

static void find_project_root(void)
{
    /* Try to find etc/profiles/ from CWD or parent dirs */
    static char root[1024];
    char cwd[1024];

    if (!getcwd(cwd, sizeof(cwd)))
        return;

    /* Walk up from CWD looking for etc/profiles/ */
    strncpy(root, cwd, sizeof(root) - 1);
    for (int i = 0; i < 5; i++) {
        char test[1200];
        snprintf(test, sizeof(test), "%s/etc/profiles", root);
        if (access(test, F_OK) == 0) {
            project_root = root;
            return;
        }
        /* Go up one level */
        char *slash = strrchr(root, '/');
        if (slash && slash != root)
            *slash = '\0';
        else
            break;
    }
    /* Fallback: assume CWD is project root */
    project_root = cwd;
}

static void profile_path(char *buf, size_t buflen, const char *name)
{
    snprintf(buf, buflen, "%s/etc/profiles/%s", project_root, name);
}

/* ────────────────────────────────────────────────────────────────
 * Test: Load dumb.yaml — no port_defaults, no ports
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_load_dumb_profile)
{
    struct rs_profile p;
    char path[1024];
    profile_path(path, sizeof(path), "dumb.yaml");

    int ret = profile_load(path, &p);
    RS_ASSERT_OK(ret);
    RS_ASSERT_STR_EQ(p.name, "dumb");
    RS_ASSERT_EQ(p.has_port_defaults, 0);
    RS_ASSERT_EQ(p.port_count, 0);
    RS_ASSERT_EQ(p.ingress_count, 1);  /* lastcall */
    RS_ASSERT_EQ(p.egress_count, 1);   /* egress_final */
    RS_ASSERT_EQ(p.settings.mac_learning, 0);
    RS_ASSERT_EQ(p.settings.vlan_enforcement, 0);
    profile_free(&p);
}

/* ────────────────────────────────────────────────────────────────
 * Test: Load l2-unmanaged.yaml — no port_defaults, MAC learning on
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_load_l2_unmanaged_profile)
{
    struct rs_profile p;
    char path[1024];
    profile_path(path, sizeof(path), "l2-unmanaged.yaml");

    int ret = profile_load(path, &p);
    RS_ASSERT_OK(ret);
    RS_ASSERT_STR_EQ(p.name, "l2-unmanaged");
    RS_ASSERT_EQ(p.has_port_defaults, 1);
    RS_ASSERT_EQ(p.port_defaults.mac_learning, 1);
    RS_ASSERT_EQ(p.port_defaults.default_priority, 0);
    RS_ASSERT_EQ(p.settings.mac_learning, 1);
    RS_ASSERT_EQ(p.settings.vlan_enforcement, 0);
    RS_ASSERT(p.ingress_count >= 2);  /* at least l2learn + lastcall */
    profile_free(&p);
}

/* ────────────────────────────────────────────────────────────────
 * Test: Load l2-simple-managed.yaml — has port_defaults
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_load_l2_simple_managed_profile)
{
    struct rs_profile p;
    char path[1024];
    profile_path(path, sizeof(path), "l2-simple-managed.yaml");

    int ret = profile_load(path, &p);
    RS_ASSERT_OK(ret);
    RS_ASSERT_STR_EQ(p.name, "l2-simple-managed");
    RS_ASSERT_EQ(p.settings.vlan_enforcement, 1);
    RS_ASSERT_EQ(p.settings.mac_learning, 1);
    /* port_defaults should be parsed */
    RS_ASSERT_EQ(p.has_port_defaults, 1);
    RS_ASSERT_EQ(p.port_count, 0);  /* no explicit ports section */
    profile_free(&p);
}

/* ────────────────────────────────────────────────────────────────
 * Test: Load l3-full.yaml — port_defaults with trunk mode
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_load_l3_full_port_defaults)
{
    struct rs_profile p;
    char path[1024];
    profile_path(path, sizeof(path), "l3-full.yaml");

    int ret = profile_load(path, &p);
    RS_ASSERT_OK(ret);
    RS_ASSERT_STR_EQ(p.name, "l3-full");

    /* port_defaults */
    RS_ASSERT_EQ(p.has_port_defaults, 1);
    RS_ASSERT_EQ(p.port_defaults.vlan_mode, 2);  /* trunk */
    RS_ASSERT_EQ(p.port_defaults.native_vlan, 1);
    RS_ASSERT_EQ(p.port_defaults.mac_learning, 1);
    RS_ASSERT_EQ(p.port_defaults.default_priority, 1);

    /* allowed_vlans: [1] */
    RS_ASSERT_EQ(p.port_defaults.allowed_vlan_count, 1);
    RS_ASSERT_EQ(p.port_defaults.allowed_vlans[0], 1);

    /* management should be parsed */
    RS_ASSERT_EQ(p.mgmt.enabled, 1);
    RS_ASSERT_EQ(p.mgmt.port, 8080);

    /* pipeline sanity */
    RS_ASSERT(p.ingress_count >= 5);
    RS_ASSERT(p.egress_count >= 2);

    profile_free(&p);
}

/* ────────────────────────────────────────────────────────────────
 * Test: Load all.yaml — verify extends or full pipeline
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_load_all_profile)
{
    struct rs_profile p;
    char path[1024];
    profile_path(path, sizeof(path), "all.yaml");

    int ret = profile_load(path, &p);
    RS_ASSERT_OK(ret);
    RS_ASSERT_STR_EQ(p.name, "all");
    /* all.yaml should have the most modules */
    RS_ASSERT(p.ingress_count >= 5);
    RS_ASSERT(p.egress_count >= 2);
    profile_free(&p);
}

/* ────────────────────────────────────────────────────────────────
 * Test: port_defaults struct defaults (enabled=1, management=1, mac_learning=1)
 * when port_defaults section exists but only has vlan_mode
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_port_defaults_struct_defaults)
{
    struct rs_profile p;
    char path[1024];
    profile_path(path, sizeof(path), "l3-full.yaml");

    int ret = profile_load(path, &p);
    RS_ASSERT_OK(ret);
    RS_ASSERT_EQ(p.has_port_defaults, 1);
    /* These should be set by parse_port_defaults init */
    RS_ASSERT_EQ(p.port_defaults.enabled, 1);
    RS_ASSERT_EQ(p.port_defaults.management, 1);
    profile_free(&p);
}

/* ────────────────────────────────────────────────────────────────
 * Test: profile_load with NULL args returns -EINVAL
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_load_null_args)
{
    struct rs_profile p;
    RS_ASSERT(profile_load(NULL, &p) != 0);
    RS_ASSERT(profile_load("/nonexistent/file.yaml", &p) != 0);
}

/* ────────────────────────────────────────────────────────────────
 * Test: profile_init zeroes everything and sets correct defaults
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_profile_init_defaults)
{
    struct rs_profile p;
    profile_init(&p);

    RS_ASSERT_EQ(p.has_port_defaults, 0);
    RS_ASSERT_EQ(p.port_count, 0);
    RS_ASSERT_EQ(p.ingress_count, 0);
    RS_ASSERT_EQ(p.egress_count, 0);
    RS_ASSERT_EQ(p.settings.mac_learning, 0);
    RS_ASSERT_EQ(p.settings.default_vlan, 1);
    RS_ASSERT_EQ(p.settings.unknown_unicast_flood, 1);
    RS_ASSERT_EQ(p.settings.stats_enabled, 1);
}

/* ────────────────────────────────────────────────────────────────
 * Test: All 5 new profiles load without error
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_all_profiles_load_successfully)
{
    const char *profiles[] = {
        "dumb.yaml", "l2-unmanaged.yaml", "l2-simple-managed.yaml",
        "l3-full.yaml", "all.yaml"
    };

    for (int i = 0; i < 5; i++) {
        struct rs_profile p;
        char path[1024];
        profile_path(path, sizeof(path), profiles[i]);
        int ret = profile_load(path, &p);
        if (ret != 0) {
            printf("[ASSERT] Failed to load %s: %d\n", profiles[i], ret);
            rs_current_test_failed = 1;
        }
        /* Every profile must have a name */
        RS_ASSERT(strlen(p.name) > 0);
        profile_free(&p);
    }
}

/* ────────────────────────────────────────────────────────────────
 * Test: port_defaults vlan_mode enum mapping
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_port_defaults_vlan_modes)
{
    /* We test via l3-full.yaml which uses trunk mode */
    struct rs_profile p;
    char path[1024];
    profile_path(path, sizeof(path), "l3-full.yaml");

    int ret = profile_load(path, &p);
    RS_ASSERT_OK(ret);
    /* trunk = 2 */
    RS_ASSERT_EQ(p.port_defaults.vlan_mode, 2);
    profile_free(&p);

    /* dumb.yaml has no port_defaults, so vlan_mode should be 0 */
    profile_path(path, sizeof(path), "dumb.yaml");
    ret = profile_load(path, &p);
    RS_ASSERT_OK(ret);
    RS_ASSERT_EQ(p.has_port_defaults, 0);
    profile_free(&p);
}

/* ────────────────────────────────────────────────────────────────
 * Test: DHCP snooping parsed correctly in l3-full
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_dhcp_snooping_parsing)
{
    struct rs_profile p;
    char path[1024];
    profile_path(path, sizeof(path), "l3-full.yaml");

    int ret = profile_load(path, &p);
    RS_ASSERT_OK(ret);
    RS_ASSERT_EQ(p.dhcp_snooping.enabled, 1);
    RS_ASSERT_EQ(p.dhcp_snooping.drop_rogue_server, 1);
    profile_free(&p);
}

/* ────────────────────────────────────────────────────────────────
 * QinQ G3: outer_tpid and c_vlan_translate_in / _out
 *
 * The profiles under test are written to a private temporary file, so no
 * fixture under etc/profiles/ is needed for the rejection cases.
 * ──────────────────────────────────────────────────────────────── */

#define QINQ_HDR \
    "name: qinq-parse\n" \
    "ingress:\n" \
    "  - lastcall\n" \
    "egress:\n" \
    "  - egress_final\n"

/* Writes yaml to a temporary file, profile_load()s it and removes the file
 * again.  Returns profile_load()'s value (profile_load already freed the
 * profile when it is negative). */
static int load_yaml(const char *yaml, struct rs_profile *p)
{
    const char *dirs[3];
    char path[1200];
    size_t i, len = strlen(yaml);
    int fd = -1, ret;

    dirs[0] = getenv("TMPDIR");
    dirs[1] = "/tmp";
    dirs[2] = ".";
    for (i = 0; i < 3; i++) {
        if (!dirs[i])
            continue;
        if (snprintf(path, sizeof(path), "%s/rswitch_profile_parser_test_XXXXXX", dirs[i]) >=
            (int)sizeof(path))
            continue;
        fd = mkstemp(path);
        if (fd >= 0)
            break;
    }
    if (fd < 0) {
        printf("[ASSERT] cannot create a temporary profile file\n");
        rs_current_test_failed = 1;
        return -EIO;
    }
    if (write(fd, yaml, len) != (ssize_t)len) {
        printf("[ASSERT] short write on the temporary profile file: %s\n", strerror(errno));
        rs_current_test_failed = 1;
        close(fd);
        unlink(path);
        return -EIO;
    }
    close(fd);

    ret = profile_load(path, p);
    if (ret == 0)
        RS_ASSERT_STR_EQ(p->name, "qinq-parse");
    else
        RS_ASSERT_EQ(ret, -EINVAL);
    unlink(path);
    return ret;
}

/* One ports: item with the given body lines (already indented by 4 spaces). */
static int load_qinq_port(const char *port_body, struct rs_profile *p)
{
    char yaml[8192];

    snprintf(yaml, sizeof(yaml), QINQ_HDR "ports:\n  - interface: ens34\n    vlan_mode: qinq\n%s",
             port_body);
    return load_yaml(yaml, p);
}

static int find_xlate_kind(const struct rs_profile *p, int port_idx, int dir, int kind, uint16_t from)
{
    int i;

    for (i = 0; i < p->xlate_count; i++) {
        if (p->xlates[i].port_idx == port_idx && p->xlates[i].dir == dir &&
            p->xlates[i].kind == kind && p->xlates[i].from == from)
            return i;
    }
    return -1;
}

/* Index of the port's C-VLAN (kind C) entry, -1 when there is none. */
static int find_xlate(const struct rs_profile *p, int port_idx, int dir, uint16_t from)
{
    return find_xlate_kind(p, port_idx, dir, RS_PROFILE_XLATE_C, from);
}

/* profile_load() of the given key/value line must succeed and leave the
 * port's outer_tpid == expected. */
static void expect_port_tpid(const char *line, int expected, const char *label)
{
    struct rs_profile p;
    char body[256];

    snprintf(body, sizeof(body), "    s_vlan: 300\n    c_vlan_range: \"10-99\"\n    %s\n", line);
    if (load_qinq_port(body, &p) != 0) {
        printf("[ASSERT] %s: '%s' rejected\n", label, line);
        rs_current_test_failed = 1;
        return;
    }
    RS_ASSERT_EQ(p.port_count, 1);
    if (p.port_count == 1) {
        if (p.ports[0].outer_tpid != expected) {
            printf("[ASSERT] %s: '%s' parsed as 0x%X, expected 0x%X\n", label, line,
                   p.ports[0].outer_tpid, expected);
            rs_current_test_failed = 1;
        }
        RS_ASSERT_EQ(p.ports[0].vlan_mode, 4);
        RS_ASSERT_EQ(p.ports[0].s_vlan, 300);
    }
    profile_free(&p);
}

static void expect_port_tpid_rejected(const char *line, const char *label)
{
    struct rs_profile p;
    char body[256];

    snprintf(body, sizeof(body), "    s_vlan: 300\n    c_vlan_range: \"10-99\"\n    %s\n", line);
    if (load_qinq_port(body, &p) == 0) {
        printf("[ASSERT] %s: '%s' accepted (outer_tpid=0x%X)\n", label, line, p.ports && p.port_count ? p.ports[0].outer_tpid : -1);
        rs_current_test_failed = 1;
        profile_free(&p);
    }
}

/* ────────────────────────────────────────────────────────────────
 * Test: outer_tpid accepted values on a ports: item
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_outer_tpid_port_valid_values)
{
    expect_port_tpid("outer_tpid: 0x88A8", 0x88A8, "default TPID");
    expect_port_tpid("outer_tpid: 0x9100", 0x9100, "alt TPID 1");
    expect_port_tpid("outer_tpid: 0x9200", 0x9200, "alt TPID 2");
    expect_port_tpid("outer_tpid: 0", 0, "explicit default");
    expect_port_tpid("outer_tpid: \"0x9100\"", 0x9100, "quoted");
    expect_port_tpid("outer_tpid: 0x88a8", 0x88A8, "lower-case hex");
    expect_port_tpid("outer_tpid: 37120", 0x9100, "decimal");
    expect_port_tpid("# outer_tpid commented out", 0, "key absent");
    expect_port_tpid("outer_tpid: 0x9100   # trailing comment", 0x9100, "trailing comment");
}

/* ────────────────────────────────────────────────────────────────
 * Test: outer_tpid accepted under port_defaults
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_outer_tpid_port_defaults_valid_values)
{
    struct rs_profile p;
    char yaml[512];
    static const struct { const char *val; int expected; } cases[] = {
        { "0x88A8", 0x88A8 }, { "0x9100", 0x9100 }, { "0x9200", 0x9200 }, { "0", 0 },
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        snprintf(yaml, sizeof(yaml),
                 QINQ_HDR "port_defaults:\n  vlan_mode: qinq\n  s_vlan: 200\n  c_vlan_range: \"10-199\"\n"
                 "  outer_tpid: %s\n  mac_learning: true\n",
                 cases[i].val);
        RS_ASSERT_OK(load_yaml(yaml, &p));
        RS_ASSERT_EQ(p.has_port_defaults, 1);
        RS_ASSERT_EQ(p.port_defaults.vlan_mode, 4);
        RS_ASSERT_EQ(p.port_defaults.outer_tpid, cases[i].expected);
        RS_ASSERT_EQ(p.port_defaults.s_vlan, 200);
        RS_ASSERT_EQ(p.port_defaults.c_vlan_start, 10);
        RS_ASSERT_EQ(p.port_defaults.c_vlan_end, 199);
        profile_free(&p);
    }
}

/* ────────────────────────────────────────────────────────────────
 * Test: outer_tpid 0x8100 is rejected (it is the customer C-tag TPID)
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_outer_tpid_rejects_8100)
{
    struct rs_profile p;
    char yaml[512];

    expect_port_tpid_rejected("outer_tpid: 0x8100", "ports");
    expect_port_tpid_rejected("outer_tpid: 33024", "ports, decimal 0x8100");
    expect_port_tpid_rejected("outer_tpid: \"0x8100\"", "ports, quoted");

    snprintf(yaml, sizeof(yaml),
             QINQ_HDR "port_defaults:\n  vlan_mode: qinq\n  s_vlan: 200\n  outer_tpid: 0x8100\n");
    RS_ASSERT_NE(load_yaml(yaml, &p), 0);
}

/* ────────────────────────────────────────────────────────────────
 * Test: outer_tpid rejects any other TPID and malformed values
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_outer_tpid_rejects_garbage)
{
    static const char *const bad[] = {
        "outer_tpid: 0x1234",        /* well-formed, not an allowed TPID */
        "outer_tpid: 0x88A7",        /* 802.1ah backbone tag */
        "outer_tpid: 0x9300",        /* deprecated QinQ3: not in the allowed set */
        "outer_tpid: 0x10000",       /* does not fit u16 */
        "outer_tpid: -1",
        "outer_tpid: abc",
        "outer_tpid: 0x88A8x",
        "outer_tpid: 0x",            /* strtoul("") of the tail: malformed tail */
        "outer_tpid:",               /* empty */
        "outer_tpid: 0x88A8 0x9100", /* two values */
    };
    struct rs_profile p;
    char yaml[512];
    size_t i;

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        expect_port_tpid_rejected(bad[i], "ports");

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        snprintf(yaml, sizeof(yaml), QINQ_HDR "port_defaults:\n  vlan_mode: qinq\n  %s\n", bad[i]);
        if (load_yaml(yaml, &p) == 0) {
            printf("[ASSERT] port_defaults accepted '%s' (outer_tpid=0x%X)\n", bad[i],
                   p.port_defaults.outer_tpid);
            rs_current_test_failed = 1;
            profile_free(&p);
        }
    }
}

/* ────────────────────────────────────────────────────────────────
 * Test: outer_tpid on a ports: item is stored per port; the parser does
 * not copy port_defaults into ports (the loader applies them)
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_outer_tpid_per_port_not_merged_from_defaults)
{
    struct rs_profile p;
    int ret;

    ret = load_yaml(QINQ_HDR
                    "port_defaults:\n  vlan_mode: qinq\n  s_vlan: 200\n  outer_tpid: 0x9100\n"
                    "ports:\n"
                    "  - interface: ens34\n    vlan_mode: qinq\n    s_vlan: 300\n    c_vlan_range: \"10-99\"\n"
                    "  - interface: ens35\n    vlan_mode: qinq\n    s_vlan: 400\n    c_vlan_range: \"10-99\"\n"
                    "    outer_tpid: 0x9200\n",
                    &p);
    RS_ASSERT_OK(ret);
    if (ret != 0)
        return;
    RS_ASSERT_EQ(p.has_port_defaults, 1);
    RS_ASSERT_EQ(p.port_defaults.outer_tpid, 0x9100);
    RS_ASSERT_EQ(p.port_count, 2);
    if (p.port_count == 2) {
        RS_ASSERT_STR_EQ(p.ports[0].interface, "ens34");
        RS_ASSERT_EQ(p.ports[0].outer_tpid, 0);
        RS_ASSERT_STR_EQ(p.ports[1].interface, "ens35");
        RS_ASSERT_EQ(p.ports[1].outer_tpid, 0x9200);
    }
    profile_free(&p);
}

/* ────────────────────────────────────────────────────────────────
 * Test: c_vlan_translate_in / _out parse "from:to" lists per port
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_xlate_valid_lists)
{
    struct rs_profile p;
    int ret, i;

    ret = load_qinq_port("    s_vlan: 300\n    c_vlan_range: \"10-99\"\n"
                         "    c_vlan_translate_in: \"10:100, 11:101,12:102\"\n"
                         "    c_vlan_translate_out: \"100:10, 101:11, 102:12\"\n"
                         "    mac_learning: true\n",
                         &p);
    RS_ASSERT_OK(ret);
    if (ret != 0)
        return;
    RS_ASSERT_EQ(p.port_count, 1);
    RS_ASSERT_EQ(p.xlate_count, 6);

    /* Entries are stored in file order: the in-list first, then the out-list. */
    RS_ASSERT_EQ(p.xlates[0].port_idx, 0);
    RS_ASSERT_EQ(p.xlates[0].dir, RS_PROFILE_XLATE_INGRESS);
    RS_ASSERT_EQ(p.xlates[0].from, 10);
    RS_ASSERT_EQ(p.xlates[0].to, 100);
    RS_ASSERT_EQ(p.xlates[1].from, 11);
    RS_ASSERT_EQ(p.xlates[1].to, 101);
    RS_ASSERT_EQ(p.xlates[2].from, 12);
    RS_ASSERT_EQ(p.xlates[2].to, 102);
    RS_ASSERT_EQ(p.xlates[3].dir, RS_PROFILE_XLATE_EGRESS);
    RS_ASSERT_EQ(p.xlates[3].from, 100);
    RS_ASSERT_EQ(p.xlates[3].to, 10);
    RS_ASSERT_EQ(p.xlates[4].from, 101);
    RS_ASSERT_EQ(p.xlates[4].to, 11);
    RS_ASSERT_EQ(p.xlates[5].from, 102);
    RS_ASSERT_EQ(p.xlates[5].to, 12);
    for (i = 0; i < 6; i++)
        RS_ASSERT_EQ(p.xlates[i].port_idx, 0);

    /* The keys after the translation lines must still be read (the parser
     * did not lose its place in the item). */
    RS_ASSERT_EQ(p.ports[0].mac_learning, 1);
    RS_ASSERT_EQ(p.ports[0].s_vlan, 300);
    profile_free(&p);
}

/* ────────────────────────────────────────────────────────────────
 * Test: whitespace, quoting and bracket forms of a translation list
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_xlate_whitespace_and_quoting_forms)
{
    static const struct { const char *line; const char *label; } forms[] = {
        { "c_vlan_translate_in: 10:100, 11:101", "unquoted" },
        { "c_vlan_translate_in: \"10:100, 11:101\"", "double-quoted" },
        { "c_vlan_translate_in: '10:100, 11:101'", "single-quoted" },
        { "c_vlan_translate_in: \"  10:100 ,  11:101  \"", "padding inside quotes" },
        { "c_vlan_translate_in:   10 : 100 , 11 : 101", "spaces around colons" },
        { "c_vlan_translate_in: \"[10:100, 11:101]\"", "bracketed, quoted" },
        { "c_vlan_translate_in: [10:100, 11:101]", "bracketed" },
        { "c_vlan_translate_in: \"10:100, 11:101\"   # customer remap", "trailing comment" },
        { "c_vlan_translate_in: 10:100, 11:101\t# tab before comment", "tab comment" },
    };
    struct rs_profile p;
    char body[256];
    size_t i;
    int ret;

    for (i = 0; i < sizeof(forms) / sizeof(forms[0]); i++) {
        snprintf(body, sizeof(body), "    s_vlan: 300\n    %s\n    mac_learning: true\n", forms[i].line);
        ret = load_qinq_port(body, &p);
        if (ret != 0) {
            printf("[ASSERT] %s form rejected: '%s'\n", forms[i].label, forms[i].line);
            rs_current_test_failed = 1;
            continue;
        }
        if (p.xlate_count != 2 || p.xlates[0].from != 10 || p.xlates[0].to != 100 ||
            p.xlates[1].from != 11 || p.xlates[1].to != 101 ||
            p.xlates[0].dir != RS_PROFILE_XLATE_INGRESS || p.xlates[0].port_idx != 0) {
            printf("[ASSERT] %s form: got %d entries", forms[i].label, p.xlate_count);
            for (ret = 0; ret < p.xlate_count; ret++)
                printf(" [%d:%u->%u dir=%u]", p.xlates[ret].port_idx, p.xlates[ret].from,
                       p.xlates[ret].to, p.xlates[ret].dir);
            printf(", expected [0:10->100 dir=0] [0:11->101 dir=0] for '%s'\n", forms[i].line);
            rs_current_test_failed = 1;
        }
        if (p.port_count == 1 && p.ports[0].mac_learning != 1) {
            printf("[ASSERT] %s form: the line after the list was not read\n", forms[i].label);
            rs_current_test_failed = 1;
        }
        profile_free(&p);
    }
}

/* ────────────────────────────────────────────────────────────────
 * Test: malformed translation entries are rejected at parse time
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_xlate_rejects_malformed)
{
    static const char *const bad[] = {
        "c_vlan_translate_in: \"10\"",              /* no target */
        "c_vlan_translate_in:",                     /* empty */
        "c_vlan_translate_in: \"\"",                /* empty list */
        "c_vlan_translate_in: \"[]\"",              /* empty bracket list */
        "c_vlan_translate_in: \"10:100, 11\"",      /* second entry without target */
        "c_vlan_translate_in: \"10:100,\"",         /* trailing comma */
        "c_vlan_translate_in: \"10:100:200\"",      /* second colon */
        "c_vlan_translate_in: \"a:b\"",             /* not numbers */
        "c_vlan_translate_in: \"10.5:100\"",        /* not an integer */
        "c_vlan_translate_in: \"-1:100\"",          /* negative */
        "c_vlan_translate_in: \"+10:100\"",         /* sign prefix: strtol takes it, VID 10 ok -> see below */
        "c_vlan_translate_in: \"10x:100\"",         /* trailing garbage */
        "c_vlan_translate_in: \"0:10\"",            /* VID 0 is not a customer VLAN */
        "c_vlan_translate_in: \"10:0\"",
        "c_vlan_translate_in: \"4095:10\"",         /* reserved VIDs */
        "c_vlan_translate_in: \"10:4095\"",
        "c_vlan_translate_in: \"5000:10\"",         /* does not fit 12 bits */
        "c_vlan_translate_in: \"99999999999999999999:10\"", /* overflows long */
    };
    struct rs_profile p;
    char body[256];
    size_t i;
    int ret;

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        if (i == 10)
            continue; /* "+10:100" is accepted by strtol: covered below */
        snprintf(body, sizeof(body), "    s_vlan: 300\n    %s\n    mac_learning: true\n", bad[i]);
        ret = load_qinq_port(body, &p);
        if (ret == 0) {
            printf("[ASSERT] accepted malformed '%s' (%d entries)\n", bad[i], p.xlate_count);
            rs_current_test_failed = 1;
        }
        profile_free(&p);
    }

    /* Documented edge: strtol() accepts a leading '+', so "+10:100" is VID
     * 10 -> 100.  Pinned here so a change in either direction is visible. */
    snprintf(body, sizeof(body), "    s_vlan: 300\n    %s\n", bad[10]);
    ret = load_qinq_port(body, &p);
    RS_ASSERT_OK(ret);
    if (ret == 0) {
        RS_ASSERT_EQ(p.xlate_count, 1);
        if (p.xlate_count == 1) {
            RS_ASSERT_EQ(p.xlates[0].from, 10);
            RS_ASSERT_EQ(p.xlates[0].to, 100);
        }
        profile_free(&p);
    }
}

/* ────────────────────────────────────────────────────────────────
 * Test: from == to is rejected (an untranslated VLAN needs no entry)
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_xlate_rejects_from_eq_to)
{
    struct rs_profile p;
    char body[256];
    int ret;

    snprintf(body, sizeof(body), "    s_vlan: 300\n    c_vlan_translate_in: \"10:10\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_NE(ret, 0);

    snprintf(body, sizeof(body), "    s_vlan: 300\n    c_vlan_translate_out: \"4094:4094\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_NE(ret, 0);

    /* A valid entry in front does not make a self-translation acceptable. */
    snprintf(body, sizeof(body), "    s_vlan: 300\n    c_vlan_translate_in: \"10:100, 11:11\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_NE(ret, 0);
}

/* ────────────────────────────────────────────────────────────────
 * Test: a duplicate "from" per port and direction is rejected; the same
 * "from" in the other direction or on another port is a distinct entry
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_xlate_rejects_duplicate_from)
{
    struct rs_profile p;
    char body[512];
    int ret;

    snprintf(body, sizeof(body),
             "    s_vlan: 300\n    c_vlan_translate_in: \"10:100, 10:101\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_NE(ret, 0);

    snprintf(body, sizeof(body),
             "    s_vlan: 300\n    c_vlan_translate_in: \"10:100\"\n    c_vlan_translate_in: \"10:101\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_NE(ret, 0);

    snprintf(body, sizeof(body),
             "    s_vlan: 300\n    c_vlan_translate_out: \"200:10, 200:11\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_NE(ret, 0);

    /* Same "from", opposite direction: two distinct entries. */
    snprintf(body, sizeof(body),
             "    s_vlan: 300\n    c_vlan_translate_in: \"10:100\"\n    c_vlan_translate_out: \"10:200\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_OK(ret);
    if (ret == 0) {
        RS_ASSERT_EQ(p.xlate_count, 2);
        RS_ASSERT_NE(find_xlate(&p, 0, RS_PROFILE_XLATE_INGRESS, 10), -1);
        RS_ASSERT_NE(find_xlate(&p, 0, RS_PROFILE_XLATE_EGRESS, 10), -1);
        profile_free(&p);
    }

    /* Same "from" on another port: a distinct entry with its own port_idx. */
    ret = load_yaml(QINQ_HDR "ports:\n"
                    "  - interface: ens34\n    vlan_mode: qinq\n    s_vlan: 300\n"
                    "    c_vlan_translate_in: \"10:100, 11:101\"\n"
                    "  - interface: ens35\n    vlan_mode: qinq\n    s_vlan: 400\n"
                    "    c_vlan_translate_in: \"10:300\"\n"
                    "    c_vlan_translate_out: \"300:10\"\n",
                    &p);
    RS_ASSERT_OK(ret);
    if (ret == 0) {
        int i10 = find_xlate(&p, 0, RS_PROFILE_XLATE_INGRESS, 10);
        int j10 = find_xlate(&p, 1, RS_PROFILE_XLATE_INGRESS, 10);

        RS_ASSERT_EQ(p.port_count, 2);
        RS_ASSERT_EQ(p.xlate_count, 4);
        RS_ASSERT_NE(i10, -1);
        RS_ASSERT_NE(j10, -1);
        if (i10 >= 0 && j10 >= 0) {
            RS_ASSERT_EQ(p.xlates[i10].to, 100);
            RS_ASSERT_EQ(p.xlates[j10].to, 300);
        }
        RS_ASSERT_EQ(find_xlate(&p, 0, RS_PROFILE_XLATE_EGRESS, 300), -1);
        RS_ASSERT_NE(find_xlate(&p, 1, RS_PROFILE_XLATE_EGRESS, 300), -1);
        profile_free(&p);
    }
}

/* ────────────────────────────────────────────────────────────────
 * Test: translation lists are per port only and rejected under port_defaults
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_xlate_rejected_in_port_defaults)
{
    struct rs_profile p;
    char yaml[512];
    int ret;

    snprintf(yaml, sizeof(yaml),
             QINQ_HDR "port_defaults:\n  vlan_mode: qinq\n  s_vlan: 200\n"
             "  c_vlan_translate_in: \"10:100\"\n");
    ret = load_yaml(yaml, &p);
    RS_ASSERT_NE(ret, 0);

    snprintf(yaml, sizeof(yaml),
             QINQ_HDR "port_defaults:\n  vlan_mode: qinq\n  s_vlan: 200\n"
             "  c_vlan_translate_out: \"100:10\"\n");
    ret = load_yaml(yaml, &p);
    RS_ASSERT_NE(ret, 0);
}

/* ────────────────────────────────────────────────────────────────
 * Test: long lists are read from the whole line (not cut at the 256-byte
 * value buffer); a line over MAX_LINE_LEN is rejected instead of cut
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_xlate_long_list_and_line_limit)
{
    struct rs_profile p;
    char body[9000], *w = body;
    int ret, i;

    w += snprintf(w, sizeof(body) - (size_t)(w - body), "    s_vlan: 300\n    c_vlan_translate_in: \"");
    /* 60 entries of "1000:2000," = 600 bytes, well past the 256-byte key/value
     * buffer the generic parser uses. */
    for (i = 0; i < 60; i++)
        w += snprintf(w, sizeof(body) - (size_t)(w - body), "%s%u:%u", i ? "," : "", 1000 + i, 2000 + i);
    w += snprintf(w, sizeof(body) - (size_t)(w - body), "\"\n    mac_learning: true\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_OK(ret);
    if (ret == 0) {
        RS_ASSERT_EQ(p.xlate_count, 60);
        if (p.xlate_count == 60) {
            RS_ASSERT_EQ(p.xlates[0].from, 1000);
            RS_ASSERT_EQ(p.xlates[0].to, 2000);
            RS_ASSERT_EQ(p.xlates[59].from, 1059);
            RS_ASSERT_EQ(p.xlates[59].to, 2059);
        }
        if (p.port_count == 1)
            RS_ASSERT_EQ(p.ports[0].mac_learning, 1);
        profile_free(&p);
    }

    /* Over 1023 characters: rejected (the entries would be cut), not truncated
     * to whatever fits. */
    w = body;
    w += snprintf(w, sizeof(body) - (size_t)(w - body), "    s_vlan: 300\n    c_vlan_translate_out: \"");
    for (i = 0; i < 110; i++)
        w += snprintf(w, sizeof(body) - (size_t)(w - body), "%s%u:%u", i ? "," : "", 1000 + i, 2000 + i);
    w += snprintf(w, sizeof(body) - (size_t)(w - body), "\"\n");
    if (strlen(body) <= 1023 + 2) {
        printf("[ASSERT] long-line vector is only %zu bytes, it must exceed the 1023-byte line limit\n",
               strlen(body));
        rs_current_test_failed = 1;
    }
    ret = load_qinq_port(body, &p);
    RS_ASSERT_NE(ret, 0);
}

/* ────────────────────────────────────────────────────────────────
 * Test: a ports: item without interface is dropped together with its
 * translation entries; the next item reuses the index
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_xlate_item_without_interface_dropped)
{
    struct rs_profile p;
    int ret;

    ret = load_yaml(QINQ_HDR "ports:\n"
                    "  - vlan_mode: qinq\n    s_vlan: 999\n    c_vlan_translate_in: \"10:111\"\n"
                    "  - interface: ens34\n    vlan_mode: qinq\n    s_vlan: 300\n"
                    "    c_vlan_translate_in: \"10:100\"\n",
                    &p);
    RS_ASSERT_OK(ret);
    if (ret != 0)
        return;
    RS_ASSERT_EQ(p.port_count, 1);
    RS_ASSERT_EQ(p.xlate_count, 1);
    if (p.xlate_count == 1) {
        RS_ASSERT_EQ(p.xlates[0].port_idx, 0);
        RS_ASSERT_EQ(p.xlates[0].to, 100);
    }
    if (p.port_count == 1)
        RS_ASSERT_STR_EQ(p.ports[0].interface, "ens34");
    profile_free(&p);
}

/* ────────────────────────────────────────────────────────────────
 * Test: the shipped l2-qinq.yaml parses with the QinQ defaults and no
 * translation entries (the per-port examples are commented out)
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_load_l2_qinq_profile)
{
    struct rs_profile p;
    char path[1024];
    int ret;

    profile_path(path, sizeof(path), "l2-qinq.yaml");
    ret = profile_load(path, &p);
    RS_ASSERT_OK(ret);
    if (ret != 0)
        return;
    RS_ASSERT_STR_EQ(p.name, "l2-qinq");
    RS_ASSERT_EQ(p.has_port_defaults, 1);
    RS_ASSERT_EQ(p.port_defaults.vlan_mode, 4);
    RS_ASSERT_EQ(p.port_defaults.s_vlan, 200);
    RS_ASSERT_EQ(p.port_defaults.c_vlan_start, 10);
    RS_ASSERT_EQ(p.port_defaults.c_vlan_end, 199);
    RS_ASSERT_EQ(p.port_defaults.outer_tpid, 0);
    RS_ASSERT_EQ(p.port_defaults.untagged_c_vlan, 0);
    RS_ASSERT_EQ(p.port_defaults.untagged_pcp, 0);
    RS_ASSERT_EQ(p.port_defaults.untagged_dei, 0);
    RS_ASSERT_EQ(p.port_count, 0);
    RS_ASSERT_EQ(p.xlate_count, 0);
    RS_ASSERT(p.xlates == NULL);
    RS_ASSERT(p.ingress_count >= 2 && p.egress_count >= 2);
    profile_free(&p);
}

/* ────────────────────────────────────────────────────────────────
 * QinQ G5: untagged_c_vlan / untagged_pcp / untagged_dei
 *
 * Accepted under ports: and port_defaults:. The parser enforces
 * untagged_c_vlan 0..4094, untagged_pcp 0..7, untagged_dei 0..1 and fails
 * the whole load on a bad value (like outer_tpid). Whether
 * untagged_c_vlan lies inside c_vlan_start..c_vlan_end is left to the
 * loader.
 * ──────────────────────────────────────────────────────────────── */

/* profile_load() of the given untagged_* lines (already indented) must
 * succeed and leave ports[0] untagged fields == (c_vlan, pcp, dei). */
static void expect_port_untagged(const char *lines, int c_vlan, int pcp, int dei, const char *label)
{
    struct rs_profile p;
    char body[512];

    snprintf(body, sizeof(body),
             "    s_vlan: 300\n    c_vlan_range: \"10-99\"\n%s    mac_learning: false\n", lines);
    if (load_qinq_port(body, &p) != 0) {
        printf("[ASSERT] %s: '%s' rejected\n", label, lines);
        rs_current_test_failed = 1;
        return;
    }
    if (p.port_count != 1 || p.ports[0].untagged_c_vlan != c_vlan ||
        p.ports[0].untagged_pcp != pcp || p.ports[0].untagged_dei != dei) {
        printf("[ASSERT] %s: '%s' parsed as c_vlan=%d pcp=%d dei=%d, expected %d/%d/%d\n",
               label, lines, p.port_count == 1 ? p.ports[0].untagged_c_vlan : -1,
               p.port_count == 1 ? p.ports[0].untagged_pcp : -1,
               p.port_count == 1 ? p.ports[0].untagged_dei : -1, c_vlan, pcp, dei);
        rs_current_test_failed = 1;
    }
    if (p.port_count == 1) {
        /* The QinQ keys around the untagged_* lines are still read. */
        RS_ASSERT_EQ(p.ports[0].vlan_mode, 4);
        RS_ASSERT_EQ(p.ports[0].s_vlan, 300);
        RS_ASSERT_EQ(p.ports[0].c_vlan_start, 10);
        RS_ASSERT_EQ(p.ports[0].c_vlan_end, 99);
        RS_ASSERT_EQ(p.ports[0].mac_learning, 0);
    }
    profile_free(&p);
}

static void expect_port_untagged_rejected(const char *line, const char *label)
{
    struct rs_profile p;
    char body[512];

    snprintf(body, sizeof(body),
             "    s_vlan: 300\n    c_vlan_range: \"10-99\"\n    %s\n    mac_learning: true\n", line);
    if (load_qinq_port(body, &p) == 0) {
        printf("[ASSERT] %s: '%s' accepted (untagged_c_vlan=%d pcp=%d dei=%d)\n", label, line,
               p.ports && p.port_count ? p.ports[0].untagged_c_vlan : -1,
               p.ports && p.port_count ? p.ports[0].untagged_pcp : -1,
               p.ports && p.port_count ? p.ports[0].untagged_dei : -1);
        rs_current_test_failed = 1;
        profile_free(&p);
    }
}

/* "  <key>: <val>\n" for a port_defaults item, or an empty string when
 * val is NULL (key absent). */
static void opt_line(char *buf, size_t buflen, const char *key, const char *val)
{
    if (val)
        snprintf(buf, buflen, "  %s: %s\n", key, val);
    else
        buf[0] = '\0';
}

/* ────────────────────────────────────────────────────────────────
 * Test: untagged_* accepted values on a ports: item
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_untagged_port_valid_values)
{
    expect_port_untagged("    untagged_c_vlan: 10\n", 10, 0, 0, "c_vlan only");
    expect_port_untagged("    untagged_c_vlan: 4094\n", 4094, 0, 0, "c_vlan upper bound (range is the loader's check)");
    expect_port_untagged("    untagged_c_vlan: 1\n", 1, 0, 0, "c_vlan lower bound");
    expect_port_untagged("    untagged_c_vlan: 0\n", 0, 0, 0, "explicit 0 = disabled");
    expect_port_untagged("    untagged_c_vlan: \"20\"\n", 20, 0, 0, "double-quoted");
    expect_port_untagged("    untagged_c_vlan: '20'\n", 20, 0, 0, "single-quoted");
    expect_port_untagged("    untagged_c_vlan: 20   # customer vlan\n", 20, 0, 0, "trailing comment");
    expect_port_untagged("    untagged_c_vlan:   20  \n", 20, 0, 0, "padding");
    expect_port_untagged("# untagged_c_vlan commented out\n", 0, 0, 0, "key absent");
    expect_port_untagged("    untagged_pcp: 0\n", 0, 0, 0, "pcp 0");
    expect_port_untagged("    untagged_pcp: 7\n", 0, 7, 0, "pcp 7");
    expect_port_untagged("    untagged_pcp: \"5\"\n", 0, 5, 0, "pcp quoted");
    expect_port_untagged("    untagged_dei: 0\n", 0, 0, 0, "dei 0");
    expect_port_untagged("    untagged_dei: 1\n", 0, 0, 1, "dei 1");
    expect_port_untagged("    untagged_pcp: 3   # pcp\n    untagged_dei: 1\n", 0, 3, 1, "pcp+dei, comment");
    expect_port_untagged("    untagged_c_vlan: 30\n    untagged_pcp: 3\n    untagged_dei: 1\n",
                         30, 3, 1, "all three in order");
    expect_port_untagged("    untagged_dei: 1\n    untagged_c_vlan: 30\n    untagged_pcp: 6\n",
                         30, 6, 1, "all three, any order");
    expect_port_untagged("    untagged_pcp: 4\n    untagged_c_vlan: 30\n", 30, 4, 0, "pcp before c_vlan");
    /* A repeated key takes the last value, like every other scalar key. */
    expect_port_untagged("    untagged_c_vlan: 30\n    untagged_c_vlan: 40\n", 40, 0, 0, "repeated key: last wins");
}

/* ────────────────────────────────────────────────────────────────
 * Test: untagged_c_vlan parses without a C-VLAN range (the loader
 * validates the range) and on a port that does not set vlan_mode
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_untagged_port_parses_without_range_or_mode)
{
    struct rs_profile p;
    int ret;

    ret = load_qinq_port("    untagged_c_vlan: 10\n    untagged_pcp: 3\n    untagged_dei: 1\n", &p);
    RS_ASSERT_OK(ret);
    if (ret == 0) {
        RS_ASSERT_EQ(p.ports[0].s_vlan, 0);
        RS_ASSERT_EQ(p.ports[0].c_vlan_start, 0);
        RS_ASSERT_EQ(p.ports[0].c_vlan_end, 0);
        RS_ASSERT_EQ(p.ports[0].untagged_c_vlan, 10);
        RS_ASSERT_EQ(p.ports[0].untagged_pcp, 3);
        RS_ASSERT_EQ(p.ports[0].untagged_dei, 1);
        profile_free(&p);
    }

    ret = load_yaml(QINQ_HDR "ports:\n  - interface: ens34\n    untagged_c_vlan: 10\n", &p);
    RS_ASSERT_OK(ret);
    if (ret == 0) {
        RS_ASSERT_EQ(p.port_count, 1);
        if (p.port_count == 1) {
            RS_ASSERT_EQ(p.ports[0].vlan_mode, 0);
            RS_ASSERT_EQ(p.ports[0].untagged_c_vlan, 10);
            RS_ASSERT_EQ(p.ports[0].enabled, 1);
        }
        profile_free(&p);
    }
}

/* ────────────────────────────────────────────────────────────────
 * Test: untagged_* accepted under port_defaults
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_untagged_port_defaults_valid_values)
{
    static const struct { const char *c, *pcp, *dei; int ec, ep, ed; } cases[] = {
        { "10", NULL, NULL, 10, 0, 0 },
        { "0",  NULL, NULL, 0,  0, 0 },
        { "4094", "7", "1", 4094, 7, 1 },
        { "\"20\"", "3", NULL, 20, 3, 0 },
        { NULL, "6", NULL, 0, 6, 0 },
        { NULL, NULL, "1", 0, 0, 1 },
    };
    struct rs_profile p;
    char yaml[512], lc[64], lp[64], ld[64];
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        opt_line(lc, sizeof(lc), "untagged_c_vlan", cases[i].c);
        opt_line(lp, sizeof(lp), "untagged_pcp", cases[i].pcp);
        opt_line(ld, sizeof(ld), "untagged_dei", cases[i].dei);
        snprintf(yaml, sizeof(yaml),
                 QINQ_HDR "port_defaults:\n  vlan_mode: qinq\n  s_vlan: 200\n  c_vlan_range: \"10-199\"\n"
                 "%s%s%s  mac_learning: true\n",
                 lc, lp, ld);
        RS_ASSERT_OK(load_yaml(yaml, &p));
        RS_ASSERT_EQ(p.has_port_defaults, 1);
        RS_ASSERT_EQ(p.port_defaults.vlan_mode, 4);
        RS_ASSERT_EQ(p.port_defaults.untagged_c_vlan, cases[i].ec);
        RS_ASSERT_EQ(p.port_defaults.untagged_pcp, cases[i].ep);
        RS_ASSERT_EQ(p.port_defaults.untagged_dei, cases[i].ed);
        RS_ASSERT_EQ(p.port_defaults.s_vlan, 200);
        RS_ASSERT_EQ(p.port_defaults.c_vlan_start, 10);
        RS_ASSERT_EQ(p.port_defaults.c_vlan_end, 199);
        RS_ASSERT_EQ(p.port_defaults.mac_learning, 1);
        RS_ASSERT_EQ(p.port_count, 0);
        profile_free(&p);
    }
}

/* ────────────────────────────────────────────────────────────────
 * Test: untagged_* rejects out-of-range and malformed values on a
 * ports: item and under port_defaults
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_untagged_rejects_out_of_range_and_garbage)
{
    static const char *const bad[] = {
        "untagged_c_vlan: 4095",        /* reserved VID */
        "untagged_c_vlan: 5000",        /* does not fit 12 bits */
        "untagged_c_vlan: -1",
        "untagged_c_vlan: abc",
        "untagged_c_vlan: 1.5",         /* not an integer */
        "untagged_c_vlan: 0x0A",        /* hex is not accepted here (decimal only) */
        "untagged_c_vlan: 10x",         /* trailing garbage */
        "untagged_c_vlan: 10 20",       /* two values */
        "untagged_c_vlan:",             /* empty */
        "untagged_c_vlan: \"\"",        /* empty, quoted */
        "untagged_c_vlan: 99999999999999999999", /* overflows long */
        "untagged_pcp: 8",
        "untagged_pcp: 10",
        "untagged_pcp: -1",
        "untagged_pcp: 3.5",
        "untagged_pcp: pcp",
        "untagged_pcp:",
        "untagged_dei: 2",
        "untagged_dei: -1",
        "untagged_dei: 1.0",
        "untagged_dei: true",           /* not a boolean key */
        "untagged_dei:",
    };
    struct rs_profile p;
    char yaml[512];
    size_t i;

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        expect_port_untagged_rejected(bad[i], "ports");

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        snprintf(yaml, sizeof(yaml),
                 QINQ_HDR "port_defaults:\n  vlan_mode: qinq\n  s_vlan: 200\n  %s\n", bad[i]);
        if (load_yaml(yaml, &p) == 0) {
            printf("[ASSERT] port_defaults accepted '%s' (untagged_c_vlan=%d pcp=%d dei=%d)\n",
                   bad[i], p.port_defaults.untagged_c_vlan, p.port_defaults.untagged_pcp,
                   p.port_defaults.untagged_dei);
            rs_current_test_failed = 1;
            profile_free(&p);
        }
    }

    /* A valid line in front does not make a bad one acceptable, and the
     * load fails as a whole. */
    expect_port_untagged_rejected("untagged_c_vlan: 10\n    untagged_pcp: 8", "ports, valid then bad");
    expect_port_untagged_rejected("untagged_pcp: 3\n    untagged_dei: 1\n    untagged_c_vlan: 4095",
                                  "ports, valid then bad c_vlan");
}

/* ────────────────────────────────────────────────────────────────
 * Test: strtol() accepts a leading '+', so "+10" is untagged_c_vlan 10
 * (documented edge, same as the translation lists)
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_untagged_plus_sign_edge)
{
    expect_port_untagged("    untagged_c_vlan: +10\n", 10, 0, 0, "leading plus");
    expect_port_untagged("    untagged_pcp: +3\n", 0, 3, 0, "leading plus on pcp");
    expect_port_untagged("    untagged_dei: +1\n", 0, 0, 1, "leading plus on dei");
    expect_port_untagged_rejected("untagged_pcp: ++3", "ports, double plus");
}

/* ────────────────────────────────────────────────────────────────
 * Test: untagged_* on a ports: item is stored per port; the parser does
 * not copy port_defaults into ports (the loader applies them)
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_untagged_per_port_not_merged_from_defaults)
{
    struct rs_profile p;
    int ret;

    ret = load_yaml(QINQ_HDR
                    "port_defaults:\n  vlan_mode: qinq\n  s_vlan: 200\n  c_vlan_range: \"10-199\"\n"
                    "  untagged_c_vlan: 10\n  untagged_pcp: 3\n  untagged_dei: 1\n"
                    "ports:\n"
                    "  - interface: ens34\n    vlan_mode: qinq\n    s_vlan: 300\n    c_vlan_range: \"10-99\"\n"
                    "  - interface: ens35\n    vlan_mode: qinq\n    s_vlan: 400\n    c_vlan_range: \"10-99\"\n"
                    "    untagged_c_vlan: 20\n"
                    "  - interface: ens36\n    vlan_mode: qinq\n    s_vlan: 500\n    c_vlan_range: \"10-99\"\n"
                    "    untagged_c_vlan: 30\n    untagged_pcp: 7\n    untagged_dei: 0\n",
                    &p);
    RS_ASSERT_OK(ret);
    if (ret != 0)
        return;
    RS_ASSERT_EQ(p.has_port_defaults, 1);
    RS_ASSERT_EQ(p.port_defaults.untagged_c_vlan, 10);
    RS_ASSERT_EQ(p.port_defaults.untagged_pcp, 3);
    RS_ASSERT_EQ(p.port_defaults.untagged_dei, 1);
    RS_ASSERT_EQ(p.port_count, 3);
    if (p.port_count == 3) {
        RS_ASSERT_STR_EQ(p.ports[0].interface, "ens34");
        RS_ASSERT_EQ(p.ports[0].untagged_c_vlan, 0);
        RS_ASSERT_EQ(p.ports[0].untagged_pcp, 0);
        RS_ASSERT_EQ(p.ports[0].untagged_dei, 0);
        RS_ASSERT_STR_EQ(p.ports[1].interface, "ens35");
        RS_ASSERT_EQ(p.ports[1].untagged_c_vlan, 20);
        RS_ASSERT_EQ(p.ports[1].untagged_pcp, 0);
        RS_ASSERT_EQ(p.ports[1].untagged_dei, 0);
        RS_ASSERT_STR_EQ(p.ports[2].interface, "ens36");
        RS_ASSERT_EQ(p.ports[2].untagged_c_vlan, 30);
        RS_ASSERT_EQ(p.ports[2].untagged_pcp, 7);
        RS_ASSERT_EQ(p.ports[2].untagged_dei, 0);
    }
    profile_free(&p);
}

/* ────────────────────────────────────────────────────────────────
 * QinQ G5: s_vlan_translate_in / s_vlan_translate_out (kind S)
 * ──────────────────────────────────────────────────────────────── */

/* ────────────────────────────────────────────────────────────────
 * Test: s_vlan_translate_in / _out parse "from:to" lists per port and
 * populate kind = S; c_vlan_* keys keep kind = C
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_s_xlate_valid_lists_and_kind)
{
    struct rs_profile p;
    int ret, i;

    ret = load_qinq_port("    s_vlan: 300\n    c_vlan_range: \"10-99\"\n"
                         "    s_vlan_translate_in: \"500:300, 501:300\"\n"
                         "    s_vlan_translate_out: \"300:500\"\n"
                         "    mac_learning: true\n",
                         &p);
    RS_ASSERT_OK(ret);
    if (ret != 0)
        return;
    RS_ASSERT_EQ(p.port_count, 1);
    RS_ASSERT_EQ(p.xlate_count, 3);
    RS_ASSERT_EQ(p.xlates[0].port_idx, 0);
    RS_ASSERT_EQ(p.xlates[0].dir, RS_PROFILE_XLATE_INGRESS);
    RS_ASSERT_EQ(p.xlates[0].kind, RS_PROFILE_XLATE_S);
    RS_ASSERT_EQ(p.xlates[0].from, 500);
    RS_ASSERT_EQ(p.xlates[0].to, 300);
    RS_ASSERT_EQ(p.xlates[1].kind, RS_PROFILE_XLATE_S);
    RS_ASSERT_EQ(p.xlates[1].from, 501);
    RS_ASSERT_EQ(p.xlates[1].to, 300);
    RS_ASSERT_EQ(p.xlates[2].dir, RS_PROFILE_XLATE_EGRESS);
    RS_ASSERT_EQ(p.xlates[2].kind, RS_PROFILE_XLATE_S);
    RS_ASSERT_EQ(p.xlates[2].from, 300);
    RS_ASSERT_EQ(p.xlates[2].to, 500);
    for (i = 0; i < 3; i++)
        RS_ASSERT_EQ(p.xlates[i].port_idx, 0);
    RS_ASSERT_EQ(p.ports[0].mac_learning, 1);
    RS_ASSERT_EQ(p.ports[0].s_vlan, 300);
    profile_free(&p);

    /* C and S lists on one port: entries in file order, each with the kind
     * its key names. The same "from" (50) in kind C and kind S is allowed. */
    ret = load_qinq_port("    s_vlan: 300\n    c_vlan_range: \"10-99\"\n"
                         "    c_vlan_translate_in: \"50:60\"\n"
                         "    s_vlan_translate_in: \"50:300\"\n"
                         "    c_vlan_translate_out: \"60:50\"\n"
                         "    s_vlan_translate_out: \"300:50\"\n",
                         &p);
    RS_ASSERT_OK(ret);
    if (ret != 0)
        return;
    RS_ASSERT_EQ(p.xlate_count, 4);
    if (p.xlate_count == 4) {
        static const uint8_t kinds[] = { RS_PROFILE_XLATE_C, RS_PROFILE_XLATE_S,
                                         RS_PROFILE_XLATE_C, RS_PROFILE_XLATE_S };
        static const uint8_t dirs[] = { RS_PROFILE_XLATE_INGRESS, RS_PROFILE_XLATE_INGRESS,
                                        RS_PROFILE_XLATE_EGRESS, RS_PROFILE_XLATE_EGRESS };
        static const uint16_t froms[] = { 50, 50, 60, 300 };
        static const uint16_t tos[] = { 60, 300, 50, 50 };

        for (i = 0; i < 4; i++) {
            RS_ASSERT_EQ(p.xlates[i].kind, kinds[i]);
            RS_ASSERT_EQ(p.xlates[i].dir, dirs[i]);
            RS_ASSERT_EQ(p.xlates[i].from, froms[i]);
            RS_ASSERT_EQ(p.xlates[i].to, tos[i]);
            RS_ASSERT_EQ(p.xlates[i].port_idx, 0);
        }
    }
    RS_ASSERT_NE(find_xlate_kind(&p, 0, RS_PROFILE_XLATE_INGRESS, RS_PROFILE_XLATE_C, 50), -1);
    RS_ASSERT_NE(find_xlate_kind(&p, 0, RS_PROFILE_XLATE_INGRESS, RS_PROFILE_XLATE_S, 50), -1);
    RS_ASSERT_NE(find_xlate_kind(&p, 0, RS_PROFILE_XLATE_EGRESS, RS_PROFILE_XLATE_S, 300), -1);
    /* The C-only helper must not see the kind S entries. */
    RS_ASSERT_EQ(find_xlate(&p, 0, RS_PROFILE_XLATE_EGRESS, 300), -1);
    RS_ASSERT_EQ(find_xlate_kind(&p, 0, RS_PROFILE_XLATE_EGRESS, RS_PROFILE_XLATE_C, 300), -1);
    RS_ASSERT_EQ(find_xlate_kind(&p, 0, RS_PROFILE_XLATE_INGRESS, RS_PROFILE_XLATE_S, 60), -1);
    profile_free(&p);
}

/* ────────────────────────────────────────────────────────────────
 * Test: whitespace, quoting and bracket forms of an S translation list
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_s_xlate_whitespace_and_quoting_forms)
{
    static const struct {
        const char *line;
        const char *label;
        uint8_t dir;
        int n;
        uint16_t from[2], to[2];
    } forms[] = {
        { "s_vlan_translate_in: 500:300, 501:301", "unquoted",
          RS_PROFILE_XLATE_INGRESS, 2, { 500, 501 }, { 300, 301 } },
        { "s_vlan_translate_in: \"500:300, 501:301\"", "double-quoted",
          RS_PROFILE_XLATE_INGRESS, 2, { 500, 501 }, { 300, 301 } },
        { "s_vlan_translate_in: '500:300, 501:301'", "single-quoted",
          RS_PROFILE_XLATE_INGRESS, 2, { 500, 501 }, { 300, 301 } },
        { "s_vlan_translate_in: \"  500:300 ,  501:301  \"", "padding inside quotes",
          RS_PROFILE_XLATE_INGRESS, 2, { 500, 501 }, { 300, 301 } },
        { "s_vlan_translate_in:   500 : 300 , 501 : 301", "spaces around colons",
          RS_PROFILE_XLATE_INGRESS, 2, { 500, 501 }, { 300, 301 } },
        { "s_vlan_translate_in: \"[500:300, 501:301]\"", "bracketed, quoted",
          RS_PROFILE_XLATE_INGRESS, 2, { 500, 501 }, { 300, 301 } },
        { "s_vlan_translate_in: [500:300, 501:301]", "bracketed",
          RS_PROFILE_XLATE_INGRESS, 2, { 500, 501 }, { 300, 301 } },
        { "s_vlan_translate_out: \"300:500\"   # wire s-vlan", "trailing comment, egress key",
          RS_PROFILE_XLATE_EGRESS, 1, { 300, 0 }, { 500, 0 } },
        { "s_vlan_translate_out: 300:500\t# tab before comment", "tab comment, egress key",
          RS_PROFILE_XLATE_EGRESS, 1, { 300, 0 }, { 500, 0 } },
    };
    struct rs_profile p;
    char body[256];
    size_t i;
    int ret, j, bad;

    for (i = 0; i < sizeof(forms) / sizeof(forms[0]); i++) {
        snprintf(body, sizeof(body), "    s_vlan: 300\n    %s\n    mac_learning: true\n", forms[i].line);
        ret = load_qinq_port(body, &p);
        if (ret != 0) {
            printf("[ASSERT] %s form rejected: '%s'\n", forms[i].label, forms[i].line);
            rs_current_test_failed = 1;
            continue;
        }
        bad = p.xlate_count != forms[i].n || p.xlates[0].dir != forms[i].dir ||
              p.xlates[0].kind != RS_PROFILE_XLATE_S || p.xlates[0].port_idx != 0;
        for (j = 0; !bad && j < forms[i].n; j++)
            bad = p.xlates[j].dir != forms[i].dir || p.xlates[j].kind != RS_PROFILE_XLATE_S ||
                  p.xlates[j].from != forms[i].from[j] || p.xlates[j].to != forms[i].to[j];
        if (bad) {
            printf("[ASSERT] %s form: got %d entries", forms[i].label, p.xlate_count);
            for (ret = 0; ret < p.xlate_count; ret++)
                printf(" [%d:%u->%u dir=%u kind=%u]", p.xlates[ret].port_idx, p.xlates[ret].from,
                       p.xlates[ret].to, p.xlates[ret].dir, p.xlates[ret].kind);
            printf(" for '%s'\n", forms[i].line);
            rs_current_test_failed = 1;
        }
        if (p.port_count == 1 && p.ports[0].mac_learning != 1) {
            printf("[ASSERT] %s form: the line after the list was not read\n", forms[i].label);
            rs_current_test_failed = 1;
        }
        profile_free(&p);
    }
}

/* ────────────────────────────────────────────────────────────────
 * Test: malformed S translation entries are rejected at parse time
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_s_xlate_rejects_malformed)
{
    static const char *const bad[] = {
        "s_vlan_translate_in: \"500\"",              /* no target */
        "s_vlan_translate_in:",                      /* empty */
        "s_vlan_translate_in: \"\"",                 /* empty list */
        "s_vlan_translate_in: \"[]\"",               /* empty bracket list */
        "s_vlan_translate_in: \"500:300, 501\"",     /* second entry without target */
        "s_vlan_translate_in: \"500:300,\"",         /* trailing comma */
        "s_vlan_translate_in: \"500:300:400\"",      /* second colon */
        "s_vlan_translate_in: \"a:b\"",              /* not numbers */
        "s_vlan_translate_in: \"500.5:300\"",        /* not an integer */
        "s_vlan_translate_in: \"-1:300\"",           /* negative */
        "s_vlan_translate_in: \"500x:300\"",         /* trailing garbage */
        "s_vlan_translate_in: \"0:300\"",            /* VID 0 */
        "s_vlan_translate_in: \"500:0\"",
        "s_vlan_translate_in: \"4095:300\"",         /* reserved VIDs */
        "s_vlan_translate_in: \"500:4095\"",
        "s_vlan_translate_in: \"5000:300\"",         /* does not fit 12 bits */
        "s_vlan_translate_out: \"300\"",             /* egress key: no target */
        "s_vlan_translate_out: \"300:500:600\"",
        "s_vlan_translate_out: \"300:4095\"",
        "s_vlan_translate_out: \"0:500\"",
        "s_vlan_translate_out: \"99999999999999999999:500\"", /* overflows long */
    };
    struct rs_profile p;
    char body[256];
    size_t i;
    int ret;

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        snprintf(body, sizeof(body), "    s_vlan: 300\n    %s\n    mac_learning: true\n", bad[i]);
        ret = load_qinq_port(body, &p);
        if (ret == 0) {
            printf("[ASSERT] accepted malformed '%s' (%d entries)\n", bad[i], p.xlate_count);
            rs_current_test_failed = 1;
        }
        profile_free(&p);
    }

    /* A valid S entry in front does not make a malformed one acceptable. */
    snprintf(body, sizeof(body), "    s_vlan: 300\n    s_vlan_translate_in: \"500:300, 501\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_NE(ret, 0);
    profile_free(&p);
}

/* ────────────────────────────────────────────────────────────────
 * Test: from == to is rejected for S entries
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_s_xlate_rejects_from_eq_to)
{
    struct rs_profile p;
    char body[256];
    int ret;

    snprintf(body, sizeof(body), "    s_vlan: 300\n    s_vlan_translate_in: \"500:500\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_NE(ret, 0);

    snprintf(body, sizeof(body), "    s_vlan: 300\n    s_vlan_translate_out: \"300:300\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_NE(ret, 0);

    snprintf(body, sizeof(body),
             "    s_vlan: 300\n    s_vlan_translate_in: \"500:300, 501:501\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_NE(ret, 0);

    snprintf(body, sizeof(body),
             "    s_vlan: 300\n    c_vlan_translate_in: \"10:100\"\n    s_vlan_translate_out: \"4094:4094\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_NE(ret, 0);
}

/* ────────────────────────────────────────────────────────────────
 * Test: the duplicate check is keyed on (port, dir, kind, from): the
 * same "from" twice within one kind is rejected, the same "from" across
 * kind C and kind S, across directions or across ports is not
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_xlate_duplicate_keyed_on_kind)
{
    struct rs_profile p;
    char body[512];
    int ret;

    /* Rejected: duplicate within kind S. */
    snprintf(body, sizeof(body),
             "    s_vlan: 300\n    s_vlan_translate_in: \"500:300, 500:301\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_NE(ret, 0);

    snprintf(body, sizeof(body),
             "    s_vlan: 300\n    s_vlan_translate_in: \"500:300\"\n    s_vlan_translate_in: \"500:301\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_NE(ret, 0);

    snprintf(body, sizeof(body),
             "    s_vlan: 300\n    s_vlan_translate_out: \"300:500, 300:501\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_NE(ret, 0);

    /* Rejected: duplicate within kind C, S entries around it notwithstanding. */
    snprintf(body, sizeof(body),
             "    s_vlan: 300\n    s_vlan_translate_in: \"500:300\"\n"
             "    c_vlan_translate_in: \"10:100\"\n    c_vlan_translate_in: \"10:101\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_NE(ret, 0);

    /* Accepted: same "from" in kind C and kind S, same direction. */
    snprintf(body, sizeof(body),
             "    s_vlan: 300\n    c_vlan_translate_in: \"500:100\"\n    s_vlan_translate_in: \"500:300\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_OK(ret);
    if (ret == 0) {
        int c = find_xlate_kind(&p, 0, RS_PROFILE_XLATE_INGRESS, RS_PROFILE_XLATE_C, 500);
        int s = find_xlate_kind(&p, 0, RS_PROFILE_XLATE_INGRESS, RS_PROFILE_XLATE_S, 500);

        RS_ASSERT_EQ(p.xlate_count, 2);
        RS_ASSERT_NE(c, -1);
        RS_ASSERT_NE(s, -1);
        if (c >= 0 && s >= 0) {
            RS_ASSERT_EQ(p.xlates[c].to, 100);
            RS_ASSERT_EQ(p.xlates[s].to, 300);
            RS_ASSERT(c != s);
        }
        profile_free(&p);
    }

    /* Accepted: same "from" in kind S, opposite directions. */
    snprintf(body, sizeof(body),
             "    s_vlan: 300\n    s_vlan_translate_in: \"500:300\"\n    s_vlan_translate_out: \"500:700\"\n");
    ret = load_qinq_port(body, &p);
    RS_ASSERT_OK(ret);
    if (ret == 0) {
        RS_ASSERT_EQ(p.xlate_count, 2);
        RS_ASSERT_NE(find_xlate_kind(&p, 0, RS_PROFILE_XLATE_INGRESS, RS_PROFILE_XLATE_S, 500), -1);
        RS_ASSERT_NE(find_xlate_kind(&p, 0, RS_PROFILE_XLATE_EGRESS, RS_PROFILE_XLATE_S, 500), -1);
        profile_free(&p);
    }

    /* Accepted: the same entries on another port keep their own port_idx. */
    ret = load_yaml(QINQ_HDR "ports:\n"
                    "  - interface: ens34\n    vlan_mode: qinq\n    s_vlan: 300\n"
                    "    s_vlan_translate_in: \"500:300\"\n    c_vlan_translate_in: \"500:100\"\n"
                    "  - interface: ens35\n    vlan_mode: qinq\n    s_vlan: 400\n"
                    "    s_vlan_translate_in: \"500:400\"\n    c_vlan_translate_in: \"500:200\"\n"
                    "    s_vlan_translate_out: \"400:500\"\n",
                    &p);
    RS_ASSERT_OK(ret);
    if (ret == 0) {
        int s0 = find_xlate_kind(&p, 0, RS_PROFILE_XLATE_INGRESS, RS_PROFILE_XLATE_S, 500);
        int s1 = find_xlate_kind(&p, 1, RS_PROFILE_XLATE_INGRESS, RS_PROFILE_XLATE_S, 500);
        int c0 = find_xlate_kind(&p, 0, RS_PROFILE_XLATE_INGRESS, RS_PROFILE_XLATE_C, 500);
        int c1 = find_xlate_kind(&p, 1, RS_PROFILE_XLATE_INGRESS, RS_PROFILE_XLATE_C, 500);
        int e1 = find_xlate_kind(&p, 1, RS_PROFILE_XLATE_EGRESS, RS_PROFILE_XLATE_S, 400);

        RS_ASSERT_EQ(p.port_count, 2);
        RS_ASSERT_EQ(p.xlate_count, 5);
        RS_ASSERT_NE(s0, -1);
        RS_ASSERT_NE(s1, -1);
        RS_ASSERT_NE(c0, -1);
        RS_ASSERT_NE(c1, -1);
        RS_ASSERT_NE(e1, -1);
        if (s0 >= 0 && s1 >= 0 && c0 >= 0 && c1 >= 0 && e1 >= 0 && p.xlate_count == 5) {
            RS_ASSERT_EQ(p.xlates[s0].to, 300);
            RS_ASSERT_EQ(p.xlates[s1].to, 400);
            RS_ASSERT_EQ(p.xlates[c0].to, 100);
            RS_ASSERT_EQ(p.xlates[c1].to, 200);
            RS_ASSERT_EQ(p.xlates[e1].to, 500);
            RS_ASSERT_EQ(p.xlates[e1].kind, RS_PROFILE_XLATE_S);
            RS_ASSERT_EQ(p.xlates[e1].port_idx, 1);
        }
        RS_ASSERT_EQ(find_xlate_kind(&p, 0, RS_PROFILE_XLATE_EGRESS, RS_PROFILE_XLATE_S, 300), -1);
        RS_ASSERT_EQ(find_xlate_kind(&p, 0, RS_PROFILE_XLATE_EGRESS, RS_PROFILE_XLATE_S, 400), -1);
        profile_free(&p);
    }
}

/* ────────────────────────────────────────────────────────────────
 * Test: s_vlan_translate_in / _out are per port only and rejected
 * under port_defaults (like the c_vlan_* keys)
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_s_xlate_rejected_in_port_defaults)
{
    struct rs_profile p;
    char yaml[512];
    int ret;

    snprintf(yaml, sizeof(yaml),
             QINQ_HDR "port_defaults:\n  vlan_mode: qinq\n  s_vlan: 200\n"
             "  s_vlan_translate_in: \"500:200\"\n");
    ret = load_yaml(yaml, &p);
    RS_ASSERT_NE(ret, 0);

    snprintf(yaml, sizeof(yaml),
             QINQ_HDR "port_defaults:\n  vlan_mode: qinq\n  s_vlan: 200\n"
             "  s_vlan_translate_out: \"200:500\"\n");
    ret = load_yaml(yaml, &p);
    RS_ASSERT_NE(ret, 0);
}

/* ────────────────────────────────────────────────────────────────
 * Test: a ports: item without interface drops its S entries too
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_s_xlate_item_without_interface_dropped)
{
    struct rs_profile p;
    int ret;

    ret = load_yaml(QINQ_HDR "ports:\n"
                    "  - vlan_mode: qinq\n    s_vlan: 999\n    s_vlan_translate_in: \"500:999\"\n"
                    "  - interface: ens34\n    vlan_mode: qinq\n    s_vlan: 300\n"
                    "    s_vlan_translate_in: \"500:300\"\n",
                    &p);
    RS_ASSERT_OK(ret);
    if (ret != 0)
        return;
    RS_ASSERT_EQ(p.port_count, 1);
    RS_ASSERT_EQ(p.xlate_count, 1);
    if (p.xlate_count == 1) {
        RS_ASSERT_EQ(p.xlates[0].port_idx, 0);
        RS_ASSERT_EQ(p.xlates[0].kind, RS_PROFILE_XLATE_S);
        RS_ASSERT_EQ(p.xlates[0].to, 300);
    }
    if (p.port_count == 1)
        RS_ASSERT_STR_EQ(p.ports[0].interface, "ens34");
    profile_free(&p);
}

/* ────────────────────────────────────────────────────────────────
 * Test: the profile kind / dir enums are the UAPI values the loader
 * writes into rs_qinq_xlate_map
 * ──────────────────────────────────────────────────────────────── */
RS_TEST(test_xlate_enums_match_uapi)
{
    RS_ASSERT_EQ(RS_PROFILE_XLATE_INGRESS, RS_QINQ_XLATE_INGRESS);
    RS_ASSERT_EQ(RS_PROFILE_XLATE_EGRESS, RS_QINQ_XLATE_EGRESS);
    RS_ASSERT_EQ(RS_PROFILE_XLATE_C, RS_QINQ_XLATE_C);
    RS_ASSERT_EQ(RS_PROFILE_XLATE_S, RS_QINQ_XLATE_S);
    RS_ASSERT_EQ(RS_PROFILE_XLATE_S, 1);
    RS_ASSERT(RS_MAX_PROFILE_XLATES <= RS_MAX_QINQ_XLATES);
}


/* ────────────────────────────────────────────────────────────────
 * Main
 * ──────────────────────────────────────────────────────────────── */
int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    rs_tests_run = 0;
    rs_tests_passed = 0;
    rs_tests_failed = 0;

    find_project_root();
    if (!project_root) {
        fprintf(stderr, "Cannot find project root (etc/profiles/)\n");
        return 1;
    }
    printf("Project root: %s\n\n", project_root);

    RS_RUN_TEST(test_profile_init_defaults);
    RS_RUN_TEST(test_load_null_args);
    RS_RUN_TEST(test_load_dumb_profile);
    RS_RUN_TEST(test_load_l2_unmanaged_profile);
    RS_RUN_TEST(test_load_l2_simple_managed_profile);
    RS_RUN_TEST(test_load_l3_full_port_defaults);
    RS_RUN_TEST(test_load_all_profile);
    RS_RUN_TEST(test_port_defaults_struct_defaults);
    RS_RUN_TEST(test_all_profiles_load_successfully);
    RS_RUN_TEST(test_port_defaults_vlan_modes);
    RS_RUN_TEST(test_dhcp_snooping_parsing);
    RS_RUN_TEST(test_outer_tpid_port_valid_values);
    RS_RUN_TEST(test_outer_tpid_port_defaults_valid_values);
    RS_RUN_TEST(test_outer_tpid_rejects_8100);
    RS_RUN_TEST(test_outer_tpid_rejects_garbage);
    RS_RUN_TEST(test_outer_tpid_per_port_not_merged_from_defaults);
    RS_RUN_TEST(test_xlate_valid_lists);
    RS_RUN_TEST(test_xlate_whitespace_and_quoting_forms);
    RS_RUN_TEST(test_xlate_rejects_malformed);
    RS_RUN_TEST(test_xlate_rejects_from_eq_to);
    RS_RUN_TEST(test_xlate_rejects_duplicate_from);
    RS_RUN_TEST(test_xlate_rejected_in_port_defaults);
    RS_RUN_TEST(test_xlate_long_list_and_line_limit);
    RS_RUN_TEST(test_xlate_item_without_interface_dropped);
    RS_RUN_TEST(test_load_l2_qinq_profile);
    RS_RUN_TEST(test_untagged_port_valid_values);
    RS_RUN_TEST(test_untagged_port_parses_without_range_or_mode);
    RS_RUN_TEST(test_untagged_port_defaults_valid_values);
    RS_RUN_TEST(test_untagged_rejects_out_of_range_and_garbage);
    RS_RUN_TEST(test_untagged_plus_sign_edge);
    RS_RUN_TEST(test_untagged_per_port_not_merged_from_defaults);
    RS_RUN_TEST(test_s_xlate_valid_lists_and_kind);
    RS_RUN_TEST(test_s_xlate_whitespace_and_quoting_forms);
    RS_RUN_TEST(test_s_xlate_rejects_malformed);
    RS_RUN_TEST(test_s_xlate_rejects_from_eq_to);
    RS_RUN_TEST(test_xlate_duplicate_keyed_on_kind);
    RS_RUN_TEST(test_s_xlate_rejected_in_port_defaults);
    RS_RUN_TEST(test_s_xlate_item_without_interface_dropped);
    RS_RUN_TEST(test_xlate_enums_match_uapi);

    printf("\n%d/%d tests passed\n", rs_tests_passed, rs_tests_run);
    return rs_tests_failed == 0 ? 0 : 1;
}
