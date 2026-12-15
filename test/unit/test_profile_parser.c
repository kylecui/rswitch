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

static int find_xlate(const struct rs_profile *p, int port_idx, int dir, uint16_t from)
{
    int i;

    for (i = 0; i < p->xlate_count; i++) {
        if (p->xlates[i].port_idx == port_idx && p->xlates[i].dir == dir &&
            p->xlates[i].from == from)
            return i;
    }
    return -1;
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
    RS_ASSERT_EQ(p.port_count, 0);
    RS_ASSERT_EQ(p.xlate_count, 0);
    RS_ASSERT(p.xlates == NULL);
    RS_ASSERT(p.ingress_count >= 2 && p.egress_count >= 2);
    profile_free(&p);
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

    printf("\n%d/%d tests passed\n", rs_tests_passed, rs_tests_run);
    return rs_tests_failed == 0 ? 0 : 1;
}
