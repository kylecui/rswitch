// SPDX-License-Identifier: GPL-2.0
/* rSwitch Auto-Discovering Loader
 * 
 * This loader replaces kSwitchLoader.c with a modular, plugin-based architecture.
 * 
 * Key Features:
 *   - Auto-discovers modules by reading .rodata.mod ELF sections
 *   - Sorts modules by stage number for deterministic pipeline order
 *   - Builds tail-call prog_array dynamically based on discovered modules
 *   - Supports profile-based loading (future: YAML profiles)
 *   - Validates module ABI compatibility
 * 
 * Architecture:
 *   1. Scan BPF object files in core/ and modules/ directories
 *   2. Extract rs_module_desc from .rodata.mod sections
 *   3. Sort modules by stage number (10, 20, 30, ..., 90)
 *   4. Load BPF objects and attach dispatcher to interfaces
 *   5. Populate prog_array map with sorted tail-call chain
 *   6. Configure port settings via maps
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <getopt.h>
#include <net/if.h>
#include <linux/if_link.h>
#include <linux/bpf.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <fcntl.h>
#include <sched.h>
#include <dirent.h>
#include <time.h>

#ifdef HAVE_SYSTEMD
#include <systemd/sd-daemon.h>
#endif

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include "profile_parser.h"
#include "aux_hooks.h"
#include "rs_log.h"
#include "../lifecycle/lifecycle.h"

extern int profile_load_with_inheritance(const char *path, struct rs_profile *profile) __attribute__((weak));

#include <linux/types.h>
#include <rswitch_abi.h>
#include <rswitch_qinq_uapi.h>

#define RS_META_MAP_NAME "rs_meta"
#define RS_META_PIN_PATH BPF_PIN_PATH "/" RS_META_MAP_NAME

/* VLAN mode enumeration (RS_VLAN_MODE_OFF..RS_VLAN_MODE_QINQ) and
 * struct rs_qinq_config come from <rswitch_abi.h> (ABI public types). */

struct rs_port_config {
    __u32 ifindex;
    __u8  enabled;
    __u8  mgmt_type;
    __u8  vlan_mode;
    __u8  learning;
    __u16 pvid;
    __u16 native_vlan;
    __u16 access_vlan;
    __u16 allowed_vlan_count;   /* MUST match BPF side: count before array */
    __u16 allowed_vlans[128];
    __u16 tagged_vlan_count;    /* For hybrid mode */
    __u16 tagged_vlans[64];
    __u16 untagged_vlan_count;
    __u16 untagged_vlans[64];
    __u8  default_prio;
    __u8  trust_dscp;
    __u16 rate_limit_kbps;
    __u8  port_security;
    __u8  max_macs;
    __u16 reserved;
    __u32 reserved2[4];
};

/* VLAN membership structure - MUST match bpf/core/map_defs.h */
struct rs_vlan_members {
    __u16 vlan_id;
    __u16 member_count;
    __u64 tagged_members[4];      /* Bitmask: ifindex -> bit position */
    __u64 untagged_members[4];    /* Bitmask: ifindex -> bit position */
    __u32 reserved[4];
};

#define RS_MODULE_CONFIG_KEY_LEN 32
#define RS_MODULE_CONFIG_VAL_LEN 64

struct rs_module_config_key {
    char module_name[RS_MODULE_CONFIG_KEY_LEN];
    char param_name[RS_MODULE_CONFIG_KEY_LEN];
};

struct rs_module_config_value {
    __u32 type;
    union {
        __s64 int_val;
        __u32 bool_val;
        char str_val[56];
    };
};

/* Diagnostic target structs — must match rswitch_obs.h */
struct rs_diag_target_key {
    __u32 prog_id;
};

struct rs_diag_target {
    __u32 prog_id;
    __u32 attach_btf_id;
    __u16 stage_id;
    __u16 module_id;
    __u16 hook;
    __u16 kind;
    char  prog_name[32];
    char  module_name[32];
};

#define MAX_MODULES 64
#define MAX_INTERFACES 64
#define BPF_PIN_PATH "/sys/fs/bpf"
#define PIPELINE_MANIFEST_DIR "/run/rswitch"
#define PIPELINE_MANIFEST_PATH "/run/rswitch/pipeline_manifest.json"

/* Runtime-resolved paths (initialized from RSWITCH_HOME env var) */
static char g_rswitch_home[256] = ".";
static char g_build_dir[512]    = "./build/bpf";
static char g_build_root[512]   = "./build";

static void rs_sd_notify(const char *state)
{
#ifdef HAVE_SYSTEMD
    sd_notify(0, state);
#else
    (void)state;
#endif
}

static void init_paths(void)
{
    const char *home = getenv("RSWITCH_HOME");
    if (home && home[0]) {
        snprintf(g_rswitch_home, sizeof(g_rswitch_home), "%s", home);
    }
    snprintf(g_build_dir,  sizeof(g_build_dir),  "%s/build/bpf", g_rswitch_home);
    snprintf(g_build_root, sizeof(g_build_root), "%s/build",     g_rswitch_home);
}

/* Configuration defaults */
#define DEFAULT_XDP_FLAGS XDP_FLAGS_UPDATE_IF_NOEXIST
#define DEFAULT_MODE "dumb"

/* Module metadata extracted from BPF objects */
struct loaded_module {
    char name[64];
    char path[256];
    struct rs_module_desc desc;
    struct rs_module_deps deps;
    struct bpf_object *obj;
    struct bpf_program *prog;
    int prog_fd;
    int stage;
    int prog_array_slot;
};

/* Global loader state */
struct loader_ctx {
    /* Modules */
    struct loaded_module modules[MAX_MODULES];
    int num_modules;
    
    /* Core programs */
    struct bpf_object *dispatcher_obj;
    struct bpf_program *dispatcher_prog;
    int dispatcher_fd;
    
    struct bpf_object *egress_obj;
    struct bpf_program *egress_prog;
    int egress_fd;
    
    /* Shared maps */
    int rs_ctx_map_fd;
    int rs_progs_fd;           /* Ingress prog_array (BPF_PROG_TYPE_XDP) */
    int rs_egress_progs_fd;    /* Egress prog_array (BPF_XDP_DEVMAP) — separate instance */
    int rs_prog_chain_fd;
    int rs_port_config_map_fd;
    int rs_ifindex_to_port_map_fd;
    int rs_devmap_fd;
    int rs_stats_map_fd;
    int rs_event_bus_fd;
    int rs_mac_table_fd;
    int rs_vlan_map_fd;
    int rs_module_config_map_fd;
    int rs_obs_cfg_map_fd;
    int rs_diag_targets_fd;
    
    /* Configuration */
    __u32 interfaces[MAX_INTERFACES];
    int num_interfaces;
    __u32 xdp_flags;
    char mode[32];
    char profile_path[256];
    char pin_namespace[64];
    struct rs_profile profile;
    int use_profile;
    int verbose;
    
    /* VOQd process management */
    pid_t voqd_pid;         /* VOQd process ID (0 = not running) */
    int voqd_enabled;       /* VOQd should be started */
    
    /* Veth egress path */
    struct bpf_object *veth_egress_obj;
    struct bpf_program *veth_egress_prog;
    int veth_egress_fd;
    int voq_egress_devmap_fd;
    __u32 veth_out_ifindex;
    int veth_egress_enabled;
    
    __u32 mgmt_ifindex;
    int mgmt_veth_created;

    struct rs_aux_hooks_state aux_hooks;
};

static volatile int keep_running = 1;
static volatile int shutdown_in_progress = 0;
static volatile sig_atomic_t shutdown_requested = 0;

static int profile_load_compat(const char *path, struct rs_profile *profile)
{
    if (profile_load_with_inheritance)
        return profile_load_with_inheritance(path, profile);
    return profile_load(path, profile);
}

static void handle_signal(int sig)
{
    (void)sig;
    shutdown_requested = 1;
}

/* Set RLIMIT_MEMLOCK to unlimited for BPF operations */
static int bump_memlock_rlimit(void)
{
    struct rlimit rlim_new = {
        .rlim_cur = RLIM_INFINITY,
        .rlim_max = RLIM_INFINITY,
    };

    if (setrlimit(RLIMIT_MEMLOCK, &rlim_new)) {
        RS_LOG_ERROR("Failed to increase RLIMIT_MEMLOCK limit: %s",
                     strerror(errno));
        return -1;
    }
    return 0;
}

/* Create BPF filesystem pin directory */
static int create_pin_dir(const char *path)
{
    struct stat st;
    
    if (stat(path, &st) == 0) {
        if (!S_ISDIR(st.st_mode)) {
            RS_LOG_ERROR("%s exists but is not a directory", path);
            return -1;
        }
        return 0;
    }
    
    if (mkdir(path, 0755) && errno != EEXIST) {
        RS_LOG_ERROR("Failed to create directory %s: %s",
                     path, strerror(errno));
        return -1;
    }
    
    return 0;
}

#define RS_MOD_READ_OK        0
#define RS_MOD_READ_NOT_MOD  -1
#define RS_MOD_READ_ABI      -2

/* Read .rodata.mod section from BPF object to extract module metadata
 * 
 * This is the core auto-discovery mechanism. Each module embeds its
 * rs_module_desc in a .rodata.mod ELF section via RS_DECLARE_MODULE macro.
 */
static int rs_abi_negotiate_module(__u32 abi_version, const char *path);

static int read_module_metadata(const char *path, struct rs_module_desc *desc)
{
    struct bpf_object *obj;
    struct bpf_map *map;
    const void *data;
    size_t size;
    int err;
    
    /* Open BPF object without loading */
    obj = bpf_object__open(path);
    err = libbpf_get_error(obj);
    if (err) {
        RS_LOG_ERROR("Failed to open %s: %s", path, strerror(-err));
        return -1;
    }
    
    /* Find .rodata.mod map (automatically created by libbpf for .rodata sections) */
    bpf_object__for_each_map(map, obj) {
        const char *map_name = bpf_map__name(map);
        if (strstr(map_name, ".rodata.mod")) {
            data = bpf_map__initial_value(map, &size);
            
            /* BTF might show size=0 for .rodata.mod, but data should be valid */
            if (!data) {
                RS_LOG_ERROR("No data in .rodata.mod section of %s", path);
                bpf_object__close(obj);
                return -1;
            }
            
            /* If size is 0 or less than expected, assume it's sizeof(rs_module_desc) */
            if (size == 0 || size < sizeof(*desc)) {
                size = sizeof(*desc);
            }
            
            memcpy(desc, data, sizeof(*desc));
            desc->name[sizeof(desc->name) - 1] = '\0';
            desc->description[sizeof(desc->description) - 1] = '\0';
            bpf_object__close(obj);

            if (rs_abi_negotiate_module(desc->abi_version, path) < 0)
                return RS_MOD_READ_ABI;

            return RS_MOD_READ_OK;
        }
    }

    bpf_object__close(obj);
    RS_LOG_WARN("No .rodata.mod section found in %s (not a module?)", path);
    return RS_MOD_READ_NOT_MOD;
}

/*
 * Load-time ABI negotiation — enforced, not advisory.
 *
 *   mod_major != plat_major         -> REJECT (breaking change; rebuild)
 *   mod_minor  >  plat_minor        -> REJECT (module needs features this
 *                                      platform lacks; rebuild)
 *   mod_minor  <= plat_minor        -> ACCEPT (older minor is compatible)
 *
 * `abi_version` in a module descriptor is the ABI the module was COMPILED
 * against. Within a MAJOR, newer minors only add fields/flags, so an older
 * module is a strict subset of what the platform provides.
 *
 * Returns 0 on accept, -1 on reject (reason already logged).
 */
static int rs_abi_negotiate_module(__u32 abi_version, const char *path)
{
    __u32 mod_major = RS_ABI_MAJOR(abi_version);
    __u32 mod_minor = RS_ABI_MINOR(abi_version);
    __u32 plat_major = RS_ABI_VERSION_MAJOR;
    __u32 plat_minor = RS_ABI_VERSION_MINOR;

    /* Legacy ABI v1.0 descriptors stored the bare integer 1. */
    if (mod_major == 0 && abi_version == 1) {
        mod_major = 1;
        mod_minor = 0;
    }

    if (mod_major != plat_major) {
        RS_LOG_ERROR("ABI REJECT: module %s requires ABI %u.%u, platform is %u.%u; "
                     "rebuild (major mismatch)",
                     path, mod_major, mod_minor, plat_major, plat_minor);
        return -1;
    }

    if (mod_minor > plat_minor) {
        RS_LOG_ERROR("ABI REJECT: module %s requires ABI %u.%u, platform is %u.%u; rebuild",
                     path, mod_major, mod_minor, plat_major, plat_minor);
        return -1;
    }

    if (mod_minor < plat_minor) {
        RS_LOG_DEBUG("ABI accept: module %s ABI %u.%u (older minor, compatible with platform %u.%u)",
                     path, mod_major, mod_minor, plat_major, plat_minor);
    }

    return 0;
}

static int read_module_deps(const char *path, struct rs_module_deps *deps)
{
    struct bpf_object *obj;
    struct bpf_map *map;
    const void *data;
    size_t size;
    int err;

    memset(deps, 0, sizeof(*deps));

    obj = bpf_object__open(path);
    err = libbpf_get_error(obj);
    if (err) {
        RS_LOG_ERROR("Failed to open %s for dependency read: %s", path, strerror(-err));
        return -1;
    }

    bpf_object__for_each_map(map, obj) {
        const char *map_name = bpf_map__name(map);
        if (!strstr(map_name, ".rodata.moddep"))
            continue;

        data = bpf_map__initial_value(map, &size);
        if (!data) {
            RS_LOG_ERROR("No data in .rodata.moddep section of %s", path);
            bpf_object__close(obj);
            return -1;
        }

        if (size == 0 || size < sizeof(*deps))
            size = sizeof(*deps);

        memcpy(deps, data, sizeof(*deps));
        if (deps->dep_count > RS_MAX_DEPS)
            deps->dep_count = RS_MAX_DEPS;

        for (int i = 0; i < (int)deps->dep_count; i++)
            deps->deps[i][RS_DEP_NAME_LEN - 1] = '\0';

        bpf_object__close(obj);
        return 0;
    }

    bpf_object__close(obj);
    return 0;
}

/* Check if module is in profile's ingress or egress list */
static const struct rs_profile_module_entry *find_module_profile_entry(
    const struct rs_profile *profile, const char *module_name)
{
    if (!profile || (profile->ingress_count == 0 && profile->egress_count == 0)) {
        return NULL;
    }

    /* Check ingress modules */
    for (int i = 0; i < profile->ingress_count; i++) {
        if (strcmp(module_name, profile->ingress_modules[i].name) == 0) {
            return &profile->ingress_modules[i];
        }
    }

    /* Check egress modules */
    for (int i = 0; i < profile->egress_count; i++) {
        if (strcmp(module_name, profile->egress_modules[i].name) == 0) {
            return &profile->egress_modules[i];
        }
    }

    return NULL;
}

/* Check if module is in profile's ingress or egress list */
static int is_module_in_profile(const char *module_name, struct rs_profile *profile)
{
    if (!profile || (profile->ingress_count == 0 && profile->egress_count == 0)) {
        /* No profile - load all modules (backward compatibility) */
        return 1;
    }

    if (find_module_profile_entry(profile, module_name)) {
        return 1;
    }

    return 0;
}

static int evaluate_module_condition(const char *condition,
                                     const struct rs_profile_settings *settings)
{
    if (!condition || condition[0] == '\0') {
        return 1;
    }

    if (!settings) {
        return 1;
    }

    if (strcmp(condition, "debug_mode") == 0 || strcmp(condition, "debug") == 0) {
        return settings->debug;
    }
    if (strcmp(condition, "stats_enabled") == 0) {
        return settings->stats_enabled;
    }
    if (strcmp(condition, "ringbuf_enabled") == 0) {
        return settings->ringbuf_enabled;
    }
    if (strcmp(condition, "mac_learning") == 0) {
        return settings->mac_learning;
    }
    if (strcmp(condition, "vlan_enforcement") == 0) {
        return settings->vlan_enforcement;
    }

    RS_LOG_WARN("Unknown condition '%s' - loading module anyway", condition);
    return 1;
}

static int validate_stage_for_hook(const char *module_name, __u32 hook, int stage)
{
    if (hook == RS_HOOK_XDP_INGRESS) {
        if (!((stage >= 10 && stage <= 99) ||
              (stage >= RS_STAGE_USER_INGRESS_MIN && stage <= RS_STAGE_USER_INGRESS_MAX))) {
            RS_LOG_ERROR("Invalid ingress stage %d for module %s (valid: 10-99, %d-%d)",
                         stage, module_name,
                         RS_STAGE_USER_INGRESS_MIN, RS_STAGE_USER_INGRESS_MAX);
            return -1;
        }
    } else if (hook == RS_HOOK_XDP_EGRESS) {
        if (!((stage >= 100 && stage <= 199) ||
              (stage >= RS_STAGE_USER_EGRESS_MIN && stage <= RS_STAGE_USER_EGRESS_MAX))) {
            RS_LOG_ERROR("Invalid egress stage %d for module %s (valid: 100-199, %d-%d)",
                         stage, module_name,
                         RS_STAGE_USER_EGRESS_MIN, RS_STAGE_USER_EGRESS_MAX);
            return -1;
        }
    }

    return 0;
}

/* Discover and load all modules from build directory */
static int discover_modules(struct loader_ctx *ctx)
{
    DIR *dir;
    struct dirent *entry;
    char path[512];
    int count = 0;
    
    /* Scan build/bpf directory for .bpf.o files */
    dir = opendir(g_build_dir);
    if (!dir) {
        RS_LOG_ERROR("Failed to open %s: %s", g_build_dir, strerror(errno));
        return -1;
    }
    
    while ((entry = readdir(dir)) != NULL && count < MAX_MODULES) {
        /* Skip non-BPF objects */
        if (!strstr(entry->d_name, ".bpf.o"))
            continue;
        
        /* Skip core programs (handled separately)
         * Note: egress_final is a MODULE, not core, so don't skip it
         * Only skip dispatcher.bpf.o and egress.bpf.o (core entry points)
         */
        if (strcmp(entry->d_name, "dispatcher.bpf.o") == 0 || 
            strcmp(entry->d_name, "egress.bpf.o") == 0)
            continue;
        
        snprintf(path, sizeof(path), "%s/%s", g_build_dir, entry->d_name);
        
        /* Try to read module metadata */
        struct rs_module_desc desc;
        int mret = read_module_metadata(path, &desc);
        if (mret == RS_MOD_READ_OK) {
            struct rs_module_deps deps = {};
            const struct rs_profile_module_entry *profile_entry = NULL;
            int effective_stage = desc.stage;

            if (read_module_deps(path, &deps) < 0) {
                RS_LOG_ERROR("Failed to read dependency metadata from %s", path);
                closedir(dir);
                return -1;
            }

            /* Check if module is in profile (if profile is used)
             * Exception: egress_final is infrastructure, always load it
             */
            if (ctx->use_profile && 
                strcmp(desc.name, "egress_final") != 0 &&
                !is_module_in_profile(desc.name, &ctx->profile)) {
                if (ctx->verbose) {
                    printf("Skipping module: %s (not in profile)\n", desc.name);
                }
                continue;
            }

            if (ctx->use_profile) {
                profile_entry = find_module_profile_entry(&ctx->profile, desc.name);

                if (profile_entry && profile_entry->optional) {
                    const char *condition = profile_entry->condition[0] != '\0' ?
                        profile_entry->condition : "(none)";
                    int condition_met = evaluate_module_condition(profile_entry->condition,
                                                                  &ctx->profile.settings);
                    if (!condition_met) {
                        RS_LOG_INFO("Skipping optional module %s (condition '%s' not met)",
                                    desc.name, condition);
                        continue;
                    }

                    RS_LOG_INFO("Loading optional module %s (condition '%s' met)",
                                desc.name, condition);
                }

                if (profile_entry && profile_entry->stage_override >= 0) {
                    effective_stage = profile_entry->stage_override;
                }
            }

            if (validate_stage_for_hook(desc.name, desc.hook, effective_stage) < 0) {
                closedir(dir);
                return -1;
            }

            for (int i = 0; i < count; i++) {
                if (ctx->modules[i].desc.hook == desc.hook &&
                    ctx->modules[i].stage == effective_stage) {
                    RS_LOG_ERROR("Stage conflict: modules %s and %s both use stage %d",
                                 ctx->modules[i].name, desc.name, effective_stage);
                    closedir(dir);
                    return -1;
                }
            }
            
            strncpy(ctx->modules[count].name, desc.name, sizeof(ctx->modules[count].name) - 1);
            strncpy(ctx->modules[count].path, path, sizeof(ctx->modules[count].path) - 1);
            memcpy(&ctx->modules[count].desc, &desc, sizeof(desc));
            memcpy(&ctx->modules[count].deps, &deps, sizeof(deps));
            ctx->modules[count].stage = effective_stage;
            ctx->modules[count].prog_fd = -1;
            ctx->modules[count].prog_array_slot = -1;
            
            if (ctx->verbose) {
                const int optional_module = profile_entry && profile_entry->optional;
                const char *condition = optional_module && profile_entry->condition[0] != '\0' ?
                    profile_entry->condition : "(none)";
                if (effective_stage != (int)desc.stage) {
                    if (optional_module) {
                        printf("Discovered module: %s (stage=%d override from %u, hook=%u, flags=0x%x) [optional, condition: %s]\n",
                               desc.name, effective_stage, desc.stage, desc.hook, desc.flags,
                               condition);
                    } else {
                        printf("Discovered module: %s (stage=%d override from %u, hook=%u, flags=0x%x)\n",
                               desc.name, effective_stage, desc.stage, desc.hook, desc.flags);
                    }
                } else {
                    if (optional_module) {
                        printf("Discovered module: %s (stage=%d, hook=%u, flags=0x%x) [optional, condition: %s]\n",
                               desc.name, effective_stage, desc.hook, desc.flags, condition);
                    } else {
                        printf("Discovered module: %s (stage=%d, hook=%u, flags=0x%x)\n",
                               desc.name, effective_stage, desc.hook, desc.flags);
                    }
                }

                if (ctx->modules[count].deps.dep_count > 0) {
                    printf("  Dependencies:");
                    for (int d = 0; d < (int)ctx->modules[count].deps.dep_count; d++) {
                        printf(" %s", ctx->modules[count].deps.deps[d]);
                    }
                    printf("\n");
                }
            }
            
            count++;
        } else if (mret == RS_MOD_READ_ABI) {
            /* Refuse to start with a stale/incompatible module in the pipeline.
             * Without a profile every discovered module is loaded, and with one
             * only modules the profile references matter; an unrelated stale
             * object on disk must not block the load. */
            int wanted = !ctx->use_profile ||
                         strcmp(desc.name, "egress_final") == 0 ||
                         is_module_in_profile(desc.name, &ctx->profile);

            if (wanted) {
                RS_LOG_ERROR("Module %s is ABI-incompatible; refusing to load pipeline (see ABI REJECT above)",
                             desc.name[0] ? desc.name : entry->d_name);
                closedir(dir);
                return -1;
            }
            RS_LOG_WARN("Ignoring ABI-incompatible module %s (not referenced by profile)",
                        desc.name[0] ? desc.name : entry->d_name);
        }
    }
    
    closedir(dir);
    ctx->num_modules = count;
    
    printf("Discovered %d modules\n", count);
    return count;
}

static int validate_dependencies(struct loader_ctx *ctx)
{
    int edges[MAX_MODULES][MAX_MODULES] = {{0}};
    int indegree[MAX_MODULES] = {0};
    int queue[MAX_MODULES] = {0};
    int topo_order[MAX_MODULES] = {0};
    int num_edges = 0;
    int q_head = 0;
    int q_tail = 0;
    int topo_count = 0;

    for (int i = 0; i < ctx->num_modules; i++) {
        struct loaded_module *mod = &ctx->modules[i];

        if (mod->deps.dep_count > RS_MAX_DEPS) {
            RS_LOG_ERROR("Module %s declares too many dependencies (%u > %u)",
                         mod->name, mod->deps.dep_count, RS_MAX_DEPS);
            return -1;
        }

        for (int d = 0; d < (int)mod->deps.dep_count; d++) {
            const char *dep_name = mod->deps.deps[d];
            int dep_idx = -1;

            if (dep_name[0] == '\0') {
                RS_LOG_ERROR("Module %s has empty dependency at index %d", mod->name, d);
                return -1;
            }

            for (int j = 0; j < ctx->num_modules; j++) {
                if (strcmp(ctx->modules[j].name, dep_name) == 0) {
                    dep_idx = j;
                    break;
                }
            }

            if (dep_idx < 0) {
                RS_LOG_ERROR("Module %s requires %s, which is not loaded", mod->name, dep_name);
                return -1;
            }

            if (dep_idx == i) {
                RS_LOG_ERROR("Module %s cannot depend on itself", mod->name);
                return -1;
            }

            if (!edges[dep_idx][i]) {
                edges[dep_idx][i] = 1;
                indegree[i]++;
                num_edges++;
            }

            if (ctx->modules[dep_idx].stage >= mod->stage) {
                RS_LOG_WARN("Module %s depends on %s, but %s stage=%d and %s stage=%d",
                            mod->name, dep_name,
                            dep_name, ctx->modules[dep_idx].stage,
                            mod->name, mod->stage);
            }
        }
    }

    for (int i = 0; i < ctx->num_modules; i++) {
        if (indegree[i] == 0)
            queue[q_tail++] = i;
    }

    while (q_head < q_tail) {
        int u = queue[q_head++];
        topo_order[topo_count++] = u;

        for (int v = 0; v < ctx->num_modules; v++) {
            if (!edges[u][v])
                continue;
            indegree[v]--;
            if (indegree[v] == 0)
                queue[q_tail++] = v;
        }
    }

    if (topo_count != ctx->num_modules) {
        RS_LOG_ERROR("Dependency cycle detected across discovered modules");
        return -1;
    }

    if (ctx->verbose && num_edges > 0) {
        printf("Dependency order:");
        for (int i = 0; i < topo_count; i++)
            printf(" %s", ctx->modules[topo_order[i]].name);
        printf("\n");
    }

    for (int i = 0; i < ctx->num_modules; i++) {
        int has_incoming = 0;
        int has_outgoing = 0;

        if (strcmp(ctx->modules[i].name, "lastcall") == 0 ||
            strcmp(ctx->modules[i].name, "egress_final") == 0) {
            continue;
        }

        for (int j = 0; j < ctx->num_modules; j++) {
            if (edges[j][i])
                has_incoming = 1;
            if (edges[i][j])
                has_outgoing = 1;
        }

        if (!has_incoming && !has_outgoing) {
            if (ctx->verbose)
                RS_LOG_INFO("Module %s has no declared dependencies (stage-ordered)", ctx->modules[i].name);
        }
    }

    return 0;
}

/* Compare function for qsort - sort modules by stage number */
static int compare_modules(const void *a, const void *b)
{
    const struct loaded_module *ma = (const struct loaded_module *)a;
    const struct loaded_module *mb = (const struct loaded_module *)b;
    if (ma->stage < mb->stage) return -1;
    if (ma->stage > mb->stage) return 1;
    return 0;
}

/* Load core dispatcher and egress programs */
static int load_core_programs(struct loader_ctx *ctx)
{
    char path[256];
    int err;
    
    /* Open with pin_root_path so maps with LIBBPF_PIN_BY_NAME are auto-pinned
     * to /sys/fs/bpf/<map_name>. This is critical for mgmtd (separate process)
     * to access shared BPF maps via bpf_obj_get().
     */
    LIBBPF_OPTS(bpf_object_open_opts, opts,
        .pin_root_path = BPF_PIN_PATH,
    );
    
    /* Load dispatcher */
    snprintf(path, sizeof(path), "%s/dispatcher.bpf.o", g_build_dir);
    ctx->dispatcher_obj = bpf_object__open_file(path, &opts);
    err = libbpf_get_error(ctx->dispatcher_obj);
    if (err) {
        RS_LOG_ERROR("Failed to open dispatcher: %s", strerror(-err));
        return -1;
    }
    
    err = bpf_object__load(ctx->dispatcher_obj);
    if (err) {
        RS_LOG_ERROR("Failed to load dispatcher: %s", strerror(-err));
        return -1;
    }
    
    ctx->dispatcher_prog = bpf_object__find_program_by_name(ctx->dispatcher_obj, 
                                                             "rswitch_dispatcher");
    if (!ctx->dispatcher_prog) {
        RS_LOG_ERROR("Failed to find rswitch_dispatcher program");
        return -1;
    }
    
    ctx->dispatcher_fd = bpf_program__fd(ctx->dispatcher_prog);
    if (ctx->dispatcher_fd < 0) {
        RS_LOG_ERROR("Failed to get dispatcher FD");
        return -1;
    }
    
    /* Load egress — WITHOUT pin_root_path to avoid reusing dispatcher's
     * prog_array map (rs_progs). On newer kernels (6.8.0-106+), prog_array
     * maps enforce owner_prog_type matching. The dispatcher's rs_progs has
     * owner_prog_type=XDP, which is incompatible with egress programs that
     * have expected_attach_type=BPF_XDP_DEVMAP.
     *
     * Solution: Open egress without pin_root_path, then manually reuse
     * only compatible maps (non-prog_array). The egress object creates its
     * own rs_progs instance with XDP_DEVMAP-compatible owner_prog_type.
     */
    snprintf(path, sizeof(path), "%s/egress.bpf.o", g_build_dir);
    ctx->egress_obj = bpf_object__open_file(path, NULL);
    err = libbpf_get_error(ctx->egress_obj);
    if (err) {
        RS_LOG_ERROR("Failed to open egress: %s", strerror(-err));
        return -1;
    }
    
    {
        struct bpf_program *prog;
        bpf_object__for_each_program(prog, ctx->egress_obj) {
            bpf_program__set_type(prog, BPF_PROG_TYPE_XDP);
            bpf_program__set_expected_attach_type(prog, BPF_XDP_DEVMAP);
        }
    }
    
    /* Manually reuse compatible shared maps from dispatcher (skip rs_progs).
     * Get map FDs directly from the already-loaded dispatcher object to avoid
     * triggering libbpf's auto-pin-reuse when using bpf_obj_get(). */
    {
        struct bpf_map *map;
        bpf_object__for_each_map(map, ctx->egress_obj) {
            const char *name = bpf_map__name(map);
            
            /* Skip rs_progs — egress needs its own prog_array with
             * XDP_DEVMAP owner_prog_type (incompatible with dispatcher's XDP) */
            if (strcmp(name, "rs_progs") == 0) {
                bpf_map__set_pin_path(map, NULL);
                continue;
            }
            
            /* Skip egress-private maps (rodata, bss, etc.) */
            if (strstr(name, ".rodata") || strstr(name, ".bss") ||
                strstr(name, ".data") || strstr(name, "libbpf"))
                continue;
            
            struct bpf_map *disp_map = bpf_object__find_map_by_name(
                ctx->dispatcher_obj, name);
            if (!disp_map)
                continue;
            
            int disp_fd = bpf_map__fd(disp_map);
            if (disp_fd < 0)
                continue;
            
            int ret = bpf_map__reuse_fd(map, disp_fd);
            if (ret)
                RS_LOG_WARN("egress: reuse_fd failed for %s: %s", name, strerror(-ret));
        }
    }
    
    err = bpf_object__load(ctx->egress_obj);
    if (err) {
        RS_LOG_ERROR("Failed to load egress: %s", strerror(-err));
        return -1;
    }
    
    /* Capture egress's own rs_progs (XDP_DEVMAP-compatible prog_array) */
    {
        struct bpf_map *egress_progs_map = bpf_object__find_map_by_name(ctx->egress_obj, "rs_progs");
        if (egress_progs_map) {
            ctx->rs_egress_progs_fd = bpf_map__fd(egress_progs_map);
            RS_LOG_INFO("Egress rs_progs (XDP_DEVMAP): fd=%d", ctx->rs_egress_progs_fd);
        } else {
            RS_LOG_ERROR("Failed to find rs_progs in egress object");
            return -1;
        }
    }
    
    ctx->egress_prog = bpf_object__find_program_by_name(ctx->egress_obj, 
                                                         "rswitch_egress");
    if (!ctx->egress_prog) {
        RS_LOG_ERROR("Failed to find rswitch_egress program");
        return -1;
    }
    
    ctx->egress_fd = bpf_program__fd(ctx->egress_prog);
    if (ctx->egress_fd < 0) {
        RS_LOG_ERROR("Failed to get egress FD");
        return -1;
    }
    
    printf("Loaded core programs: dispatcher_fd=%d, egress_fd=%d\n",
           ctx->dispatcher_fd, ctx->egress_fd);
    
    return 0;
}

/*
 * Publish runtime ABI metadata into rs_meta[0].
 *
 * rs_meta is owned by the dispatcher object (pinned at /sys/fs/bpf/rs_meta),
 * so external tools can discover the running ABI + capabilities without
 * linking the SDK. Written once, right after the dispatcher is loaded and
 * before any module is loaded. Failure is non-fatal: the datapath does not
 * read this map.
 */
static int publish_abi_meta(struct loader_ctx *ctx)
{
    struct bpf_map *map = bpf_object__find_map_by_name(ctx->dispatcher_obj, RS_META_MAP_NAME);
    struct rs_abi_meta meta;
    __u32 key = 0;

    if (!map) {
        RS_LOG_WARN("%s not found in dispatcher object; ABI metadata not published", RS_META_MAP_NAME);
        return -1;
    }

    memset(&meta, 0, sizeof(meta));
    meta.abi_major = RS_ABI_VERSION_MAJOR;
    meta.abi_minor = RS_ABI_VERSION_MINOR;
    meta.capabilities = RS_CAPS_IMPLEMENTED;
    meta.reserved = 0;
    snprintf(meta.version, sizeof(meta.version), "rswitch %u.%u",
             RS_ABI_VERSION_MAJOR, RS_ABI_VERSION_MINOR);

    int meta_fd = bpf_map__fd(map);
    if (meta_fd < 0 || bpf_map_update_elem(meta_fd, &key, &meta, BPF_ANY)) {
        RS_LOG_WARN("Failed to write %s: %s", RS_META_MAP_NAME, strerror(errno));
        return -1;
    }

    printf("ABI meta: %s %u.%u caps=0x%x -> %s\n",
           meta.version, meta.abi_major, meta.abi_minor, meta.capabilities, RS_META_PIN_PATH);
    return 0;
}

/* Get file descriptors for pinned maps */
static int get_pinned_maps(struct loader_ctx *ctx)
{
    char path[256];
    
    /* LIBBPF_PIN_BY_NAME pins to /sys/fs/bpf/<map_name> (NOT /sys/fs/bpf/rswitch/)
     * This is automatic pinning by libbpf, not manual.
     */
    ctx->rs_ctx_map_fd = bpf_obj_get("/sys/fs/bpf/rs_ctx_map");
    ctx->rs_progs_fd = bpf_obj_get("/sys/fs/bpf/rs_progs");
    ctx->rs_prog_chain_fd = bpf_obj_get("/sys/fs/bpf/rs_prog_chain");
    
    /* Port config map - may or may not be pinned */
    snprintf(path, sizeof(path), "%s/rs_port_config_map", BPF_PIN_PATH);
    ctx->rs_port_config_map_fd = bpf_obj_get(path);

#ifdef LASTCALL_MANUAL_BROADCAST
    snprintf(path, sizeof(path), "%s/rs_devmap", BPF_PIN_PATH);
#else    
    snprintf(path, sizeof(path), "%s/rs_xdp_devmap", BPF_PIN_PATH);    
#endif
    ctx->rs_devmap_fd = bpf_obj_get(path);
    
    /* Ifindex to port index mapping */
    snprintf(path, sizeof(path), "%s/rs_ifindex_to_port_map", BPF_PIN_PATH);
    ctx->rs_ifindex_to_port_map_fd = bpf_obj_get(path);
    if (ctx->rs_ifindex_to_port_map_fd < 0) {
        /* Try to get from dispatcher object */
        struct bpf_map *map = bpf_object__find_map_by_name(ctx->dispatcher_obj, "rs_ifindex_to_port_map");
        if (map) {
            ctx->rs_ifindex_to_port_map_fd = bpf_map__fd(map);
        }
    }
    
    snprintf(path, sizeof(path), "%s/rs_stats_map", BPF_PIN_PATH);
    ctx->rs_stats_map_fd = bpf_obj_get(path);
    
    snprintf(path, sizeof(path), "%s/rs_event_bus", BPF_PIN_PATH);
    ctx->rs_event_bus_fd = bpf_obj_get(path);
    
    snprintf(path, sizeof(path), "%s/rs_vlan_map", BPF_PIN_PATH);
    ctx->rs_vlan_map_fd = bpf_obj_get(path);

    snprintf(path, sizeof(path), "%s/rs_module_config_map", BPF_PIN_PATH);
    ctx->rs_module_config_map_fd = bpf_obj_get(path);
    
    snprintf(path, sizeof(path), "%s/rs_obs_cfg_map", BPF_PIN_PATH);
    ctx->rs_obs_cfg_map_fd = bpf_obj_get(path);

    snprintf(path, sizeof(path), "%s/rs_diag_targets", BPF_PIN_PATH);
    ctx->rs_diag_targets_fd = bpf_obj_get(path);
    
    if (ctx->rs_progs_fd < 0) {
        RS_LOG_WARN("Failed to get rs_progs from /sys/fs/bpf/rs_progs");
        /* Try to get from dispatcher object */
        struct bpf_map *map = bpf_object__find_map_by_name(ctx->dispatcher_obj, "rs_progs");
        if (map) {
            ctx->rs_progs_fd = bpf_map__fd(map);
            printf("Got rs_progs from dispatcher object: fd=%d\n", ctx->rs_progs_fd);
        }
    }
    
    if (ctx->rs_prog_chain_fd < 0) {
        struct bpf_map *map = bpf_object__find_map_by_name(ctx->dispatcher_obj, "rs_prog_chain");
        if (map) {
            ctx->rs_prog_chain_fd = bpf_map__fd(map);
            printf("Got rs_prog_chain from dispatcher object: fd=%d\n", ctx->rs_prog_chain_fd);
        }
    }
    
    if (ctx->rs_port_config_map_fd < 0) {
        struct bpf_map *map = bpf_object__find_map_by_name(ctx->dispatcher_obj, "rs_port_config_map");
        if (map) {
            ctx->rs_port_config_map_fd = bpf_map__fd(map);
        }
    }
    
    if (ctx->rs_event_bus_fd < 0) {
        struct bpf_map *map = bpf_object__find_map_by_name(ctx->dispatcher_obj, "rs_event_bus");
        if (map) {
            ctx->rs_event_bus_fd = bpf_map__fd(map);
        }
    }
    
    if (ctx->rs_vlan_map_fd < 0) {
        struct bpf_map *map = bpf_object__find_map_by_name(ctx->dispatcher_obj, "rs_vlan_map");
        if (map) {
            ctx->rs_vlan_map_fd = bpf_map__fd(map);
        }
    }

    if (ctx->rs_module_config_map_fd < 0) {
        struct bpf_map *map = bpf_object__find_map_by_name(ctx->dispatcher_obj, "rs_module_config_map");
        if (map) {
            ctx->rs_module_config_map_fd = bpf_map__fd(map);
        }
    }
    
    if (ctx->rs_obs_cfg_map_fd < 0) {
        struct bpf_map *map = bpf_object__find_map_by_name(ctx->dispatcher_obj, "rs_obs_cfg_map");
        if (map) {
            ctx->rs_obs_cfg_map_fd = bpf_map__fd(map);
        }
    }
    
    if (ctx->rs_stats_map_fd < 0) {
        struct bpf_map *map = bpf_object__find_map_by_name(ctx->dispatcher_obj, "rs_stats_map");
        if (map) {
            ctx->rs_stats_map_fd = bpf_map__fd(map);
        }
    }
    
    printf("Map FDs: rs_progs=%d, port_config=%d, ctx=%d, chain=%d, event_bus=%d, vlan=%d, module_cfg=%d, stats=%d, devmap=%d\n",
           ctx->rs_progs_fd, ctx->rs_port_config_map_fd, ctx->rs_ctx_map_fd, 
           ctx->rs_prog_chain_fd, ctx->rs_event_bus_fd, ctx->rs_vlan_map_fd,
           ctx->rs_module_config_map_fd,
           ctx->rs_stats_map_fd, ctx->rs_devmap_fd);
    
    return 0;
}

/* Helper: Reuse shared maps in a BPF object before loading
 * 
 * CRITICAL: This must be called after bpf_object__open_file() but BEFORE bpf_object__load()!
 * 
 * Maps with LIBBPF_PIN_BY_NAME in BPF source are pinned by the dispatcher when it loads.
 * However, subsequent module loads create NEW map instances instead of reusing pinned ones.
 * 
 * The fix: For each shared map, we:
 * 1. Call bpf_map__set_autocreate(map, false) to prevent creating a new instance
 * 2. Call bpf_map__reuse_fd(map, fd) with the FD from the already-pinned map
 * 
 * This ensures all modules share the SAME map instances as the dispatcher.
 */
static int reuse_shared_maps(struct bpf_object *obj, struct loader_ctx *ctx)
{
    struct bpf_map *map;
    int err;
    const char *names_to_reuse[] = {
        "rs_ctx_map", "rs_progs", "rs_prog_chain", "rs_port_config_map",
        "rs_ifindex_to_port_map", "rs_stats_map", "rs_event_bus", 
        "rs_vlan_map", "rs_module_config_map", "rs_devmap", "rs_xdp_devmap",
        "rs_obs_cfg_map", "rs_obs_stats_map", "rs_drop_stats_map",
        "rs_hist_map", "rs_stage_hit_map", "rs_diag_targets"
    };
    int fds_to_reuse[] = {
        ctx->rs_ctx_map_fd, ctx->rs_progs_fd, ctx->rs_prog_chain_fd, 
        ctx->rs_port_config_map_fd, ctx->rs_ifindex_to_port_map_fd, 
        ctx->rs_stats_map_fd, ctx->rs_event_bus_fd, ctx->rs_vlan_map_fd,
        ctx->rs_module_config_map_fd, ctx->rs_devmap_fd, ctx->rs_devmap_fd,
        ctx->rs_obs_cfg_map_fd, -1, -1, -1, -1, ctx->rs_diag_targets_fd
    };
    int num_maps = sizeof(names_to_reuse) / sizeof(names_to_reuse[0]);
    
    for (int i = 0; i < num_maps; i++) {
        if (fds_to_reuse[i] <= 0)
            continue;
            
        map = bpf_object__find_map_by_name(obj, names_to_reuse[i]);
        if (!map)
            continue;
        
        err = bpf_map__reuse_fd(map, fds_to_reuse[i]);
        if (err) {
            RS_LOG_WARN("reuse_fd failed for %s (fd=%d): %s",
                        names_to_reuse[i], fds_to_reuse[i], strerror(-err));
            continue;
        }
        
        RS_LOG_DEBUG("Reusing %s with fd=%d (map_fd after=%d)",
                     names_to_reuse[i], fds_to_reuse[i], bpf_map__fd(map));
    }
    
    return 0;
}

struct dhcp_snoop_config_loader {
    __u32 enabled;
    __u32 drop_rogue_server;
    __u32 trusted_port_count;
    __u32 pad;
};

static int open_pinned_module_map(const struct loader_ctx *ctx, const char *map_name)
{
    char path[512];
    int fd;

    if (ctx && ctx->pin_namespace[0] != '\0' && strncmp(map_name, "rs_", 3) != 0) {
        snprintf(path, sizeof(path), "%s/%s/%s",
                 BPF_PIN_PATH, ctx->pin_namespace, map_name);
        fd = bpf_obj_get(path);
        if (fd >= 0)
            return fd;
    }

    snprintf(path, sizeof(path), "%s/%s", BPF_PIN_PATH, map_name);
    return bpf_obj_get(path);
}

#define RS_QINQ_CONFIG_MAP "rs_qinq_config_map"
#define RS_QINQ_TPID_MAP   "rs_qinq_tpid_map"
#define RS_QINQ_XLATE_MAP  "rs_qinq_xlate_map"
#define RS_QINQ_UNTAG_MAP  "rs_qinq_untag_map"

/* Maps the ingress "qinq" module defines and pins; egress_qinq refers to the
 * same symbols and must share the instances, not own copies.
 * rs_qinq_untag_map is intentionally absent: it is compiled into the ingress
 * object only (RS_QINQ_UNTAG_MAP_OWNER), so egress_qinq never references it. */
static const char *const rs_qinq_shared_maps[] = {
    RS_QINQ_CONFIG_MAP,
    RS_QINQ_TPID_MAP,
    RS_QINQ_XLATE_MAP,
};

static int is_qinq_shared_map(const char *name)
{
    for (size_t i = 0; i < sizeof(rs_qinq_shared_maps) / sizeof(rs_qinq_shared_maps[0]); i++)
        if (strcmp(name, rs_qinq_shared_maps[i]) == 0)
            return 1;
    return 0;
}

/* Bind one QinQ map of an egress module to the ingress-owned pinned map.
 *
 * Egress objects are opened without pin_root_path, but libbpf still assigns
 * /sys/fs/bpf/<name> to every LIBBPF_PIN_BY_NAME map, so without an explicit
 * bind the egress hook would create and pin a private copy whenever the
 * ingress owner is absent, and the two hooks would see different state.
 * Must run after open, before load. */
static int bind_egress_qinq_map(const struct loader_ctx *ctx,
                                 const struct loaded_module *mod,
                                 struct bpf_map *map)
{
    const char *name = bpf_map__name(map);
    int fd, ret;

    bpf_map__set_pin_path(map, NULL);

    fd = open_pinned_module_map(ctx, name);
    if (fd < 0) {
        RS_LOG_ERROR("[%s] egress_qinq requires the qinq ingress module in the profile "
                     "(%s not pinned): %s",
                     mod->name, name, strerror(errno));
        return -1;
    }

    ret = bpf_map__reuse_fd(map, fd);
    close(fd);
    if (ret) {
        RS_LOG_ERROR("[%s] failed to bind %s to pinned map: %s",
                     mod->name, name, strerror(-ret));
        return -1;
    }

    RS_LOG_DEBUG("[%s] %s bound to pinned ingress map (fd=%d)",
                 mod->name, name, bpf_map__fd(map));
    return 0;
}

static int apply_module_map_pin_namespace(const struct loader_ctx *ctx,
                                          struct bpf_object *obj,
                                          const char *mod_name)
{
    struct bpf_map *map;
    char ns_dir[256];
    int ns_dir_ready = 0;

    if (!ctx || !obj || ctx->pin_namespace[0] == '\0')
        return 0;

    snprintf(ns_dir, sizeof(ns_dir), "%s/%s", BPF_PIN_PATH, ctx->pin_namespace);

    bpf_object__for_each_map(map, obj) {
        const char *name = bpf_map__name(map);
        char pin_path[512];
        int ret;

        if (!name || bpf_map__is_internal(map))
            continue;
        if (!bpf_map__pin_path(map))
            continue;
        if (strncmp(name, "rs_", 3) == 0)
            continue;
        if (ctx->dispatcher_obj && bpf_object__find_map_by_name(ctx->dispatcher_obj, name))
            continue;

        if (!ns_dir_ready) {
            if (create_pin_dir(ns_dir) < 0)
                return -1;
            ns_dir_ready = 1;
        }

        ret = snprintf(pin_path, sizeof(pin_path), "%s/%s", ns_dir, name);
        if (ret < 0 || (size_t)ret >= sizeof(pin_path)) {
            RS_LOG_ERROR("[%s] Pin path too long for map %s in namespace %s",
                         mod_name, name, ctx->pin_namespace);
            return -1;
        }

        ret = bpf_map__set_pin_path(map, pin_path);
        if (ret) {
            RS_LOG_ERROR("[%s] Failed to set pin path %s for map %s: %s",
                         mod_name, pin_path, name, strerror(-ret));
            return -1;
        }

        RS_LOG_DEBUG("[%s] Namespaced map pin path: %s -> %s",
                     mod_name, name, pin_path);
    }

    return 0;
}

static void dhcp_snoop_prepopulate(struct loader_ctx *ctx)
{
    struct rs_profile_dhcp_snooping *ds = &ctx->profile.dhcp_snooping;

    if (!ds->enabled)
        return;

    int cfg_fd = open_pinned_module_map(ctx, "dhcp_snoop_config_map");
    int tp_fd = open_pinned_module_map(ctx, "dhcp_trusted_ports_map");

    if (tp_fd >= 0) {
        int populated = 0;
        for (int i = 0; i < ds->trusted_port_count; i++) {
            __u32 ifidx = if_nametoindex(ds->trusted_ports[i]);
            if (ifidx == 0) {
                RS_LOG_WARN("DHCP trusted port '%s' not found at load time",
                            ds->trusted_ports[i]);
                continue;
            }
            __u32 val = 1;
            if (bpf_map_update_elem(tp_fd, &ifidx, &val, BPF_ANY) == 0) {
                RS_LOG_INFO("Loader: DHCP trusted port %s (ifindex=%u)",
                            ds->trusted_ports[i], ifidx);
                populated++;
            }
        }
        close(tp_fd);

        if (cfg_fd >= 0) {
            __u32 key = 0;
            struct dhcp_snoop_config_loader cfg = {
                .enabled = 1,
                .drop_rogue_server = ds->drop_rogue_server ? 1 : 0,
                .trusted_port_count = (__u32) populated,
            };
            if (bpf_map_update_elem(cfg_fd, &key, &cfg, BPF_ANY) == 0)
                RS_LOG_INFO("Loader: DHCP snooping config (drop_rogue=%d, trusted=%d)",
                            cfg.drop_rogue_server, populated);
            else
                RS_LOG_WARN("Loader: failed to write dhcp_snoop_config_map: %s",
                            strerror(errno));
        }
    } else {
        RS_LOG_WARN("Loader: dhcp_trusted_ports_map not available: %s",
                    strerror(errno));
    }

    if (cfg_fd >= 0)
        close(cfg_fd);
}

/* Load module BPF objects and get program FDs */
static int load_modules(struct loader_ctx *ctx)
{
    int i, err;

    /* Load in stage order: egress_qinq (185) binds to the maps that the
     * ingress qinq module (21) pins, so the owner must load first. The qsort
     * in build_prog_array() is too late for that and is idempotent. */
    qsort(ctx->modules, ctx->num_modules, sizeof(struct loaded_module), compare_modules);
    
    for (i = 0; i < ctx->num_modules; i++) {
        struct loaded_module *mod = &ctx->modules[i];
        int is_egress = (mod->desc.hook == RS_HOOK_XDP_EGRESS);
        
        /* Egress modules: open WITHOUT pin_root_path (same reason as egress core —
         * prog_array owner_prog_type incompatibility on newer kernels).
         * Ingress modules: open WITH pin_root_path for auto-pinning. */
        LIBBPF_OPTS(bpf_object_open_opts, opts,
            .pin_root_path = is_egress ? NULL : "/sys/fs/bpf",
        );
        mod->obj = bpf_object__open_file(mod->path, is_egress ? NULL : &opts);
        err = libbpf_get_error(mod->obj);
        if (err) {
            RS_LOG_ERROR("Failed to open module %s: %s",
                         mod->name, strerror(-err));
            continue;
        }
        
        if (is_egress) {
            /* Egress modules: clear rs_progs pin path to prevent libbpf from
             * auto-reusing the dispatcher's prog_array (which has incompatible
             * owner_prog_type on kernel 6.8.0-106+). Then reuse all other shared
             * maps from the egress core object which already has correct FDs. */
            struct bpf_map *map;
            bpf_object__for_each_map(map, mod->obj) {
                const char *name = bpf_map__name(map);
                
                if (strcmp(name, "rs_progs") == 0) {
                    bpf_map__set_pin_path(map, NULL);
                    /* Reuse egress core's own rs_progs (XDP_DEVMAP owner_prog_type) */
                    if (ctx->rs_egress_progs_fd > 0) {
                        int ret = bpf_map__reuse_fd(map, ctx->rs_egress_progs_fd);
                        if (ret)
                            RS_LOG_WARN("[%s] reuse_fd(rs_progs egress) failed: %s",
                                        mod->name, strerror(-ret));
                    }
                    continue;
                }

                if (is_qinq_shared_map(name)) {
                    if (bind_egress_qinq_map(ctx, mod, map) < 0) {
                        bpf_object__close(mod->obj);
                        mod->obj = NULL;
                        return -1;
                    }
                    continue;
                }
                
                /* Skip module-private maps (rodata, bss, etc.) */
                if (strstr(name, ".rodata") || strstr(name, ".bss") ||
                    strstr(name, ".data") || strstr(name, "libbpf"))
                    continue;
                
                /* Reuse data maps from egress core (which shares dispatcher's maps) */
                struct bpf_map *egress_map = bpf_object__find_map_by_name(
                    ctx->egress_obj, name);
                if (egress_map) {
                    int fd = bpf_map__fd(egress_map);
                    if (fd >= 0) {
                        int ret = bpf_map__reuse_fd(map, fd);
                        if (ret)
                            RS_LOG_WARN("[%s] reuse_fd(%s) failed: %s",
                                        mod->name, name, strerror(-ret));
                    }
                }
            }
        } else {
            /* CRITICAL: Reuse shared maps BEFORE loading!
             * Without this, each module creates its own copies of rs_ctx_map, rs_progs, etc.
             * which breaks the tail-call pipeline since modules aren't in the dispatcher's prog_array.
             */
            RS_LOG_DEBUG("[%s] Calling reuse_shared_maps", mod->name);
            err = reuse_shared_maps(mod->obj, ctx);
            if (err) {
                RS_LOG_WARN("Failed to reuse shared maps for %s", mod->name);
            }
        }

        if (apply_module_map_pin_namespace(ctx, mod->obj, mod->name) < 0) {
            bpf_object__close(mod->obj);
            mod->obj = NULL;
            return -1;
        }
        
        /* Load BPF object */
        err = bpf_object__load(mod->obj);
        if (err) {
            RS_LOG_ERROR("Failed to load module %s: %s",
                         mod->name, strerror(-err));
            bpf_object__close(mod->obj);
            mod->obj = NULL;
            continue;
        }
        
        bpf_object__for_each_program(mod->prog, mod->obj) {
            const char *sec_name = bpf_program__section_name(mod->prog);
            if (strncmp(sec_name, "xdp", 3) == 0) {
                mod->prog_fd = bpf_program__fd(mod->prog);
                break;
            }
        }
        
        if (mod->prog_fd < 0) {
            RS_LOG_ERROR("Failed to find XDP program in module %s", mod->name);
            bpf_object__close(mod->obj);
            mod->obj = NULL;
            continue;
        }
        
        if (ctx->verbose) {
            printf("Loaded module %s: stage=%u, fd=%d\n", 
                   mod->name, mod->stage, mod->prog_fd);
        }

        if (ctx->use_profile && strcmp(mod->name, "dhcp_snoop") == 0)
            dhcp_snoop_prepopulate(ctx);
    }
    
    return 0;
}

/* Build tail-call prog_array by inserting modules in stage order */
static int build_prog_array(struct loader_ctx *ctx)
{
    int i, err;
    __u32 idx = 0;
    
    if (ctx->rs_progs_fd < 0) {
        RS_LOG_ERROR("rs_progs map FD not available");
        return -1;
    }
    
    /* Sort modules by stage number */
    qsort(ctx->modules, ctx->num_modules, sizeof(struct loaded_module), compare_modules);

    for (i = 0; i < ctx->num_modules; i++)
        ctx->modules[i].prog_array_slot = -1;
    
    printf("\nBuilding tail-call pipeline:\n");
    
    /* Build separate pipelines for ingress and egress 
     * 
     * CRITICAL: Ingress and egress MUST use different prog_array slots!
     * Following PoC pattern (attached loader lines 583-585):
     * - Ingress: slots 0, 1, 2, ... (low slots, forward)
     * - Egress: slots 255, 254, 253, ... (high slots, backward to avoid collision)
     * 
     * prog_chain map usage:
     * - Ingress modules: chain[slot] points to next ingress slot
     * - Egress modules: chain[slot] points to next egress slot
     * - Devmap entry: chain[0] = first egress slot (e.g., 255)
     * 
     * Why this works:
     * - rs_progs[0..N] = ingress programs
     * - rs_progs[255..255-M] = egress programs
     * - NO overlap between ingress and egress slots
     */
    int ingress_idx = 0;
    int egress_slot = 255;  /* Start from high end, go downward */
    int ingress_count = 0, egress_count = 0;
    int first_egress_prog_idx = -1;
    
    /* Pass 1: Insert ingress modules */
    for (i = 0; i < ctx->num_modules; i++) {
        struct loaded_module *mod = &ctx->modules[i];
        
        if (!mod->obj || mod->prog_fd < 0)
            continue;
        
        if (mod->desc.hook != RS_HOOK_XDP_INGRESS)
            continue;  /* Skip egress modules in this pass */
        
        /* Insert into prog_array at ingress_idx */
        err = bpf_map_update_elem(ctx->rs_progs_fd, &ingress_idx, &mod->prog_fd, BPF_ANY);
        if (err) {
            RS_LOG_ERROR("Failed to insert %s into prog_array[%u]: %s",
                         mod->name, ingress_idx, strerror(errno));
            return -1;
        }
        mod->prog_array_slot = ingress_idx;
        
        /* Build chain: find next ingress module */
        int next_ingress_idx = -1;
        for (int j = i + 1; j < ctx->num_modules; j++) {
            if (ctx->modules[j].desc.hook == RS_HOOK_XDP_INGRESS && 
                ctx->modules[j].prog_fd >= 0) {
                next_ingress_idx = ingress_idx + 1;
                break;
            }
        }
        
        if (next_ingress_idx >= 0) {
            /* Not last ingress module */
            err = bpf_map_update_elem(ctx->rs_prog_chain_fd, &ingress_idx, &next_ingress_idx, BPF_ANY);
            if (err) {
                RS_LOG_ERROR("Failed to set prog_chain[%u]=%u: %s",
                             ingress_idx, next_ingress_idx, strerror(errno));
                return -1;
            }
            printf("  [%3u] stage=%3u hook=ingress: %s (fd=%d) → next=%u\n", 
                   ingress_idx, mod->stage, mod->name, mod->prog_fd, next_ingress_idx);
        } else {
            /* Last ingress module */
            printf("  [%3u] stage=%3u hook=ingress: %s (fd=%d) [LAST]\n", 
                   ingress_idx, mod->stage, mod->name, mod->prog_fd);
        }
        
        ingress_idx++;
        ingress_count++;
    }
    
    /* Pass 2: Insert egress modules (from high slots downward) */
    for (i = 0; i < ctx->num_modules; i++) {
        struct loaded_module *mod = &ctx->modules[i];
        
        if (!mod->obj || mod->prog_fd < 0)
            continue;
        
        if (mod->desc.hook != RS_HOOK_XDP_EGRESS)
            continue;  /* Skip ingress modules in this pass */
        
        /* Insert into egress's own prog_array (XDP_DEVMAP-compatible) */
        int egress_progs_fd = (ctx->rs_egress_progs_fd > 0) ? ctx->rs_egress_progs_fd : ctx->rs_progs_fd;
        err = bpf_map_update_elem(egress_progs_fd, &egress_slot, &mod->prog_fd, BPF_ANY);
        if (err) {
            RS_LOG_ERROR("Failed to insert %s into prog_array[%u]: %s",
                         mod->name, egress_slot, strerror(errno));
            return -1;
        }
        mod->prog_array_slot = egress_slot;
        
        /* Remember first egress module's slot for devmap hook entry point */
        if (first_egress_prog_idx < 0) {
            first_egress_prog_idx = egress_slot;  /* 255 for first egress module */
        }
        
        /* Build chain: find next egress module and calculate its slot
         * Next module will be at (current_slot - 1) because we're counting down
         */
        int next_egress_slot = -1;
        int next_egress_count = 0;
        
        for (int j = i + 1; j < ctx->num_modules; j++) {
            if (ctx->modules[j].desc.hook == RS_HOOK_XDP_EGRESS && 
                ctx->modules[j].prog_fd >= 0) {
                next_egress_count++;
                if (next_egress_count == 1) {
                    /* Found immediate next egress module - it will be at slot-1 */
                    next_egress_slot = egress_slot - 1;
                    break;
                }
            }
        }
        
        if (next_egress_slot >= 0) {
            /* Not last egress module - link to next */
            err = bpf_map_update_elem(ctx->rs_prog_chain_fd, &egress_slot, &next_egress_slot, BPF_ANY);
            if (err) {
                RS_LOG_ERROR("Failed to set prog_chain[%u]=%u: %s",
                             egress_slot, next_egress_slot, strerror(errno));
                return -1;
            }
            printf("  [%3u] stage=%3u hook=egress : %s (fd=%d) → next=%u\n", 
                   egress_slot, mod->stage, mod->name, mod->prog_fd, next_egress_slot);
        } else {
            /* Last egress module */
            printf("  [%3u] stage=%3u hook=egress : %s (fd=%d) [LAST]\n", 
                   egress_slot, mod->stage, mod->name, mod->prog_fd);
        }
        
        egress_slot--;  /* Move to next lower slot for next module */
        egress_count++;
    }
    
    /* Set devmap egress entry point (prog_chain[0] = first egress module)
     * 
     * CRITICAL: Devmap egress hook (egress.bpf.c) reads prog_chain[RS_ONLYKEY=0]
     * to get the first egress module FD for tail-calling.
     */
    if (first_egress_prog_idx >= 0) {
        int key = 0;  /* RS_ONLYKEY - devmap egress uses key 0 */
        err = bpf_map_update_elem(ctx->rs_prog_chain_fd, &key, &first_egress_prog_idx, BPF_ANY);
        if (err) {
            RS_LOG_ERROR("Failed to set egress entry point prog_chain[0]=%u: %s",
                         first_egress_prog_idx, strerror(errno));
            return -1;
        }
        printf("\nEgress entry point: prog_chain[0] = %u (devmap→first egress module)\n",
               first_egress_prog_idx);
    }
    
    printf("\nPipeline built: %u ingress + %u egress modules\n", 
           ingress_count, egress_count);
    return 0;
}

/* Configure port settings via rs_port_config_map */
static int configure_ports(struct loader_ctx *ctx)
{
    int i, err;
    
    if (ctx->rs_port_config_map_fd < 0) {
        RS_LOG_WARN("port_config_map not available, skipping config");
        return 0;
    }
    
    printf("Configuring ports:\n");
    
    /* If profile has explicit port configurations, use them */
    if (ctx->use_profile && ctx->profile.port_count > 0) {
        printf("  Using profile port configurations (%d ports)\n", ctx->profile.port_count);
        
        for (i = 0; i < ctx->profile.port_count; i++) {
            struct rs_profile_port *pport = &ctx->profile.ports[i];
            __u32 ifindex = if_nametoindex(pport->interface);
            
            if (ifindex == 0) {
                RS_LOG_WARN("Interface %s not found, skipping", pport->interface);
                continue;
            }
            
            /* Create ifindex -> port_idx mapping (consecutive 0-based indices) */
            __u32 port_idx = i;  /* Use array index as port_idx */
            err = bpf_map_update_elem(ctx->rs_ifindex_to_port_map_fd, &ifindex, &port_idx, BPF_ANY);
            if (err) {
                RS_LOG_WARN("Failed to create ifindex->port_idx mapping for %s: %s",
                            pport->interface, strerror(errno));
            }
            
            struct rs_port_config cfg = {
                .ifindex = ifindex,
                .enabled = pport->enabled,
                .mgmt_type = pport->management,
                .vlan_mode = pport->vlan_mode,
                .learning = pport->mac_learning,
                .pvid = pport->pvid ? pport->pvid : pport->access_vlan,
                .native_vlan = pport->native_vlan,
                .access_vlan = pport->access_vlan,
                .default_prio = pport->default_priority,
                .trust_dscp = 0,
                .allowed_vlan_count = pport->allowed_vlan_count,
            };
            
            /* Copy allowed VLANs */
            if (ctx->verbose) {
                RS_LOG_DEBUG("configure_ports() port=%s, allowed_vlan_count=%d",
                             pport->interface, pport->allowed_vlan_count);
                char vlan_buf[256] = "";
                int pos = 0;
                for (int j = 0; j < pport->allowed_vlan_count && j < 10; j++) {
                    pos += snprintf(vlan_buf + pos, sizeof(vlan_buf) - pos, "%d%s",
                                    pport->allowed_vlans[j],
                                    j < pport->allowed_vlan_count - 1 ? ", " : "");
                }
                RS_LOG_DEBUG("allowed_vlans=[%s]", vlan_buf);
            }
            
            for (int j = 0; j < pport->allowed_vlan_count && j < 128; j++) {
                cfg.allowed_vlans[j] = pport->allowed_vlans[j];
            }
            
            err = bpf_map_update_elem(ctx->rs_port_config_map_fd, &ifindex, &cfg, BPF_ANY);
            if (err) {
                RS_LOG_ERROR("Failed to configure port %s: %s",
                             pport->interface, strerror(errno));
                continue;
            }
            
            const char *mode_str[] = {"OFF", "ACCESS", "TRUNK", "HYBRID", "QINQ"};
            printf("  Port %u (%s) -> port_idx %u: mode=%s", ifindex, pport->interface, port_idx, 
                   mode_str[pport->vlan_mode < 5 ? pport->vlan_mode : 0]);
            if (pport->vlan_mode == RS_VLAN_MODE_ACCESS) {
                printf(", access_vlan=%d", pport->access_vlan);
            } else if (pport->vlan_mode == RS_VLAN_MODE_TRUNK) {
                printf(", native=%d, allowed=%d VLANs", pport->native_vlan, pport->allowed_vlan_count);
            } else if (pport->vlan_mode == RS_VLAN_MODE_QINQ) {
                printf(", s_vlan=%d, c_vlan=%d-%d", pport->s_vlan, pport->c_vlan_start, pport->c_vlan_end);
            }
            printf(", learning=%s\n", pport->mac_learning ? "on" : "off");
        }
        
        return 0;
    }

    /* If profile has port_defaults, apply them to all --ifaces interfaces */
    if (ctx->use_profile && ctx->profile.has_port_defaults) {
        struct rs_profile_port *pd = &ctx->profile.port_defaults;
        printf("  Applying port_defaults to %d interfaces\n", ctx->num_interfaces);

        for (i = 0; i < ctx->num_interfaces; i++) {
            __u32 ifindex = ctx->interfaces[i];
            __u32 port_idx = i;

            err = bpf_map_update_elem(ctx->rs_ifindex_to_port_map_fd, &ifindex, &port_idx, BPF_ANY);
            if (err) {
                RS_LOG_WARN("Failed to create ifindex->port_idx mapping for ifindex %u: %s",
                            ifindex, strerror(errno));
            }

            struct rs_port_config cfg = {
                .ifindex = ifindex,
                .enabled = pd->enabled,
                .mgmt_type = pd->management,
                .vlan_mode = pd->vlan_mode,
                .learning = pd->mac_learning,
                .pvid = pd->pvid ? pd->pvid : pd->access_vlan,
                .native_vlan = pd->native_vlan,
                .access_vlan = pd->access_vlan,
                .default_prio = pd->default_priority,
                .trust_dscp = 0,
                .allowed_vlan_count = pd->allowed_vlan_count,
            };

            for (int j = 0; j < pd->allowed_vlan_count && j < 128; j++) {
                cfg.allowed_vlans[j] = pd->allowed_vlans[j];
            }

            err = bpf_map_update_elem(ctx->rs_port_config_map_fd, &ifindex, &cfg, BPF_ANY);
            if (err) {
                RS_LOG_ERROR("Failed to configure port ifindex %u with defaults: %s",
                             ifindex, strerror(errno));
                continue;
            }

            const char *mode_str[] = {"OFF", "ACCESS", "TRUNK", "HYBRID", "QINQ"};
            printf("  Port %u -> port_idx %u: mode=%s (from port_defaults)", ifindex, port_idx,
                   mode_str[pd->vlan_mode < 5 ? pd->vlan_mode : 0]);
            if (pd->vlan_mode == RS_VLAN_MODE_ACCESS) {
                printf(", access_vlan=%d", pd->access_vlan);
            } else if (pd->vlan_mode == RS_VLAN_MODE_TRUNK) {
                printf(", native=%d, allowed=%d VLANs", pd->native_vlan, pd->allowed_vlan_count);
            } else if (pd->vlan_mode == RS_VLAN_MODE_QINQ) {
                printf(", s_vlan=%d, c_vlan=%d-%d", pd->s_vlan, pd->c_vlan_start, pd->c_vlan_end);
            }
            printf(", learning=%s\n", pd->mac_learning ? "on" : "off");
        }

        return 0;
    }
    
    /* Otherwise use default configuration based on global settings */
    __u8 vlan_mode = RS_VLAN_MODE_OFF;
    __u16 default_vlan = 1;
    
    if (ctx->use_profile && ctx->profile.settings.vlan_enforcement) {
        vlan_mode = RS_VLAN_MODE_ACCESS;
        default_vlan = ctx->profile.settings.default_vlan;
        printf("  Using default config: ACCESS mode (VLAN %d)\n", default_vlan);
    } else {
        printf("  Using default config: OFF mode\n");
    }
    
    for (i = 0; i < ctx->num_interfaces; i++) {
        __u32 ifindex = ctx->interfaces[i];
        
        /* Create ifindex -> port_idx mapping (consecutive 0-based indices) */
        __u32 port_idx = i;  /* Use array index as port_idx */
        err = bpf_map_update_elem(ctx->rs_ifindex_to_port_map_fd, &ifindex, &port_idx, BPF_ANY);
        if (err) {
            RS_LOG_WARN("Failed to create ifindex->port_idx mapping for ifindex %u: %s",
                        ifindex, strerror(errno));
        }
        
        struct rs_port_config cfg = {
            .ifindex = ifindex,
            .enabled = 1,
            .mgmt_type = 1,
            .vlan_mode = vlan_mode,
            .learning = ctx->use_profile ? ctx->profile.settings.mac_learning : 1,
            .pvid = default_vlan,
            .native_vlan = default_vlan,
            .access_vlan = default_vlan,
            .default_prio = 0,
            .trust_dscp = 0,
        };
        
        err = bpf_map_update_elem(ctx->rs_port_config_map_fd, &ifindex, &cfg, BPF_ANY);
        if (err) {
            RS_LOG_ERROR("Failed to configure port %u: %s",
                         ifindex, strerror(errno));
            continue;
        }
        
        char ifname[IF_NAMESIZE];
        if (!if_indextoname(ifindex, ifname))
            snprintf(ifname, sizeof(ifname), "if%u", ifindex);
        
        const char *mode_str[] = {"OFF", "ACCESS", "TRUNK", "HYBRID", "QINQ"};
        printf("  Port %u (%s) -> port_idx %u: mode=%s, vlan=%d, learning=%s\n", 
               ifindex, ifname, port_idx, mode_str[vlan_mode], default_vlan,
               cfg.learning ? "on" : "off");
    }
    
    return 0;
}

/* 1 = valid QinQ port, 0 = not a QinQ port, -1 = invalid QinQ config */
static int validate_qinq_port(const struct rs_profile_port *p, const char *label)
{
    if (p->vlan_mode != RS_VLAN_MODE_QINQ)
        return 0;

    if (p->s_vlan < 1 || p->s_vlan > 4094) {
        RS_LOG_ERROR("QinQ port %s: s_vlan=%d invalid (expected 1-4094)", label, p->s_vlan);
        return -1;
    }
    if (p->c_vlan_start < 1 || p->c_vlan_start > 4094 ||
        p->c_vlan_end < 1 || p->c_vlan_end > 4094) {
        RS_LOG_ERROR("QinQ port %s: c_vlan range %d-%d invalid (expected 1-4094)",
                     label, p->c_vlan_start, p->c_vlan_end);
        return -1;
    }
    if (p->c_vlan_start > p->c_vlan_end) {
        RS_LOG_ERROR("QinQ port %s: c_vlan_start %d > c_vlan_end %d",
                     label, p->c_vlan_start, p->c_vlan_end);
        return -1;
    }

    /* The data path runs the C-VLAN range check on the provisioned VID, so an
     * untagged_c_vlan outside the range could never admit a frame. */
    if (p->untagged_c_vlan < 0 || p->untagged_c_vlan > 4094 ||
        p->untagged_pcp < 0 || p->untagged_pcp > 7 ||
        p->untagged_dei < 0 || p->untagged_dei > 1) {
        RS_LOG_ERROR("QinQ port %s: untagged provisioning invalid (untagged_c_vlan=%d, "
                     "expected 0 or 1-4094; untagged_pcp=%d, expected 0-7; "
                     "untagged_dei=%d, expected 0 or 1)",
                     label, p->untagged_c_vlan, p->untagged_pcp, p->untagged_dei);
        return -1;
    }
    if (p->untagged_c_vlan != 0 &&
        (p->untagged_c_vlan < p->c_vlan_start || p->untagged_c_vlan > p->c_vlan_end)) {
        RS_LOG_ERROR("QinQ port %s: untagged_c_vlan %d is outside the C-VLAN range %d-%d",
                     label, p->untagged_c_vlan, p->c_vlan_start, p->c_vlan_end);
        return -1;
    }
    return 1;
}

static const char *qinq_xlate_kind_str(uint8_t kind)
{
    return kind == RS_PROFILE_XLATE_S ? "S-VLAN" : "C-VLAN";
}

static const char *qinq_xlate_dir_str(uint8_t dir)
{
    return dir == RS_PROFILE_XLATE_EGRESS ? "egress" : "ingress";
}

/* Translation entries of ports[port_idx]; dir or kind < 0 means "any". */
static int count_port_xlates(const struct rs_profile *prof, int port_idx, int dir, int kind)
{
    int i, n = 0;

    if (!prof->xlates)
        return 0;

    for (i = 0; i < prof->xlate_count; i++) {
        const struct rs_profile_xlate *x = &prof->xlates[i];

        if (x->port_idx == port_idx &&
            (dir < 0 || x->dir == dir) && (kind < 0 || x->kind == kind))
            n++;
    }
    return n;
}

/* Translation entries of a QinQ port before anything is written: VIDs and
 * duplicates (the parser enforces both already) and the S-VLAN relation to
 * the port's s_vlan. Returns 0 or -1. */
static int validate_port_xlates(const struct rs_profile *prof, int port_idx,
                                const struct rs_profile_port *p, const char *label)
{
    int i, j;

    if (!prof->xlates)
        return 0;

    for (i = 0; i < prof->xlate_count; i++) {
        const struct rs_profile_xlate *x = &prof->xlates[i];

        if (x->port_idx != port_idx)
            continue;

        if (x->dir > RS_PROFILE_XLATE_EGRESS ||
            (x->kind != RS_PROFILE_XLATE_C && x->kind != RS_PROFILE_XLATE_S)) {
            RS_LOG_ERROR("QinQ port %s: translation %u->%u has an unknown direction %u "
                         "or kind %u", label, x->from, x->to, x->dir, x->kind);
            return -1;
        }
        if (x->from < 1 || x->from > 4094 || x->to < 1 || x->to > 4094) {
            RS_LOG_ERROR("QinQ port %s: %s %s translation %u->%u invalid (expected VIDs 1-4094)",
                         label, qinq_xlate_dir_str(x->dir), qinq_xlate_kind_str(x->kind),
                         x->from, x->to);
            return -1;
        }

        /* The data path only ever looks the S-VLAN up across the internal
         * s_vlan: qinq requires the translated wire S-VLAN to equal s_vlan,
         * egress_qinq looks up {s_vlan -> wire S-VLAN}. */
        if (x->kind == RS_PROFILE_XLATE_S &&
            ((x->dir == RS_PROFILE_XLATE_INGRESS && x->to != p->s_vlan) ||
             (x->dir == RS_PROFILE_XLATE_EGRESS && x->from != p->s_vlan))) {
            RS_LOG_ERROR("QinQ port %s: %s S-VLAN translation %u->%u does not %s the port's "
                         "s_vlan %d (ingress entries translate a wire S-VLAN to s_vlan, "
                         "egress entries translate s_vlan to the wire S-VLAN)",
                         label, qinq_xlate_dir_str(x->dir), x->from, x->to,
                         x->dir == RS_PROFILE_XLATE_INGRESS ? "translate to" : "translate from",
                         p->s_vlan);
            return -1;
        }

        for (j = 0; j < i; j++) {
            const struct rs_profile_xlate *y = &prof->xlates[j];

            if (y->port_idx == port_idx && y->dir == x->dir && y->kind == x->kind &&
                y->from == x->from) {
                RS_LOG_ERROR("QinQ port %s: duplicate %s %s translation for VLAN %u "
                             "(already %u->%u)",
                             label, qinq_xlate_dir_str(x->dir), qinq_xlate_kind_str(x->kind),
                             x->from, x->from, y->to);
                return -1;
            }
        }
    }
    return 0;
}

static int write_qinq_config(int fd, __u32 ifindex, const struct rs_profile_port *p)
{
    struct rs_qinq_config cfg = {
        .s_vlan       = (__u16)p->s_vlan,
        .c_vlan_start = (__u16)p->c_vlan_start,
        .c_vlan_end   = (__u16)p->c_vlan_end,
    };
    
    return bpf_map_update_elem(fd, &ifindex, &cfg, BPF_ANY);
}

/* Program all per-port QinQ maps of one port: rs_qinq_config_map, the outer
 * TPID (0x88A8 when the profile leaves it at 0), the untagged provisioning
 * entry of rs_qinq_untag_map (only when untagged_c_vlan != 0; untag_fd < 0
 * means no port needs it) and the VLAN translation entries of ports[port_idx]
 * (port_idx < 0: none, i.e. port_defaults).
 * Returns the number of translation entries written, -1 with errno set
 * (E2BIG when the xlate map would exceed RS_MAX_QINQ_XLATES). */
static int write_qinq_port(int cfg_fd, int tpid_fd, int untag_fd, int xlate_fd, __u32 ifindex,
                           const struct rs_profile_port *p, int port_idx,
                           const struct rs_profile *prof, int *xlate_total)
{
    struct rs_qinq_tpid_cfg tpid = {
        .outer_tpid = (__u16)(p->outer_tpid ? p->outer_tpid : RS_QINQ_TPID_DEFAULT),
    };
    int i, n = 0;

    if (write_qinq_config(cfg_fd, ifindex, p) < 0)
        return -1;

    if (bpf_map_update_elem(tpid_fd, &ifindex, &tpid, BPF_ANY) < 0)
        return -1;

    if (p->untagged_c_vlan != 0) {
        struct rs_qinq_untag_cfg untag = {
            .c_vlan = (__u16)p->untagged_c_vlan,
            .pcp    = (__u8)p->untagged_pcp,
            .dei    = (__u8)p->untagged_dei,
        };

        if (untag_fd < 0) {
            errno = ENOENT;
            return -1;
        }
        if (bpf_map_update_elem(untag_fd, &ifindex, &untag, BPF_ANY) < 0)
            return -1;
    }

    if (port_idx < 0 || !prof->xlates)
        return 0;

    for (i = 0; i < prof->xlate_count; i++) {
        const struct rs_profile_xlate *x = &prof->xlates[i];
        struct rs_qinq_xlate_key key = {
            .ifindex = ifindex,
            .vid     = x->from,
            .dir     = x->dir,
            .kind    = x->kind,
        };
        struct rs_qinq_xlate_val val = {
            .new_vid = x->to,
        };

        if (x->port_idx != port_idx)
            continue;
        if (*xlate_total >= RS_MAX_QINQ_XLATES) {
            errno = E2BIG;
            return -1;
        }
        if (bpf_map_update_elem(xlate_fd, &key, &val, BPF_ANY) < 0)
            return -1;
        (*xlate_total)++;
        n++;
    }

    return n;
}

/* rs_qinq_untag_map and kind = RS_QINQ_XLATE_S exist in the QinQ modules
 * since ABI 2.3. */
#define RS_QINQ_ABI_MINOR_UNTAG_PROVISION 3

/* ABI minor the module `name` was compiled against (its .rodata.mod
 * descriptor, read at discovery time), or -1 when it is not in the pipeline. */
static int loaded_module_abi_minor(const struct loader_ctx *ctx, const char *name)
{
    int i;

    for (i = 0; i < ctx->num_modules; i++)
        if (strcmp(ctx->modules[i].name, name) == 0)
            return (int)RS_ABI_MINOR(ctx->modules[i].desc.abi_version);
    return -1;
}

/* The profile uses `feature`, which the module `name` only implements since
 * ABI 2.`minor`. A module that is not loaded is an error when `required`,
 * otherwise a warning (nothing would read the entries). Returns 0 or -1. */
static int qinq_require_abi_minor(const struct loader_ctx *ctx, const char *module,
                                  int minor, const char *feature, int required)
{
    int have = loaded_module_abi_minor(ctx, module);

    if (have >= minor)
        return 0;

    if (have < 0) {
        if (required)
            RS_LOG_ERROR("profile uses QinQ %s but the '%s' module is not loaded",
                         feature, module);
        else
            RS_LOG_WARN("profile uses QinQ %s but the '%s' module is not loaded; "
                        "the entries have no effect", feature, module);
        return required ? -1 : 0;
    }

    RS_LOG_ERROR("profile uses QinQ %s but the '%s' module predates ABI 2.%d "
                 "(compiled against ABI 2.%d); rebuild it",
                 feature, module, minor, have);
    return -1;
}

static void print_qinq_port_provisioned(const char *ifname, __u32 ifindex,
                                        const struct rs_profile_port *p,
                                        int port_idx, const struct rs_profile *prof,
                                        const char *source)
{
    int nx = count_port_xlates(prof, port_idx, -1, -1);
    int nc = count_port_xlates(prof, port_idx, -1, RS_PROFILE_XLATE_C);

    printf("  QinQ %s (ifindex=%u): S-VLAN=%d, C-VLAN=%d-%d%s",
           ifname, ifindex, p->s_vlan, p->c_vlan_start, p->c_vlan_end, source);
    if (p->outer_tpid)
        printf(", outer TPID=0x%04X", p->outer_tpid);
    if (p->untagged_c_vlan)
        printf(", untagged C-VLAN=%d (pcp=%d dei=%d)",
               p->untagged_c_vlan, p->untagged_pcp, p->untagged_dei);
    if (nx > 0)
        printf(", VLAN translations=%d (C-VLAN=%d S-VLAN=%d)", nx, nc, nx - nc);
    printf("\n");
}

/* Program per-port QinQ config into the maps owned and pinned by the ingress
 * qinq module that load_modules() has already loaded: rs_qinq_config_map
 * (S-VLAN, C-VLAN range), rs_qinq_tpid_map (outer TPID),
 * rs_qinq_untag_map (untagged/priority-tag provisioning, when any QinQ port
 * opts in) and rs_qinq_xlate_map (C-VLAN and S-VLAN translation entries of
 * explicit ports: items).
 * Port selection matches configure_ports(): explicit ports: win, otherwise
 * port_defaults apply to every --ifaces interface. Non-QinQ profiles never
 * touch the maps. */
static int configure_qinq(struct loader_ctx *ctx)
{
    struct rs_profile *prof = &ctx->profile;
    int use_defaults = 0, qinq_ports = 0, need_xlate = 0, xlate_total = 0;
    int need_untag = 0, need_s_in = 0, need_s_out = 0;
    int fd = -1, tpid_fd = -1, untag_fd = -1, xlate_fd = -1, i, rc = 0;
    
    if (!ctx->use_profile)
        return 0;
    
    if (prof->port_count > 0) {
        for (i = 0; i < prof->port_count; i++) {
            const struct rs_profile_port *p = &prof->ports[i];
            int r = validate_qinq_port(p, p->interface);
            int nx;

            if (r < 0)
                return -1;
            qinq_ports += r;

            nx = count_port_xlates(prof, i, -1, -1);
            if (nx > 0 && r == 0)
                RS_LOG_WARN("QinQ: port %s has %d VLAN translation entries but "
                            "vlan_mode is not qinq; they are ignored",
                            p->interface, nx);
            need_xlate += nx;

            if (r == 0) {
                if (p->untagged_c_vlan != 0)
                    RS_LOG_WARN("QinQ: port %s has untagged_c_vlan=%d but vlan_mode is "
                                "not qinq; untagged provisioning is ignored",
                                p->interface, p->untagged_c_vlan);
                continue;
            }
            if (validate_port_xlates(prof, i, p, p->interface) < 0)
                return -1;
            need_untag += (p->untagged_c_vlan != 0);
            need_s_in  += count_port_xlates(prof, i, RS_PROFILE_XLATE_INGRESS,
                                            RS_PROFILE_XLATE_S);
            need_s_out += count_port_xlates(prof, i, RS_PROFILE_XLATE_EGRESS,
                                            RS_PROFILE_XLATE_S);
        }
        if (need_xlate > RS_MAX_QINQ_XLATES) {
            RS_LOG_ERROR("profile defines %d VLAN translation entries, "
                         "rs_qinq_xlate_map holds %d", need_xlate, RS_MAX_QINQ_XLATES);
            return -1;
        }
    } else if (prof->has_port_defaults) {
        int r = validate_qinq_port(&prof->port_defaults, "port_defaults");
        if (r < 0)
            return -1;
        use_defaults = 1;
        qinq_ports = r ? ctx->num_interfaces : 0;
        need_untag = (r && prof->port_defaults.untagged_c_vlan != 0)
                         ? ctx->num_interfaces : 0;
    }
    
    if (qinq_ports == 0)
        return 0;
    
    fd = open_pinned_module_map(ctx, RS_QINQ_CONFIG_MAP);
    if (fd < 0) {
        RS_LOG_ERROR("profile enables vlan_mode qinq but the 'qinq' module is not loaded "
                     "(rs_qinq_config_map: %s)", strerror(errno));
        return -1;
    }

    /* Version gate before anything is written: an object compiled before
     * ABI 2.3 neither pins rs_qinq_untag_map nor reads kind = S entries. */
    if (need_untag > 0 &&
        qinq_require_abi_minor(ctx, "qinq", RS_QINQ_ABI_MINOR_UNTAG_PROVISION,
                               "untagged provisioning", 1) < 0) {
        close(fd);
        return -1;
    }
    if (need_s_in > 0 &&
        qinq_require_abi_minor(ctx, "qinq", RS_QINQ_ABI_MINOR_UNTAG_PROVISION,
                               "ingress S-VLAN translation", 1) < 0) {
        close(fd);
        return -1;
    }
    if (need_s_out > 0 &&
        qinq_require_abi_minor(ctx, "egress_qinq", RS_QINQ_ABI_MINOR_UNTAG_PROVISION,
                               "egress S-VLAN translation", 0) < 0) {
        close(fd);
        return -1;
    }

    /* Every QinQ port gets a TPID entry, so this map is required as well. It
     * ships with the qinq module (bpf/modules/qinq_map.h): a missing pin means
     * the pinned qinq object predates ABI 2.2. */
    tpid_fd = open_pinned_module_map(ctx, RS_QINQ_TPID_MAP);
    if (tpid_fd < 0) {
        RS_LOG_ERROR("profile enables vlan_mode qinq but the 'qinq' module is not loaded "
                     "from a current build (%s: %s)", RS_QINQ_TPID_MAP, strerror(errno));
        close(fd);
        return -1;
    }

    if (need_xlate > 0) {
        xlate_fd = open_pinned_module_map(ctx, RS_QINQ_XLATE_MAP);
        if (xlate_fd < 0) {
            RS_LOG_ERROR("profile defines VLAN translations but the 'qinq' module is "
                         "not loaded from a current build (%s: %s)",
                         RS_QINQ_XLATE_MAP, strerror(errno));
            close(tpid_fd);
            close(fd);
            return -1;
        }
    }

    if (need_untag > 0) {
        untag_fd = open_pinned_module_map(ctx, RS_QINQ_UNTAG_MAP);
        if (untag_fd < 0) {
            RS_LOG_ERROR("profile enables untagged QinQ provisioning but the qinq module "
                         "ABI < 2.3 / " RS_QINQ_UNTAG_MAP " is not pinned (%s)",
                         strerror(errno));
            if (xlate_fd >= 0)
                close(xlate_fd);
            close(tpid_fd);
            close(fd);
            return -1;
        }
    }
    
    printf("Configuring QinQ ports (%d):\n", qinq_ports);
    
    if (use_defaults) {
        const struct rs_profile_port *p = &prof->port_defaults;
        
        for (i = 0; i < ctx->num_interfaces; i++) {
            __u32 ifindex = ctx->interfaces[i];
            char ifname[IF_NAMESIZE];
            
            if (!if_indextoname(ifindex, ifname))
                snprintf(ifname, sizeof(ifname), "if%u", ifindex);
            
            if (write_qinq_port(fd, tpid_fd, untag_fd, xlate_fd, ifindex, p, -1, prof,
                                &xlate_total) < 0) {
                RS_LOG_ERROR("Failed to write QinQ config for %s: %s", ifname, strerror(errno));
                rc = -1;
                continue;
            }
            print_qinq_port_provisioned(ifname, ifindex, p, -1, prof, " (from port_defaults)");
        }
    } else {
        for (i = 0; i < prof->port_count; i++) {
            const struct rs_profile_port *p = &prof->ports[i];
            __u32 ifindex;
            int nx;
            
            if (p->vlan_mode != RS_VLAN_MODE_QINQ)
                continue;
            
            ifindex = if_nametoindex(p->interface);
            if (ifindex == 0) {
                RS_LOG_WARN("QinQ: interface %s not found, skipping", p->interface);
                continue;
            }
            
            nx = write_qinq_port(fd, tpid_fd, untag_fd, xlate_fd, ifindex, p, i, prof,
                                 &xlate_total);
            if (nx < 0) {
                RS_LOG_ERROR("Failed to write QinQ config for %s: %s",
                             p->interface, strerror(errno));
                rc = -1;
                continue;
            }
            print_qinq_port_provisioned(p->interface, ifindex, p, i, prof, "");
        }
    }
    
    if (xlate_fd >= 0)
        close(xlate_fd);
    if (untag_fd >= 0)
        close(untag_fd);
    close(tpid_fd);
    close(fd);
    return rc;
}

static int parse_int64_value(const char *str, __s64 *out)
{
    char *end = NULL;
    long long parsed;

    if (!str || !out || str[0] == '\0')
        return 0;

    errno = 0;
    parsed = strtoll(str, &end, 10);
    if (errno != 0 || end == str || *end != '\0')
        return 0;

    *out = (__s64)parsed;
    return 1;
}

static int write_module_configs(struct loader_ctx *ctx)
{
    int map_fd;

    map_fd = bpf_obj_get("/sys/fs/bpf/rs_module_config_map");
    if (map_fd < 0) {
        RS_LOG_WARN("Module config map unavailable, skipping module config write");
        return 0;
    }

    for (int i = 0; i < ctx->num_modules; i++) {
        const struct rs_profile_module_entry *entry;

        entry = find_module_profile_entry(&ctx->profile, ctx->modules[i].name);
        if (!entry || entry->config_count <= 0)
            continue;

        for (int j = 0; j < entry->config_count; j++) {
            struct rs_module_config_key key = {};
            struct rs_module_config_value val = {};
            const char *cfg_value = entry->config[j].value;
            __s64 int_value = 0;
            int err;

            strncpy(key.module_name, ctx->modules[i].name, sizeof(key.module_name) - 1);
            strncpy(key.param_name, entry->config[j].key, sizeof(key.param_name) - 1);

            if (strcmp(cfg_value, "true") == 0 || strcmp(cfg_value, "false") == 0) {
                val.type = 1;
                val.bool_val = (strcmp(cfg_value, "true") == 0) ? 1 : 0;
            } else if (parse_int64_value(cfg_value, &int_value)) {
                val.type = 0;
                val.int_val = int_value;
            } else {
                val.type = 2;
                strncpy(val.str_val, cfg_value, sizeof(val.str_val) - 1);
            }

            err = bpf_map_update_elem(map_fd, &key, &val, BPF_ANY);
            if (err) {
                RS_LOG_WARN("Failed to write module config %s.%s: %s",
                            key.module_name,
                            key.param_name,
                            strerror(errno));
            }
        }
    }

    close(map_fd);
    return 0;
}

/* Initialize VLAN map with default VLAN 1 containing all ports
 * 
 * CRITICAL: Without this, VLAN module will drop all packets!
 * PoC initializes vlan_peer_array in loader - we must do the same.
 */
static int initialize_vlan_map(struct loader_ctx *ctx)
{
    int i, j, err;
    char path[256];
    int vlan_map_fd = -1;
    
    /* Find rs_vlan_map */
    snprintf(path, sizeof(path), "%s/rs_vlan_map", BPF_PIN_PATH);
    vlan_map_fd = bpf_obj_get(path);
    if (vlan_map_fd < 0) {
        /* Try finding in loaded modules */
        for (i = 0; i < ctx->num_modules; i++) {
            if (ctx->modules[i].obj) {
                struct bpf_map *map = bpf_object__find_map_by_name(ctx->modules[i].obj, "rs_vlan_map");
                if (map) {
                    vlan_map_fd = bpf_map__fd(map);
                    break;
                }
            }
        }
    }
    
    if (vlan_map_fd < 0) {
        printf("Warning: rs_vlan_map not found, VLAN validation may fail\n");
        return 0;
    }
    
    printf("\nInitializing VLAN map:\n");
    
    /* If profile has explicit VLAN configurations, use them */
    if (ctx->use_profile && ctx->profile.vlan_count > 0) {
        printf("  Using profile VLAN configurations (%d VLANs)\n", ctx->profile.vlan_count);
        
        for (i = 0; i < ctx->profile.vlan_count; i++) {
            struct rs_profile_vlan *pvlan = &ctx->profile.vlans[i];
            struct rs_vlan_members vlan = {
                .vlan_id = pvlan->vlan_id,
                .member_count = pvlan->tagged_count + pvlan->untagged_count,
            };
            
            /* Clear bitmasks */
            for (j = 0; j < 4; j++) {
                vlan.tagged_members[j] = 0;
                vlan.untagged_members[j] = 0;
            }
            
            /* Add tagged ports */
            for (j = 0; j < pvlan->tagged_count; j++) {
                __u32 ifindex = if_nametoindex(pvlan->tagged_ports[j]);
                if (ifindex == 0) {
                    RS_LOG_WARN("Tagged port %s not found", pvlan->tagged_ports[j]);
                    continue;
                }
                
                __u32 word_idx = ((ifindex - 1) / 64) & 3;
                __u64 bit_mask = 1ULL << ((ifindex - 1) % 64);
                vlan.tagged_members[word_idx] |= bit_mask;
            }
            
            /* Add untagged ports */
            for (j = 0; j < pvlan->untagged_count; j++) {
                __u32 ifindex = if_nametoindex(pvlan->untagged_ports[j]);
                if (ifindex == 0) {
                    RS_LOG_WARN("Untagged port %s not found", pvlan->untagged_ports[j]);
                    continue;
                }
                
                __u32 word_idx = ((ifindex - 1) / 64) & 3;
                __u64 bit_mask = 1ULL << ((ifindex - 1) % 64);
                vlan.untagged_members[word_idx] |= bit_mask;
            }
            
            __u16 vlan_id = pvlan->vlan_id;
            err = bpf_map_update_elem(vlan_map_fd, &vlan_id, &vlan, BPF_ANY);
            if (err) {
                RS_LOG_ERROR("Failed to create VLAN %d: %s", vlan_id, strerror(errno));
                continue;
            }
            
            printf("  VLAN %d (%s): %d tagged, %d untagged\n", 
                   pvlan->vlan_id, pvlan->name, pvlan->tagged_count, pvlan->untagged_count);
        }
        
        close(vlan_map_fd);
        return 0;
    }
    
    /* Otherwise create default VLAN 1 with all ports as untagged members */
    struct rs_vlan_members vlan1 = {
        .vlan_id = 1,
        .member_count = ctx->num_interfaces,
    };
    
    /* Clear bitmasks */
    for (i = 0; i < 4; i++) {
        vlan1.tagged_members[i] = 0;
        vlan1.untagged_members[i] = 0;
    }
    
    /* Add all ports to VLAN 1 as untagged members */
    for (i = 0; i < ctx->num_interfaces; i++) {
        __u32 ifindex = ctx->interfaces[i];
        
        /* Set bit in untagged_members bitmask
         * Each __u64 holds 64 ports, so:
         * - ifindex 1-64 go in untagged_members[0]
         * - ifindex 65-128 go in untagged_members[1], etc.
         */
        int word_idx = (ifindex - 1) / 64;  /* Which __u64 */
        int bit_idx = (ifindex - 1) % 64;   /* Which bit */
        
        if (word_idx < 4) {
            vlan1.untagged_members[word_idx] |= (1ULL << bit_idx);
        }
    }
    
    /* Insert VLAN 1 into map */
    __u16 vlan_key = 1;
    err = bpf_map_update_elem(vlan_map_fd, &vlan_key, &vlan1, BPF_ANY);
    if (err) {
        RS_LOG_ERROR("Failed to create default VLAN 1: %s", strerror(errno));
        return -1;
    }
    
    printf("  VLAN 1: %u ports (default untagged)\n", ctx->num_interfaces);
    return 0;
}

/* Initialize QoS configuration maps
 * 
 * CRITICAL: QoS module checks QOS_FLAG_ENABLED in qos_config_ext_map.
 * Without this initialization, QoS will be disabled and all packets pass through.
 */
static int initialize_qos_config(struct loader_ctx *ctx)
{
    int err;
    int qos_config_ext_fd = -1;
    int qos_config_fd = -1;
    
    /* Try to open qos_config_ext_map (pinned by egress_qos module) */
    qos_config_ext_fd = open_pinned_module_map(ctx, "qos_config_ext_map");
    
    if (qos_config_ext_fd < 0) {
        /* QoS module not loaded, skip initialization */
        if (ctx->verbose) {
            printf("QoS config: egress_qos module not loaded, skipping\n");
        }
        return 0;
    }
    
    /* Try to open qos_config_map (shared with afxdp_redirect) */
    qos_config_fd = open_pinned_module_map(ctx, "qos_config_map");
    
    printf("Initializing QoS configuration:\n");
    
    /* Initialize qos_config_ext (local to egress_qos) */
    struct qos_config_ext {
        __u32 flags;
        __u8  default_priority;
        __u8  pad[3];
        __u8  dscp_map[4];  /* QOS_MAX_PRIORITIES = 4 */
    } __attribute__((aligned(8)));
    
    struct qos_config_ext cfg_ext = {
        .flags = (1 << 0),  /* QOS_FLAG_ENABLED */
        .default_priority = 1,  /* NORMAL priority for unclassified */
        .dscp_map = {10, 18, 34, 46},  /* LOW=AF11, NORMAL=AF21, HIGH=AF41, CRITICAL=EF */
    };
    
    /* Check if profile overrides QoS settings */
    if (ctx->use_profile) {
        /* Enable rate limiting if configured */
        if (ctx->profile.settings.stats_enabled) {
            cfg_ext.flags |= (1 << 1);  /* QOS_FLAG_RATE_LIMIT_ENABLED */
        }
        /* Enable ECN marking (recommended for production) */
        cfg_ext.flags |= (1 << 2);  /* QOS_FLAG_ECN_ENABLED */
        /* Enable DSCP rewriting (standard behavior) */
        cfg_ext.flags |= (1 << 3);  /* QOS_FLAG_DSCP_REWRITE */
    }
    
    __u32 key = 0;
    err = bpf_map_update_elem(qos_config_ext_fd, &key, &cfg_ext, BPF_ANY);
    if (err) {
        RS_LOG_ERROR("Failed to initialize qos_config_ext_map: %s", strerror(errno));
        close(qos_config_ext_fd);
        if (qos_config_fd >= 0) close(qos_config_fd);
        return -1;
    }
    
    printf("  ✓ QoS enabled (flags=0x%x)\n", cfg_ext.flags);
    printf("  ✓ Default priority: NORMAL\n");
    printf("  ✓ DSCP marking: LOW=%u, NORMAL=%u, HIGH=%u, CRITICAL=%u\n",
           cfg_ext.dscp_map[0], cfg_ext.dscp_map[1], cfg_ext.dscp_map[2], cfg_ext.dscp_map[3]);
    
    /* Initialize qos_config (shared with afxdp_redirect) */
    if (qos_config_fd >= 0) {
        struct qos_config {
            __u32 dscp2prio[64];
            __u32 default_port;
            __u32 ecn_threshold;
            __u32 drop_threshold;
        } __attribute__((aligned(8)));
        
        struct qos_config cfg = {
            .default_port = 0,
            .ecn_threshold = 100,   /* ECN marking at 100 packets queue depth */
            .drop_threshold = 200,  /* Drop low-priority at 200 packets */
        };
        
        /* Initialize DSCP->priority mapping (default: DSCP value >> 3 maps to priority) */
        for (int i = 0; i < 64; i++) {
            /* Standard DiffServ mapping:
             * EF (46) -> CRITICAL (3)
             * AF4x (32-38) -> HIGH (2)
             * AF2x (16-22) -> NORMAL (1)
             * AF1x (8-14) -> LOW (0)
             * Default (0) -> NORMAL (1)
             */
            if (i == 46) {  /* EF */
                cfg.dscp2prio[i] = 3;  /* CRITICAL */
            } else if (i >= 32 && i <= 38) {  /* AF4x */
                cfg.dscp2prio[i] = 2;  /* HIGH */
            } else if (i >= 16 && i <= 22) {  /* AF2x */
                cfg.dscp2prio[i] = 1;  /* NORMAL */
            } else if (i >= 8 && i <= 14) {  /* AF1x */
                cfg.dscp2prio[i] = 0;  /* LOW */
            } else {
                cfg.dscp2prio[i] = 1;  /* NORMAL (default) */
            }
        }
        
        err = bpf_map_update_elem(qos_config_fd, &key, &cfg, BPF_ANY);
        if (err) {
            RS_LOG_WARN("Failed to initialize qos_config_map: %s", strerror(errno));
        } else {
            printf("  ✓ DSCP->priority mapping initialized\n");
            printf("  ✓ ECN threshold: %u packets\n", cfg.ecn_threshold);
            printf("  ✓ Drop threshold: %u packets\n", cfg.drop_threshold);
        }
        
        close(qos_config_fd);
    }
    
    close(qos_config_ext_fd);
    return 0;
}

/* Register a single BPF program as a diagnostic target.
 * Uses bpf_obj_get_info_by_fd() to derive prog_id from the live FD. */
static int register_diag_target(int targets_fd, int prog_fd,
                                __u16 stage_id, __u16 module_id,
                                __u16 hook, __u16 kind,
                                const char *prog_name, const char *module_name)
{
    struct bpf_prog_info info = {};
    __u32 info_len = sizeof(info);
    int err;

    if (targets_fd < 0 || prog_fd < 0)
        return -1;

    err = bpf_prog_get_info_by_fd(prog_fd, &info, &info_len);
    if (err) {
        RS_LOG_WARN("diag: bpf_prog_get_info_by_fd failed for %s: %s",
                    prog_name ? prog_name : "?", strerror(errno));
        return -1;
    }

    struct rs_diag_target_key key = { .prog_id = info.id };
    struct rs_diag_target val = {
        .prog_id       = info.id,
        .attach_btf_id = info.btf_id,
        .stage_id      = stage_id,
        .module_id     = module_id,
        .hook          = hook,
        .kind          = kind,
    };
    if (prog_name)
        snprintf(val.prog_name, sizeof(val.prog_name), "%s", prog_name);
    if (module_name)
        snprintf(val.module_name, sizeof(val.module_name), "%s", module_name);

    err = bpf_map_update_elem(targets_fd, &key, &val, BPF_ANY);
    if (err) {
        RS_LOG_WARN("diag: failed to register target %s (prog_id=%u): %s",
                    prog_name, info.id, strerror(errno));
        return -1;
    }

    RS_LOG_INFO("diag: registered target %s (prog_id=%u, stage=%u, module=%u, hook=%u, kind=%u)",
                prog_name, info.id, stage_id, module_id, hook, kind);
    return 0;
}

/* Populate rs_diag_targets with all loaded BPF programs */
static int populate_diag_targets(struct loader_ctx *ctx)
{
    if (ctx->rs_diag_targets_fd < 0) {
        printf("Diag targets: rs_diag_targets map not available, skipping\n");
        return 0;
    }

    int registered = 0;

    /* Register dispatcher (stage=1 = RS_STAGE_PREPROCESS, module=1 = RS_MOD_DISPATCHER) */
    if (ctx->dispatcher_fd >= 0) {
        if (register_diag_target(ctx->rs_diag_targets_fd, ctx->dispatcher_fd,
                                 1, 1, 0 /* RS_HOOK_XDP_INGRESS */,
                                 1 /* RS_DIAG_TARGET_DISPATCHER */,
                                 "rswitch_dispatcher", "dispatcher") == 0)
            registered++;
    }

    /* Register egress (stage=100, module=2 = RS_MOD_EGRESS) */
    if (ctx->egress_fd >= 0) {
        if (register_diag_target(ctx->rs_diag_targets_fd, ctx->egress_fd,
                                 100, 2, 1 /* RS_HOOK_XDP_EGRESS */,
                                 2 /* RS_DIAG_TARGET_EGRESS */,
                                 "rswitch_egress", "egress") == 0)
            registered++;
    }

    /* Register veth_egress if loaded */
    if (ctx->veth_egress_fd >= 0) {
        if (register_diag_target(ctx->rs_diag_targets_fd, ctx->veth_egress_fd,
                                 191, 0x100 + 13 /* RS_MOD_USER_BASE + 13 */,
                                 0 /* RS_HOOK_XDP_INGRESS */,
                                 2 /* RS_DIAG_TARGET_EGRESS */,
                                 "veth_egress_prog", "veth_egress") == 0)
            registered++;
    }

    /* Register all loaded modules */
    for (int i = 0; i < ctx->num_modules; i++) {
        struct loaded_module *mod = &ctx->modules[i];
        if (!mod->obj || mod->prog_fd < 0)
            continue;

        /* Determine hook from stage: stages >= 100 are egress */
        __u16 hook = (mod->stage >= 100) ? 1 : 0;

        /* Module ID: we use stage as a proxy since modules embed their
         * RS_THIS_MODULE_ID in BPF code, but we don't have easy access
         * to that value from user-space. The stage_id + module_name together
         * uniquely identify the module for rsdiag. For the module_id field,
         * we store 0 and let rsdiag match by prog_name/stage. */
        __u16 module_id_val = 0;

        /* Map well-known module names to their enum values.
         * Must match enum rs_obs_module_id in rswitch_abi.h:
         *   RS_MOD_USER_BASE = 4096 (0x1000) */
        static const struct {
            const char *name;
            __u16 module_id;
        } known_modules[] = {
            { "vlan",           20 },  /* RS_MOD_VLAN */
            { "qinq",           20 },  /* RS_MOD_VLAN (QinQ ingress, stage 21) */
            { "qos_classify",   25 },  /* RS_MOD_QOS_CLASSIFY */
            { "acl",            30 },  /* RS_MOD_ACL */
            { "route",          40 },  /* RS_MOD_ROUTE */
            { "flow_table",     60 },  /* RS_MOD_FLOW_TABLE */
            { "mirror",         70 },  /* RS_MOD_MIRROR */
            { "l2learn",        80 },  /* RS_MOD_L2LEARN */
            { "sflow",          85 },  /* RS_MOD_SFLOW */
            { "lastcall",       90 },  /* RS_MOD_LASTCALL */
            { "egress_qos",    170 },  /* RS_MOD_EGRESS_QOS */
            { "egress_vlan",   180 },  /* RS_MOD_EGRESS_VLAN */
            { "egress_qinq",   180 },  /* RS_MOD_EGRESS_VLAN (QinQ egress, stage 185) */
            { "egress_final",  190 },  /* RS_MOD_EGRESS_FINAL */
            { "veth_egress",   191 },  /* RS_MOD_VETH_EGRESS */
            { "source_guard",  4097 }, /* RS_MOD_USER_BASE + 1 */
            { "lldp",          4098 }, /* RS_MOD_USER_BASE + 2 */
            { "lacp",          4099 }, /* RS_MOD_USER_BASE + 3 */
            { "tunnel",        4100 }, /* RS_MOD_USER_BASE + 4 */
            { "nat",           4101 }, /* RS_MOD_USER_BASE + 5 */
            { "rate_limiter",  4102 }, /* RS_MOD_USER_BASE + 6 */
            { "stp",           4103 }, /* RS_MOD_USER_BASE + 7 */
            { "dhcp_snoop",    4104 }, /* RS_MOD_USER_BASE + 8 */
            { "conntrack",     4105 }, /* RS_MOD_USER_BASE + 9 */
            { "arp_learn",     4106 }, /* RS_MOD_USER_BASE + 10 */
            { "core_example",  4107 }, /* RS_MOD_USER_BASE + 11 */
            { "afxdp_redirect",4108 }, /* RS_MOD_USER_BASE + 12 */
        };

        for (int k = 0; k < (int)(sizeof(known_modules) / sizeof(known_modules[0])); k++) {
            if (strcmp(mod->name, known_modules[k].name) == 0) {
                module_id_val = known_modules[k].module_id;
                break;
            }
        }

        if (register_diag_target(ctx->rs_diag_targets_fd, mod->prog_fd,
                                 (__u16)mod->stage, module_id_val, hook,
                                 3 /* RS_DIAG_TARGET_MODULE */,
                                 mod->name, mod->name) == 0)
            registered++;
    }

    printf("Diag targets: registered %d programs\n", registered);
    return 0;
}

static int initialize_obs_config(struct loader_ctx *ctx)
{
    if (ctx->rs_obs_cfg_map_fd < 0) {
        printf("Obs config: rs_obs_cfg_map not available, skipping\n");
        return 0;
    }

    struct {
        __u32 level;
        __u32 sample_ppm;
        __u64 event_mask;
        __u32 burst_limit;
        __u32 reserved;
    } cfg = {
        .level       = 0,        /* RS_OBS_LEVEL_L0 */
        .sample_ppm  = 1000,     /* 0.1 % */
        .event_mask  = 0xFFFF,
        .burst_limit = 4,
        .reserved    = 0,
    };

    __u32 key = 0;
    int err = bpf_map_update_elem(ctx->rs_obs_cfg_map_fd, &key, &cfg, BPF_ANY);
    if (err) {
        RS_LOG_WARN("Failed to write rs_obs_cfg_map: %s", strerror(errno));
        return -1;
    }

    printf("Obs config: L0 enabled, sample_ppm=%u, burst_limit=%u\n",
           cfg.sample_ppm, cfg.burst_limit);
    return 0;
}

/* Populate devmaps with queue isolation
 * 
 * Following PoC pattern: find rs_xdp_devmap from lastcall module object
 * (not pinned, not in dispatcher - matches PoC's egress_map approach)
 */
static int populate_devmaps(struct loader_ctx *ctx)
{
    int i, err;
    int xdp_devmap_fd = -1, afxdp_devmap_fd = -1;
    int egress_prog_fd = ctx->egress_fd;  /* Egress already loaded in load_core_programs() */
    
    if (egress_prog_fd < 0) {
        RS_LOG_WARN("Egress program not loaded - VLAN isolation will NOT work!");
    }
    
    /* Find rs_xdp_devmap from lastcall module (owner)
     * Following PoC: loader finds egress_map from lastcall object
     */
    for (i = 0; i < ctx->num_modules; i++) {
        if (strcmp(ctx->modules[i].name, "lastcall") == 0 && ctx->modules[i].obj) {
            struct bpf_map *map = bpf_object__find_map_by_name(ctx->modules[i].obj, "rs_xdp_devmap");
            if (map) {
                xdp_devmap_fd = bpf_map__fd(map);
                printf("Found rs_xdp_devmap in lastcall module: fd=%d\n", xdp_devmap_fd);
                /* Update context for consistency */
                ctx->rs_devmap_fd = xdp_devmap_fd;
                break;
            }
        }
    }
    
    /* Open AF_XDP devmap */
    afxdp_devmap_fd = open_pinned_module_map(ctx, "afxdp_devmap");
    if (afxdp_devmap_fd < 0) {
        /* Try finding in loaded modules */
        for (i = 0; i < ctx->num_modules; i++) {
            if (ctx->modules[i].obj) {
                struct bpf_map *map = bpf_object__find_map_by_name(ctx->modules[i].obj, "afxdp_devmap");
                if (map) {
                    afxdp_devmap_fd = bpf_map__fd(map);
                    break;
                }
            }
        }
    }
    
    if (xdp_devmap_fd < 0 && afxdp_devmap_fd < 0) {
        RS_LOG_WARN("No devmaps found, skipping devmap population");
        return 0;
    }
    
    printf("\nPopulating devmaps with queue isolation:\n");
    
    for (i = 0; i < ctx->num_interfaces; i++) {
        __u32 ifindex = ctx->interfaces[i];
        char ifname[IF_NAMESIZE];
        if (!if_indextoname(ifindex, ifname))
            snprintf(ifname, sizeof(ifname), "if%u", ifindex);
        
        /* XDP devmap: queue 1 (round-robin across 1-3 in production) */
        if (xdp_devmap_fd >= 0) {
            struct bpf_devmap_val xdp_val = {
                .ifindex = ifindex,
                .bpf_prog.fd = egress_prog_fd,  /* Attach egress hook for VLAN isolation */
            };
            /* Note: Queue selection via xdp_txq_id not supported in all kernels.
             * For queue isolation, use ethtool -X to configure RSS or run
             * setup_nic_queues.sh to set IRQ affinity */
            
            err = bpf_map_update_elem(xdp_devmap_fd, &ifindex, &xdp_val, BPF_ANY);
            if (err) {
                RS_LOG_WARN("Failed to add %s to XDP devmap: %s",
                            ifname, strerror(errno));
            } else {
                if (egress_prog_fd >= 0) {
                    printf("  XDP devmap: %s (ifindex=%u) with egress hook\n", ifname, ifindex);
                } else {
                    printf("  XDP devmap: %s (ifindex=%u) without egress hook\n", ifname, ifindex);
                }
            }
        }
        
        /* AF_XDP devmap: queue 0 (dedicated for high-priority) */
        if (afxdp_devmap_fd >= 0) {
            struct bpf_devmap_val afxdp_val = {
                .ifindex = ifindex,
                .bpf_prog.fd = -1,
            };
            /* Note: Queue 0 isolation achieved via NIC IRQ affinity.
             * Run setup_nic_queues.sh to configure. */
            
            err = bpf_map_update_elem(afxdp_devmap_fd, &ifindex, &afxdp_val, BPF_ANY);
            if (err) {
                RS_LOG_WARN("Failed to add %s to AF_XDP devmap: %s",
                            ifname, strerror(errno));
            } else {
                printf("  AF_XDP devmap: %s (ifindex=%u)\n", ifname, ifindex);
            }
        }
    }
    
    printf("Queue isolation framework enabled (use setup_nic_queues.sh for IRQ affinity)\n");
    return 0;
}

static int is_module_loaded(const struct loader_ctx *ctx, const char *module_name)
{
    for (int i = 0; i < ctx->num_modules; i++) {
        if (ctx->modules[i].obj && strcmp(ctx->modules[i].name, module_name) == 0)
            return 1;
    }
    return 0;
}

static int should_enable_veth_egress(const struct loader_ctx *ctx,
                                     const char **skip_reason)
{
    if (!ctx->use_profile) {
        if (skip_reason)
            *skip_reason = "no profile loaded";
        return 0;
    }
    if (!ctx->profile.voqd.enabled) {
        if (skip_reason)
            *skip_reason = "VOQ/veth-egress disabled";
        return 0;
    }
    if (!ctx->profile.voqd.use_veth_egress) {
        if (skip_reason)
            *skip_reason = "voqd_config.use_veth_egress is false";
        return 0;
    }
    if (!is_module_loaded(ctx, "afxdp_redirect")) {
        if (skip_reason)
            *skip_reason = "afxdp_redirect module not in pipeline";
        return 0;
    }
    return 1;
}

static int should_enable_mgmt_veth(const struct loader_ctx *ctx,
                                   const char **skip_reason)
{
    if (!ctx->use_profile) {
        if (skip_reason)
            *skip_reason = "no profile loaded";
        return 0;
    }
    if (!ctx->profile.mgmt.enabled) {
        if (skip_reason)
            *skip_reason = "management.enabled is false";
        return 0;
    }
    if (!ctx->profile.mgmt.use_namespace) {
        if (skip_reason)
            *skip_reason = "management.use_namespace is false";
        return 0;
    }
    return 1;
}

static void log_virtual_interface_summary(const struct loader_ctx *ctx)
{
    const char *veth_reason = NULL;
    const char *mgmt_reason = NULL;

    printf("\nVirtual interfaces summary:\n");
    if (ctx->veth_egress_enabled && ctx->veth_out_ifindex > 0) {
        printf("  veth_voq_out (veth_egress): attached (ifindex=%u)\n",
               ctx->veth_out_ifindex);
    } else if (!should_enable_veth_egress(ctx, &veth_reason)) {
        printf("  veth_voq_out (veth_egress): skipped (%s)\n", veth_reason);
    } else {
        printf("  veth_voq_out (veth_egress): disabled (veth_voq_out unavailable or attach failed)\n");
    }

    if (ctx->mgmt_ifindex > 0) {
        const char *ns = ctx->profile.mgmt.namespace_name[0]
                         ? ctx->profile.mgmt.namespace_name
                         : "rswitch-mgmt";
        printf("  mgmt-br / mgmt0: created and attached (ifindex=%u, ns=%s)\n",
               ctx->mgmt_ifindex, ns);
    } else if (!should_enable_mgmt_veth(ctx, &mgmt_reason)) {
        printf("  mgmt-br / mgmt0: skipped (%s)\n", mgmt_reason);
    } else {
        printf("  mgmt-br / mgmt0: not created (setup failed)\n");
    }
}

static int setup_veth_egress(struct loader_ctx *ctx)
{
    char path[256];
    const char *skip_reason = NULL;
    int err;
    
    if (!ctx->veth_egress_enabled || !should_enable_veth_egress(ctx, &skip_reason)) {
        ctx->veth_egress_enabled = 0;
        return 0;
    }
    
    ctx->veth_out_ifindex = if_nametoindex("veth_voq_out");
    if (ctx->veth_out_ifindex == 0) {
        RS_LOG_WARN("veth_voq_out not found. Run setup_veth_egress.sh first.");
        ctx->veth_egress_enabled = 0;
        return 0;
    }
    
    snprintf(path, sizeof(path), "%s/veth_egress.bpf.o", g_build_dir);
    ctx->veth_egress_obj = bpf_object__open(path);
    err = libbpf_get_error(ctx->veth_egress_obj);
    if (err) {
        RS_LOG_WARN("Failed to open veth_egress.bpf.o: %s", strerror(-err));
        ctx->veth_egress_obj = NULL;
        ctx->veth_egress_enabled = 0;
        return 0;
    }
    
    err = bpf_object__load(ctx->veth_egress_obj);
    if (err) {
        RS_LOG_WARN("Failed to load veth_egress.bpf.o: %s", strerror(-err));
        bpf_object__close(ctx->veth_egress_obj);
        ctx->veth_egress_obj = NULL;
        ctx->veth_egress_enabled = 0;
        return 0;
    }
    
    ctx->veth_egress_prog = bpf_object__find_program_by_name(ctx->veth_egress_obj,
                                                             "veth_egress_redirect");
    if (!ctx->veth_egress_prog) {
        RS_LOG_WARN("veth_egress_redirect program not found");
        bpf_object__close(ctx->veth_egress_obj);
        ctx->veth_egress_obj = NULL;
        ctx->veth_egress_enabled = 0;
        return 0;
    }
    
    ctx->veth_egress_fd = bpf_program__fd(ctx->veth_egress_prog);
    
    struct bpf_map *devmap = bpf_object__find_map_by_name(ctx->veth_egress_obj, "voq_egress_devmap");
    if (devmap) {
        ctx->voq_egress_devmap_fd = bpf_map__fd(devmap);
    }
    
    struct bpf_map *config_map = bpf_object__find_map_by_name(ctx->veth_egress_obj, "veth_egress_config_map");
    if (config_map) {
        int config_fd = bpf_map__fd(config_map);
        struct {
            __u32 enabled;
            __u32 veth_out_ifindex;
            __u32 default_egress_if;
            __u32 flags;
        } config = {
            .enabled = 1,
            .veth_out_ifindex = ctx->veth_out_ifindex,
            .default_egress_if = ctx->num_interfaces > 0 ? ctx->interfaces[0] : 0,
            .flags = 0,
        };
        __u32 key = 0;
        bpf_map_update_elem(config_fd, &key, &config, BPF_ANY);
    }
    
    if (ctx->voq_egress_devmap_fd >= 0 && ctx->egress_fd >= 0) {
        for (int i = 0; i < ctx->num_interfaces; i++) {
            __u32 ifindex = ctx->interfaces[i];
            struct bpf_devmap_val val = {
                .ifindex = ifindex,
                .bpf_prog.fd = ctx->egress_fd,
            };
            err = bpf_map_update_elem(ctx->voq_egress_devmap_fd, &ifindex, &val, BPF_ANY);
            if (err) {
                char ifname[IF_NAMESIZE];
                if (!if_indextoname(ifindex, ifname))
                    snprintf(ifname, sizeof(ifname), "if%u", ifindex);
                RS_LOG_WARN("Failed to add %s to voq_egress_devmap: %s",
                            ifname, strerror(errno));
            }
        }
    }
    
    LIBBPF_OPTS(bpf_xdp_attach_opts, opts);
    err = bpf_xdp_attach(ctx->veth_out_ifindex, ctx->veth_egress_fd,
                         XDP_FLAGS_DRV_MODE, &opts);
    if (err) {
        err = bpf_xdp_attach(ctx->veth_out_ifindex, ctx->veth_egress_fd,
                             XDP_FLAGS_SKB_MODE, &opts);
        if (err) {
            RS_LOG_WARN("Failed to attach XDP to veth_voq_out: %s",
                        strerror(-err));
            ctx->veth_egress_enabled = 0;
            return 0;
        }
        printf("Veth egress: attached to veth_voq_out (generic mode)\n");
    } else {
        printf("Veth egress: attached to veth_voq_out (native mode)\n");
    }
    
    printf("Veth egress path enabled: VOQd TX -> veth -> XDP -> physical NIC\n");
    return 0;
}

static int prepare_interface(const char *ifname);

static int setup_mgmt_veth(struct loader_ctx *ctx)
{
    char cmd[512];
    __u32 mgmt_ifindex;
    int err;
    const char *veth_host = "mgmt-br";
    const char *veth_ns = "mgmt0";
    const char *ns_name;
    const char *skip_reason = NULL;
    __u16 mgmt_vlan;

    RS_LOG_INFO("setup_mgmt_veth: use_profile=%d mgmt.enabled=%d mgmt.use_namespace=%d",
                ctx->use_profile, ctx->profile.mgmt.enabled,
                ctx->profile.mgmt.use_namespace);

    if (!should_enable_mgmt_veth(ctx, &skip_reason)) {
        printf("  Skipping mgmt-br / mgmt0 (%s)\n", skip_reason);
        return 0;
    }

    ns_name = ctx->profile.mgmt.namespace_name[0]
              ? ctx->profile.mgmt.namespace_name
              : "rswitch-mgmt";
    mgmt_vlan = ctx->profile.mgmt.mgmt_vlan;
    if (mgmt_vlan == 0)
        mgmt_vlan = 1;

    RS_LOG_INFO("Setting up management veth in XDP pipeline (ns=%s vlan=%u)",
                ns_name, mgmt_vlan);

    snprintf(cmd, sizeof(cmd), "ip netns list 2>/dev/null | grep -qw '%s'", ns_name);
    if (system(cmd) != 0) {
        snprintf(cmd, sizeof(cmd), "ip netns add %s", ns_name);
        if (system(cmd) != 0) {
            RS_LOG_ERROR("Failed to create namespace %s", ns_name);
            return -1;
        }
    }

    snprintf(cmd, sizeof(cmd), "ip link del %s 2>/dev/null", veth_host);
    system(cmd);

    snprintf(cmd, sizeof(cmd), "ip link add %s type veth peer name %s",
             veth_host, veth_ns);
    if (system(cmd) != 0) {
        RS_LOG_ERROR("Failed to create veth pair %s <-> %s", veth_host, veth_ns);
        return -1;
    }
    ctx->mgmt_veth_created = 1;

    snprintf(cmd, sizeof(cmd), "ip link set %s netns %s", veth_ns, ns_name);
    if (system(cmd) != 0) {
        RS_LOG_ERROR("Failed to move %s into namespace %s", veth_ns, ns_name);
        return -1;
    }

    snprintf(cmd, sizeof(cmd), "ip link set %s up", veth_host);
    system(cmd);
    snprintf(cmd, sizeof(cmd), "ip netns exec %s ip link set %s up", ns_name, veth_ns);
    system(cmd);
    snprintf(cmd, sizeof(cmd), "ip netns exec %s ip link set lo up", ns_name);
    system(cmd);

    snprintf(cmd, sizeof(cmd),
             "ip netns exec %s ethtool -K %s tx off sg off tso off 2>/dev/null",
             ns_name, veth_ns);
    system(cmd);
    snprintf(cmd, sizeof(cmd),
             "ethtool -K %s tx off sg off tso off 2>/dev/null", veth_host);
    system(cmd);

    /* Native XDP devmap redirect requires NAPI active on the receiving veth.
     * Without an XDP program, veth_xdp_xmit() silently drops every frame.
     */
    {
        struct bpf_insn pass_prog[] = {
            /* BPF_MOV64_IMM(BPF_REG_0, XDP_PASS) */
            { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0,
              .src_reg = 0, .off = 0, .imm = XDP_PASS },
            /* BPF_EXIT_INSN() */
            { .code = BPF_JMP | BPF_EXIT, .dst_reg = 0,
              .src_reg = 0, .off = 0, .imm = 0 },
        };
        LIBBPF_OPTS(bpf_prog_load_opts, opts);
        int pass_fd = bpf_prog_load(BPF_PROG_TYPE_XDP, "xdp_pass",
                                     "GPL", pass_prog, 2, &opts);
        if (pass_fd < 0) {
            RS_LOG_WARN("Failed to create XDP_PASS prog for %s: %s",
                        veth_ns, strerror(errno));
        } else {
            char ns_path[128];
            snprintf(ns_path, sizeof(ns_path), "/var/run/netns/%s", ns_name);
            int netns_fd = open(ns_path, O_RDONLY);
            if (netns_fd >= 0) {
                int orig_ns = open("/proc/self/ns/net", O_RDONLY);
                if (setns(netns_fd, CLONE_NEWNET) == 0) {
                    __u32 peer_idx = if_nametoindex(veth_ns);
                    if (peer_idx > 0) {
                        int att_err = bpf_xdp_attach(peer_idx, pass_fd,
                                                      XDP_FLAGS_UPDATE_IF_NOEXIST, NULL);
                        if (att_err)
                            RS_LOG_WARN("Failed to attach XDP_PASS to %s: %s",
                                        veth_ns, strerror(-att_err));
                        else
                            printf("  XDP_PASS attached to %s (enables NAPI for devmap redirect)\n",
                                   veth_ns);
                    }
                    if (orig_ns >= 0) {
                        setns(orig_ns, CLONE_NEWNET);
                        close(orig_ns);
                    }
                } else {
                    RS_LOG_WARN("setns to %s failed: %s", ns_name, strerror(errno));
                    if (orig_ns >= 0) close(orig_ns);
                }
                close(netns_fd);
            }
            close(pass_fd);
        }
    }

    mgmt_ifindex = if_nametoindex(veth_host);
    if (mgmt_ifindex == 0) {
        RS_LOG_ERROR("mgmt-br ifindex lookup failed after creation");
        return -1;
    }

    printf("  Created veth pair: %s (ifindex=%u) <-> %s (ns:%s)\n",
           veth_host, mgmt_ifindex, veth_ns, ns_name);

    prepare_interface(veth_host);

    RS_LOG_INFO("mgmt-br map fds: port_config=%d, ifindex_to_port=%d, devmap=%d, egress=%d",
                ctx->rs_port_config_map_fd, ctx->rs_ifindex_to_port_map_fd,
                ctx->rs_devmap_fd, ctx->egress_fd);

    if (ctx->rs_port_config_map_fd >= 0) {
        __u32 port_idx = ctx->num_interfaces;
        RS_LOG_INFO("mgmt-br: setting ifindex_to_port: ifindex=%u -> port_idx=%u (fd=%d)",
                    mgmt_ifindex, port_idx, ctx->rs_ifindex_to_port_map_fd);
        err = bpf_map_update_elem(ctx->rs_ifindex_to_port_map_fd,
                                  &mgmt_ifindex, &port_idx, BPF_ANY);
        if (err)
            RS_LOG_WARN("Failed to create ifindex->port_idx for mgmt-br: %s", strerror(errno));

        struct rs_port_config cfg = {
            .ifindex = mgmt_ifindex,
            .enabled = 1,
            .mgmt_type = 1,
            .vlan_mode = RS_VLAN_MODE_ACCESS,
            .learning = 1,
            .pvid = mgmt_vlan,
            .native_vlan = mgmt_vlan,
            .access_vlan = mgmt_vlan,
            .default_prio = 0,
            .trust_dscp = 0,
        };

        err = bpf_map_update_elem(ctx->rs_port_config_map_fd,
                                  &mgmt_ifindex, &cfg, BPF_ANY);
        if (err)
            RS_LOG_WARN("Failed to configure mgmt-br port: %s", strerror(errno));
        else
            RS_LOG_INFO("mgmt-br port_config: ifindex=%u, ACCESS vlan=%u, learning=on",
                        mgmt_ifindex, mgmt_vlan);
    } else {
        RS_LOG_WARN("mgmt-br: rs_port_config_map_fd=%d, skipping port config",
                    ctx->rs_port_config_map_fd);
    }

    if (ctx->rs_devmap_fd >= 0) {
        struct bpf_devmap_val xdp_val = {
            .ifindex = mgmt_ifindex,
            .bpf_prog.fd = ctx->egress_fd,
        };
        RS_LOG_INFO("mgmt-br: adding to devmap: key=ifindex=%u, val.ifindex=%u, val.prog.fd=%d",
                    mgmt_ifindex, mgmt_ifindex, ctx->egress_fd);
        err = bpf_map_update_elem(ctx->rs_devmap_fd, &mgmt_ifindex,
                                  &xdp_val, BPF_ANY);
        if (err)
            RS_LOG_WARN("Failed to add mgmt-br to XDP devmap: %s (errno=%d)",
                        strerror(errno), errno);
        else
            RS_LOG_INFO("mgmt-br added to XDP devmap (ifindex=%u) with egress hook",
                        mgmt_ifindex);
    } else {
        RS_LOG_WARN("mgmt-br: rs_devmap_fd=%d, skipping devmap registration",
                    ctx->rs_devmap_fd);
    }

    {
        char path[256];
        snprintf(path, sizeof(path), "%s/rs_vlan_map", BPF_PIN_PATH);
        int vlan_map_fd = bpf_obj_get(path);
        if (vlan_map_fd < 0) {
            for (int i = 0; i < ctx->num_modules; i++) {
                if (ctx->modules[i].obj) {
                    struct bpf_map *map = bpf_object__find_map_by_name(
                        ctx->modules[i].obj, "rs_vlan_map");
                    if (map) {
                        vlan_map_fd = bpf_map__fd(map);
                        break;
                    }
                }
            }
        }
        if (vlan_map_fd >= 0) {
            struct rs_vlan_members vlan = {0};
            __u16 vkey = mgmt_vlan;
            err = bpf_map_lookup_elem(vlan_map_fd, &vkey, &vlan);
            if (err) {
                memset(&vlan, 0, sizeof(vlan));
                vlan.vlan_id = mgmt_vlan;
            }

            int word_idx = (mgmt_ifindex - 1) / 64;
            int bit_idx = (mgmt_ifindex - 1) % 64;
            if (word_idx < 4) {
                vlan.untagged_members[word_idx] |= (1ULL << bit_idx);
                vlan.member_count++;
            }

            err = bpf_map_update_elem(vlan_map_fd, &vkey, &vlan, BPF_ANY);
            if (err)
                RS_LOG_WARN("Failed to add mgmt-br to VLAN %u: %s",
                            mgmt_vlan, strerror(errno));
            else
                RS_LOG_INFO("VLAN %u: added mgmt-br (ifindex=%u) as untagged member "
                            "(word=%d bit=%d)", mgmt_vlan, mgmt_ifindex,
                            (mgmt_ifindex - 1) / 64, (mgmt_ifindex - 1) % 64);

            if (vlan_map_fd != ctx->rs_vlan_map_fd)
                close(vlan_map_fd);
        }
    }

    /*
     * Attach mgmt-br with the SAME XDP mode as physical ports.
     * Mismatched modes (e.g. native on physical, SKB on mgmt-br) cause
     * BPF_F_BROADCAST devmap redirect to silently fail.
     *
     * Query a physical port to determine the actual attach mode, since
     * DEFAULT_XDP_FLAGS lets the kernel choose and veth always prefers native.
     */
    __u32 mgmt_xdp_flags = ctx->xdp_flags;
    if (ctx->num_interfaces > 0) {
        struct bpf_xdp_query_opts qopts = { .sz = sizeof(qopts) };
        if (bpf_xdp_query(ctx->interfaces[0], 0, &qopts) == 0) {
            if (qopts.skb_prog_id > 0)
                mgmt_xdp_flags = XDP_FLAGS_SKB_MODE | XDP_FLAGS_UPDATE_IF_NOEXIST;
            else
                mgmt_xdp_flags = XDP_FLAGS_UPDATE_IF_NOEXIST;
        }
    }
    err = bpf_xdp_attach(mgmt_ifindex, ctx->dispatcher_fd,
                          mgmt_xdp_flags, NULL);
    if (err) {
        RS_LOG_WARN("Failed to attach XDP dispatcher to mgmt-br: %s",
                    strerror(-err));
    } else {
        printf("  XDP dispatcher attached to mgmt-br (%s mode)\n",
               (mgmt_xdp_flags & XDP_FLAGS_SKB_MODE) ? "generic/SKB" : "native");
    }

    ctx->mgmt_ifindex = mgmt_ifindex;

    printf("  Management veth ready for XDP pipeline participation\n");
    return 0;
}

/* Attach dispatcher to interfaces */
/* Prepare interface for XDP (promiscuous mode + disable VLAN offload) */
static int prepare_interface(const char *ifname)
{
    char cmd[256];
    int ret;
    
    /* Enable promiscuous mode for switch operation */
    snprintf(cmd, sizeof(cmd), "ip link set dev %s promisc on 2>/dev/null", ifname);
    ret = system(cmd);
    if (ret != 0) {
        RS_LOG_WARN("Failed to enable promiscuous mode on %s", ifname);
    }
    
    /* Disable hardware VLAN offload so XDP can see VLAN tags */
    snprintf(cmd, sizeof(cmd), "ethtool -K %s rx-vlan-offload off 2>/dev/null", ifname);
    ret = system(cmd);
    if (ret != 0) {
        RS_LOG_WARN("Failed to disable VLAN offload on %s", ifname);
    }
    
    return 0;
}

static int ensure_dir_recursive(const char *path, mode_t mode)
{
    char tmp[256];
    size_t len;

    if (!path || path[0] == '\0')
        return -1;

    len = strlen(path);
    if (len >= sizeof(tmp))
        return -1;

    memcpy(tmp, path, len + 1);
    if (len > 1 && tmp[len - 1] == '/')
        tmp[len - 1] = '\0';

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }

    if (mkdir(tmp, mode) && errno != EEXIST)
        return -1;

    struct stat st;
    if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode))
        return -1;

    return 0;
}

static void json_write_escaped(FILE *fp, const char *s)
{
    fputc('"', fp);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            switch (*p) {
            case '"':  fputs("\\\"", fp); break;
            case '\\': fputs("\\\\", fp); break;
            case '\b': fputs("\\b", fp);  break;
            case '\f': fputs("\\f", fp);  break;
            case '\n': fputs("\\n", fp);  break;
            case '\r': fputs("\\r", fp);  break;
            case '\t': fputs("\\t", fp);  break;
            default:
                if (*p < 0x20)
                    fprintf(fp, "\\u%04x", *p);
                else
                    fputc(*p, fp);
                break;
            }
        }
    }
    fputc('"', fp);
}

static const char *query_xdp_mode(__u32 ifindex)
{
    struct bpf_xdp_query_opts qopts = { .sz = sizeof(qopts) };

    if (bpf_xdp_query(ifindex, 0, &qopts) != 0)
        return "unknown";

    return qopts.skb_prog_id > 0 ? "generic" : "native";
}

static __u32 get_prog_id_by_fd(int prog_fd)
{
    struct bpf_prog_info info = {};
    __u32 info_len = sizeof(info);

    if (prog_fd < 0)
        return 0;

    if (bpf_prog_get_info_by_fd(prog_fd, &info, &info_len) < 0)
        return 0;

    return info.id;
}

static int write_pipeline_manifest(const struct loader_ctx *ctx)
{
    const char *iface_modes[MAX_INTERFACES];
    const char *ingress_xdp_mode = "unknown";
    int has_native = 0, has_generic = 0;
    char tmp_path[256];
    int fd;
    FILE *fp;
    int first;

    if (ensure_dir_recursive(PIPELINE_MANIFEST_DIR, 0755) < 0) {
        RS_LOG_WARN("Failed to create manifest directory %s: %s",
                    PIPELINE_MANIFEST_DIR, strerror(errno));
        return -1;
    }

    for (int i = 0; i < ctx->num_interfaces; i++) {
        iface_modes[i] = query_xdp_mode(ctx->interfaces[i]);
        if (strcmp(iface_modes[i], "generic") == 0)
            has_generic = 1;
        else if (strcmp(iface_modes[i], "native") == 0)
            has_native = 1;
    }
    if (has_generic)
        ingress_xdp_mode = "generic";
    else if (has_native)
        ingress_xdp_mode = "native";

    snprintf(tmp_path, sizeof(tmp_path), "%s/.pipeline_manifest.json.XXXXXX",
             PIPELINE_MANIFEST_DIR);
    fd = mkstemp(tmp_path);
    if (fd < 0) {
        RS_LOG_WARN("Failed to create temp manifest file in %s: %s",
                    PIPELINE_MANIFEST_DIR, strerror(errno));
        return -1;
    }

    if (fchmod(fd, 0644) < 0)
        RS_LOG_WARN("Failed to chmod temp manifest file: %s", strerror(errno));

    fp = fdopen(fd, "w");
    if (!fp) {
        RS_LOG_WARN("Failed to fdopen temp manifest file: %s", strerror(errno));
        close(fd);
        unlink(tmp_path);
        return -1;
    }

    fprintf(fp, "{\n");
    fprintf(fp, "  \"schema_version\": 1,\n");
    fprintf(fp, "  \"generated_at\": \"%lld\",\n", (long long)time(NULL));

    fprintf(fp, "  \"ingress\": [");
    first = 1;
    for (int i = 0; i < ctx->num_modules; i++) {
        const struct loaded_module *mod = &ctx->modules[i];
        __u32 prog_id;

        if (!mod->obj || mod->prog_fd < 0 || mod->prog_array_slot < 0)
            continue;
        if (mod->desc.hook != RS_HOOK_XDP_INGRESS)
            continue;

        prog_id = get_prog_id_by_fd(mod->prog_fd);
        fprintf(fp, "%s\n    { \"slot\": %u, \"name\": ",
                first ? "" : ",", (__u32)mod->prog_array_slot);
        json_write_escaped(fp, mod->name);
        fprintf(fp, ", \"stage\": %u, \"prog_id\": %u, \"xdp_mode\": ",
                (__u32)mod->stage, prog_id);
        json_write_escaped(fp, ingress_xdp_mode);
        fprintf(fp, " }");
        first = 0;
    }
    fprintf(fp, "%s],\n", first ? "" : "\n  ");

    fprintf(fp, "  \"egress\": [");
    first = 1;
    for (int i = 0; i < ctx->num_modules; i++) {
        const struct loaded_module *mod = &ctx->modules[i];
        __u32 prog_id;

        if (!mod->obj || mod->prog_fd < 0 || mod->prog_array_slot < 0)
            continue;
        if (mod->desc.hook != RS_HOOK_XDP_EGRESS)
            continue;

        prog_id = get_prog_id_by_fd(mod->prog_fd);
        fprintf(fp, "%s\n    { \"slot\": %u, \"name\": ",
                first ? "" : ",", (__u32)mod->prog_array_slot);
        json_write_escaped(fp, mod->name);
        fprintf(fp, ", \"stage\": %u, \"prog_id\": %u }",
                (__u32)mod->stage, prog_id);
        first = 0;
    }
    fprintf(fp, "%s],\n", first ? "" : "\n  ");

    fprintf(fp, "  \"interfaces\": [");
    first = 1;
    for (int i = 0; i < ctx->num_interfaces; i++) {
        __u32 ifindex = ctx->interfaces[i];
        char ifname[IF_NAMESIZE];

        if (!if_indextoname(ifindex, ifname))
            snprintf(ifname, sizeof(ifname), "if%u", ifindex);

        fprintf(fp, "%s\n    { \"ifindex\": %u, \"name\": ",
                first ? "" : ",", ifindex);
        json_write_escaped(fp, ifname);
        fprintf(fp, ", \"xdp_mode\": ");
        json_write_escaped(fp, iface_modes[i]);
        fprintf(fp, " }");
        first = 0;
    }
    fprintf(fp, "%s]\n", first ? "" : "\n  ");
    fprintf(fp, "}\n");

    if (ferror(fp) || fflush(fp) != 0) {
        RS_LOG_WARN("Failed writing temp manifest file %s: %s",
                    tmp_path, strerror(errno));
        fclose(fp);
        unlink(tmp_path);
        return -1;
    }

    (void)fsync(fileno(fp));

    if (fclose(fp) != 0) {
        RS_LOG_WARN("Failed closing temp manifest file %s: %s",
                    tmp_path, strerror(errno));
        unlink(tmp_path);
        return -1;
    }

    if (rename(tmp_path, PIPELINE_MANIFEST_PATH) < 0) {
        RS_LOG_WARN("Failed to atomically rename %s -> %s: %s",
                    tmp_path, PIPELINE_MANIFEST_PATH, strerror(errno));
        unlink(tmp_path);
        return -1;
    }

    printf("  Pipeline manifest: /run/rswitch/pipeline_manifest.json\n");
    fflush(stdout);
    return 0;
}

static void remove_pipeline_manifest(void)
{
    if (unlink(PIPELINE_MANIFEST_PATH) == 0) {
        printf("  Removed pipeline manifest: %s\n", PIPELINE_MANIFEST_PATH);
    } else if (errno != ENOENT) {
        RS_LOG_WARN("Failed to remove %s: %s",
                    PIPELINE_MANIFEST_PATH, strerror(errno));
    }
}

static int attach_xdp(struct loader_ctx *ctx)
{
    int i, err;
    
    printf("\nAttaching XDP programs:\n");
    
    for (i = 0; i < ctx->num_interfaces; i++) {
        __u32 ifindex = ctx->interfaces[i];
        char ifname[IF_NAMESIZE];
        
        if (!if_indextoname(ifindex, ifname))
            snprintf(ifname, sizeof(ifname), "if%u", ifindex);
        
        /* Prepare interface (promisc + disable VLAN offload) */
        prepare_interface(ifname);
        
        err = bpf_xdp_attach(ifindex, ctx->dispatcher_fd, ctx->xdp_flags, NULL);
        if (err) {
            RS_LOG_ERROR("Failed to attach XDP to %s (ifindex=%u): %s",
                         ifname, ifindex, strerror(-err));
            return -1;
        }
        
        struct bpf_xdp_query_opts qopts = { .sz = sizeof(qopts) };
        if (bpf_xdp_query(ifindex, 0, &qopts) == 0) {
            printf("  Attached to %s (ifindex=%u, %s mode)\n", ifname, ifindex,
                   qopts.skb_prog_id > 0 ? "generic/SKB" : "native");
        } else {
            printf("  Attached to %s (ifindex=%u)\n", ifname, ifindex);
        }
    }
    
    return 0;
}

/* Start VOQd user-space scheduler */
static int start_voqd(struct loader_ctx *ctx)
{
    char cmd[1024];
    char iface_list[512] = "";
    int i;
    
    printf("\nStarting VOQd (user-space scheduler)...\n");
    
    char voqd_path[512];
    snprintf(voqd_path, sizeof(voqd_path), "%s/rswitch-voqd", g_build_root);

    if (access(voqd_path, X_OK) != 0) {
        RS_LOG_ERROR("VOQd binary not found: %s", voqd_path);
        RS_LOG_ERROR("Build VOQd first or disable voqd_config in profile");
        return -1;
    }
    
    /* Build interface list */
    size_t iface_off = 0;
    for (i = 0; i < ctx->num_interfaces; i++) {
        char ifname[IF_NAMESIZE];
        if (!if_indextoname(ctx->interfaces[i], ifname)) {
            RS_LOG_ERROR("if_indextoname failed for ifindex %u", ctx->interfaces[i]);
            continue;
        }
        
        if (iface_off > 0 && iface_off + 1 < sizeof(iface_list))
            iface_list[iface_off++] = ',';
        size_t nlen = strlen(ifname);
        if (iface_off + nlen >= sizeof(iface_list))
            break;
        memcpy(iface_list + iface_off, ifname, nlen);
        iface_off += nlen;
    }
    iface_list[iface_off] = '\0';
    
    /* Build VOQd command from profile configuration */
    struct rs_profile_voqd *voqd = &ctx->profile.voqd;
    
    RS_LOG_DEBUG("start_voqd() voqd->mode=%d, voqd->enabled=%d, voqd->prio_mask=0x%x",
                 voqd->mode, voqd->enabled, voqd->prio_mask);
    
    char sw_queue_opts[64] = "";
    if (voqd->enable_sw_queues) {
        if (voqd->sw_queue_depth > 0 && voqd->sw_queue_depth != 1024)
            snprintf(sw_queue_opts, sizeof(sw_queue_opts), "-q -Q %d ", voqd->sw_queue_depth);
        else
            snprintf(sw_queue_opts, sizeof(sw_queue_opts), "-q ");
    }

    snprintf(cmd, sizeof(cmd),
             "%s/rswitch-voqd -i %s -p %d -m %s -P 0x%x %s%s%s%s",
             g_build_root,
             iface_list,
             voqd->num_ports > 0 ? voqd->num_ports : ctx->num_interfaces,
             voqd->mode == 2 ? "active" : (voqd->mode == 1 ? "shadow" : "bypass"),
             voqd->prio_mask,
             voqd->enable_scheduler ? "-s " : "",
             voqd->enable_scheduler ? "-S 10 " : "",
             voqd->zero_copy ? "-z " : "",
             sw_queue_opts);
    
    printf("  Command: %s (forked)\n", cmd);
    printf("  Mode: %s\n", voqd->mode == 2 ? "ACTIVE" : (voqd->mode == 1 ? "SHADOW" : "BYPASS"));
    printf("  Priority Mask: 0x%02x\n", voqd->prio_mask);
    printf("  Ports: %d\n", voqd->num_ports > 0 ? voqd->num_ports : ctx->num_interfaces);
    
    /* Fork and exec VOQd */
    pid_t pid = fork();
    if (pid < 0) {
        RS_LOG_ERROR("Failed to fork VOQd process: %s", strerror(errno));
        return -1;
    }
    
    if (pid == 0) {
        /* Child process - exec VOQd */
        /* Redirect stdout/stderr to log file */
        FILE *log = fopen("/tmp/rswitch-voqd.log", "w");
        if (log) {
            dup2(fileno(log), STDOUT_FILENO);
            dup2(fileno(log), STDERR_FILENO);
            fclose(log);
        }
        
        /* Execute VOQd via shell (for background &) */
        execl("/bin/sh", "sh", "-c", cmd, NULL);
        
        /* If exec fails */
        fprintf(stderr, "Failed to exec VOQd: %s\n", strerror(errno));
        exit(1);
    }
    
    /* Parent process - store PID */
    ctx->voqd_pid = pid;
    ctx->voqd_enabled = 1;
    
    /* Give VOQd time to initialize */
    sleep(2);
    
    /* Check if VOQd is still running */
    int status;
    if (waitpid(pid, &status, WNOHANG) != 0) {
        RS_LOG_ERROR("VOQd process exited prematurely");
        RS_LOG_ERROR("Check /tmp/rswitch-voqd.log for errors");
        ctx->voqd_pid = 0;
        ctx->voqd_enabled = 0;
        return -1;
    }
    
    printf("  ✓ VOQd started (PID: %d)\n", pid);
    printf("  ✓ Log: /tmp/rswitch-voqd.log\n");
    
    return 0;
}

/* Detach XDP programs from interfaces */
static void detach_xdp(struct loader_ctx *ctx)
{
    int i;
    
    printf("\nDetaching XDP programs:\n");
    
    for (i = 0; i < ctx->num_interfaces; i++) {
        __u32 ifindex = ctx->interfaces[i];
        char ifname[IF_NAMESIZE];
        char cmd[256];
        
        if (!if_indextoname(ifindex, ifname))
            snprintf(ifname, sizeof(ifname), "if%u", ifindex);
        
        /* Detach XDP program */
        if (bpf_xdp_detach(ifindex, ctx->xdp_flags, NULL) < 0) {
            RS_LOG_WARN("Failed to detach from %s (ifindex=%u): %s",
                        ifname, ifindex, strerror(errno));
            
            /* Try force detach as fallback */
            snprintf(cmd, sizeof(cmd), "ip link set %s xdp off 2>/dev/null", ifname);
            if (system(cmd) == 0) {
                printf("  Force detached from %s using ip command\n", ifname);
            }
        } else {
            printf("  ✓ Detached from %s (ifindex=%u)\n", ifname, ifindex);
        }
        
        /* Bring interface back up */
        snprintf(cmd, sizeof(cmd), "ip link set %s up 2>/dev/null", ifname);
        system(cmd);
        printf("  ✓ Restored %s to UP state\n", ifname);
    }
    
    if (ctx->mgmt_ifindex) {
        char cmd[256];
        if (bpf_xdp_detach(ctx->mgmt_ifindex, XDP_FLAGS_SKB_MODE, NULL) < 0) {
            snprintf(cmd, sizeof(cmd), "ip link set mgmt-br xdp off 2>/dev/null");
            system(cmd);
        }
        printf("  ✓ Detached from mgmt-br (ifindex=%u)\n", ctx->mgmt_ifindex);
    }
}

/* Close all map file descriptors */
static void close_map_fds(struct loader_ctx *ctx)
{
    printf("\nClosing map file descriptors:\n");
    
    if (ctx->rs_ctx_map_fd >= 0) {
        close(ctx->rs_ctx_map_fd);
        printf("  Closed rs_ctx_map_fd\n");
    }
    if (ctx->rs_progs_fd >= 0) {
        close(ctx->rs_progs_fd);
        printf("  Closed rs_progs_fd\n");
    }
    if (ctx->rs_egress_progs_fd >= 0) {
        close(ctx->rs_egress_progs_fd);
        printf("  Closed rs_egress_progs_fd\n");
    }
    if (ctx->rs_port_config_map_fd >= 0) {
        close(ctx->rs_port_config_map_fd);
        printf("  Closed rs_port_config_map_fd\n");
    }
    if (ctx->rs_ifindex_to_port_map_fd >= 0) {
        close(ctx->rs_ifindex_to_port_map_fd);
        printf("  Closed rs_ifindex_to_port_map_fd\n");
    }
    if (ctx->rs_devmap_fd >= 0) {
        close(ctx->rs_devmap_fd);
        printf("  Closed rs_devmap_fd\n");
    }
    if (ctx->rs_stats_map_fd >= 0) {
        close(ctx->rs_stats_map_fd);
        printf("  Closed rs_stats_map_fd\n");
    }
    if (ctx->rs_event_bus_fd >= 0) {
        close(ctx->rs_event_bus_fd);
        printf("  Closed rs_event_bus_fd\n");
    }
    if (ctx->rs_module_config_map_fd >= 0) {
        close(ctx->rs_module_config_map_fd);
        printf("  Closed rs_module_config_map_fd\n");
    }
    if (ctx->rs_obs_cfg_map_fd >= 0) {
        close(ctx->rs_obs_cfg_map_fd);
        printf("  Closed rs_obs_cfg_map_fd\n");
    }
    if (ctx->rs_diag_targets_fd >= 0) {
        close(ctx->rs_diag_targets_fd);
        printf("  Closed rs_diag_targets_fd\n");
    }
    
    if (ctx->rs_mac_table_fd >= 0) {
        close(ctx->rs_mac_table_fd);
        printf("  Closed rs_mac_table_fd\n");
    }
}

static int is_rswitch_managed_pin_name(const char *name)
{
    return strncmp(name, "rs_", 3) == 0 ||
           strncmp(name, "acl_", 4) == 0 ||
           strncmp(name, "afxdp_", 6) == 0 ||
           strncmp(name, "qos_", 4) == 0 ||
           strncmp(name, "voq_", 4) == 0 ||
           strncmp(name, "voqd_", 5) == 0 ||
           strncmp(name, "arp_", 4) == 0 ||
           strncmp(name, "route_", 6) == 0 ||
           strncmp(name, "mirror_", 7) == 0 ||
           strncmp(name, "iface_", 6) == 0 ||
           strncmp(name, "egress_", 7) == 0 ||
           strncmp(name, "ingress_", 8) == 0 ||
           strncmp(name, "veth_egress_", 12) == 0 ||
           strcmp(name, "xsks_map") == 0 ||
           strcmp(name, "qdepth_map") == 0;
}

static void unpin_maps_in_dir(const char *dir_path, int *unpinned, int *failed)
{
    DIR *dir;
    struct dirent *entry;
    char path[512];

    dir = opendir(dir_path);
    if (!dir) {
        if (errno != ENOENT)
            RS_LOG_WARN("Failed to open %s: %s", dir_path, strerror(errno));
        return;
    }

    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;

        if (!is_rswitch_managed_pin_name(entry->d_name))
            continue;

        snprintf(path, sizeof(path), "%s/%s", dir_path, entry->d_name);

        struct stat st;
        if (stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
            if (unlink(path) < 0) {
                RS_LOG_WARN("Failed to unpin %s: %s", path, strerror(errno));
                (*failed)++;
            } else {
                printf("  Unpinned %s\n", path);
                (*unpinned)++;
            }
        }
    }

    closedir(dir);
}

/* Unpin all maps from BPF filesystem */
static void unpin_maps(const struct loader_ctx *ctx)
{
    int unpinned = 0, failed = 0;

    printf("\nUnpinning maps from BPF filesystem (/sys/fs/bpf/):\n");
    unpin_maps_in_dir(BPF_PIN_PATH, &unpinned, &failed);

    if (ctx && ctx->pin_namespace[0] != '\0') {
        char ns_dir[256];
        snprintf(ns_dir, sizeof(ns_dir), "%s/%s", BPF_PIN_PATH, ctx->pin_namespace);
        unpin_maps_in_dir(ns_dir, &unpinned, &failed);
        rmdir(ns_dir);
    }

    printf("  Total: %d unpinned, %d failed\n", unpinned, failed);
}

/* Cleanup resources */
static void cleanup(struct loader_ctx *ctx)
{
    int i;
    
    printf("\n========== Cleanup Started ==========\n");
    
    /* Step 0: Stop VOQd if running */
    if (ctx->voqd_enabled && ctx->voqd_pid > 0) {
        printf("\nStopping VOQd (PID: %d)...\n", ctx->voqd_pid);
        
        /* Send SIGTERM for graceful shutdown */
        if (kill(ctx->voqd_pid, SIGTERM) == 0) {
            /* Wait up to 2 seconds for graceful shutdown (reduced from 5s) */
            int timeout = 20;  /* 20 * 100ms = 2 seconds */
            while (timeout > 0) {
                int status;
                if (waitpid(ctx->voqd_pid, &status, WNOHANG) != 0) {
                    printf("  ✓ VOQd stopped gracefully\n");
                    break;
                }
                usleep(100000);  /* 100ms */
                timeout--;
            }
            
            /* Force kill if still running */
            if (timeout == 0) {
                printf("  VOQd did not stop gracefully, forcing...\n");
                kill(ctx->voqd_pid, SIGKILL);
                waitpid(ctx->voqd_pid, NULL, 0);
                printf("  ✓ VOQd killed\n");
            }
        } else {
            RS_LOG_WARN("Failed to stop VOQd: %s", strerror(errno));
        }
        
        ctx->voqd_pid = 0;
        ctx->voqd_enabled = 0;
    }
    
    if (ctx->mgmt_veth_created) {
        const char *ns = ctx->profile.mgmt.namespace_name[0]
                         ? ctx->profile.mgmt.namespace_name
                         : "rswitch-mgmt";
        char cmd[256];

        printf("\nTearing down management veth...\n");
        snprintf(cmd, sizeof(cmd),
                 "ip netns exec %s dhcpcd -k mgmt0 2>/dev/null || true", ns);
        system(cmd);
        system("ip link del mgmt-br 2>/dev/null || true");
        snprintf(cmd, sizeof(cmd), "ip netns del %s 2>/dev/null || true", ns);
        system(cmd);
        ctx->mgmt_veth_created = 0;
        printf("  Management veth + namespace removed\n");
    }
    
    /* Step 1: Flush TX queues to prevent netdev watchdog timeout
     * CRITICAL: Do this BEFORE detaching XDP to allow pending packets to drain */
    printf("\nFlushing TX queues...\n");
    for (i = 0; i < ctx->num_interfaces; i++) {
        char ifname[IF_NAMESIZE];
        if (!if_indextoname(ctx->interfaces[i], ifname))
            snprintf(ifname, sizeof(ifname), "if%u", ctx->interfaces[i]);
        
        /* Bring interface down briefly to flush queues */
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "ip link set %s down 2>/dev/null", ifname);
        system(cmd);
        printf("  Flushed %s\n", ifname);
    }
    
    /* Small delay to allow kernel to process queue flush */
    usleep(100000);  /* 100ms */
    
    /* Step 2: Detach XDP programs from all interfaces
     * IMPORTANT: Do this while maps are still valid, so XDP programs can clean up */
    detach_xdp(ctx);
    rs_aux_hooks_teardown(&ctx->aux_hooks);
    remove_pipeline_manifest();
    
    /* Step 3: Brief delay to ensure XDP fully detached before closing maps */
    usleep(50000);  /* 50ms */
    
    /* Step 4: Close map file descriptors */
    close_map_fds(ctx);
    
    /* Step 3: Close module BPF objects */
    printf("\nClosing module BPF objects:\n");
    for (i = 0; i < ctx->num_modules; i++) {
        if (ctx->modules[i].obj) {
            bpf_object__close(ctx->modules[i].obj);
            printf("  Closed %s\n", ctx->modules[i].name);
        }
    }
    
    /* Step 4: Close core BPF objects */
    printf("\nClosing core BPF objects:\n");
    if (ctx->dispatcher_obj) {
        bpf_object__close(ctx->dispatcher_obj);
        printf("  Closed dispatcher\n");
    }
    if (ctx->egress_obj) {
        bpf_object__close(ctx->egress_obj);
        printf("  Closed egress\n");
    }
    if (ctx->veth_egress_obj) {
        if (ctx->veth_out_ifindex > 0) {
            LIBBPF_OPTS(bpf_xdp_attach_opts, opts);
            bpf_xdp_detach(ctx->veth_out_ifindex, 0, &opts);
            printf("  Detached XDP from veth_voq_out\n");
        }
        bpf_object__close(ctx->veth_egress_obj);
        printf("  Closed veth_egress\n");
    }
    
    /* Step 5: Unpin maps from BPF filesystem */
    unpin_maps(ctx);
    
    /* Step 6: Free profile */
    if (ctx->use_profile) {
        profile_free(&ctx->profile);
        printf("\nFreed profile memory\n");
    }
    
    printf("\n========== Cleanup Complete ==========\n");
}

/* Parse interface list from string (comma-separated) */
static int parse_interfaces(struct loader_ctx *ctx, const char *iface_str)
{
    char *str = strdup(iface_str);
    char *token;
    int count = 0;
    
    token = strtok(str, ",");
    while (token && count < MAX_INTERFACES) {
        /* Try as interface name first */
        __u32 ifindex = if_nametoindex(token);
        if (ifindex == 0) {
            /* Try as numeric ifindex */
            ifindex = atoi(token);
            if (ifindex == 0) {
                RS_LOG_ERROR("Invalid interface: %s", token);
                free(str);
                return -1;
            }
        }
        
        ctx->interfaces[count++] = ifindex;
        token = strtok(NULL, ",");
    }
    
    free(str);
    ctx->num_interfaces = count;
    return count;
}

static void usage(const char *prog)
{
    fprintf(stderr, 
        "Usage: %s [OPTIONS]\n"
        "Options:\n"
        "  -i, --ifaces <list>      Comma-separated interface list (names or indices)\n"
        "  -m, --mode <mode>        Operating mode: dumb, l2, l3, firewall (default: dumb)\n"
        "  -p, --profile <path>     Load YAML profile (overrides --mode)\n"
        "  --pin-namespace <ns>     Pin non-rs_* module maps under /sys/fs/bpf/<ns>/ (overrides profile)\n"
        "  -v, --verbose            Verbose output\n"
        "  -h, --help               Show this help\n"
        "\n"
        "Examples:\n"
        "  %s -i eth0,eth1,eth2 -m l2 -v\n"
        "  %s -i 3,4,5 -m dumb\n"
        "  %s -i eth0,eth1 -p /path/to/custom.yaml\n"
        "\n"
        "Modes:\n"
        "  dumb      - Simple flooding switch (no learning)\n"
        "  l2        - L2 learning switch with VLAN support\n"
        "  l3        - L3 router with ACL (future)\n"
        "  firewall  - Security firewall with deep inspection (future)\n"
        "\n"
        "Profiles are YAML files in etc/profiles/ that define pipeline composition.\n"
        "Use --profile to load custom configuration or --mode for built-in presets.\n",
        prog, prog, prog, prog);
}

int main(int argc, char **argv)
{
    struct loader_ctx ctx = {0};
    struct rs_lifecycle_config lifecycle_cfg = {
        .state_dir = "/var/lib/rswitch/",
        .drain_timeout_sec = 30,
        .save_mac_table = 1,
        .save_routes = 1,
        .save_acl_counters = 1,
    };
    int opt, err;
    char *iface_list = NULL;

    rs_log_init("rswitch-loader", RS_LOG_LEVEL_INFO);
    init_paths();
    
    /* Initialize map FDs to -1 */
    ctx.rs_ctx_map_fd = -1;
    ctx.rs_progs_fd = -1;
    ctx.rs_prog_chain_fd = -1;
    ctx.rs_port_config_map_fd = -1;
    ctx.rs_ifindex_to_port_map_fd = -1;
    ctx.rs_devmap_fd = -1;
    ctx.rs_stats_map_fd = -1;
    ctx.rs_module_config_map_fd = -1;
    ctx.rs_obs_cfg_map_fd = -1;
    ctx.rs_diag_targets_fd = -1;
    ctx.veth_egress_fd = -1;
    ctx.voq_egress_devmap_fd = -1;
    ctx.veth_out_ifindex = 0;
    ctx.veth_egress_enabled = 0;
    ctx.mgmt_ifindex = 0;
    ctx.mgmt_veth_created = 0;
    
    /* Default XDP flags */
    ctx.xdp_flags = DEFAULT_XDP_FLAGS;
    
    enum {
        OPT_PIN_NAMESPACE = 256,
    };

    static struct option long_options[] = {
        {"ifaces", required_argument, 0, 'i'},
        {"mode", required_argument, 0, 'm'},
        {"profile", required_argument, 0, 'p'},
        {"pin-namespace", required_argument, 0, OPT_PIN_NAMESPACE},
        {"verbose", no_argument, 0, 'v'},
        {"help", no_argument, 0, 'h'},
        {0, 0, 0, 0}
    };
    
    /* Parse arguments */
    while ((opt = getopt_long(argc, argv, "i:m:p:vh", long_options, NULL)) != -1) {
        switch (opt) {
        case 'i':
            iface_list = optarg;
            break;
        case 'm':
            strncpy(ctx.mode, optarg, sizeof(ctx.mode) - 1);
            break;
        case 'p':
            strncpy(ctx.profile_path, optarg, sizeof(ctx.profile_path) - 1);
            ctx.use_profile = 1;
            break;
        case OPT_PIN_NAMESPACE:
            if (profile_validate_pin_namespace(optarg) < 0) {
                RS_LOG_ERROR("Invalid --pin-namespace '%s' (allowed: [A-Za-z0-9_-], non-empty)",
                             optarg);
                return 1;
            }
            snprintf(ctx.pin_namespace, sizeof(ctx.pin_namespace), "%s", optarg);
            break;
        case 'v':
            ctx.verbose = 1;
            break;
        case 'h':
        default:
            usage(argv[0]);
            return opt == 'h' ? 0 : 1;
        }
    }

    if (ctx.verbose) {
        rs_log_set_level(RS_LOG_LEVEL_DEBUG);
    }
    
    /* Load profile if specified, otherwise use mode-based profile */
    if (ctx.use_profile) {
        /* Load custom profile */
        if (profile_load_compat(ctx.profile_path, &ctx.profile) < 0) {
            RS_LOG_ERROR("Failed to load profile: %s", ctx.profile_path);
            return 1;
        }
        if (ctx.verbose) {
            printf("Loaded profile from: %s\n\n", ctx.profile_path);
            profile_print(&ctx.profile);
            printf("\n");
        }
    } else {
        /* Use built-in mode - construct profile path */
        if (strlen(ctx.mode) == 0)
            strcpy(ctx.mode, DEFAULT_MODE);
        
        snprintf(ctx.profile_path, sizeof(ctx.profile_path), 
                 "./etc/profiles/%s.yaml", ctx.mode);
        
        if (profile_load_compat(ctx.profile_path, &ctx.profile) == 0) {
            ctx.use_profile = 1;
            if (ctx.verbose) {
                printf("Loaded built-in profile: %s\n\n", ctx.mode);
                profile_print(&ctx.profile);
                printf("\n");
            }
        } else {
            /* Profile not found - use legacy mode (load all modules) */
            if (ctx.verbose) {
                printf("Profile not found: %s (loading all modules)\n", ctx.profile_path);
            }
            ctx.use_profile = 0;
        }
    }
    
    if (ctx.pin_namespace[0] == '\0' && ctx.use_profile &&
        ctx.profile.settings.map_pin_namespace[0] != '\0') {
        snprintf(ctx.pin_namespace, sizeof(ctx.pin_namespace), "%s",
                 ctx.profile.settings.map_pin_namespace);
    }

    /* Parse interfaces */
    if (!iface_list) {
        RS_LOG_ERROR("-i/--ifaces required");
        usage(argv[0]);
        return 1;
    }
    
    if (parse_interfaces(&ctx, iface_list) <= 0) {
        RS_LOG_ERROR("No valid interfaces specified");
        return 1;
    }
    
    printf("rSwitch Auto-Discovering Loader\n");
    printf("================================\n");
    if (ctx.use_profile) {
        printf("Profile: %s (%s)\n", ctx.profile.name, ctx.profile.version);
        printf("Description: %s\n", ctx.profile.description);
    } else {
        printf("Mode: %s (legacy - all modules)\n", ctx.mode);
    }
    printf("Interfaces: %d\n", ctx.num_interfaces);
    if (ctx.pin_namespace[0] != '\0') {
        printf("Map pin namespace: %s (%s/%s/)\n",
               ctx.pin_namespace, BPF_PIN_PATH, ctx.pin_namespace);
    }
    printf("\n");
    
    /* Setup signal handlers for graceful shutdown */
    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);
    signal(SIGHUP, handle_signal);

    if (rs_lifecycle_init(&lifecycle_cfg) != 0)
        RS_LOG_WARN("Lifecycle init failed, continuing without persistence");
    
    if (bump_memlock_rlimit()) {
        return 1;
    }
    
    if (create_pin_dir(BPF_PIN_PATH)) {
        return 1;
    }

    rs_sd_notify("STATUS=Loading BPF pipeline...");
    
    /* Discovery phase */
    if (discover_modules(&ctx) < 0) {
        RS_LOG_ERROR("Module discovery failed");
        return 1;
    }

    if (validate_dependencies(&ctx) < 0) {
        RS_LOG_ERROR("Dependency validation failed");
        return 1;
    }
    
    /* Load core programs */
    if (load_core_programs(&ctx) < 0) {
        cleanup(&ctx);
        return 1;
    }

    publish_abi_meta(&ctx);
    
    /* Get map FDs */
    get_pinned_maps(&ctx);
    
    /* Load modules */
    if (load_modules(&ctx) < 0) {
        cleanup(&ctx);
        return 1;
    }
    
    /* Get rs_event_bus from pinned path (shared infrastructure) */
    ctx.rs_event_bus_fd = bpf_obj_get("/sys/fs/bpf/rs_event_bus");
    if (ctx.rs_event_bus_fd >= 0) {
        printf("Got unified event bus: fd=%d\n", ctx.rs_event_bus_fd);
    } else {
        RS_LOG_WARN("Failed to open rs_event_bus (not critical)");
    }
    
    /* Get rs_mac_table from l2learn module (pinned by l2learn) */
    for (int i = 0; i < ctx.num_modules; i++) {
        if (strcmp(ctx.modules[i].name, "l2learn") == 0) {
            /* Try to get from pinned path first (preferred) */
            ctx.rs_mac_table_fd = bpf_obj_get("/sys/fs/bpf/rs_mac_table");
            if (ctx.rs_mac_table_fd >= 0) {
                printf("Got rs_mac_table from pinned path: fd=%d\n", ctx.rs_mac_table_fd);
            } else {
                /* Fallback: get from module object */
                struct bpf_map *map = bpf_object__find_map_by_name(ctx.modules[i].obj, "rs_mac_table");
                if (map) {
                    ctx.rs_mac_table_fd = bpf_map__fd(map);
                    printf("Got rs_mac_table from l2learn module: fd=%d\n", ctx.rs_mac_table_fd);
                }
            }
            break;
        }
    }

    rs_lifecycle_restore_state();
    
    /* Build tail-call pipeline */
    if (build_prog_array(&ctx) < 0) {
        cleanup(&ctx);
        return 1;
    }

    write_module_configs(&ctx);
    
    /* Configure ports */
    configure_ports(&ctx);

    /* Program QinQ per-port config (needs the qinq module's pinned map) */
    if (configure_qinq(&ctx) < 0) {
        cleanup(&ctx);
        return 1;
    }
    
    /* Initialize VLAN map with default configuration */
    initialize_vlan_map(&ctx);
    
    /* Initialize QoS configuration */
    initialize_qos_config(&ctx);
    
    /* Initialize observability configuration */
    initialize_obs_config(&ctx);

    /* Populate diagnostic targets for rsdiag */
    populate_diag_targets(&ctx);
    
    /* Populate devmaps with queue isolation */
    populate_devmaps(&ctx);
    
    /* Setup veth egress path only when VOQ + veth_egress + afxdp_redirect are enabled */
    {
        const char *veth_skip_reason = NULL;
        if (should_enable_veth_egress(&ctx, &veth_skip_reason)) {
            ctx.veth_egress_enabled = 1;
            setup_veth_egress(&ctx);
        } else {
            printf("  Skipping veth_voq_* (%s)\n", veth_skip_reason);
        }
    }
    
    /* Attach XDP */
    if (attach_xdp(&ctx) < 0) {
        cleanup(&ctx);
        return 1;
    }

    if (write_pipeline_manifest(&ctx) < 0) {
        RS_LOG_WARN("Failed to write pipeline manifest to %s", PIPELINE_MANIFEST_PATH);
    }

    if (ctx.use_profile && ctx.profile.aux_hook_count > 0) {
        rs_aux_hooks_apply(&ctx.profile, g_build_root, g_build_dir, &ctx.aux_hooks);
    }
    
    /* Setup management veth in XDP pipeline (if profile enables it) */
    if (setup_mgmt_veth(&ctx) < 0) {
        RS_LOG_WARN("Management veth setup failed, continuing without management plane");
    }

    log_virtual_interface_summary(&ctx);
    
    /* Start VOQd if configured in profile */
    if (ctx.use_profile && ctx.profile.voqd.enabled) {
        if (start_voqd(&ctx) < 0) {
            RS_LOG_WARN("Failed to start VOQd, continuing with fast-path only");
        }
    }

    rs_sd_notify("READY=1\nSTATUS=Pipeline loaded, attached to interfaces");
    
    printf("\nrSwitch running. Press Ctrl+C to exit.\n");
    printf("Attached to %d interface%s\n", ctx.num_interfaces, ctx.num_interfaces > 1 ? "s" : "");
    if (ctx.voqd_enabled) {
        printf("VOQd enabled (PID: %d)\n", ctx.voqd_pid);
    }
    printf("\n");
    fflush(stdout);
    
    /* Main loop - use shorter sleep for faster shutdown response */
    int loop_count = 0;
    while (keep_running) {
        usleep(100000);  /* 100ms - much faster response than sleep(1) */

        if (shutdown_requested && !shutdown_in_progress) {
            shutdown_in_progress = 1;
            keep_running = 0;
            RS_LOG_INFO("Initiating graceful shutdown...");
            rs_sd_notify("STOPPING=1");
            rs_lifecycle_shutdown(&lifecycle_cfg);
            continue;
        }
        
        /* Periodic health check every 10 seconds */
        if (++loop_count >= 100) {  /* 100 * 100ms = 10 seconds */
            loop_count = 0;
            
            /* Check if VOQd is still alive */
            if (ctx.voqd_enabled && ctx.voqd_pid > 0) {
                int status;
                pid_t result = waitpid(ctx.voqd_pid, &status, WNOHANG);
                if (result != 0) {
                    RS_LOG_WARN("VOQd process died unexpectedly");
                    ctx.voqd_pid = 0;
                    ctx.voqd_enabled = 0;
                }
            }
        }
    }
    
    /* Cleanup */
    cleanup(&ctx);
    rs_lifecycle_cleanup();
    
    return 0;
}
