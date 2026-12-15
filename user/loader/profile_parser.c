// SPDX-License-Identifier: GPL-2.0
/* 
 * rSwitch Profile Parser
 * 
 * Simple YAML parser for rSwitch profile files.
 * Supports minimal YAML subset needed for profile configuration:
 * - Key-value pairs (name: value)
 * - Lists (- item)
 * - Comments (# comment)
 * - Nested structures (limited to 2 levels)
 * 
 * Does NOT support:
 * - Complex YAML features (anchors, aliases, multi-line strings)
 * - Deep nesting (>2 levels)
 * - Arbitrary YAML documents
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>

#include <linux/types.h>
#include <rswitch_qinq_uapi.h>

#include "profile_parser.h"
#include "rs_log.h"

#define MAX_LINE_LEN 1024
#define MAX_MODULES 32
#define MAX_PORTS 64
#define MAX_VLANS 128
#define MAX_INHERIT_DEPTH 3

_Static_assert(RS_PROFILE_XLATE_INGRESS == RS_QINQ_XLATE_INGRESS &&
                RS_PROFILE_XLATE_EGRESS == RS_QINQ_XLATE_EGRESS,
                "profile xlate dir must match enum rs_qinq_xlate_dir");
_Static_assert(RS_PROFILE_XLATE_C == RS_QINQ_XLATE_C &&
                RS_PROFILE_XLATE_S == RS_QINQ_XLATE_S,
                "profile xlate kind must match enum rs_qinq_xlate_kind");
_Static_assert(RS_MAX_PROFILE_XLATES <= RS_MAX_QINQ_XLATES,
                "profile xlate cap must fit rs_qinq_xlate_map");

/* Trim whitespace from both ends of string */
static char *trim(char *str)
{
    char *end;
    
    /* Trim leading space */
    while (isspace((unsigned char)*str)) str++;
    
    if (*str == 0) return str;
    
    /* Trim trailing space */
    end = str + strlen(str) - 1;
    while (end > str && isspace((unsigned char)*end)) end--;
    
    *(end + 1) = '\0';
    return str;
}

/* Remove comments from line, respecting quoted strings */
static void remove_comment(char *line)
{
    int in_single = 0;
    int in_double = 0;
    char *p;

    for (p = line; *p != '\0'; p++) {
        if (*p == '\'' && !in_double)
            in_single = !in_single;
        else if (*p == '"' && !in_single)
            in_double = !in_double;
        else if (*p == '#' && !in_single && !in_double) {
            *p = '\0';
            return;
        }
    }
}

/* Parse a simple key: value line */
static int parse_key_value(char *line, char *key, char *value, size_t maxlen)
{
    char *colon = strchr(line, ':');
    if (!colon) return -1;
    
    *colon = '\0';
    strncpy(key, trim(line), maxlen - 1);
    key[maxlen - 1] = '\0';
    
    strncpy(value, trim(colon + 1), maxlen - 1);
    value[maxlen - 1] = '\0';
    
    return 0;
}

/* Parse boolean value */
static int parse_bool(const char *value)
{
    if (strcmp(value, "true") == 0 || strcmp(value, "yes") == 0 || strcmp(value, "1") == 0)
        return 1;
    return 0;
}

int profile_validate_pin_namespace(const char *ns)
{
    size_t len;

    if (!ns || ns[0] == '\0')
        return -EINVAL;

    len = strlen(ns);
    if (len >= 64)
        return -EINVAL;

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)ns[i];
        if (!isalnum(c) && c != '_' && c != '-')
            return -EINVAL;
    }

    return 0;
}

static int count_indent(const char *line)
{
    int indent = 0;

    while (*line == ' ' || *line == '\t') {
        indent++;
        line++;
    }

    return indent;
}

/* Initialize profile with defaults */
void profile_init(struct rs_profile *profile)
{
    memset(profile, 0, sizeof(*profile));
    
    /* Default settings */
    profile->settings.mac_learning = 0;
    profile->settings.mac_aging_time = 300;
    profile->settings.vlan_enforcement = 0;
    profile->settings.default_vlan = 1;
    profile->settings.unknown_unicast_flood = 1;
    profile->settings.broadcast_flood = 1;
    profile->settings.multicast_flood = 1;
    profile->settings.stats_enabled = 1;
    profile->settings.ringbuf_enabled = 0;
    profile->settings.debug = 0;
    
    /* Default VOQd settings (disabled by default) */
    profile->voqd.enabled = 0;
    profile->voqd.mode = 0;  // BYPASS
    profile->voqd.num_ports = 0;
    profile->voqd.prio_mask = 0x0C;  // HIGH + CRITICAL by default
    profile->voqd.enable_afxdp = 0;
    profile->voqd.zero_copy = 0;
    profile->voqd.rx_ring_size = 2048;
    profile->voqd.tx_ring_size = 2048;
    profile->voqd.frame_size = 2048;
    profile->voqd.batch_size = 256;
    profile->voqd.poll_timeout_ms = 100;
    profile->voqd.busy_poll = 0;
    profile->voqd.cpu_affinity = -1;  // No affinity
    profile->voqd.enable_scheduler = 1;
    profile->voqd.use_veth_egress = 1;  // Default enabled when VOQd is on
    strcpy(profile->voqd.veth_in_ifname, "veth_voq_in");
    profile->voqd.enable_sw_queues = 0;
    profile->voqd.sw_queue_depth = 1024;

    profile->mgmt.enabled = 0;
    profile->mgmt.port = 8080;
    strcpy(profile->mgmt.web_root, "/usr/share/rswitch/web");
    profile->mgmt.use_namespace = 0;
    strcpy(profile->mgmt.namespace_name, "rswitch-mgmt");
    profile->mgmt.iface_mode = 0;
    profile->mgmt.auth_enabled = 0;
    profile->mgmt.session_timeout = 3600;
    profile->mgmt.rate_limit_max_fails = 5;
    profile->mgmt.rate_limit_lockout_sec = 300;

    profile->dhcp_snooping.enabled = 0;
    profile->dhcp_snooping.drop_rogue_server = 0;
    profile->dhcp_snooping.trusted_port_count = 0;
    
    profile->ports = NULL;
    profile->port_count = 0;
    profile->xlates = NULL;
    profile->xlate_count = 0;
    profile->vlans = NULL;
    profile->vlan_count = 0;
}

/* Free profile resources */
void profile_free(struct rs_profile *profile)
{
    if (!profile) return;

    free(profile->ingress_modules);
    free(profile->egress_modules);
    
    if (profile->ports) {
        free(profile->ports);
    }

    free(profile->xlates);
    
    if (profile->vlans) {
        free(profile->vlans);
    }
    
    memset(profile, 0, sizeof(*profile));
}

static void profile_defaults(struct rs_profile *defaults)
{
    profile_init(defaults);
}

static void profile_merge(struct rs_profile *child, const struct rs_profile *parent)
{
    struct rs_profile defaults;

    if (!child || !parent)
        return;

    if (child->name[0] == '\0')
        strncpy(child->name, parent->name, sizeof(child->name) - 1);

    if (child->description[0] == '\0')
        strncpy(child->description, parent->description, sizeof(child->description) - 1);

    if (child->version[0] == '\0')
        strncpy(child->version, parent->version, sizeof(child->version) - 1);

    if (child->ingress_count == 0 && parent->ingress_count > 0) {
        child->ingress_modules = malloc(parent->ingress_count * sizeof(struct rs_profile_module_entry));
        if (child->ingress_modules) {
            memcpy(child->ingress_modules,
                   parent->ingress_modules,
                   parent->ingress_count * sizeof(struct rs_profile_module_entry));
            child->ingress_count = parent->ingress_count;
        } else {
            RS_LOG_ERROR("Failed to allocate inherited ingress modules");
        }
    }

    if (child->egress_count == 0 && parent->egress_count > 0) {
        child->egress_modules = malloc(parent->egress_count * sizeof(struct rs_profile_module_entry));
        if (child->egress_modules) {
            memcpy(child->egress_modules,
                   parent->egress_modules,
                   parent->egress_count * sizeof(struct rs_profile_module_entry));
            child->egress_count = parent->egress_count;
        } else {
            RS_LOG_ERROR("Failed to allocate inherited egress modules");
        }
    }

    profile_defaults(&defaults);

    if (child->settings.mac_learning == defaults.settings.mac_learning)
        child->settings.mac_learning = parent->settings.mac_learning;
    if (child->settings.mac_aging_time == defaults.settings.mac_aging_time)
        child->settings.mac_aging_time = parent->settings.mac_aging_time;
    if (child->settings.vlan_enforcement == defaults.settings.vlan_enforcement)
        child->settings.vlan_enforcement = parent->settings.vlan_enforcement;
    if (child->settings.default_vlan == defaults.settings.default_vlan)
        child->settings.default_vlan = parent->settings.default_vlan;
    if (child->settings.unknown_unicast_flood == defaults.settings.unknown_unicast_flood)
        child->settings.unknown_unicast_flood = parent->settings.unknown_unicast_flood;
    if (child->settings.broadcast_flood == defaults.settings.broadcast_flood)
        child->settings.broadcast_flood = parent->settings.broadcast_flood;
    if (child->settings.multicast_flood == defaults.settings.multicast_flood)
        child->settings.multicast_flood = parent->settings.multicast_flood;
    if (child->settings.stats_enabled == defaults.settings.stats_enabled)
        child->settings.stats_enabled = parent->settings.stats_enabled;
    if (child->settings.ringbuf_enabled == defaults.settings.ringbuf_enabled)
        child->settings.ringbuf_enabled = parent->settings.ringbuf_enabled;
    if (child->settings.debug == defaults.settings.debug)
        child->settings.debug = parent->settings.debug;
    if (child->settings.map_pin_namespace[0] == '\0' &&
        parent->settings.map_pin_namespace[0] != '\0')
        snprintf(child->settings.map_pin_namespace,
                 sizeof(child->settings.map_pin_namespace),
                 "%s", parent->settings.map_pin_namespace);

    if (child->voqd.enabled == defaults.voqd.enabled)
        child->voqd.enabled = parent->voqd.enabled;
    if (child->voqd.mode == defaults.voqd.mode)
        child->voqd.mode = parent->voqd.mode;
    if (child->voqd.num_ports == defaults.voqd.num_ports)
        child->voqd.num_ports = parent->voqd.num_ports;
    if (child->voqd.prio_mask == defaults.voqd.prio_mask)
        child->voqd.prio_mask = parent->voqd.prio_mask;
    if (child->voqd.enable_afxdp == defaults.voqd.enable_afxdp)
        child->voqd.enable_afxdp = parent->voqd.enable_afxdp;
    if (child->voqd.zero_copy == defaults.voqd.zero_copy)
        child->voqd.zero_copy = parent->voqd.zero_copy;
    if (child->voqd.rx_ring_size == defaults.voqd.rx_ring_size)
        child->voqd.rx_ring_size = parent->voqd.rx_ring_size;
    if (child->voqd.tx_ring_size == defaults.voqd.tx_ring_size)
        child->voqd.tx_ring_size = parent->voqd.tx_ring_size;
    if (child->voqd.frame_size == defaults.voqd.frame_size)
        child->voqd.frame_size = parent->voqd.frame_size;
    if (child->voqd.batch_size == defaults.voqd.batch_size)
        child->voqd.batch_size = parent->voqd.batch_size;
    if (child->voqd.poll_timeout_ms == defaults.voqd.poll_timeout_ms)
        child->voqd.poll_timeout_ms = parent->voqd.poll_timeout_ms;
    if (child->voqd.busy_poll == defaults.voqd.busy_poll)
        child->voqd.busy_poll = parent->voqd.busy_poll;
    if (child->voqd.cpu_affinity == defaults.voqd.cpu_affinity)
        child->voqd.cpu_affinity = parent->voqd.cpu_affinity;
    if (child->voqd.enable_scheduler == defaults.voqd.enable_scheduler)
        child->voqd.enable_scheduler = parent->voqd.enable_scheduler;
    if (child->voqd.use_veth_egress == defaults.voqd.use_veth_egress)
        child->voqd.use_veth_egress = parent->voqd.use_veth_egress;
    if (strcmp(child->voqd.veth_in_ifname, defaults.voqd.veth_in_ifname) == 0)
        strncpy(child->voqd.veth_in_ifname, parent->voqd.veth_in_ifname,
                sizeof(child->voqd.veth_in_ifname) - 1);
    if (child->voqd.enable_sw_queues == defaults.voqd.enable_sw_queues)
        child->voqd.enable_sw_queues = parent->voqd.enable_sw_queues;
    if (child->voqd.sw_queue_depth == defaults.voqd.sw_queue_depth)
        child->voqd.sw_queue_depth = parent->voqd.sw_queue_depth;

    if (child->mgmt.enabled == defaults.mgmt.enabled)
        child->mgmt.enabled = parent->mgmt.enabled;
    if (child->mgmt.port == defaults.mgmt.port)
        child->mgmt.port = parent->mgmt.port;
    if (strcmp(child->mgmt.web_root, defaults.mgmt.web_root) == 0)
        strncpy(child->mgmt.web_root, parent->mgmt.web_root,
                sizeof(child->mgmt.web_root) - 1);
    if (child->mgmt.use_namespace == defaults.mgmt.use_namespace)
        child->mgmt.use_namespace = parent->mgmt.use_namespace;
    if (strcmp(child->mgmt.namespace_name, defaults.mgmt.namespace_name) == 0)
        strncpy(child->mgmt.namespace_name, parent->mgmt.namespace_name,
                sizeof(child->mgmt.namespace_name) - 1);
    if (child->mgmt.iface_mode == defaults.mgmt.iface_mode)
        child->mgmt.iface_mode = parent->mgmt.iface_mode;
    if (strcmp(child->mgmt.static_ip, defaults.mgmt.static_ip) == 0)
        strncpy(child->mgmt.static_ip, parent->mgmt.static_ip,
                sizeof(child->mgmt.static_ip) - 1);
    if (strcmp(child->mgmt.gateway, defaults.mgmt.gateway) == 0)
        strncpy(child->mgmt.gateway, parent->mgmt.gateway,
                sizeof(child->mgmt.gateway) - 1);
    if (child->mgmt.mgmt_vlan == defaults.mgmt.mgmt_vlan)
        child->mgmt.mgmt_vlan = parent->mgmt.mgmt_vlan;
    if (child->mgmt.auth_enabled == defaults.mgmt.auth_enabled)
        child->mgmt.auth_enabled = parent->mgmt.auth_enabled;
    if (strcmp(child->mgmt.auth_user, defaults.mgmt.auth_user) == 0)
        strncpy(child->mgmt.auth_user, parent->mgmt.auth_user,
                sizeof(child->mgmt.auth_user) - 1);
    if (strcmp(child->mgmt.auth_password, defaults.mgmt.auth_password) == 0)
        strncpy(child->mgmt.auth_password, parent->mgmt.auth_password,
                sizeof(child->mgmt.auth_password) - 1);
    if (child->mgmt.session_timeout == defaults.mgmt.session_timeout)
        child->mgmt.session_timeout = parent->mgmt.session_timeout;
    if (child->mgmt.rate_limit_max_fails == defaults.mgmt.rate_limit_max_fails)
        child->mgmt.rate_limit_max_fails = parent->mgmt.rate_limit_max_fails;
    if (child->mgmt.rate_limit_lockout_sec == defaults.mgmt.rate_limit_lockout_sec)
        child->mgmt.rate_limit_lockout_sec = parent->mgmt.rate_limit_lockout_sec;

    {
        int inherit_ports = (child->port_count == 0 && parent->port_count > 0);

        if (inherit_ports) {
            child->ports = malloc(parent->port_count * sizeof(struct rs_profile_port));
            if (child->ports) {
                memcpy(child->ports,
                       parent->ports,
                       parent->port_count * sizeof(struct rs_profile_port));
                child->port_count = parent->port_count;
            } else {
                RS_LOG_ERROR("Failed to allocate inherited port list");
            }
        }

        /* Translation entries index ports[], so they are inherited only when the
         * parent's port list is inherited (same indices, same ports). */
        if (inherit_ports && child->port_count == parent->port_count &&
            child->xlate_count == 0 && parent->xlate_count > 0 && parent->xlates) {
            child->xlates = malloc((size_t)parent->xlate_count * sizeof(struct rs_profile_xlate));
            if (child->xlates) {
                memcpy(child->xlates,
                       parent->xlates,
                       (size_t)parent->xlate_count * sizeof(struct rs_profile_xlate));
                child->xlate_count = parent->xlate_count;
            } else {
                RS_LOG_ERROR("Failed to allocate inherited VLAN translations");
            }
        }
    }

    if (child->vlan_count == 0 && parent->vlan_count > 0) {
        child->vlans = malloc(parent->vlan_count * sizeof(struct rs_profile_vlan));
        if (child->vlans) {
            memcpy(child->vlans,
                   parent->vlans,
                   parent->vlan_count * sizeof(struct rs_profile_vlan));
            child->vlan_count = parent->vlan_count;
        } else {
            RS_LOG_ERROR("Failed to allocate inherited VLAN list");
        }
    }

    if (child->aux_hook_count == 0 && parent->aux_hook_count > 0) {
        int count = parent->aux_hook_count;
        if (count > RS_MAX_AUX_HOOKS)
            count = RS_MAX_AUX_HOOKS;
        memcpy(child->aux_hooks,
               parent->aux_hooks,
               (size_t)count * sizeof(struct rs_profile_aux_hook));
        child->aux_hook_count = count;
    }
}

static int resolve_parent_path(const char *child_filename,
                               const char *extends_name,
                               char *parent_path,
                               size_t parent_path_len)
{
    const char *slash;

    if (!child_filename || !extends_name || !parent_path)
        return -EINVAL;

    if (extends_name[0] == '/') {
        int n = snprintf(parent_path, parent_path_len, "%s", extends_name);
        return (n < 0 || (size_t)n >= parent_path_len) ? -ENAMETOOLONG : 0;
    }

    slash = strrchr(child_filename, '/');
    if (!slash) {
        int n = snprintf(parent_path, parent_path_len, "%s", extends_name);
        return (n < 0 || (size_t)n >= parent_path_len) ? -ENAMETOOLONG : 0;
    }

    {
        size_t dir_len = (size_t)(slash - child_filename);
        int n;

        if (dir_len + 1 >= parent_path_len)
            return -ENAMETOOLONG;

        memcpy(parent_path, child_filename, dir_len);
        parent_path[dir_len] = '\0';

        n = snprintf(parent_path + dir_len,
                     parent_path_len - dir_len,
                     "/%s",
                     extends_name);
        return (n < 0 || (size_t)n >= (parent_path_len - dir_len)) ? -ENAMETOOLONG : 0;
    }
}

static int profile_load_recursive(const char *filename, struct rs_profile *profile, int depth)
{
    int ret;

    if (depth > MAX_INHERIT_DEPTH) {
        RS_LOG_ERROR("Profile inheritance depth exceeded (%d): %s", MAX_INHERIT_DEPTH, filename);
        return -ELOOP;
    }

    ret = profile_load(filename, profile);
    if (ret < 0)
        return ret;

    if (profile->extends[0] == '\0')
        return 0;

    {
        char parent_path[PATH_MAX];
        struct rs_profile parent;

        ret = resolve_parent_path(filename, profile->extends, parent_path, sizeof(parent_path));
        if (ret < 0) {
            RS_LOG_ERROR("Failed to resolve parent path '%s' from '%s'", profile->extends, filename);
            return ret;
        }

        profile_init(&parent);
        ret = profile_load_recursive(parent_path, &parent, depth + 1);
        if (ret < 0) {
            profile_free(&parent);
            return ret;
        }

        profile_merge(profile, &parent);
        profile_free(&parent);
    }

    return 0;
}

int profile_load_with_inheritance(const char *filename, struct rs_profile *profile)
{
    return profile_load_recursive(filename, profile, 0);
}

/* Parse ingress/egress module list */
static int parse_module_list(FILE *fp, struct rs_profile_module_entry **modules,
                             int *count, const char *section)
{
    char line[MAX_LINE_LEN];
    int module_count = 0;
    struct rs_profile_module_entry *module_list = NULL;

    (void)section;

    /* Allocate initial array */
    module_list = calloc(MAX_MODULES, sizeof(struct rs_profile_module_entry));
    if (!module_list) {
        return -ENOMEM;
    }

    while (fgets(line, sizeof(line), fp)) {
        size_t original_len = strlen(line);
        char line_copy[MAX_LINE_LEN];
        char key[256], value[256];

        strncpy(line_copy, line, sizeof(line_copy) - 1);
        line_copy[sizeof(line_copy) - 1] = '\0';

        remove_comment(line);
        char *trimmed = trim(line);

        if (strlen(trimmed) == 0) continue;

        /* Check if we're entering another section */
        if (line_copy[0] != ' ' && line_copy[0] != '\t' && strchr(trimmed, ':')) {
            fseek(fp, -(long)original_len, SEEK_CUR);
            break;
        }

        /* Parse list item */
        if (trimmed[0] == '-' && module_count < MAX_MODULES) {
            char *list_item = trim(trimmed + 1);
            struct rs_profile_module_entry entry;

            memset(&entry, 0, sizeof(entry));
            entry.stage_override = -1;

            if (strlen(list_item) == 0) {
                continue;
            }

            if (parse_key_value(list_item, key, value, sizeof(key)) == 0) {
                if (strcmp(key, "name") != 0) {
                    continue;
                }

                strncpy(entry.name, value, sizeof(entry.name) - 1);

                while (fgets(line, sizeof(line), fp)) {
                    size_t child_len = strlen(line);
                    char child_copy[MAX_LINE_LEN];
                    char child_key[256], child_value[256];
                    char *first_non_ws;
                    int child_indent;

                    strncpy(child_copy, line, sizeof(child_copy) - 1);
                    child_copy[sizeof(child_copy) - 1] = '\0';

                    remove_comment(line);
                    char *child_trimmed = trim(line);

                    if (strlen(child_trimmed) == 0)
                        continue;

                    first_non_ws = child_copy;
                    while (*first_non_ws == ' ' || *first_non_ws == '\t')
                        first_non_ws++;

                    child_indent = count_indent(child_copy);

                    if (child_copy[0] != ' ' && child_copy[0] != '\t') {
                        fseek(fp, -(long)child_len, SEEK_CUR);
                        break;
                    }

                    if (*first_non_ws == '-') {
                        fseek(fp, -(long)child_len, SEEK_CUR);
                        break;
                    }

                    if (parse_key_value(child_trimmed, child_key, child_value,
                                        sizeof(child_key)) != 0) {
                        continue;
                    }

                    if (strcmp(child_key, "stage") == 0) {
                        entry.stage_override = atoi(child_value);
                    } else if (strcmp(child_key, "optional") == 0) {
                        entry.optional = parse_bool(child_value);
                    } else if (strcmp(child_key, "condition") == 0) {
                        strncpy(entry.condition, child_value, sizeof(entry.condition) - 1);
                    } else if (strcmp(child_key, "name") == 0) {
                        strncpy(entry.name, child_value, sizeof(entry.name) - 1);
                    } else if (strcmp(child_key, "config") == 0) {
                        while (fgets(line, sizeof(line), fp)) {
                            size_t cfg_len = strlen(line);
                            char cfg_copy[MAX_LINE_LEN];
                            char cfg_key[256], cfg_value[256];
                            char *cfg_first_non_ws;
                            int cfg_indent;

                            strncpy(cfg_copy, line, sizeof(cfg_copy) - 1);
                            cfg_copy[sizeof(cfg_copy) - 1] = '\0';

                            remove_comment(line);
                            char *cfg_trimmed = trim(line);

                            if (strlen(cfg_trimmed) == 0)
                                continue;

                            cfg_first_non_ws = cfg_copy;
                            while (*cfg_first_non_ws == ' ' || *cfg_first_non_ws == '\t')
                                cfg_first_non_ws++;

                            if (cfg_copy[0] != ' ' && cfg_copy[0] != '\t') {
                                fseek(fp, -(long)cfg_len, SEEK_CUR);
                                break;
                            }

                            if (*cfg_first_non_ws == '-') {
                                fseek(fp, -(long)cfg_len, SEEK_CUR);
                                break;
                            }

                            cfg_indent = count_indent(cfg_copy);
                            if (cfg_indent <= child_indent) {
                                fseek(fp, -(long)cfg_len, SEEK_CUR);
                                break;
                            }

                            if (parse_key_value(cfg_trimmed, cfg_key, cfg_value,
                                                sizeof(cfg_key)) != 0) {
                                continue;
                            }

                            if (entry.config_count >= RS_MAX_MODULE_CONFIG_PARAMS) {
                                continue;
                            }

                            strncpy(entry.config[entry.config_count].key,
                                    cfg_key,
                                    sizeof(entry.config[entry.config_count].key) - 1);
                            strncpy(entry.config[entry.config_count].value,
                                    cfg_value,
                                    sizeof(entry.config[entry.config_count].value) - 1);
                            entry.config_count++;
                        }
                    }
                }
            } else {
                strncpy(entry.name, list_item, sizeof(entry.name) - 1);
            }

            if (entry.name[0] != '\0') {
                module_list[module_count] = entry;
                module_count++;
            }
        }
    }

    *modules = module_list;
    *count = module_count;
    return 0;
}

/* Parse settings section */
static int parse_settings(FILE *fp, struct rs_profile_settings *settings)
{
    char line[MAX_LINE_LEN];
    char key[256], value[256];
    
    while (fgets(line, sizeof(line), fp)) {
        char line_copy[MAX_LINE_LEN];
        strncpy(line_copy, line, sizeof(line_copy) - 1);
        
        remove_comment(line);
        char *trimmed = trim(line);
        
        if (strlen(trimmed) == 0) continue;
        
        /* Check if we're entering another section (not indented) */
        /* Need to check the original line BEFORE trim() removed leading spaces */
        if (line_copy[0] != ' ' && line_copy[0] != '\t' && strchr(trimmed, ':')) {
            fseek(fp, -(long)strlen(line_copy), SEEK_CUR);
            break;
        }
        
        if (parse_key_value(trimmed, key, value, sizeof(key)) == 0) {
            if (strcmp(key, "mac_learning") == 0) {
                settings->mac_learning = parse_bool(value);
            } else if (strcmp(key, "mac_aging_time") == 0) {
                settings->mac_aging_time = atoi(value);
            } else if (strcmp(key, "vlan_enforcement") == 0) {
                settings->vlan_enforcement = parse_bool(value);
            } else if (strcmp(key, "default_vlan") == 0) {
                settings->default_vlan = atoi(value);
            } else if (strcmp(key, "unknown_unicast_flood") == 0) {
                settings->unknown_unicast_flood = parse_bool(value);
            } else if (strcmp(key, "broadcast_flood") == 0) {
                settings->broadcast_flood = parse_bool(value);
            } else if (strcmp(key, "multicast_flood") == 0) {
                settings->multicast_flood = parse_bool(value);
            } else if (strcmp(key, "stats_enabled") == 0) {
                settings->stats_enabled = parse_bool(value);
            } else if (strcmp(key, "ringbuf_enabled") == 0) {
                settings->ringbuf_enabled = parse_bool(value);
            } else if (strcmp(key, "debug") == 0) {
                settings->debug = parse_bool(value);
            } else if (strcmp(key, "map_pin_namespace") == 0) {
                char *val = value;
                size_t vlen = strlen(val);
                if (vlen >= 2 &&
                    ((val[0] == '"' && val[vlen - 1] == '"') ||
                     (val[0] == '\'' && val[vlen - 1] == '\''))) {
                    val[vlen - 1] = '\0';
                    val++;
                }
                if (profile_validate_pin_namespace(val) < 0) {
                    RS_LOG_ERROR("Invalid settings.map_pin_namespace '%s' "
                                 "(allowed: [A-Za-z0-9_-], non-empty, max 63 chars)",
                                 val);
                    return -EINVAL;
                }
                snprintf(settings->map_pin_namespace,
                         sizeof(settings->map_pin_namespace),
                         "%s", val);
            }
            /* Silently ignore unknown settings for forward compatibility */
        }
    }
    
    return 0;
}

/* Parse comma-separated VLAN list (e.g., "1,10,20,30") */
static int parse_vlan_list(const char *value, uint16_t *vlans, int max_vlans)
{
    char *str = strdup(value);
    char *token;
    char *saveptr;
    int count = 0;
    
    if (!str) return 0;
    
    /* Remove brackets if present: "[1, 10, 20]" -> "1, 10, 20" */
    char *start = str;
    char *end = str + strlen(str) - 1;
    while (*start == '[' || *start == ' ') start++;
    while (end > start && (*end == ']' || *end == ' ' || *end == '\n')) *end-- = '\0';
    
    token = strtok_r(start, ",", &saveptr);
    while (token && count < max_vlans) {
        vlans[count++] = (uint16_t)atoi(trim(token));
        token = strtok_r(NULL, ",", &saveptr);
    }
    
    free(str);
    return count;
}

/* Strip one layer of matching surrounding quotes, in place */
static void strip_quotes(char *val)
{
    size_t len = strlen(val);
    if (len >= 2 && ((val[0] == '"' && val[len - 1] == '"') ||
                     (val[0] == '\'' && val[len - 1] == '\''))) {
        val[len - 1] = '\0';
        memmove(val, val + 1, len - 1);
    }
}

/* vlan_mode string -> enum rs_vlan_mode; -1 if unknown (field left unchanged) */
static int parse_vlan_mode(const char *value)
{
    if (strcmp(value, "off") == 0) return 0;
    if (strcmp(value, "access") == 0) return 1;
    if (strcmp(value, "trunk") == 0) return 2;
    if (strcmp(value, "hybrid") == 0) return 3;
    if (strcmp(value, "qinq") == 0) return 4;
    return -1;
}

/* Integer VLAN id in [0, 4094]; -1 if malformed or out of range */
static int parse_vlan_id(const char *value)
{
    char *end = NULL;
    long v;
    
    errno = 0;
    v = strtol(value, &end, 10);
    if (end == value || *end != '\0' || errno != 0 || v < 0 || v > 4094)
        return -1;
    return (int)v;
}

/* Outer TPID given as decimal or 0x hex: 0 (default), 0x88A8, 0x9100 or
 * 0x9200. -1 if malformed, -2 if it is some other TPID such as 0x8100. */
static int parse_outer_tpid(const char *value, unsigned long *raw)
{
    char *end = NULL;
    unsigned long v;

    *raw = 0;
    errno = 0;
    v = strtoul(value, &end, 0);
    if (end == value || *end != '\0' || errno != 0 || v > 0xFFFF)
        return -1;
    *raw = v;
    if (v == 0 || v == RS_QINQ_TPID_DEFAULT || v == RS_QINQ_TPID_9100 || v == RS_QINQ_TPID_9200)
        return (int)v;
    return -2;
}

static const char *port_label(const struct rs_profile_port *port, char *buf, size_t len)
{
    snprintf(buf, len, "port '%s'", port->interface[0] ? port->interface : "?");
    return buf;
}

/* QinQ keys shared by ports: items and port_defaults. A bad s_vlan /
 * c_vlan_* value is reported here and stored as -1 so the loader's QinQ
 * validation rejects the port; a bad outer_tpid or untagged_* value fails the
 * parse. Returns 1 if the key was consumed, 0 if not, -EINVAL for a bad
 * outer_tpid / untagged_* value. */
static int parse_qinq_field(const char *key, char *value, struct rs_profile_port *port,
                             const char *where)
{
    if (strcmp(key, "c_vlan_range") == 0) {
        char orig[256];
        char *dash;
        int start = -1, end = -1;
        
        strip_quotes(value);
        snprintf(orig, sizeof(orig), "%s", value);
        dash = strchr(value, '-');
        if (dash) {
            *dash = '\0';
            start = parse_vlan_id(trim(value));
            end = parse_vlan_id(trim(dash + 1));
        }
        
        if (start < 1 || end < 1 || start > end) {
            RS_LOG_ERROR("Invalid c_vlan_range '%s' (expected \"A-B\" with 1-4094, A <= B)", orig);
            start = end = -1;
        }
        port->c_vlan_start = start;
        port->c_vlan_end = end;
        return 1;
    }
    
    if (strcmp(key, "s_vlan") == 0 || strcmp(key, "c_vlan_start") == 0 ||
        strcmp(key, "c_vlan_end") == 0) {
        int v;
        
        strip_quotes(value);
        v = parse_vlan_id(value);
        if (v < 0) {
            RS_LOG_ERROR("Invalid QinQ %s '%s' (expected integer 0-4094)", key, value);
            v = -1;
        }
        if (key[0] == 's')
            port->s_vlan = v;
        else if (strcmp(key, "c_vlan_start") == 0)
            port->c_vlan_start = v;
        else
            port->c_vlan_end = v;
        return 1;
    }

    if (strcmp(key, "untagged_c_vlan") == 0 || strcmp(key, "untagged_pcp") == 0 ||
        strcmp(key, "untagged_dei") == 0) {
        /* parse_vlan_id() is the strict "integer 0..4094" parser; the per-key
         * upper bound is applied here. */
        int is_c = strcmp(key, "untagged_c_vlan") == 0;
        int is_pcp = strcmp(key, "untagged_pcp") == 0;
        int v, max = is_c ? 4094 : is_pcp ? 7 : 1;
        const char *expect = is_c ? "0 = disabled, or 1-4094" : is_pcp ? "0-7" : "0 or 1";

        strip_quotes(value);
        v = parse_vlan_id(value);
        if (v < 0 || v > max) {
            RS_LOG_ERROR("Invalid QinQ %s '%s' on %s (expected %s)", key, value, where, expect);
            return -EINVAL;
        }
        if (is_c)
            port->untagged_c_vlan = v;
        else if (is_pcp)
            port->untagged_pcp = v;
        else
            port->untagged_dei = v;
        return 1;
    }


    if (strcmp(key, "outer_tpid") == 0) {
        char orig[64];
        unsigned long raw;
        int v;

        snprintf(orig, sizeof(orig), "%s", trim(value));
        strip_quotes(orig);
        v = parse_outer_tpid(trim(orig), &raw);
        if (v == -1) {
            RS_LOG_ERROR("Invalid outer_tpid '%s' on %s (expected 0x88A8, 0x9100 or 0x9200, "
                         "decimal or 0x hex)", orig, where);
            return -EINVAL;
        }
        if (v < 0) {
            if (raw == 0x8100)
                RS_LOG_ERROR("Invalid outer_tpid 0x8100 on %s: 0x8100 is the customer C-tag TPID, "
                             "not an outer TPID (expected 0x88A8, 0x9100 or 0x9200)", where);
            else
                RS_LOG_ERROR("Invalid outer_tpid 0x%04lX on %s (expected 0x88A8, 0x9100 or 0x9200)",
                             raw, where);
            return -EINVAL;
        }
        port->outer_tpid = v;
        return 1;
    }
    
    return 0;
}

static int profile_xlate_append(struct rs_profile *profile, int port_idx,
                                 uint16_t from, uint16_t to, uint8_t dir, uint8_t kind)
{
    struct rs_profile_xlate *x;

    if (!profile->xlates) {
        profile->xlates = calloc(RS_MAX_PROFILE_XLATES, sizeof(struct rs_profile_xlate));
        if (!profile->xlates) {
            RS_LOG_ERROR("Out of memory for VLAN translations");
            return -ENOMEM;
        }
    }
    if (profile->xlate_count >= RS_MAX_PROFILE_XLATES) {
        RS_LOG_ERROR("Too many VLAN translation entries (max %d per profile)",
                     RS_MAX_PROFILE_XLATES);
        return -E2BIG;
    }

    x = &profile->xlates[profile->xlate_count++];
    x->port_idx = port_idx;
    x->from = from;
    x->to = to;
    x->dir = dir;
    x->kind = kind;
    return 0;
}

/* c_vlan_translate_in / c_vlan_translate_out / s_vlan_translate_in /
 * s_vlan_translate_out: "from:to,from:to,..." with decimal VIDs 1..4094,
 * stored for ports[port_idx] with the kind the key names (C for c_vlan_*,
 * S for s_vlan_*). The value is taken from the whole line: the generic
 * 256-byte value buffer would silently cut long lists. Returns 0 or a
 * negative errno. */
static int parse_xlate_list(const char *key, const char *line, int line_truncated,
                            const char *where, struct rs_profile *profile, int port_idx)
{
    int is_out = (strcmp(key, "c_vlan_translate_out") == 0) ||
                 (strcmp(key, "s_vlan_translate_out") == 0);
    uint8_t dir = is_out ? RS_PROFILE_XLATE_EGRESS : RS_PROFILE_XLATE_INGRESS;
    uint8_t kind = (strncmp(key, "s_vlan_translate_", 17) == 0) ? RS_PROFILE_XLATE_S
                                                               : RS_PROFILE_XLATE_C;
    char buf[MAX_LINE_LEN];
    char *cur, *end;

    if (line_truncated) {
        RS_LOG_ERROR("%s: %s line is too long (limit %d characters, entries would be cut); "
                     "reduce the number of entries", where, key, MAX_LINE_LEN - 1);
        return -EINVAL;
    }

    cur = strchr(line, ':');
    if (!cur) {
        RS_LOG_ERROR("%s: %s expects \"from:to[,from:to...]\"", where, key);
        return -EINVAL;
    }
    snprintf(buf, sizeof(buf), "%s", cur + 1);
    cur = trim(buf);
    strip_quotes(cur);
    cur = trim(cur);
    /* Tolerate the "[a, b]" flow form, as allowed_vlans does. */
    if (*cur == '[')
        cur = trim(cur + 1);
    end = strchr(cur, ']');
    if (end)
        *end = '\0';
    cur = trim(cur);
    if (*cur == '\0') {
        RS_LOG_ERROR("%s: %s expects at least one \"from:to\" pair", where, key);
        return -EINVAL;
    }

    for (;;) {
        char tok[64];
        char *comma = strchr(cur, ',');
        char *colon;
        int from = -1, to = -1, i, ret;

        if (comma)
            *comma = '\0';
        cur = trim(cur);
        strip_quotes(cur);
        cur = trim(cur);
        snprintf(tok, sizeof(tok), "%s", cur);

        colon = strchr(cur, ':');
        if (colon) {
            *colon = '\0';
            to = parse_vlan_id(trim(colon + 1));
            from = parse_vlan_id(trim(cur));
        }
        if (!colon || strchr(colon + 1, ':') || from < 1 || to < 1) {
            RS_LOG_ERROR("%s: invalid %s entry '%s' (expected \"from:to\" with "
                         "decimal VLAN ids 1-4094)", where, key, tok);
            return -EINVAL;
        }
        if (from == to) {
            RS_LOG_ERROR("%s: %s entry %d:%d translates a VLAN to itself; "
                         "an untranslated VLAN needs no entry", where, key, from, to);
            return -EINVAL;
        }
        for (i = 0; i < profile->xlate_count; i++) {
            const struct rs_profile_xlate *x = &profile->xlates[i];

            if (x->port_idx == port_idx && x->dir == dir && x->kind == kind &&
                x->from == from) {
                RS_LOG_ERROR("%s: duplicate %s entry for VLAN %d (already %d->%d)",
                             where, key, from, from, x->to);
                return -EINVAL;
            }
        }

        ret = profile_xlate_append(profile, port_idx, (uint16_t)from, (uint16_t)to, dir, kind);
        if (ret < 0)
            return ret;

        if (!comma)
            break;
        cur = comma + 1;
    }

    return 0;
}

/* Parse a single ports: item into ports[port_idx]; its C-VLAN translation
 * entries are appended to profile->xlates with that index. */
static int parse_port_item(FILE *fp, struct rs_profile_port *port,
                           struct rs_profile *profile, int port_idx)
{
    char line[MAX_LINE_LEN];
    char key[256], value[256];
    
    /* Save interface if already set, then initialize */
    char saved_interface[32];
    strncpy(saved_interface, port->interface, sizeof(saved_interface) - 1);
    saved_interface[31] = '\0';
    
    memset(port, 0, sizeof(*port));
    
    /* Restore interface */
    if (strlen(saved_interface) > 0) {
        strncpy(port->interface, saved_interface, sizeof(port->interface) - 1);
    }
    
    port->enabled = 1;
    port->management = 1;  // Default: managed
    port->mac_learning = 1;
    
    while (fgets(line, sizeof(line), fp)) {
        char line_copy[MAX_LINE_LEN];
        size_t raw_len = strlen(line);
        int line_truncated = (raw_len == sizeof(line) - 1 && line[raw_len - 1] != '\n');
        int ret;

        strncpy(line_copy, line, sizeof(line_copy) - 1);
        line_copy[sizeof(line_copy) - 1] = '\0';
        
        remove_comment(line);
        char *trimmed = trim(line);
        
        if (strlen(trimmed) == 0) continue;
        
        /* Check if we're exiting this port (another port item or section) */
        if (trimmed[0] == '-' || (line_copy[0] != ' ' && line_copy[0] != '\t' && strchr(trimmed, ':'))) {
            fseek(fp, -(long)strlen(line_copy), SEEK_CUR);
            break;
        }
        
        if (parse_key_value(trimmed, key, value, sizeof(key)) == 0) {
            char where[48];

            if (strcmp(key, "interface") == 0) {
                strncpy(port->interface, value, sizeof(port->interface) - 1);
            } else if (strcmp(key, "enabled") == 0) {
                port->enabled = parse_bool(value);
            } else if (strcmp(key, "management") == 0) {
                if (strcmp(value, "managed") == 0) port->management = 1;
                else if (strcmp(value, "unmanaged") == 0) port->management = 0;
            } else if (strcmp(key, "vlan_mode") == 0) {
                int mode;
                
                strip_quotes(value);
                mode = parse_vlan_mode(value);
                if (mode >= 0)
                    port->vlan_mode = mode;
            } else if (strcmp(key, "access_vlan") == 0) {
                port->access_vlan = atoi(value);
            } else if (strcmp(key, "native_vlan") == 0) {
                port->native_vlan = atoi(value);
            } else if (strcmp(key, "pvid") == 0) {
                port->pvid = atoi(value);
            } else if (strcmp(key, "allowed_vlans") == 0) {
                /* Handle both array [1,10,20] and list format */
                char *val = value;
                if (val[0] == '[') val++;  /* Skip leading [ */
                char *end = strchr(val, ']');
                if (end) *end = '\0';  /* Remove trailing ] */
                port->allowed_vlan_count = parse_vlan_list(val, port->allowed_vlans, 128);
            } else if (strcmp(key, "mac_learning") == 0) {
                port->mac_learning = parse_bool(value);
            } else if (strcmp(key, "default_priority") == 0) {
                port->default_priority = atoi(value);
            } else if (strcmp(key, "c_vlan_translate_in") == 0 ||
                       strcmp(key, "c_vlan_translate_out") == 0 ||
                       strcmp(key, "s_vlan_translate_in") == 0 ||
                       strcmp(key, "s_vlan_translate_out") == 0) {
                /* parse_key_value() cut the line at ':'; rebuild it unsplit. */
                char raw[MAX_LINE_LEN];
                char *raw_trimmed;

                snprintf(raw, sizeof(raw), "%s", line_copy);
                remove_comment(raw);
                raw_trimmed = trim(raw);
                ret = parse_xlate_list(key, raw_trimmed, line_truncated,
                                        port_label(port, where, sizeof(where)), profile, port_idx);
                if (ret < 0)
                    return ret;
            } else {
                ret = parse_qinq_field(key, value, port, port_label(port, where, sizeof(where)));
                if (ret < 0)
                    return ret;
            }
        }
    }
    
    return 0;
}

static int parse_port_defaults(FILE *fp, struct rs_profile *profile)
{
    char line[MAX_LINE_LEN];
    char key[256], value[256];
    struct rs_profile_port port_defaults;

    memset(&port_defaults, 0, sizeof(port_defaults));
    port_defaults.enabled = 1;
    port_defaults.management = 1;
    port_defaults.mac_learning = 1;

    while (fgets(line, sizeof(line), fp)) {
        char line_copy[MAX_LINE_LEN];
        strncpy(line_copy, line, sizeof(line_copy) - 1);
        line_copy[sizeof(line_copy) - 1] = '\0';

        remove_comment(line);
        char *trimmed = trim(line);

        if (strlen(trimmed) == 0) continue;

        if (line_copy[0] != ' ' && line_copy[0] != '\t' && strchr(trimmed, ':')) {
            fseek(fp, -(long)strlen(line_copy), SEEK_CUR);
            break;
        }

        if (parse_key_value(trimmed, key, value, sizeof(key)) == 0) {
            int ret;

            if (strcmp(key, "interface") == 0) {
                strncpy(port_defaults.interface, value, sizeof(port_defaults.interface) - 1);
            } else if (strcmp(key, "enabled") == 0) {
                port_defaults.enabled = parse_bool(value);
            } else if (strcmp(key, "management") == 0) {
                if (strcmp(value, "managed") == 0) port_defaults.management = 1;
                else if (strcmp(value, "unmanaged") == 0) port_defaults.management = 0;
            } else if (strcmp(key, "vlan_mode") == 0) {
                int mode;
                
                strip_quotes(value);
                mode = parse_vlan_mode(value);
                if (mode >= 0)
                    port_defaults.vlan_mode = mode;
            } else if (strcmp(key, "access_vlan") == 0) {
                port_defaults.access_vlan = atoi(value);
            } else if (strcmp(key, "native_vlan") == 0) {
                port_defaults.native_vlan = atoi(value);
            } else if (strcmp(key, "pvid") == 0) {
                port_defaults.pvid = atoi(value);
            } else if (strcmp(key, "allowed_vlans") == 0) {
                char *val = value;
                if (val[0] == '[') val++;
                char *end = strchr(val, ']');
                if (end) *end = '\0';
                port_defaults.allowed_vlan_count = parse_vlan_list(val, port_defaults.allowed_vlans, 128);
            } else if (strcmp(key, "mac_learning") == 0) {
                port_defaults.mac_learning = parse_bool(value);
            } else if (strcmp(key, "default_priority") == 0) {
                port_defaults.default_priority = atoi(value);
            } else if (strcmp(key, "c_vlan_translate_in") == 0 ||
                       strcmp(key, "c_vlan_translate_out") == 0 ||
                       strcmp(key, "s_vlan_translate_in") == 0 ||
                       strcmp(key, "s_vlan_translate_out") == 0) {
                RS_LOG_ERROR("port_defaults: %s is a per-port setting, "
                             "put it on a ports: item instead", key);
                return -EINVAL;
            } else {
                ret = parse_qinq_field(key, value, &port_defaults, "port_defaults");
                if (ret < 0)
                    return ret;
            }
        }
    }

    profile->port_defaults = port_defaults;
    profile->has_port_defaults = 1;
    return 0;
}

/* Parse ports section */
static int parse_ports(FILE *fp, struct rs_profile *profile)
{
    char line[MAX_LINE_LEN];
    struct rs_profile_port *ports = NULL;
    int port_count = 0;
    
    ports = calloc(MAX_PORTS, sizeof(struct rs_profile_port));
    if (!ports) return -ENOMEM;
    
    while (fgets(line, sizeof(line), fp)) {
        char line_copy[MAX_LINE_LEN];
        strncpy(line_copy, line, sizeof(line_copy) - 1);
        
        remove_comment(line);
        char *trimmed = trim(line);
        
        if (strlen(trimmed) == 0) continue;
        
        /* Check if we're entering another section */
        if (line_copy[0] != ' ' && line_copy[0] != '\t' && strchr(trimmed, ':')) {
            fseek(fp, -(long)strlen(line_copy), SEEK_CUR);
            break;
        }
        
        /* Parse port list item */
        if (trimmed[0] == '-' && port_count < MAX_PORTS) {
            int xlate_count_before = profile->xlate_count;
            int ret;
            
            /* Initialize port structure with defaults */
            memset(&ports[port_count], 0, sizeof(struct rs_profile_port));
            ports[port_count].enabled = 1;
            ports[port_count].management = 1;
            ports[port_count].mac_learning = 1;
            
            /* Check if this line has content after '-' (e.g., "- interface: ens34") */
            char *content_after_dash = trim(trimmed + 1);
            char first_key[256], first_value[256];
            
            /* If there's a key-value on the same line as '-', parse it */
            if (strlen(content_after_dash) > 0 && parse_key_value(content_after_dash, first_key, first_value, sizeof(first_key)) == 0) {
                /* Pre-populate the interface field */
                if (strcmp(first_key, "interface") == 0) {
                    strncpy(ports[port_count].interface, first_value, sizeof(ports[port_count].interface) - 1);
                }
            }
            
            ret = parse_port_item(fp, &ports[port_count], profile, port_count);
            if (ret < 0) {
                free(ports);
                return ret;
            }

            if (strlen(ports[port_count].interface) > 0) {
                port_count++;
            } else {
                /* An item without interface is dropped and the next item
                 * reuses this index: drop its translation entries too. */
                profile->xlate_count = xlate_count_before;
            }
        }
    }
    
    profile->ports = ports;
    profile->port_count = port_count;
    return 0;
}

/* Parse interface list (e.g., [ens34, ens35] or [ens34]) */
static int parse_interface_list(const char *value, char ifaces[][32], int max_ifaces)
{
    char *str = strdup(value);
    char *token;
    char *saveptr;
    int count = 0;
    
    if (!str) return 0;
    
    /* Remove brackets */
    char *val = str;
    if (val[0] == '[') val++;
    char *end = strchr(val, ']');
    if (end) *end = '\0';
    
    token = strtok_r(val, ",", &saveptr);
    while (token && count < max_ifaces) {
        strncpy(ifaces[count], trim(token), 31);
        ifaces[count][31] = '\0';
        count++;
        token = strtok_r(NULL, ",", &saveptr);
    }
    
    free(str);
    return count;
}

/* Parse a single VLAN configuration */
static int parse_vlan_item(FILE *fp, struct rs_profile_vlan *vlan)
{
    char line[MAX_LINE_LEN];
    char key[256], value[256];
    
    /* Save pre-populated vlan_id (if set by parse_vlans inline parsing) */
    uint16_t saved_vlan_id = vlan->vlan_id;
    
    memset(vlan, 0, sizeof(*vlan));
    
    /* Restore saved vlan_id */
    if (saved_vlan_id > 0) {
        vlan->vlan_id = saved_vlan_id;
    }
    
    while (fgets(line, sizeof(line), fp)) {
        char line_copy[MAX_LINE_LEN];
        strncpy(line_copy, line, sizeof(line_copy) - 1);
        
        remove_comment(line);
        char *trimmed = trim(line);
        
        if (strlen(trimmed) == 0) continue;
        
        /* Check if we're exiting this VLAN (another VLAN item or section) */
        if (trimmed[0] == '-' || (line_copy[0] != ' ' && line_copy[0] != '\t' && strchr(trimmed, ':'))) {
            fseek(fp, -(long)strlen(line_copy), SEEK_CUR);
            break;
        }
        
        if (parse_key_value(trimmed, key, value, sizeof(key)) == 0) {
            if (strcmp(key, "vlan_id") == 0) {
                vlan->vlan_id = (uint16_t)atoi(value);
            } else if (strcmp(key, "name") == 0) {
                /* Remove quotes if present */
                char *val = value;
                if (val[0] == '"') val++;
                char *end = strchr(val, '"');
                if (end) *end = '\0';
                strncpy(vlan->name, val, sizeof(vlan->name) - 1);
            } else if (strcmp(key, "tagged_ports") == 0) {
                vlan->tagged_count = parse_interface_list(value, vlan->tagged_ports, 16);
            } else if (strcmp(key, "untagged_ports") == 0) {
                vlan->untagged_count = parse_interface_list(value, vlan->untagged_ports, 16);
            }
        }
    }
    
    return 0;
}

/* Parse voqd_config section */
static int parse_voqd_config(FILE *fp, struct rs_profile_voqd *voqd)
{
    char line[MAX_LINE_LEN];
    char key[256], value[256];
    
    while (fgets(line, sizeof(line), fp)) {
        char line_copy[MAX_LINE_LEN];
        strncpy(line_copy, line, sizeof(line_copy) - 1);
        line_copy[sizeof(line_copy) - 1] = '\0';
        
        remove_comment(line);
        char *trimmed = trim(line);
        
        if (strlen(trimmed) == 0) continue;
        
        /* Check if we're entering another section (non-indented line with ':') */
        if (line_copy[0] != ' ' && line_copy[0] != '\t' && strchr(trimmed, ':')) {
            /* Rewind to start of this line */
            fseek(fp, -(long)strlen(line_copy), SEEK_CUR);
            break;
        }
        
        if (parse_key_value(trimmed, key, value, sizeof(key)) != 0) {
            continue;
        }
        
        /* Parse VOQd configuration fields */
        if (strcmp(key, "enable") == 0 || strcmp(key, "enabled") == 0) {
            voqd->enabled = parse_bool(value);
        } else if (strcmp(key, "enable_afxdp") == 0) {
            voqd->enable_afxdp = parse_bool(value);
        } else if (strcmp(key, "mode") == 0) {
            if (strcmp(value, "bypass") == 0) voqd->mode = 0;
            else if (strcmp(value, "shadow") == 0) voqd->mode = 1;
            else if (strcmp(value, "active") == 0) voqd->mode = 2;
            else voqd->mode = atoi(value);
        } else if (strcmp(key, "num_ports") == 0) {
            voqd->num_ports = atoi(value);
        } else if (strcmp(key, "prio_mask") == 0) {
            voqd->prio_mask = (uint32_t)strtoul(value, NULL, 0);
        } else if (strcmp(key, "zero_copy") == 0) {
            voqd->zero_copy = parse_bool(value);
        } else if (strcmp(key, "rx_ring_size") == 0) {
            voqd->rx_ring_size = atoi(value);
        } else if (strcmp(key, "tx_ring_size") == 0) {
            voqd->tx_ring_size = atoi(value);
        } else if (strcmp(key, "frame_size") == 0) {
            voqd->frame_size = atoi(value);
        } else if (strcmp(key, "batch_size") == 0) {
            voqd->batch_size = atoi(value);
        } else if (strcmp(key, "poll_timeout_ms") == 0) {
            voqd->poll_timeout_ms = atoi(value);
        } else if (strcmp(key, "busy_poll") == 0) {
            voqd->busy_poll = parse_bool(value);
        } else if (strcmp(key, "cpu_affinity") == 0) {
            voqd->cpu_affinity = atoi(value);
        } else if (strcmp(key, "enable_scheduler") == 0) {
            voqd->enable_scheduler = parse_bool(value);
        } else if (strcmp(key, "use_veth_egress") == 0) {
            voqd->use_veth_egress = parse_bool(value);
        } else if (strcmp(key, "veth_in_ifname") == 0) {
            strncpy(voqd->veth_in_ifname, value, sizeof(voqd->veth_in_ifname) - 1);
        } else if (strcmp(key, "enable_sw_queues") == 0) {
            voqd->enable_sw_queues = parse_bool(value);
        } else if (strcmp(key, "sw_queue_depth") == 0) {
            voqd->sw_queue_depth = atoi(value);
        }
    }
    
    return 0;
}

static int parse_dhcp_snooping(FILE *fp, struct rs_profile_dhcp_snooping *ds)
{
    char line[MAX_LINE_LEN];
    char key[256], value[256];
    int in_trusted_ports = 0;

    while (fgets(line, sizeof(line), fp)) {
        char line_copy[MAX_LINE_LEN];
        strncpy(line_copy, line, sizeof(line_copy) - 1);
        line_copy[sizeof(line_copy) - 1] = '\0';

        remove_comment(line);
        char *trimmed = trim(line);

        if (strlen(trimmed) == 0) continue;

        if (line_copy[0] != ' ' && line_copy[0] != '\t' && strchr(trimmed, ':')) {
            fseek(fp, -(long)strlen(line_copy), SEEK_CUR);
            break;
        }

        if (strncmp(trimmed, "- ", 2) == 0 && in_trusted_ports) {
            if (ds->trusted_port_count < RS_MAX_DHCP_TRUSTED_PORTS) {
                char *port_name = trim(trimmed + 2);
                strncpy(ds->trusted_ports[ds->trusted_port_count],
                        port_name,
                        sizeof(ds->trusted_ports[0]) - 1);
                ds->trusted_port_count++;
            }
            continue;
        }

        in_trusted_ports = 0;

        if (parse_key_value(trimmed, key, value, sizeof(key)) != 0)
            continue;

        if (strcmp(key, "enabled") == 0) {
            ds->enabled = parse_bool(value);
        } else if (strcmp(key, "drop_rogue_server") == 0) {
            ds->drop_rogue_server = parse_bool(value);
        } else if (strcmp(key, "trusted_ports") == 0) {
            in_trusted_ports = 1;
        }
    }

    return 0;
}

static int parse_management(FILE *fp, struct rs_profile_mgmt *mgmt)
{
    char line[MAX_LINE_LEN];
    char key[256], value[256];

    while (fgets(line, sizeof(line), fp)) {
        char line_copy[MAX_LINE_LEN];
        strncpy(line_copy, line, sizeof(line_copy) - 1);
        line_copy[sizeof(line_copy) - 1] = '\0';

        remove_comment(line);
        char *trimmed = trim(line);

        if (strlen(trimmed) == 0) continue;

        /* Check if we're entering another section (non-indented line with ':') */
        if (line_copy[0] != ' ' && line_copy[0] != '\t' && strchr(trimmed, ':')) {
            fseek(fp, -(long)strlen(line_copy), SEEK_CUR);
            break;
        }

        if (parse_key_value(trimmed, key, value, sizeof(key)) != 0) {
            continue;
        }

        if (strcmp(key, "enabled") == 0) {
            mgmt->enabled = parse_bool(value);
        } else if (strcmp(key, "port") == 0) {
            mgmt->port = atoi(value);
        } else if (strcmp(key, "web_root") == 0) {
            strncpy(mgmt->web_root, value, sizeof(mgmt->web_root) - 1);
        } else if (strcmp(key, "use_namespace") == 0) {
            mgmt->use_namespace = parse_bool(value);
        } else if (strcmp(key, "namespace_name") == 0) {
            strncpy(mgmt->namespace_name, value, sizeof(mgmt->namespace_name) - 1);
        } else if (strcmp(key, "iface_mode") == 0) {
            if (strcmp(value, "dhcp") == 0) mgmt->iface_mode = 0;
            else if (strcmp(value, "static") == 0) mgmt->iface_mode = 1;
        } else if (strcmp(key, "static_ip") == 0) {
            strncpy(mgmt->static_ip, value, sizeof(mgmt->static_ip) - 1);
        } else if (strcmp(key, "gateway") == 0) {
            strncpy(mgmt->gateway, value, sizeof(mgmt->gateway) - 1);
        } else if (strcmp(key, "mgmt_vlan") == 0) {
            mgmt->mgmt_vlan = atoi(value);
        } else if (strcmp(key, "auth_enabled") == 0) {
            mgmt->auth_enabled = parse_bool(value);
        } else if (strcmp(key, "auth_user") == 0) {
            strncpy(mgmt->auth_user, value, sizeof(mgmt->auth_user) - 1);
        } else if (strcmp(key, "auth_password") == 0) {
            strncpy(mgmt->auth_password, value, sizeof(mgmt->auth_password) - 1);
        } else if (strcmp(key, "session_timeout") == 0) {
            mgmt->session_timeout = atoi(value);
        } else if (strcmp(key, "rate_limit_max_fails") == 0) {
            mgmt->rate_limit_max_fails = atoi(value);
        } else if (strcmp(key, "rate_limit_lockout_sec") == 0) {
            mgmt->rate_limit_lockout_sec = atoi(value);
        }
    }

    return 0;
}

/* Parse vlans section */
static int parse_vlans(FILE *fp, struct rs_profile *profile)
{
    char line[MAX_LINE_LEN];
    struct rs_profile_vlan *vlans = NULL;
    int vlan_count = 0;
    
    vlans = calloc(MAX_VLANS, sizeof(struct rs_profile_vlan));
    if (!vlans) return -ENOMEM;
    
    while (fgets(line, sizeof(line), fp)) {
        char line_copy[MAX_LINE_LEN];
        strncpy(line_copy, line, sizeof(line_copy) - 1);
        
        remove_comment(line);
        char *trimmed = trim(line);
        
        if (strlen(trimmed) == 0) continue;
        
        /* Check if we're entering another section */
        if (line_copy[0] != ' ' && line_copy[0] != '\t' && strchr(trimmed, ':')) {
            fseek(fp, -(long)strlen(line_copy), SEEK_CUR);
            break;
        }
        
        /* Parse VLAN list item */
        if (trimmed[0] == '-' && vlan_count < MAX_VLANS) {
            /* Check if this line has content after '-' (e.g., "- vlan_id: 1") */
            char *content_after_dash = trim(trimmed + 1);
            char first_key[256], first_value[256];
            
            /* If there's a key-value on the same line as '-', parse it */
            if (strlen(content_after_dash) > 0 && parse_key_value(content_after_dash, first_key, first_value, sizeof(first_key)) == 0) {
                /* Pre-populate the vlan_id field */
                if (strcmp(first_key, "vlan_id") == 0) {
                    vlans[vlan_count].vlan_id = (uint16_t)atoi(first_value);
                }
            }
            
            if (parse_vlan_item(fp, &vlans[vlan_count]) == 0) {
                if (vlans[vlan_count].vlan_id > 0) {
                    vlan_count++;
                }
            }
        }
    }
    
    profile->vlans = vlans;
    profile->vlan_count = vlan_count;
     return 0;
}
 
static int apply_aux_hook_kv(struct rs_profile_aux_hook *hook, const char *key, const char *raw_value)
{
    char val[256];

    snprintf(val, sizeof(val), "%s", raw_value);
    strip_quotes(val);

    if (strcmp(key, "iface") == 0) {
        if (strlen(val) >= sizeof(hook->iface)) {
            RS_LOG_WARN("aux_xdp_hooks: iface '%s' truncated to %zu chars",
                        val, sizeof(hook->iface) - 1);
        }
        snprintf(hook->iface, sizeof(hook->iface), "%s", val);
    } else if (strcmp(key, "object") == 0) {
        if (strlen(val) >= sizeof(hook->object)) {
            RS_LOG_WARN("aux_xdp_hooks: object '%s' truncated to %zu chars",
                        val, sizeof(hook->object) - 1);
        }
        snprintf(hook->object, sizeof(hook->object), "%s", val);
    } else if (strcmp(key, "program") == 0) {
        if (strlen(val) >= sizeof(hook->program)) {
            RS_LOG_WARN("aux_xdp_hooks: program '%s' truncated to %zu chars",
                        val, sizeof(hook->program) - 1);
        }
        snprintf(hook->program, sizeof(hook->program), "%s", val);
    } else if (strcmp(key, "mode") == 0) {
        if (strcmp(val, "auto") == 0) {
            hook->mode = RS_AUX_XDP_MODE_AUTO;
        } else if (strcmp(val, "native") == 0) {
            hook->mode = RS_AUX_XDP_MODE_NATIVE;
        } else if (strcmp(val, "generic") == 0) {
            hook->mode = RS_AUX_XDP_MODE_GENERIC;
        } else {
            RS_LOG_ERROR("aux_xdp_hooks: invalid mode '%s' (expected auto|native|generic)", val);
            return -EINVAL;
        }
    } else if (strcmp(key, "disable_offloads") == 0) {
        if (strcmp(val, "true") == 0 || strcmp(val, "1") == 0 || strcmp(val, "yes") == 0) {
            hook->disable_offloads = 1;
        } else if (strcmp(val, "false") == 0 || strcmp(val, "0") == 0 || strcmp(val, "no") == 0) {
            hook->disable_offloads = 0;
        } else {
            RS_LOG_ERROR("aux_xdp_hooks: invalid disable_offloads '%s'", val);
            return -EINVAL;
        }
    }

    return 0;
}

static int parse_aux_hook_item(FILE *fp, struct rs_profile_aux_hook *hook)
{
    char line[MAX_LINE_LEN];
    char key[256], value[256];

    while (fgets(line, sizeof(line), fp)) {
        char line_copy[MAX_LINE_LEN];
        strncpy(line_copy, line, sizeof(line_copy) - 1);
        line_copy[sizeof(line_copy) - 1] = '\0';

        remove_comment(line);
        char *trimmed = trim(line);

        if (strlen(trimmed) == 0) continue;

        if (trimmed[0] == '-' || (line_copy[0] != ' ' && line_copy[0] != '\t' && strchr(trimmed, ':'))) {
            fseek(fp, -(long)strlen(line_copy), SEEK_CUR);
            break;
        }

        if (parse_key_value(trimmed, key, value, sizeof(key)) == 0) {
            int ret = apply_aux_hook_kv(hook, key, value);
            if (ret < 0)
                return ret;
        }
    }

    return 0;
}

static int parse_aux_xdp_hooks(FILE *fp, struct rs_profile *profile)
{
    char line[MAX_LINE_LEN];
    int hook_count = 0;

    while (fgets(line, sizeof(line), fp)) {
        char line_copy[MAX_LINE_LEN];
        strncpy(line_copy, line, sizeof(line_copy) - 1);
        line_copy[sizeof(line_copy) - 1] = '\0';

        remove_comment(line);
        char *trimmed = trim(line);

        if (strlen(trimmed) == 0) continue;

        if (line_copy[0] != ' ' && line_copy[0] != '\t' && strchr(trimmed, ':')) {
            fseek(fp, -(long)strlen(line_copy), SEEK_CUR);
            break;
        }

        if (trimmed[0] == '-') {
            struct rs_profile_aux_hook hook;
            memset(&hook, 0, sizeof(hook));
            hook.mode = RS_AUX_XDP_MODE_AUTO;

            char *content_after_dash = trim(trimmed + 1);
            char first_key[256], first_value[256];

            if (strlen(content_after_dash) > 0 &&
                parse_key_value(content_after_dash, first_key, first_value, sizeof(first_key)) == 0) {
                int ret = apply_aux_hook_kv(&hook, first_key, first_value);
                if (ret < 0)
                    return ret;
            }

            int ret = parse_aux_hook_item(fp, &hook);
            if (ret < 0)
                return ret;

            if (hook.iface[0] == '\0' || hook.object[0] == '\0' || hook.program[0] == '\0') {
                RS_LOG_ERROR("aux_xdp_hooks[%d]: missing required field (iface, object, program)",
                             hook_count);
                return -EINVAL;
            }

            if (hook_count >= RS_MAX_AUX_HOOKS) {
                RS_LOG_WARN("aux_xdp_hooks: exceeding max %d entries, ignoring '%s'",
                            RS_MAX_AUX_HOOKS, hook.iface);
                continue;
            }

            profile->aux_hooks[hook_count++] = hook;
        }
    }

    profile->aux_hook_count = hook_count;
    return 0;
}

/* Load and parse profile from file */
int profile_load(const char *filename, struct rs_profile *profile)
{
    FILE *fp = NULL;
    char line[MAX_LINE_LEN];
    char key[256], value[256];
    int ret = 0;
    
    if (!filename || !profile) {
        return -EINVAL;
    }
    
    profile_init(profile);
    
    fp = fopen(filename, "r");
    if (!fp) {
        RS_LOG_ERROR("Failed to open profile: %s", filename);
        return -errno;
    }
    
    while (fgets(line, sizeof(line), fp)) {
        remove_comment(line);
        char *trimmed = trim(line);
        
        if (strlen(trimmed) == 0) continue;
        
        if (parse_key_value(trimmed, key, value, sizeof(key)) != 0) {
            continue;
        }
        
        /* Top-level keys */
        if (strcmp(key, "name") == 0) {
            strncpy(profile->name, value, sizeof(profile->name) - 1);
        } else if (strcmp(key, "description") == 0) {
            strncpy(profile->description, value, sizeof(profile->description) - 1);
        } else if (strcmp(key, "version") == 0) {
            strncpy(profile->version, value, sizeof(profile->version) - 1);
        } else if (strcmp(key, "extends") == 0) {
            char *extend_value = value;
            size_t value_len = strlen(extend_value);

            if (value_len >= 2 && extend_value[0] == '"' && extend_value[value_len - 1] == '"') {
                extend_value[value_len - 1] = '\0';
                extend_value++;
            }
            strncpy(profile->extends, extend_value, sizeof(profile->extends) - 1);
        } else if (strcmp(key, "ingress") == 0) {
            ret = parse_module_list(fp, &profile->ingress_modules, 
                                   &profile->ingress_count, "ingress");
            if (ret < 0) goto error;
        } else if (strcmp(key, "egress") == 0) {
            ret = parse_module_list(fp, &profile->egress_modules,
                                   &profile->egress_count, "egress");
            if (ret < 0) goto error;
        } else if (strcmp(key, "settings") == 0) {
            ret = parse_settings(fp, &profile->settings);
            if (ret < 0) goto error;
        } else if (strcmp(key, "voqd_config") == 0) {
            ret = parse_voqd_config(fp, &profile->voqd);
            if (ret < 0) goto error;
        } else if (strcmp(key, "management") == 0) {
            ret = parse_management(fp, &profile->mgmt);
            if (ret < 0) goto error;
        } else if (strcmp(key, "dhcp_snooping") == 0) {
            ret = parse_dhcp_snooping(fp, &profile->dhcp_snooping);
            if (ret < 0) goto error;
        } else if (strcmp(key, "ports") == 0) {
            ret = parse_ports(fp, profile);
            if (ret < 0) goto error;
        } else if (strcmp(key, "port_defaults") == 0) {
            ret = parse_port_defaults(fp, profile);
            if (ret < 0) goto error;
        } else if (strcmp(key, "vlans") == 0) {
            ret = parse_vlans(fp, profile);
            if (ret < 0) goto error;
        } else if (strcmp(key, "aux_xdp_hooks") == 0) {
            ret = parse_aux_xdp_hooks(fp, profile);
            if (ret < 0) goto error;
        }
    }
    
    fclose(fp);
    return 0;
    
error:
    if (fp) fclose(fp);
    profile_free(profile);
    return ret;
}

/* One line for the VLAN translation entries of ports[port_idx], e.g.
 * ", xlate in=2 out=2 (C=3 S=1) [in 10->100, 11->101; out 100->10, S 200->210]":
 * in/out count both kinds, C/S count both directions, and S entries carry an
 * "S " prefix inside their direction; nothing when empty. */
#define RS_PRINT_MAX_XLATES 8

static void print_port_xlates(const struct rs_profile *profile, int port_idx)
{
    int total[2][2] = { { 0, 0 }, { 0, 0 } };   /* [dir][kind] */
    int d, k, i, n;

    if (!profile || port_idx < 0 || !profile->xlates)
        return;

    for (i = 0; i < profile->xlate_count; i++) {
        const struct rs_profile_xlate *x = &profile->xlates[i];

        if (x->port_idx == port_idx && x->dir <= 1 && x->kind <= 1)
            total[x->dir][x->kind]++;
    }
    if (total[0][0] + total[0][1] + total[1][0] + total[1][1] == 0)
        return;

    printf(", xlate in=%d out=%d (C=%d S=%d) [",
           total[0][0] + total[0][1], total[1][0] + total[1][1],
           total[0][0] + total[1][0], total[0][1] + total[1][1]);
    for (d = 0; d < 2; d++) {
        printf("%s%s", d ? "; " : "", d ? "out " : "in ");
        if (total[d][0] + total[d][1] == 0) {
            printf("-");
            continue;
        }
        n = 0;
        for (k = 0; k < 2; k++) {
            int g = 0;

            for (i = 0; i < profile->xlate_count; i++) {
                const struct rs_profile_xlate *x = &profile->xlates[i];

                if (x->port_idx != port_idx || x->dir != d || x->kind != k)
                    continue;
                if (g == RS_PRINT_MAX_XLATES) {
                    printf(", ...");
                    break;
                }
                printf("%s%s%u->%u", n ? ", " : "", k ? "S " : "", x->from, x->to);
                n++;
                g++;
            }
        }
    }
    printf("]");
}

/* port_idx < 0 prints profile->port_defaults */
static void print_port_summary(const struct rs_profile *profile, int port_idx, const char *label)
{
    static const char *mode_str[] = {"off", "access", "trunk", "hybrid", "qinq"};
    const struct rs_profile_port *p = (port_idx >= 0) ? &profile->ports[port_idx]
                                                       : &profile->port_defaults;
    const char *mode = (p->vlan_mode >= 0 && p->vlan_mode <= 4) ? mode_str[p->vlan_mode] : "unknown";

    printf("  %s: mode=%s", label, mode);
    if (p->vlan_mode == 1) printf(", access_vlan=%d", p->access_vlan);
    if (p->vlan_mode == 2) printf(", native=%d, allowed=%d VLANs",
                                   p->native_vlan, p->allowed_vlan_count);
    if (p->vlan_mode == 4) printf(", s_vlan=%d, c_vlan=%d-%d",
                                   p->s_vlan, p->c_vlan_start, p->c_vlan_end);
    if (p->outer_tpid) printf(", outer_tpid=0x%04X", p->outer_tpid);
    if (p->untagged_c_vlan)
        printf(", untagged c_vlan=%d pcp=%d dei=%d",
               p->untagged_c_vlan, p->untagged_pcp, p->untagged_dei);
    print_port_xlates(profile, port_idx);
    printf("\n");
}

/* Print profile information */
void profile_print(const struct rs_profile *profile)
{
    if (!profile) return;
    
    printf("Profile: %s (%s)\n", profile->name, profile->version);
    printf("Description: %s\n", profile->description);
    
    printf("\nIngress pipeline (%d modules):\n", profile->ingress_count);
    for (int i = 0; i < profile->ingress_count; i++) {
        const struct rs_profile_module_entry *entry = &profile->ingress_modules[i];
        printf("  - %s", entry->name);
        if (entry->stage_override >= 0) {
            printf(" (stage_override=%d)", entry->stage_override);
        }
        if (entry->optional) {
            if (entry->condition[0] != '\0') {
                printf(" [optional if %s]", entry->condition);
            } else {
                printf(" [optional]");
            }
        }
        printf("\n");
    }
    
    printf("\nEgress pipeline (%d modules):\n", profile->egress_count);
    for (int i = 0; i < profile->egress_count; i++) {
        const struct rs_profile_module_entry *entry = &profile->egress_modules[i];
        printf("  - %s", entry->name);
        if (entry->stage_override >= 0) {
            printf(" (stage_override=%d)", entry->stage_override);
        }
        if (entry->optional) {
            if (entry->condition[0] != '\0') {
                printf(" [optional if %s]", entry->condition);
            } else {
                printf(" [optional]");
            }
        }
        printf("\n");
    }
    
    printf("\nSettings:\n");
    printf("  MAC learning: %s\n", profile->settings.mac_learning ? "enabled" : "disabled");
    printf("  MAC aging time: %d seconds\n", profile->settings.mac_aging_time);
    printf("  VLAN enforcement: %s\n", profile->settings.vlan_enforcement ? "enabled" : "disabled");
    printf("  Default VLAN: %d\n", profile->settings.default_vlan);
    printf("  Unknown unicast flood: %s\n", profile->settings.unknown_unicast_flood ? "yes" : "no");
    printf("  Broadcast flood: %s\n", profile->settings.broadcast_flood ? "yes" : "no");
    printf("  Multicast flood: %s\n", profile->settings.multicast_flood ? "yes" : "no");
    printf("  Statistics: %s\n", profile->settings.stats_enabled ? "enabled" : "disabled");
    printf("  Ringbuf events: %s\n", profile->settings.ringbuf_enabled ? "enabled" : "disabled");
    printf("  Debug: %s\n", profile->settings.debug ? "enabled" : "disabled");
    if (profile->settings.map_pin_namespace[0] != '\0')
        printf("  Map pin namespace: %s\n", profile->settings.map_pin_namespace);
    
    if (profile->port_count > 0) {
        printf("\nPort Configurations (%d ports):\n", profile->port_count);
        for (int i = 0; i < profile->port_count; i++)
            print_port_summary(profile, i, profile->ports[i].interface);
    }

    if (profile->has_port_defaults) {
        printf("\nPort defaults:\n");
        print_port_summary(profile, -1, "(all interfaces)");
    }
    
    if (profile->vlan_count > 0) {
        printf("\nVLAN Configurations (%d VLANs):\n", profile->vlan_count);
        for (int i = 0; i < profile->vlan_count; i++) {
            struct rs_profile_vlan *v = &profile->vlans[i];
            printf("  VLAN %d (%s): tagged=%d, untagged=%d\n",
                   v->vlan_id, v->name, v->tagged_count, v->untagged_count);
        }
    }

    printf("\nManagement:\n");
    printf("  Enabled: %s\n", profile->mgmt.enabled ? "yes" : "no");
    printf("  Port: %d\n", profile->mgmt.port);
    printf("  Web root: %s\n", profile->mgmt.web_root);
    printf("  Namespace: %s\n", profile->mgmt.use_namespace ? "enabled" : "disabled");
    printf("  Namespace name: %s\n", profile->mgmt.namespace_name);
    printf("  Interface mode: %s\n", profile->mgmt.iface_mode ? "static" : "dhcp");
    printf("  Static IP: %s\n", profile->mgmt.static_ip[0] ? profile->mgmt.static_ip : "(none)");
    printf("  Gateway: %s\n", profile->mgmt.gateway[0] ? profile->mgmt.gateway : "(none)");
    printf("  Management VLAN: %d\n", profile->mgmt.mgmt_vlan);
    printf("  Auth enabled: %s\n", profile->mgmt.auth_enabled ? "yes" : "no");
    printf("  Auth user: %s\n", profile->mgmt.auth_user[0] ? profile->mgmt.auth_user : "(none)");
    printf("  Session timeout: %d\n", profile->mgmt.session_timeout);
    printf("  Rate limit max fails: %d\n", profile->mgmt.rate_limit_max_fails);
    printf("  Rate limit lockout sec: %d\n", profile->mgmt.rate_limit_lockout_sec);

    printf("\nDHCP Snooping:\n");
    printf("  Enabled: %s\n", profile->dhcp_snooping.enabled ? "yes" : "no");
    printf("  Drop rogue server: %s\n", profile->dhcp_snooping.drop_rogue_server ? "yes" : "no");
    printf("  Trusted ports (%d):\n", profile->dhcp_snooping.trusted_port_count);
    for (int i = 0; i < profile->dhcp_snooping.trusted_port_count; i++)
        printf("    - %s\n", profile->dhcp_snooping.trusted_ports[i]);
}
