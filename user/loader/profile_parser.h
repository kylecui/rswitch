// SPDX-License-Identifier: GPL-2.0
/* 
 * rSwitch Profile Parser - Header
 */

#ifndef __PROFILE_PARSER_H__
#define __PROFILE_PARSER_H__

#include <stdint.h>
#include <net/if.h>

#define RS_MAX_MODULE_CONFIG_PARAMS 16
#define RS_MAX_AUX_HOOKS 32

enum rs_aux_xdp_mode {
    RS_AUX_XDP_MODE_AUTO = 0,
    RS_AUX_XDP_MODE_NATIVE = 1,
    RS_AUX_XDP_MODE_GENERIC = 2,
};

struct rs_profile_aux_hook {
    char iface[IFNAMSIZ];
    char object[256];
    char program[128];
    int mode;              /* enum rs_aux_xdp_mode (default: auto) */
    int disable_offloads;  /* 0 = false (default), 1 = true */
};

struct rs_module_config_param {
    char key[32];
    char value[64];
};

/* Port configuration structure */
struct rs_profile_port {
    char interface[32];
    int enabled;
    int management;  // 0=unmanaged, 1=managed
    int vlan_mode;   /* enum rs_vlan_mode: 0=off, 1=access, 2=trunk, 3=hybrid, 4=qinq */
    int access_vlan;
    int native_vlan;
    int pvid;
    /* QinQ (vlan_mode == 4): S-VLAN id and inclusive C-VLAN range. 0 = unset;
     * the loader validates 1..4094 and start <= end before programming the map. */
    int s_vlan;
    int c_vlan_start;
    int c_vlan_end;
    /* QinQ outer (S-tag) TPID: 0 = default 0x88A8; otherwise one of 0x88A8,
     * 0x9100, 0x9200 (0x8100 and anything else is rejected at parse time).
     * Accepted under ports: and port_defaults:. */
    int outer_tpid;
    /* QinQ untagged / VID-0 priority-tag auto-provisioning (ABI 2.3): the
     * C-VLAN such a frame is admitted as on ingress, plus the PCP/DEI written
     * into the C-tag of an untagged frame. untagged_c_vlan 0 = disabled
     * (default); otherwise 1..4094 and, validated by the loader, inside
     * c_vlan_start..c_vlan_end. untagged_pcp 0..7, untagged_dei 0/1.
     * Accepted under ports: and port_defaults:. */
    int untagged_c_vlan;
    int untagged_pcp;
    int untagged_dei;
    uint16_t allowed_vlans[128];
    int allowed_vlan_count;
    uint16_t tagged_vlans[64];
    int tagged_vlan_count;
    uint16_t untagged_vlans[64];
    int untagged_vlan_count;
    int mac_learning;
    int default_priority;
};

/* VLAN configuration structure */
struct rs_profile_vlan {
    uint16_t vlan_id;
    char name[32];
    char tagged_ports[16][32];    // Interface names
    int tagged_count;
    char untagged_ports[16][32];  // Interface names
    int untagged_count;
};

/* VOQd configuration structure */
struct rs_profile_voqd {
    int enabled;           // Enable VOQd (AF_XDP user-space scheduler)
    int mode;              // 0=BYPASS, 1=SHADOW, 2=ACTIVE
    int num_ports;         // Number of ports for VOQd
    uint32_t prio_mask;    // Priority bitmask for interception
    int enable_afxdp;      // Enable AF_XDP sockets
    int zero_copy;         // Use zero-copy mode (if supported)
    int rx_ring_size;      // AF_XDP RX ring size
    int tx_ring_size;      // AF_XDP TX ring size
    int frame_size;        // Frame size (typically 2048)
    int batch_size;        // Batch processing size
    int poll_timeout_ms;   // Poll timeout in milliseconds
    int busy_poll;         // Enable busy polling
    int cpu_affinity;      // CPU core for VOQd threads
    int enable_scheduler;  // Enable DRR/WFQ scheduler
    int use_veth_egress;   // Enable veth egress path for XDP egress processing
    char veth_in_ifname[32]; // Veth inside interface name
    int enable_sw_queues;  // Enable software queue simulation (no AF_XDP needed)
    int sw_queue_depth;    // Software queue depth per port/priority (default 1024)
};

/* Management plane configuration */
struct rs_profile_mgmt {
    int enabled;
    int port;                    /* HTTP listen port, default 8080 */
    char web_root[256];          /* static web root path */
    int use_namespace;           /* 1 = use mgmt namespace isolation */
    char namespace_name[64];     /* namespace name, default "rswitch-mgmt" */
    int iface_mode;              /* 0 = dhcp, 1 = static */
    char static_ip[46];          /* static IP in CIDR, e.g. "10.0.0.100/24" */
    char gateway[46];            /* default gateway, e.g. "10.0.0.1" */
    int mgmt_vlan;               /* management VLAN (0 = untagged) */
    int auth_enabled;            /* require HTTP Basic auth */
    char auth_user[64];          /* username */
    char auth_password[128];     /* password (plaintext in config, hashed at runtime) */
    int session_timeout;         /* session timeout in seconds, default 3600 */
    int rate_limit_max_fails;    /* max auth failures before lockout, default 5 */
    int rate_limit_lockout_sec;  /* lockout duration in seconds, default 300 */
};

/* Profile settings structure */
struct rs_profile_settings {
    /* MAC learning */
    int mac_learning;
    int mac_aging_time;
    
    /* VLAN */
    int vlan_enforcement;
    int default_vlan;
    
    /* Flooding behavior */
    int unknown_unicast_flood;
    int broadcast_flood;
    int multicast_flood;
    
    /* Statistics and events */
    int stats_enabled;
    int ringbuf_enabled;
    
    /* Debug */
    int debug;

    /* Map pinning namespace for non-rs_* module maps (empty = flat /sys/fs/bpf) */
    char map_pin_namespace[64];
};

struct rs_profile_module_entry {
    char name[64];
    int stage_override;    /* -1 = use compiled-in default */
    int optional;          /* 0 = required (default), 1 = optional */
    char condition[64];    /* Condition for optional modules (e.g., "debug_mode") */
    struct rs_module_config_param config[RS_MAX_MODULE_CONFIG_PARAMS];
    int config_count;
};

#define RS_MAX_DHCP_TRUSTED_PORTS 16

struct rs_profile_dhcp_snooping {
    int enabled;
    int drop_rogue_server;
    char trusted_ports[RS_MAX_DHCP_TRUSTED_PORTS][32];
    int trusted_port_count;
};

/* VLAN translation entries read from ports: items (c_vlan_translate_in/out,
 * s_vlan_translate_in/out). */
#define RS_MAX_PROFILE_XLATES 2048

/* Same numeric values as enum rs_qinq_xlate_dir (rswitch_qinq_uapi.h). */
enum rs_profile_xlate_dir {
    RS_PROFILE_XLATE_INGRESS = 0,   /* wire VID becomes internal VID (qinq) */
    RS_PROFILE_XLATE_EGRESS  = 1,   /* internal VID becomes wire VID (egress_qinq) */
};

/* Same numeric values as enum rs_qinq_xlate_kind (rswitch_qinq_uapi.h). */
enum rs_profile_xlate_kind {
    RS_PROFILE_XLATE_C = 0,   /* customer C-VLAN (c_vlan_translate_in/out) */
    RS_PROFILE_XLATE_S = 1,   /* service S-VLAN (s_vlan_translate_in/out) */
};

struct rs_profile_xlate {
    int port_idx;       /* index into struct rs_profile.ports[] */
    uint16_t from;      /* VID before translation, 1..4094 */
    uint16_t to;        /* VID after translation, 1..4094, != from */
    uint8_t dir;        /* enum rs_profile_xlate_dir */
    uint8_t kind;       /* enum rs_profile_xlate_kind */
};

/* Profile structure */
struct rs_profile {
    char name[64];
    char description[256];
    char version[16];
    char extends[256];
    
    /* Ingress pipeline modules */
    struct rs_profile_module_entry *ingress_modules;
    int ingress_count;
    
    /* Egress pipeline modules */
    struct rs_profile_module_entry *egress_modules;
    int egress_count;
    
    /* Settings */
    struct rs_profile_settings settings;
    
    /* VOQd configuration */
    struct rs_profile_voqd voqd;

    /* Management plane configuration */
    struct rs_profile_mgmt mgmt;

    /* DHCP snooping configuration */
    struct rs_profile_dhcp_snooping dhcp_snooping;
    
    /* Port configurations */
    struct rs_profile_port *ports;
    int port_count;
    /* Port defaults (applied to all interfaces without explicit port config) */
    struct rs_profile_port port_defaults;
    int has_port_defaults;

    /* C-VLAN translation entries of the ports: items. Heap, NULL when empty,
     * owned by the profile (profile_free); inherited together with ports[]
     * by profile_merge. */
    struct rs_profile_xlate *xlates;
    int xlate_count;
    
    /* VLAN configurations */
    struct rs_profile_vlan *vlans;
    int vlan_count;

    /* Auxiliary non-pipeline XDP hooks */
    struct rs_profile_aux_hook aux_hooks[RS_MAX_AUX_HOOKS];
    int aux_hook_count;
};

/* Initialize profile with defaults */
void profile_init(struct rs_profile *profile);

/* Free profile resources */
void profile_free(struct rs_profile *profile);

/* Load and parse profile from file */
int profile_load(const char *filename, struct rs_profile *profile);
int profile_load_with_inheritance(const char *filename, struct rs_profile *profile);

/* Print profile information */
void profile_print(const struct rs_profile *profile);

int profile_validate_pin_namespace(const char *ns);

#endif /* __PROFILE_PARSER_H__ */
