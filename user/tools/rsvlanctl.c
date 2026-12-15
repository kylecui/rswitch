// SPDX-License-Identifier: GPL-2.0
/* 
 * rsvlanctl - rSwitch VLAN Management Tool
 * 
 * Manage VLAN database and port membership.
 * 
 * Usage:
 *   rsvlanctl list
 *   rsvlanctl show <vlan_id>
 *   rsvlanctl create <vlan_id>
 *   rsvlanctl delete <vlan_id>
 *   rsvlanctl add-port <vlan_id> <ifname> [tagged|untagged]
 *   rsvlanctl del-port <vlan_id> <ifname>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <net/if.h>
#include <linux/types.h>
#include <bpf/libbpf.h>
#if __has_include("rs_log.h")
#include "rs_log.h"
#else
#include "../common/rs_log.h"
#endif
#include <bpf/bpf.h>
#include <rswitch_abi.h>
#include <rswitch_qinq_uapi.h>

#define PIN_PATH "/sys/fs/bpf"
#define MAX_VLANS 4096

#define RS_QINQ_CONFIG_MAP "rs_qinq_config_map"
#define RS_QINQ_TPID_MAP   "rs_qinq_tpid_map"
#define RS_QINQ_XLATE_MAP  "rs_qinq_xlate_map"

struct rs_port_config {
    __u32 ifindex;
    __u8  enabled;
    __u8  mgmt_type;
    __u8  vlan_mode;
    __u8  learning;

    __u16 pvid;
    __u16 native_vlan;
    __u16 access_vlan;
    __u16 allowed_vlan_count;
    __u16 allowed_vlans[128];
    __u16 tagged_vlan_count;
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

struct rs_vlan_members {
    __u16 vlan_id;
    __u16 member_count;
    __u64 tagged_members[4];
    __u64 untagged_members[4];
    __u32 reserved[4];
};

static int open_vlan_map(void)
{
    char path[256];
    snprintf(path, sizeof(path), "%s/rs_vlan_map", PIN_PATH);
    
    int fd = bpf_obj_get(path);
    if (fd < 0) {
        RS_LOG_ERROR("Failed to open %s: %s", path, strerror(errno));
        RS_LOG_ERROR("Is rSwitch loader running?");
        return -1;
    }
    return fd;
}

static int open_port_config_map(void)
{
    char path[256];
    snprintf(path, sizeof(path), "%s/rs_port_config_map", PIN_PATH);

    int fd = bpf_obj_get(path);
    if (fd < 0) {
        RS_LOG_ERROR("Failed to open %s: %s", path, strerror(errno));
        RS_LOG_ERROR("Is rSwitch loader running?");
        return -1;
    }
    return fd;
}

static int open_qinq_map(const char *map_name)
{
    char path[256];
    snprintf(path, sizeof(path), "%s/%s", PIN_PATH, map_name);

    int fd = bpf_obj_get(path);
    if (fd < 0) {
        RS_LOG_ERROR("Failed to open %s: %s", path, strerror(errno));
        RS_LOG_ERROR("The map exists only while the 'qinq' ingress module is loaded.");
        return -1;
    }
    return fd;
}

static void print_port_list(__u64 *bitmap, int total_count)
{
    int first = 1;
    for (int word = 0; word < 4; word++) {
        for (int bit = 0; bit < 64; bit++) {
            if (bitmap[word] & (1ULL << bit)) {
                __u32 ifindex = word * 64 + bit + 1;
                char ifname[IF_NAMESIZE];
                if (if_indextoname(ifindex, ifname)) {
                    if (!first) printf(", ");
                    printf("%s(ifindex=%u)", ifname, ifindex);
                    first = 0;
                }
            }
        }
    }
    if (first) printf("none");
    printf("\n");
}

static int count_members(__u64 *bitmap)
{
    int count = 0;
    for (int word = 0; word < 4; word++) {
        __u64 val = bitmap[word];
        while (val) {
            count += val & 1;
            val >>= 1;
        }
    }
    return count;
}

static int cmd_list(int map_fd)
{
    __u16 vlan_id = 0;
    __u16 next_vlan;
    int found = 0;
    
    printf("VLAN Database:\n");
    printf("%-6s %-8s %-8s %s\n", "VLAN", "Tagged", "Untagged", "Total");
    printf("--------------------------------------------------------------\n");
    
    /* Iterate all VLANs */
    while (bpf_map_get_next_key(map_fd, &vlan_id, &next_vlan) == 0) {
        struct rs_vlan_members members;
        if (bpf_map_lookup_elem(map_fd, &next_vlan, &members) == 0) {
            int tagged = count_members(members.tagged_members);
            int untagged = count_members(members.untagged_members);
            printf("%-6u %-8d %-8d %d\n", next_vlan, tagged, untagged, tagged + untagged);
            found++;
        }
        vlan_id = next_vlan;
    }
    
    if (!found) {
        printf("No VLANs configured\n");
    } else {
        printf("\nTotal VLANs: %d\n", found);
    }
    
    return 0;
}

static int cmd_show(int map_fd, __u16 vlan_id)
{
    struct rs_vlan_members members;
    
    if (bpf_map_lookup_elem(map_fd, &vlan_id, &members) < 0) {
        RS_LOG_ERROR("VLAN %u not found", vlan_id);
        return 1;
    }
    
    printf("VLAN %u:\n", vlan_id);
    printf("  Member count: %u\n", members.member_count);
    printf("  Tagged ports: ");
    print_port_list(members.tagged_members, members.member_count);
    printf("  Untagged ports: ");
    print_port_list(members.untagged_members, members.member_count);
    
    return 0;
}

static int cmd_create(int map_fd, __u16 vlan_id)
{
    struct rs_vlan_members members;
    
    if (vlan_id < 1 || vlan_id > 4094) {
        RS_LOG_ERROR("Invalid VLAN ID: %u (must be 1-4094)", vlan_id);
        return 1;
    }
    
    /* Check if already exists */
    if (bpf_map_lookup_elem(map_fd, &vlan_id, &members) == 0) {
        RS_LOG_ERROR("VLAN %u already exists", vlan_id);
        return 1;
    }
    
    /* Create empty VLAN */
    memset(&members, 0, sizeof(members));
    members.vlan_id = vlan_id;
    members.member_count = 0;
    
    if (bpf_map_update_elem(map_fd, &vlan_id, &members, BPF_NOEXIST) < 0) {
        RS_LOG_ERROR("Failed to create VLAN %u: %s", vlan_id, strerror(errno));
        return 1;
    }
    
    printf("Created VLAN %u\n", vlan_id);
    return 0;
}

static int cmd_delete(int map_fd, __u16 vlan_id)
{
    if (vlan_id == 1) {
        RS_LOG_ERROR("Cannot delete default VLAN 1");
        return 1;
    }
    
    if (bpf_map_delete_elem(map_fd, &vlan_id) < 0) {
        RS_LOG_ERROR("Failed to delete VLAN %u: %s", vlan_id, strerror(errno));
        return 1;
    }
    
    printf("Deleted VLAN %u\n", vlan_id);
    return 0;
}

static int cmd_add_port(int map_fd, __u16 vlan_id, const char *ifname, int tagged)
{
    struct rs_vlan_members members;
    __u32 ifindex;
    
    ifindex = if_nametoindex(ifname);
    if (ifindex == 0) {
        RS_LOG_ERROR("Interface %s not found", ifname);
        return 1;
    }
    
    /* Lookup VLAN */
    if (bpf_map_lookup_elem(map_fd, &vlan_id, &members) < 0) {
        RS_LOG_ERROR("VLAN %u not found. Create it first with: rsvlanctl create %u", vlan_id, vlan_id);
        return 1;
    }
    
    /* Calculate bitmask position */
    int word_idx = (ifindex - 1) / 64;
    int bit_idx = (ifindex - 1) % 64;
    
    if (word_idx >= 4) {
        RS_LOG_ERROR("Interface index %u out of range", ifindex);
        return 1;
    }
    
    __u64 bit_mask = 1ULL << bit_idx;
    
    /* Add to appropriate member list */
    if (tagged) {
        if (members.tagged_members[word_idx] & bit_mask) {
            RS_LOG_ERROR("Port %s already a tagged member of VLAN %u", ifname, vlan_id);
            return 1;
        }
        members.tagged_members[word_idx] |= bit_mask;
    } else {
        if (members.untagged_members[word_idx] & bit_mask) {
            RS_LOG_ERROR("Port %s already an untagged member of VLAN %u", ifname, vlan_id);
            return 1;
        }
        members.untagged_members[word_idx] |= bit_mask;
    }
    
    members.member_count++;
    
    /* Update map */
    if (bpf_map_update_elem(map_fd, &vlan_id, &members, BPF_EXIST) < 0) {
        RS_LOG_ERROR("Failed to update VLAN %u: %s", vlan_id, strerror(errno));
        return 1;
    }
    
    printf("Added %s as %s member to VLAN %u\n", ifname, 
           tagged ? "tagged" : "untagged", vlan_id);
    return 0;
}

static int cmd_del_port(int map_fd, __u16 vlan_id, const char *ifname)
{
    struct rs_vlan_members members;
    __u32 ifindex;
    
    ifindex = if_nametoindex(ifname);
    if (ifindex == 0) {
        RS_LOG_ERROR("Interface %s not found", ifname);
        return 1;
    }
    
    /* Lookup VLAN */
    if (bpf_map_lookup_elem(map_fd, &vlan_id, &members) < 0) {
        RS_LOG_ERROR("VLAN %u not found", vlan_id);
        return 1;
    }
    
    /* Calculate bitmask position */
    int word_idx = (ifindex - 1) / 64;
    int bit_idx = (ifindex - 1) % 64;
    __u64 bit_mask = 1ULL << bit_idx;
    
    /* Remove from both lists */
    int removed = 0;
    if (members.tagged_members[word_idx] & bit_mask) {
        members.tagged_members[word_idx] &= ~bit_mask;
        removed = 1;
    }
    if (members.untagged_members[word_idx] & bit_mask) {
        members.untagged_members[word_idx] &= ~bit_mask;
        removed = 1;
    }
    
    if (!removed) {
        RS_LOG_ERROR("Port %s is not a member of VLAN %u", ifname, vlan_id);
        return 1;
    }
    
    members.member_count--;
    
    /* Update map */
    if (bpf_map_update_elem(map_fd, &vlan_id, &members, BPF_EXIST) < 0) {
        RS_LOG_ERROR("Failed to update VLAN %u: %s", vlan_id, strerror(errno));
        return 1;
    }
    
    printf("Removed %s from VLAN %u\n", ifname, vlan_id);
    return 0;
}

static int parse_vlan_id(const char *str, __u16 *vlan)
{
    long val;
    char *end = NULL;

    errno = 0;
    val = strtol(str, &end, 10);
    if (errno != 0 || end == str || *end != '\0' || val < 1 || val > 4094)
        return -1;

    *vlan = (__u16)val;
    return 0;
}

static int parse_vlan_range(const char *range, __u16 *start, __u16 *end)
{
    const char *dash = strchr(range, '-');
    char start_buf[16];
    char end_buf[16];
    size_t start_len;
    size_t end_len;

    if (!dash)
        return -1;

    start_len = (size_t)(dash - range);
    end_len = strlen(dash + 1);
    if (start_len == 0 || end_len == 0 || start_len >= sizeof(start_buf) || end_len >= sizeof(end_buf))
        return -1;

    memcpy(start_buf, range, start_len);
    start_buf[start_len] = '\0';
    memcpy(end_buf, dash + 1, end_len);
    end_buf[end_len] = '\0';

    if (parse_vlan_id(start_buf, start) < 0 || parse_vlan_id(end_buf, end) < 0)
        return -1;
    if (*start > *end)
        return -1;

    return 0;
}

/* Outer (S-tag) TPID as decimal or 0x hex: 0x88A8, 0x9100 or 0x9200. 0x8100 is
 * the customer C-tag TPID and is rejected like any other value. */
static int parse_outer_tpid(const char *str, __u16 *tpid)
{
    char *end = NULL;
    unsigned long v;

    errno = 0;
    v = strtoul(str, &end, 0);
    if (errno != 0 || end == str || *end != '\0' || v > 0xFFFF)
        return -1;
    if (v != RS_QINQ_TPID_DEFAULT && v != RS_QINQ_TPID_9100 && v != RS_QINQ_TPID_9200)
        return -1;

    *tpid = (__u16)v;
    return 0;
}

static int parse_xlate_dir(const char *str, __u8 *dir)
{
    if (strcmp(str, "ingress") == 0) {
        *dir = RS_QINQ_XLATE_INGRESS;
        return 0;
    }
    if (strcmp(str, "egress") == 0) {
        *dir = RS_QINQ_XLATE_EGRESS;
        return 0;
    }
    return -1;
}

static const char *xlate_dir_str(__u8 dir)
{
    return dir == RS_QINQ_XLATE_EGRESS ? "egress" : "ingress";
}

/* outer_tpid: NULL keeps an existing rs_qinq_tpid_map entry, or materialises
 * the 0x88A8 default when the port has none. */
static int cmd_set_qinq(const char *ifname, __u16 s_vlan, __u16 c_start, __u16 c_end,
                        const __u16 *outer_tpid)
{
    int qinq_fd = -1;
    int tpid_fd = -1;
    int port_fd = -1;
    __u32 ifindex;
    struct rs_qinq_config qcfg = {0};
    struct rs_qinq_tpid_cfg tcfg = {0};
    struct rs_port_config pcfg;

    ifindex = if_nametoindex(ifname);
    if (ifindex == 0) {
        RS_LOG_ERROR("Interface %s not found", ifname);
        return 1;
    }

    qinq_fd = open_qinq_map(RS_QINQ_CONFIG_MAP);
    if (qinq_fd < 0)
        return 1;

    tpid_fd = open_qinq_map(RS_QINQ_TPID_MAP);
    if (tpid_fd < 0) {
        close(qinq_fd);
        return 1;
    }

    port_fd = open_port_config_map();
    if (port_fd < 0) {
        close(tpid_fd);
        close(qinq_fd);
        return 1;
    }

    if (bpf_map_lookup_elem(port_fd, &ifindex, &pcfg) < 0) {
        RS_LOG_ERROR("Port %s not configured in rSwitch", ifname);
        close(port_fd);
        close(tpid_fd);
        close(qinq_fd);
        return 1;
    }

    qcfg.s_vlan = s_vlan;
    qcfg.c_vlan_start = c_start;
    qcfg.c_vlan_end = c_end;

    if (bpf_map_update_elem(qinq_fd, &ifindex, &qcfg, BPF_ANY) < 0) {
        RS_LOG_ERROR("Failed to update QinQ config for %s: %s", ifname, strerror(errno));
        close(port_fd);
        close(tpid_fd);
        close(qinq_fd);
        return 1;
    }

    if (outer_tpid) {
        tcfg.outer_tpid = *outer_tpid;
    } else if (bpf_map_lookup_elem(tpid_fd, &ifindex, &tcfg) < 0) {
        tcfg.outer_tpid = RS_QINQ_TPID_DEFAULT;
    }
    if (bpf_map_update_elem(tpid_fd, &ifindex, &tcfg, BPF_ANY) < 0) {
        RS_LOG_ERROR("Failed to update QinQ outer TPID for %s: %s", ifname, strerror(errno));
        close(port_fd);
        close(tpid_fd);
        close(qinq_fd);
        return 1;
    }

    pcfg.vlan_mode = RS_VLAN_MODE_QINQ;
    if (bpf_map_update_elem(port_fd, &ifindex, &pcfg, BPF_EXIST) < 0) {
        RS_LOG_ERROR("Failed to set QinQ VLAN mode for %s: %s", ifname, strerror(errno));
        close(port_fd);
        close(tpid_fd);
        close(qinq_fd);
        return 1;
    }

    printf("Configured QinQ on %s (ifindex=%u): S-VLAN=%u, C-VLAN range=%u-%u, outer TPID=0x%04X\n",
           ifname, ifindex, s_vlan, c_start, c_end, tcfg.outer_tpid);

    close(port_fd);
    close(tpid_fd);
    close(qinq_fd);
    return 0;
}

static int cmd_show_qinq(void)
{
    int qinq_fd;
    int tpid_fd;
    __u32 key;
    __u32 next_key;
    int found = 0;

    qinq_fd = open_qinq_map(RS_QINQ_CONFIG_MAP);
    if (qinq_fd < 0)
        return 1;

    tpid_fd = open_qinq_map(RS_QINQ_TPID_MAP);
    if (tpid_fd < 0) {
        close(qinq_fd);
        return 1;
    }

    printf("QinQ Configuration:\n");
    printf("%-16s %-8s %-8s %-13s %s\n", "Interface", "Ifindex", "S-VLAN", "C-VLAN Range", "Outer TPID");
    printf("------------------------------------------------------------------------\n");

    if (bpf_map_get_next_key(qinq_fd, NULL, &next_key) == 0) {
        while (1) {
            struct rs_qinq_config qcfg;
            struct rs_qinq_tpid_cfg tcfg;
            char ifname[IF_NAMESIZE] = {0};
            char tpid_str[24];
            char range_str[16];

            if (bpf_map_lookup_elem(qinq_fd, &next_key, &qcfg) == 0) {
                if (!if_indextoname(next_key, ifname))
                    snprintf(ifname, sizeof(ifname), "ifindex-%u", next_key);
                snprintf(range_str, sizeof(range_str), "%u-%u",
                         qcfg.c_vlan_start, qcfg.c_vlan_end);
                if (bpf_map_lookup_elem(tpid_fd, &next_key, &tcfg) == 0 && tcfg.outer_tpid)
                    snprintf(tpid_str, sizeof(tpid_str), "0x%04X", tcfg.outer_tpid);
                else
                    snprintf(tpid_str, sizeof(tpid_str), "0x%04X (default)", RS_QINQ_TPID_DEFAULT);
                printf("%-16s %-8u %-8u %-13s %s\n",
                       ifname, next_key, qcfg.s_vlan, range_str, tpid_str);
                found++;
            }

            key = next_key;
            if (bpf_map_get_next_key(qinq_fd, &key, &next_key) < 0)
                break;
        }
    }

    if (!found)
        printf("No QinQ ports configured\n");
    else
        printf("\nTotal QinQ ports: %d\n", found);

    close(tpid_fd);
    close(qinq_fd);
    return 0;
}

static int cmd_set_qinq_map(const char *ifname, __u8 dir, __u16 from, __u16 to)
{
    struct rs_qinq_xlate_key key = {0};
    struct rs_qinq_xlate_val val = {0};
    int fd;
    __u32 ifindex;

    if (from == to) {
        RS_LOG_ERROR("from and to must differ: an untranslated VLAN needs no entry");
        return 1;
    }

    ifindex = if_nametoindex(ifname);
    if (ifindex == 0) {
        RS_LOG_ERROR("Interface %s not found", ifname);
        return 1;
    }

    fd = open_qinq_map(RS_QINQ_XLATE_MAP);
    if (fd < 0)
        return 1;

    key.ifindex = ifindex;
    key.vid = from;
    key.dir = dir;
    key.kind = RS_QINQ_XLATE_C;
    val.new_vid = to;

    if (bpf_map_update_elem(fd, &key, &val, BPF_ANY) < 0) {
        RS_LOG_ERROR("Failed to set QinQ %s C-VLAN translation on %s: %s",
                     xlate_dir_str(dir), ifname, strerror(errno));
        close(fd);
        return 1;
    }

    printf("Configured QinQ %s C-VLAN translation on %s (ifindex=%u): %u -> %u\n",
           xlate_dir_str(dir), ifname, ifindex, from, to);

    close(fd);
    return 0;
}

static int cmd_del_qinq_map(const char *ifname, __u8 dir, __u16 from)
{
    struct rs_qinq_xlate_key key = {0};
    int fd;
    __u32 ifindex;

    ifindex = if_nametoindex(ifname);
    if (ifindex == 0) {
        RS_LOG_ERROR("Interface %s not found", ifname);
        return 1;
    }

    fd = open_qinq_map(RS_QINQ_XLATE_MAP);
    if (fd < 0)
        return 1;

    key.ifindex = ifindex;
    key.vid = from;
    key.dir = dir;
    key.kind = RS_QINQ_XLATE_C;

    if (bpf_map_delete_elem(fd, &key) < 0) {
        RS_LOG_ERROR("Failed to delete QinQ %s C-VLAN translation %u on %s: %s",
                     xlate_dir_str(dir), from, ifname, strerror(errno));
        close(fd);
        return 1;
    }

    printf("Deleted QinQ %s C-VLAN translation %u on %s (ifindex=%u)\n",
           xlate_dir_str(dir), from, ifname, ifindex);

    close(fd);
    return 0;
}

static int cmd_show_qinq_map(const char *ifname)
{
    struct rs_qinq_xlate_key key;
    struct rs_qinq_xlate_key next_key;
    __u32 filter = 0;
    int fd;
    int found = 0;

    if (ifname) {
        filter = if_nametoindex(ifname);
        if (filter == 0) {
            RS_LOG_ERROR("Interface %s not found", ifname);
            return 1;
        }
    }

    fd = open_qinq_map(RS_QINQ_XLATE_MAP);
    if (fd < 0)
        return 1;

    printf("QinQ C-VLAN Translation Entries:\n");
    printf("%-16s %-8s %-8s %-8s %s\n", "Interface", "Ifindex", "Dir", "From", "To");
    printf("--------------------------------------------------------\n");

    if (bpf_map_get_next_key(fd, NULL, &next_key) == 0) {
        while (1) {
            struct rs_qinq_xlate_val val;
            char ifname_buf[IF_NAMESIZE] = {0};

            if ((!filter || next_key.ifindex == filter) &&
                bpf_map_lookup_elem(fd, &next_key, &val) == 0) {
                if (!if_indextoname(next_key.ifindex, ifname_buf))
                    snprintf(ifname_buf, sizeof(ifname_buf), "ifindex-%u", next_key.ifindex);
                printf("%-16s %-8u %-8s %-8u %u\n",
                       ifname_buf, next_key.ifindex, xlate_dir_str(next_key.dir),
                       next_key.vid, val.new_vid);
                found++;
            }

            key = next_key;
            if (bpf_map_get_next_key(fd, &key, &next_key) < 0)
                break;
        }
    }

    if (!found)
        printf("No QinQ C-VLAN translation entries%s%s\n", ifname ? " for " : "", ifname ? ifname : "");
    else
        printf("\nTotal entries: %d\n", found);

    close(fd);
    return 0;
}

/* Delete every rs_qinq_xlate_map entry of ifindex. The successor of a key is
 * fetched before the key is deleted: bpf_map_get_next_key() on a deleted key
 * restarts from the beginning of the map. */
static int del_port_xlates(int fd, __u32 ifindex, int *removed)
{
    struct rs_qinq_xlate_key key;
    struct rs_qinq_xlate_key next_key;
    int failed = 0;

    *removed = 0;

    if (bpf_map_get_next_key(fd, NULL, &next_key) < 0)
        return 0;

    while (1) {
        int has_next;

        key = next_key;
        has_next = bpf_map_get_next_key(fd, &key, &next_key) == 0;

        if (key.ifindex == ifindex) {
            if (bpf_map_delete_elem(fd, &key) == 0)
                (*removed)++;
            else
                failed++;
        }

        if (!has_next)
            break;
    }

    return failed ? -1 : 0;
}

static int cmd_del_qinq(const char *ifname)
{
    int qinq_fd = -1;
    int tpid_fd = -1;
    int xlate_fd = -1;
    int port_fd = -1;
    int xlates_removed = 0;
    __u32 ifindex;
    struct rs_port_config pcfg;

    ifindex = if_nametoindex(ifname);
    if (ifindex == 0) {
        RS_LOG_ERROR("Interface %s not found", ifname);
        return 1;
    }

    /* Open everything first so a missing map leaves the port untouched. */
    qinq_fd = open_qinq_map(RS_QINQ_CONFIG_MAP);
    if (qinq_fd < 0)
        return 1;

    tpid_fd = open_qinq_map(RS_QINQ_TPID_MAP);
    if (tpid_fd < 0) {
        close(qinq_fd);
        return 1;
    }

    xlate_fd = open_qinq_map(RS_QINQ_XLATE_MAP);
    if (xlate_fd < 0) {
        close(tpid_fd);
        close(qinq_fd);
        return 1;
    }

    if (bpf_map_delete_elem(qinq_fd, &ifindex) < 0) {
        RS_LOG_ERROR("Failed to delete QinQ config for %s: %s", ifname, strerror(errno));
        close(xlate_fd);
        close(tpid_fd);
        close(qinq_fd);
        return 1;
    }

    if (bpf_map_delete_elem(tpid_fd, &ifindex) < 0 && errno != ENOENT)
        RS_LOG_WARN("Failed to delete QinQ outer TPID for %s: %s", ifname, strerror(errno));

    if (del_port_xlates(xlate_fd, ifindex, &xlates_removed) < 0)
        RS_LOG_WARN("Failed to delete some QinQ C-VLAN translations for %s", ifname);

    port_fd = open_port_config_map();
    if (port_fd >= 0 && bpf_map_lookup_elem(port_fd, &ifindex, &pcfg) == 0) {
        pcfg.vlan_mode = RS_VLAN_MODE_OFF;
        bpf_map_update_elem(port_fd, &ifindex, &pcfg, BPF_EXIST);
        close(port_fd);
    }

    printf("Removed QinQ config from %s (ifindex=%u, %d C-VLAN translation entries)\n",
           ifname, ifindex, xlates_removed);

    close(xlate_fd);
    close(tpid_fd);
    close(qinq_fd);
    return 0;
}

static void usage(const char *prog)
{
    fprintf(stderr, "rSwitch VLAN Management Tool\n\n");
    fprintf(stderr, "Usage:\n");
    fprintf(stderr, "  %s list\n", prog);
    fprintf(stderr, "  %s show <vlan_id>\n", prog);
    fprintf(stderr, "  %s create <vlan_id>\n", prog);
    fprintf(stderr, "  %s delete <vlan_id>\n", prog);
    fprintf(stderr, "  %s add-port <vlan_id> <ifname> [tagged|untagged]\n", prog);
    fprintf(stderr, "  %s del-port <vlan_id> <ifname>\n", prog);
    fprintf(stderr, "  %s set-qinq <ifname> --s-vlan <id> --c-vlan-range <start>-<end> [--outer-tpid <tpid>]\n", prog);
    fprintf(stderr, "  %s show-qinq\n", prog);
    fprintf(stderr, "  %s del-qinq <ifname>\n", prog);
    fprintf(stderr, "  %s set-qinq-map <ifname> <ingress|egress> <from-vlan> <to-vlan>\n", prog);
    fprintf(stderr, "  %s del-qinq-map <ifname> <ingress|egress> <from-vlan>\n", prog);
    fprintf(stderr, "  %s show-qinq-map [ifname]\n", prog);
    fprintf(stderr, "\nQinQ options:\n");
    fprintf(stderr, "  --s-vlan / --c-vlan-range / --outer-tpid may be given in any order;\n");
    fprintf(stderr, "  --outer-tpid is optional (0x88A8, 0x9100 or 0x9200, decimal or 0x hex;\n");
    fprintf(stderr, "  omitted = keep the current value, or 0x88A8 if none is set).\n");
    fprintf(stderr, "  QinQ maps exist only while the 'qinq' ingress module is loaded.\n");
    fprintf(stderr, "\nExamples:\n");
    fprintf(stderr, "  %s list\n", prog);
    fprintf(stderr, "  %s create 10\n", prog);
    fprintf(stderr, "  %s add-port 10 ens34 untagged\n", prog);
    fprintf(stderr, "  %s add-port 10 ens35 tagged\n", prog);
    fprintf(stderr, "  %s show 10\n", prog);
    fprintf(stderr, "  %s set-qinq ens35 --s-vlan 200 --c-vlan-range 10-200\n", prog);
    fprintf(stderr, "  %s set-qinq ens35 --c-vlan-range 10-200 --s-vlan 200 --outer-tpid 0x9100\n", prog);
    fprintf(stderr, "  %s set-qinq-map ens35 ingress 10 100\n", prog);
    fprintf(stderr, "  %s set-qinq-map ens35 egress 100 10\n", prog);
    fprintf(stderr, "  %s show-qinq\n", prog);
    fprintf(stderr, "  %s show-qinq-map ens35\n", prog);
}

/* set-qinq <ifname> --s-vlan <id> --c-vlan-range <a>-<b> [--outer-tpid <t>]
 * with the flags in any order. */
static int run_set_qinq(int argc, char **argv)
{
    __u16 s_vlan = 0;
    __u16 c_start = 0;
    __u16 c_end = 0;
    __u16 outer_tpid = 0;
    int have_s = 0, have_range = 0, have_tpid = 0;
    int i;

    if (argc < 7) {
        RS_LOG_ERROR("set-qinq requires --s-vlan <id> and --c-vlan-range <start>-<end>");
        usage(argv[0]);
        return 1;
    }

    for (i = 3; i < argc; i += 2) {
        if (i + 1 >= argc) {
            RS_LOG_ERROR("Missing value for %s", argv[i]);
            return 1;
        }
        if (strcmp(argv[i], "--s-vlan") == 0) {
            if (parse_vlan_id(argv[i + 1], &s_vlan) < 0) {
                RS_LOG_ERROR("Invalid --s-vlan value: %s", argv[i + 1]);
                return 1;
            }
            have_s++;
        } else if (strcmp(argv[i], "--c-vlan-range") == 0) {
            if (parse_vlan_range(argv[i + 1], &c_start, &c_end) < 0) {
                RS_LOG_ERROR("Invalid --c-vlan-range value: %s", argv[i + 1]);
                return 1;
            }
            have_range++;
        } else if (strcmp(argv[i], "--outer-tpid") == 0) {
            if (parse_outer_tpid(argv[i + 1], &outer_tpid) < 0) {
                char *end = NULL;
                unsigned long raw = strtoul(argv[i + 1], &end, 0);

                if (raw == 0x8100 && end && *end == '\0')
                    RS_LOG_ERROR("Invalid --outer-tpid value 0x8100: it is the customer "
                                 "C-tag TPID, not an outer TPID");
                else
                    RS_LOG_ERROR("Invalid --outer-tpid value: %s (expected 0x88A8, 0x9100 "
                                 "or 0x9200)", argv[i + 1]);
                return 1;
            }
            have_tpid++;
        } else {
            RS_LOG_ERROR("Unknown option for set-qinq: %s", argv[i]);
            usage(argv[0]);
            return 1;
        }
    }

    if (have_s != 1 || have_range != 1 || have_tpid > 1) {
        RS_LOG_ERROR("set-qinq needs exactly one --s-vlan and one --c-vlan-range, "
                     "and at most one --outer-tpid");
        return 1;
    }

    return cmd_set_qinq(argv[2], s_vlan, c_start, c_end, have_tpid ? &outer_tpid : NULL);
}

static int run_qinq_map_cmd(int argc, char **argv)
{
    const char *cmd = argv[1];
    __u8 dir;

    if (strcmp(cmd, "show-qinq-map") == 0) {
        if (argc > 3) {
            usage(argv[0]);
            return 1;
        }
        return cmd_show_qinq_map(argc == 3 ? argv[2] : NULL);
    }

    if ((strcmp(cmd, "set-qinq-map") == 0 && argc != 6) ||
        (strcmp(cmd, "del-qinq-map") == 0 && argc != 5)) {
        usage(argv[0]);
        return 1;
    }

    __u16 from = 0;
    __u16 to = 0;

    if (parse_xlate_dir(argv[3], &dir) < 0) {
        RS_LOG_ERROR("Invalid direction '%s' (expected ingress or egress)", argv[3]);
        return 1;
    }
    if (parse_vlan_id(argv[4], &from) < 0) {
        RS_LOG_ERROR("Invalid <from-vlan>: %s (expected 1-4094)", argv[4]);
        return 1;
    }
    if (strcmp(cmd, "set-qinq-map") == 0) {
        if (parse_vlan_id(argv[5], &to) < 0) {
            RS_LOG_ERROR("Invalid <to-vlan>: %s (expected 1-4094)", argv[5]);
            return 1;
        }
        return cmd_set_qinq_map(argv[2], dir, from, to);
    }

    return cmd_del_qinq_map(argv[2], dir, from);
}

int main(int argc, char **argv)
{
    rs_log_init("rsvlanctl", RS_LOG_LEVEL_INFO);

    int map_fd = -1;
    int ret;
    
    if (argc < 2) {
        usage(argv[0]);
        return 1;
    }
    
    const char *cmd = argv[1];

    if (strcmp(cmd, "set-qinq") == 0)
        return run_set_qinq(argc, argv);
    if (strcmp(cmd, "show-qinq") == 0)
        return cmd_show_qinq();
    if (strcmp(cmd, "del-qinq") == 0 && argc == 3)
        return cmd_del_qinq(argv[2]);
    if (strcmp(cmd, "set-qinq-map") == 0 || strcmp(cmd, "del-qinq-map") == 0 ||
        strcmp(cmd, "show-qinq-map") == 0)
        return run_qinq_map_cmd(argc, argv);
    if (strcmp(cmd, "del-qinq") == 0) {
        usage(argv[0]);
        return 1;
    }

    map_fd = open_vlan_map();
    if (map_fd < 0)
        return 1;
    
    if (strcmp(cmd, "list") == 0) {
        ret = cmd_list(map_fd);
    } else if (strcmp(cmd, "show") == 0 && argc >= 3) {
        ret = cmd_show(map_fd, atoi(argv[2]));
    } else if (strcmp(cmd, "create") == 0 && argc >= 3) {
        ret = cmd_create(map_fd, atoi(argv[2]));
    } else if (strcmp(cmd, "delete") == 0 && argc >= 3) {
        ret = cmd_delete(map_fd, atoi(argv[2]));
    } else if (strcmp(cmd, "add-port") == 0 && argc >= 4) {
        int tagged = 0;
        if (argc >= 5 && strcmp(argv[4], "tagged") == 0)
            tagged = 1;
        ret = cmd_add_port(map_fd, atoi(argv[2]), argv[3], tagged);
    } else if (strcmp(cmd, "del-port") == 0 && argc >= 4) {
        ret = cmd_del_port(map_fd, atoi(argv[2]), argv[3]);
    } else {
        usage(argv[0]);
        ret = 1;
    }
    
    close(map_fd);
    return ret;
}
