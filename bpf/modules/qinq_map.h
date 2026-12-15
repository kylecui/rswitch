// SPDX-License-Identifier: GPL-2.0

#ifndef __RSWITCH_QINQ_MAP_H
#define __RSWITCH_QINQ_MAP_H

/* Shared with user space (sdk/include on the build's include path). The
 * header has no includes of its own: vmlinux.h / <linux/types.h> must come
 * first, which rswitch_common.h guarantees for every includer. */
#include <rswitch_qinq_uapi.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, RS_MAX_INTERFACES);
    __type(key, __u32);
    __type(value, struct rs_qinq_config);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} rs_qinq_config_map SEC(".maps");

/* Per-port outer (S-tag) TPID, keyed by ifindex. Missing entry or
 * outer_tpid == 0 means RS_QINQ_TPID_DEFAULT. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, RS_MAX_INTERFACES);
    __type(key, __u32);
    __type(value, struct rs_qinq_tpid_cfg);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} rs_qinq_tpid_map SEC(".maps");

/* C-VLAN translation entries: key {ifindex, vid, dir, kind} -> new_vid.
 * qinq uses dir == RS_QINQ_XLATE_INGRESS, egress_qinq RS_QINQ_XLATE_EGRESS.
 * A missing key is the identity translation. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, RS_MAX_QINQ_XLATES);
    __type(key, struct rs_qinq_xlate_key);
    __type(value, struct rs_qinq_xlate_val);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} rs_qinq_xlate_map SEC(".maps");

/* Untagged / VID-0 priority-tag auto-provisioning, keyed by ifindex: the
 * C-VLAN (plus PCP/DEI for untagged frames) such a frame is admitted as on
 * the ingress side. No entry or c_vlan == 0 keeps the default drop.
 *
 * Read by the ingress module only, so it is defined here only for the owner
 * (qinq.bpf.c defines RS_QINQ_UNTAG_MAP_OWNER); egress_qinq never binds it. */
#ifdef RS_QINQ_UNTAG_MAP_OWNER
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, RS_MAX_INTERFACES);
    __type(key, __u32);
    __type(value, struct rs_qinq_untag_cfg);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} rs_qinq_untag_map SEC(".maps");
#endif

#endif /* __RSWITCH_QINQ_MAP_H */
