// SPDX-License-Identifier: GPL-2.0

#ifndef __RSWITCH_QINQ_MAP_H
#define __RSWITCH_QINQ_MAP_H

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, RS_MAX_INTERFACES);
    __type(key, __u32);
    __type(value, struct rs_qinq_config);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} rs_qinq_config_map SEC(".maps");

#endif /* __RSWITCH_QINQ_MAP_H */
