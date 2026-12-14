// SPDX-License-Identifier: GPL-2.0
#ifndef __RSWITCH_AUX_HOOKS_H__
#define __RSWITCH_AUX_HOOKS_H__

#include <net/if.h>
#include <bpf/libbpf.h>
#include "profile_parser.h"

struct rs_aux_hook_attachment {
    int ifindex;
    char iface[IFNAMSIZ];
    char program[128];
    struct bpf_object *obj;
};

struct rs_aux_hooks_state {
    struct rs_aux_hook_attachment attached[RS_MAX_AUX_HOOKS];
    int count;
};

int rs_aux_hooks_apply(const struct rs_profile *profile,
                       const char *build_root,
                       const char *build_bpf_dir,
                       struct rs_aux_hooks_state *state);

void rs_aux_hooks_teardown(struct rs_aux_hooks_state *state);

#endif
