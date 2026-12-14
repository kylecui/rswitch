// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "aux_hooks.h"
#include "rs_log.h"

static int resolve_object_path(const char *object,
                               const char *build_root,
                               const char *build_bpf_dir,
                               char *out_path,
                               size_t out_size)
{
    if (!object || object[0] == '\0')
        return -EINVAL;

    if (object[0] == '/') {
        snprintf(out_path, out_size, "%s", object);
        return access(out_path, R_OK) == 0 ? 0 : -ENOENT;
    }

    if (build_root && build_root[0] != '\0') {
        snprintf(out_path, out_size, "%s/%s", build_root, object);
        if (access(out_path, R_OK) == 0)
            return 0;
    }

    if (build_bpf_dir && build_bpf_dir[0] != '\0') {
        snprintf(out_path, out_size, "%s/%s", build_bpf_dir, object);
        if (access(out_path, R_OK) == 0)
            return 0;
    }

    snprintf(out_path, out_size, "%s", object);
    if (access(out_path, R_OK) == 0)
        return 0;

    return -ENOENT;
}

static void disable_iface_offloads(const char *iface)
{
    pid_t pid = fork();
    if (pid < 0) {
        RS_LOG_WARN("aux_xdp_hooks: fork failed for ethtool on %s: %s",
                    iface, strerror(errno));
        return;
    }

    if (pid == 0) {
        char *const argv[] = {
            "ethtool", "-K", (char *)iface,
            "tx", "off", "sg", "off", "tso", "off",
            NULL
        };
        execvp("ethtool", argv);
        _exit(127);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        RS_LOG_WARN("aux_xdp_hooks: waitpid failed for ethtool on %s: %s",
                    iface, strerror(errno));
        return;
    }

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        RS_LOG_WARN("aux_xdp_hooks: ethtool -K %s tx off sg off tso off failed (status=%d)",
                    iface, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    } else {
        RS_LOG_INFO("aux_xdp_hooks: disabled tx/sg/tso offloads on %s", iface);
    }
}

static int attach_aux_program(int ifindex, int prog_fd, int mode)
{
    int err;

    switch (mode) {
    case RS_AUX_XDP_MODE_NATIVE:
        return bpf_xdp_attach(ifindex, prog_fd, XDP_FLAGS_DRV_MODE, NULL);
    case RS_AUX_XDP_MODE_GENERIC:
        return bpf_xdp_attach(ifindex, prog_fd, XDP_FLAGS_SKB_MODE, NULL);
    case RS_AUX_XDP_MODE_AUTO:
    default:
        err = bpf_xdp_attach(ifindex, prog_fd, XDP_FLAGS_DRV_MODE, NULL);
        if (err == -EOPNOTSUPP) {
            err = bpf_xdp_attach(ifindex, prog_fd, XDP_FLAGS_SKB_MODE, NULL);
        }
        return err;
    }
}

int rs_aux_hooks_apply(const struct rs_profile *profile,
                       const char *build_root,
                       const char *build_bpf_dir,
                       struct rs_aux_hooks_state *state)
{
    int i;

    if (!profile || !state || profile->aux_hook_count <= 0)
        return 0;

    printf("\nAttaching auxiliary XDP hooks (%d configured)...\n",
           profile->aux_hook_count);

    for (i = 0; i < profile->aux_hook_count; i++) {
        const struct rs_profile_aux_hook *hook = &profile->aux_hooks[i];
        char obj_path[512];
        unsigned int ifindex;
        struct bpf_object *obj = NULL;
        struct bpf_program *prog = NULL;
        int prog_fd;
        int err;

        ifindex = if_nametoindex(hook->iface);
        if (ifindex == 0) {
            RS_LOG_WARN("aux_xdp_hooks[%d]: interface '%s' not found: %s",
                        i, hook->iface, strerror(errno));
            continue;
        }

        if (resolve_object_path(hook->object, build_root, build_bpf_dir,
                                obj_path, sizeof(obj_path)) < 0) {
            RS_LOG_WARN("aux_xdp_hooks[%d]: object '%s' not found for iface '%s'",
                        i, hook->object, hook->iface);
            continue;
        }

        obj = bpf_object__open_file(obj_path, NULL);
        if (libbpf_get_error(obj)) {
            RS_LOG_WARN("aux_xdp_hooks[%d]: failed to open '%s': %s",
                        i, obj_path, strerror((int)-libbpf_get_error(obj)));
            continue;
        }

        err = bpf_object__load(obj);
        if (err) {
            RS_LOG_WARN("aux_xdp_hooks[%d]: failed to load '%s': %s",
                        i, obj_path, strerror(-err));
            bpf_object__close(obj);
            continue;
        }

        prog = bpf_object__find_program_by_name(obj, hook->program);
        if (!prog) {
            RS_LOG_WARN("aux_xdp_hooks[%d]: program '%s' not found in '%s'",
                        i, hook->program, obj_path);
            bpf_object__close(obj);
            continue;
        }

        prog_fd = bpf_program__fd(prog);
        if (prog_fd < 0) {
            RS_LOG_WARN("aux_xdp_hooks[%d]: invalid fd for program '%s' in '%s'",
                        i, hook->program, obj_path);
            bpf_object__close(obj);
            continue;
        }

        err = attach_aux_program((int)ifindex, prog_fd, hook->mode);
        if (err) {
            RS_LOG_WARN("aux_xdp_hooks[%d]: failed to attach '%s' to %s (ifindex=%u): %s",
                        i, hook->program, hook->iface, ifindex, strerror(-err));
            bpf_object__close(obj);
            continue;
        }

        struct bpf_xdp_query_opts qopts = { .sz = sizeof(qopts) };
        if (bpf_xdp_query((int)ifindex, 0, &qopts) == 0) {
            printf("  Aux XDP attached: %s -> %s (ifindex=%u, %s mode)\n",
                   hook->program, hook->iface, ifindex,
                   qopts.skb_prog_id > 0 ? "generic/SKB" : "native");
        } else {
            printf("  Aux XDP attached: %s -> %s (ifindex=%u)\n",
                   hook->program, hook->iface, ifindex);
        }

        if (state->count < RS_MAX_AUX_HOOKS) {
            struct rs_aux_hook_attachment *att = &state->attached[state->count++];
            att->ifindex = (int)ifindex;
            snprintf(att->iface, sizeof(att->iface), "%s", hook->iface);
            snprintf(att->program, sizeof(att->program), "%s", hook->program);
            att->obj = obj;
        } else {
            RS_LOG_WARN("aux_xdp_hooks: tracking table full, closing handle for %s",
                        hook->iface);
            bpf_object__close(obj);
        }

        if (hook->disable_offloads) {
            disable_iface_offloads(hook->iface);
        }
    }

    return 0;
}

void rs_aux_hooks_teardown(struct rs_aux_hooks_state *state)
{
    int i;

    if (!state || state->count <= 0)
        return;

    printf("\nDetaching auxiliary XDP hooks (%d attached)...\n", state->count);

    for (i = state->count - 1; i >= 0; i--) {
        struct rs_aux_hook_attachment *att = &state->attached[i];
        int err = bpf_xdp_detach(att->ifindex, 0, NULL);
        if (err && err != -ENODEV) {
            RS_LOG_WARN("aux_xdp_hooks: failed to detach from %s (ifindex=%d): %s",
                        att->iface, att->ifindex, strerror(-err));
        } else {
            printf("  Detached aux XDP %s from %s (ifindex=%d)\n",
                   att->program, att->iface, att->ifindex);
        }

        if (att->obj) {
            bpf_object__close(att->obj);
            att->obj = NULL;
        }
    }

    state->count = 0;
}
