// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * rSwitch Telemetry Implementation
 * 
 * Collects metrics from BPF maps and exports to Prometheus/Kafka.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "telemetry.h"
#if __has_include("rs_log.h")
#include "rs_log.h"
#else
#include "../common/rs_log.h"
#endif
#include "../../sdk/include/rswitch_obs.h"

/* BPF map paths */
#define BPF_PIN_PATH "/sys/fs/bpf"
#define RS_OBS_CFG_MAP_PATH      BPF_PIN_PATH "/rs_obs_cfg_map"
#define RS_OBS_STATS_MAP_PATH    BPF_PIN_PATH "/rs_obs_stats_map"
#define RS_DROP_STATS_MAP_PATH   BPF_PIN_PATH "/rs_drop_stats_map"
#define RS_HIST_MAP_PATH         BPF_PIN_PATH "/rs_hist_map"
#define RS_STAGE_HIT_MAP_PATH    BPF_PIN_PATH "/rs_stage_hit_map"

static const char *drop_reason_to_name(__u16 reason)
{
    static char reason_buf[32];

    switch (reason) {
    case RS_DROP_PARSE_ETH:      return "PARSE_ETH";
    case RS_DROP_PARSE_VLAN_TAG: return "PARSE_VLAN_TAG";
    case RS_DROP_PARSE_IP:       return "PARSE_IP";
    case RS_DROP_ACL_DENY:       return "ACL_DENY";
    case RS_DROP_NO_ROUTE:       return "NO_ROUTE";
    case RS_DROP_TTL_EXCEEDED:   return "TTL_EXCEEDED";
    case RS_DROP_QUEUE_FULL:     return "QUEUE_FULL";
    case RS_DROP_RATE_EXCEEDED:  return "RATE_EXCEEDED";
    case RS_DROP_TAILCALL_FAIL:  return "TAILCALL_FAIL";
    case RS_DROP_INTERNAL:       return "INTERNAL";
    case RS_DROP_UNHANDLED:      return "UNHANDLED";
    case RS_DROP_REDIRECT_FAIL:  return "REDIRECT_FAIL";
    default:
        snprintf(reason_buf, sizeof(reason_buf), "reason_%u", reason);
        return reason_buf;
    }
}

static int cmp_stage_hits_desc(const void *a, const void *b)
{
    const typeof(((struct telemetry_snapshot *)0)->stage_hits[0]) *ra = a;
    const typeof(((struct telemetry_snapshot *)0)->stage_hits[0]) *rb = b;

    if (ra->hits < rb->hits)
        return 1;
    if (ra->hits > rb->hits)
        return -1;
    return 0;
}

static int cmp_top_drops_desc(const void *a, const void *b)
{
    const typeof(((struct telemetry_snapshot *)0)->top_drops[0]) *ra = a;
    const typeof(((struct telemetry_snapshot *)0)->top_drops[0]) *rb = b;

    if (ra->packets < rb->packets)
        return 1;
    if (ra->packets > rb->packets)
        return -1;
    return 0;
}

struct rs_module_stats {
    uint64_t packets_processed;
    uint64_t packets_forwarded;
    uint64_t packets_dropped;
    uint64_t packets_error;
    uint64_t bytes_processed;
    uint64_t last_seen_ns;
    uint32_t module_id;
    char name[32];
};

static void show_module_stats(void)
{
    int map_fd;
    int ncpus;

    map_fd = bpf_obj_get("/sys/fs/bpf/rs_module_stats_map");
    if (map_fd < 0) {
        RS_LOG_WARN("Module stats map not available");
        return;
    }

    ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0) {
        close(map_fd);
        RS_LOG_WARN("Failed to detect possible CPUs");
        return;
    }

    printf("\n=== Per-Module Statistics ===\n");
    printf("%-20s %15s %15s %15s %10s\n",
           "Module", "Processed", "Forwarded", "Dropped", "Errors");
    printf("%-20s %15s %15s %15s %10s\n",
           "------", "---------", "---------", "-------", "------");

    for (uint32_t i = 0; i < 64; i++) {
        struct rs_module_stats total = {0};
        const char *name = "(unknown)";
        struct rs_module_stats *values = calloc((size_t)ncpus, sizeof(*values));

        if (!values)
            break;

        if (bpf_map_lookup_elem(map_fd, &i, values) < 0) {
            free(values);
            continue;
        }

        for (int c = 0; c < ncpus; c++) {
            total.packets_processed += values[c].packets_processed;
            total.packets_forwarded += values[c].packets_forwarded;
            total.packets_dropped += values[c].packets_dropped;
            total.packets_error += values[c].packets_error;
            total.bytes_processed += values[c].bytes_processed;
        }

        if (total.packets_processed == 0) {
            free(values);
            continue;
        }

        for (int c = 0; c < ncpus; c++) {
            if (values[c].name[0] != '\0') {
                name = values[c].name;
                break;
            }
        }

        printf("%-20s %15llu %15llu %15llu %10llu\n",
               name,
               (unsigned long long)total.packets_processed,
               (unsigned long long)total.packets_forwarded,
               (unsigned long long)total.packets_dropped,
               (unsigned long long)total.packets_error);
        free(values);
    }

    close(map_fd);
}

/* Get current time in ISO8601 format */
static void get_iso8601_timestamp(char *buf, size_t size)
{
    time_t now = time(NULL);
    struct tm *tm_info = gmtime(&now);
    strftime(buf, size, "%Y-%m-%dT%H:%M:%SZ", tm_info);
}

/* Get current time in nanoseconds */
static uint64_t get_time_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

/* Collect BPF map statistics */
static int collect_bpf_stats(struct telemetry_ctx *ctx)
{
    char path[256];
    int fd;
    
    /* Open rs_stats_map */
    snprintf(path, sizeof(path), "%s/rs_stats_map", BPF_PIN_PATH);
    fd = bpf_obj_get(path);
    if (fd < 0) {
        RS_LOG_WARN("Failed to open rs_stats_map");
        return -errno;
    }
    
    /* Iterate through per-CPU stats */
    for (uint32_t i = 0; i < ctx->snapshot.num_ifaces; i++) {
        uint32_t ifindex = ctx->snapshot.iface[i].ifindex;
        
        /* Read per-CPU array and aggregate */
        struct rs_stats {
            uint64_t rx_packets;
            uint64_t rx_bytes;
            uint64_t tx_packets;
            uint64_t tx_bytes;
            uint64_t rx_drops;
            uint64_t tx_drops;
            uint64_t rx_errors;
            uint64_t tx_errors;
        } stats = {0};
        
        /* For simplicity, read key=ifindex (needs per-CPU aggregation in production) */
        if (bpf_map_lookup_elem(fd, &ifindex, &stats) == 0) {
            ctx->snapshot.iface[i].rx_packets = stats.rx_packets;
            ctx->snapshot.iface[i].rx_bytes = stats.rx_bytes;
            ctx->snapshot.iface[i].tx_packets = stats.tx_packets;
            ctx->snapshot.iface[i].tx_bytes = stats.tx_bytes;
            ctx->snapshot.iface[i].rx_drops = stats.rx_drops;
            ctx->snapshot.iface[i].tx_drops = stats.tx_drops;
        }
    }
    
    close(fd);
    return 0;
}

/* Collect VOQd statistics */
static int collect_voqd_stats(struct telemetry_ctx *ctx)
{
    char path[256];
    int fd;
    uint32_t key = 0;
    
    /* Open voqd_state_map */
    snprintf(path, sizeof(path), "%s/voqd_state_map", BPF_PIN_PATH);
    fd = bpf_obj_get(path);
    if (fd < 0) {
        /* VOQd may not be running */
        return 0;
    }
    
    struct voqd_state {
        uint32_t running;
        uint32_t prio_mask;
        uint32_t mode;
        uint64_t last_heartbeat_ns;
        uint32_t failover_count;
        uint32_t overload_drops;
        uint32_t flags;
        uint32_t _reserved;
    } state;
    
    if (bpf_map_lookup_elem(fd, &key, &state) == 0) {
        ctx->snapshot.voqd.mode = state.mode;
        ctx->snapshot.voqd.running = state.running;
        ctx->snapshot.voqd.prio_mask = state.prio_mask;
        ctx->snapshot.voqd.failover_count = state.failover_count;
        ctx->snapshot.voqd.overload_drops = state.overload_drops;
    }
    
    close(fd);
    return 0;
}

/* Collect system resource usage */
static int collect_system_stats(struct telemetry_ctx *ctx)
{
    FILE *fp;
    char line[256];
    
    /* Read /proc/self/status for memory usage */
    fp = fopen("/proc/self/status", "r");
    if (fp) {
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "VmRSS:", 6) == 0) {
                uint64_t rss_kb;
                sscanf(line + 6, "%lu", &rss_kb);
                ctx->snapshot.system.rss_mb = rss_kb / 1024;
                break;
            }
        }
        fclose(fp);
    }
    
    /* Read /proc/stat for CPU usage (simplified) */
    fp = fopen("/proc/stat", "r");
    if (fp) {
        if (fgets(line, sizeof(line), fp)) {
            /* Parse "cpu  user nice system idle ..." */
            uint64_t user, nice, system, idle;
            if (sscanf(line, "cpu  %lu %lu %lu %lu", &user, &nice, &system, &idle) == 4) {
                uint64_t total = user + nice + system + idle;
                uint64_t used = user + nice + system;
                ctx->snapshot.system.cpu_percent = (float)used / total * 100.0f;
            }
        }
        fclose(fp);
    }
    
    return 0;
}

static int collect_obs_stats(struct telemetry_ctx *ctx)
{
    int cfg_fd = -1;
    int stage_fd = -1;
    int drop_fd = -1;
    int stats_fd = -1;
    int hist_fd = -1;
    int ret;
    __u32 cfg_key = 0;
    struct rs_obs_cfg cfg = {0};
    int ncpus;
    struct rs_stage_hit_key stage_key;
    struct rs_stage_hit_key stage_next;
    struct rs_stage_hit_val *stage_vals = NULL;
    struct rs_drop_stats_key drop_key;
    struct rs_drop_stats_key drop_next;
    struct rs_drop_stats_val *drop_vals = NULL;

    ctx->snapshot.obs_config.level = 0;
    ctx->snapshot.obs_config.sample_ppm = 0;
    ctx->snapshot.obs_config.event_mask = 0;
    ctx->snapshot.obs_config.burst_limit = 0;
    ctx->snapshot.num_stage_hits = 0;
    ctx->snapshot.num_top_drops = 0;

    cfg_fd = bpf_obj_get(RS_OBS_CFG_MAP_PATH);
    if (cfg_fd >= 0) {
        if (bpf_map_lookup_elem(cfg_fd, &cfg_key, &cfg) == 0) {
            ctx->snapshot.obs_config.level = cfg.level;
            ctx->snapshot.obs_config.sample_ppm = cfg.sample_ppm;
            ctx->snapshot.obs_config.event_mask = cfg.event_mask;
            ctx->snapshot.obs_config.burst_limit = cfg.burst_limit;
        }
    }

    ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0)
        goto out;

    stage_fd = bpf_obj_get(RS_STAGE_HIT_MAP_PATH);
    if (stage_fd >= 0) {
        stage_vals = calloc((size_t)ncpus, sizeof(*stage_vals));
        if (!stage_vals) {
            ret = -ENOMEM;
            goto out;
        }

        ret = bpf_map_get_next_key(stage_fd, NULL, &stage_next);
        while (ret == 0) {
            __u64 total = 0;

            stage_key = stage_next;
            if (bpf_map_lookup_elem(stage_fd, &stage_key, stage_vals) == 0) {
                for (int c = 0; c < ncpus; c++)
                    total += stage_vals[c].hits;

                if (total > 0 && ctx->snapshot.num_stage_hits < 64) {
                    uint32_t i = ctx->snapshot.num_stage_hits++;
                    ctx->snapshot.stage_hits[i].stage_id = stage_key.stage_id;
                    ctx->snapshot.stage_hits[i].module_id = stage_key.module_id;
                    ctx->snapshot.stage_hits[i].hits = total;
                }
            }

            ret = bpf_map_get_next_key(stage_fd, &stage_key, &stage_next);
        }

        if (ctx->snapshot.num_stage_hits > 1) {
            qsort(ctx->snapshot.stage_hits, ctx->snapshot.num_stage_hits,
                  sizeof(ctx->snapshot.stage_hits[0]), cmp_stage_hits_desc);
        }
    }

    drop_fd = bpf_obj_get(RS_DROP_STATS_MAP_PATH);
    if (drop_fd >= 0) {
        drop_vals = calloc((size_t)ncpus, sizeof(*drop_vals));
        if (!drop_vals) {
            ret = -ENOMEM;
            goto out;
        }

        ret = bpf_map_get_next_key(drop_fd, NULL, &drop_next);
        while (ret == 0) {
            __u64 total = 0;

            drop_key = drop_next;
            if (bpf_map_lookup_elem(drop_fd, &drop_key, drop_vals) == 0) {
                for (int c = 0; c < ncpus; c++)
                    total += drop_vals[c].packets;

                if (total > 0 && ctx->snapshot.num_top_drops < 32) {
                    uint32_t i = ctx->snapshot.num_top_drops++;
                    ctx->snapshot.top_drops[i].reason = drop_key.reason;
                    ctx->snapshot.top_drops[i].stage_id = drop_key.stage_id;
                    ctx->snapshot.top_drops[i].module_id = drop_key.module_id;
                    ctx->snapshot.top_drops[i].packets = total;
                }
            }

            ret = bpf_map_get_next_key(drop_fd, &drop_key, &drop_next);
        }

        if (ctx->snapshot.num_top_drops > 1) {
            qsort(ctx->snapshot.top_drops, ctx->snapshot.num_top_drops,
                  sizeof(ctx->snapshot.top_drops[0]), cmp_top_drops_desc);
        }
    }

    stats_fd = bpf_obj_get(RS_OBS_STATS_MAP_PATH);
    if (stats_fd >= 0)
        close(stats_fd);

    hist_fd = bpf_obj_get(RS_HIST_MAP_PATH);
    if (hist_fd >= 0)
        close(hist_fd);

out:
    free(stage_vals);
    free(drop_vals);
    if (cfg_fd >= 0)
        close(cfg_fd);
    if (stage_fd >= 0)
        close(stage_fd);
    if (drop_fd >= 0)
        close(drop_fd);
    return 0;
}

int telemetry_collect_snapshot(struct telemetry_ctx *ctx)
{
    /* Update timestamp */
    ctx->snapshot.timestamp_ns = get_time_ns();
    get_iso8601_timestamp(ctx->snapshot.timestamp_iso8601, 
                          sizeof(ctx->snapshot.timestamp_iso8601));
    
    /* Collect from various sources */
    collect_bpf_stats(ctx);
    collect_voqd_stats(ctx);
    collect_system_stats(ctx);
    collect_obs_stats(ctx);
    
    return 0;
}

int telemetry_export_prometheus(struct telemetry_ctx *ctx, char *buf, size_t size)
{
    int offset = 0;
    
    /* Prometheus text exposition format */
    offset += snprintf(buf + offset, size - offset,
        "# HELP rswitch_rx_packets Total received packets\n"
        "# TYPE rswitch_rx_packets counter\n");
    
    for (uint32_t i = 0; i < ctx->snapshot.num_ifaces; i++) {
        offset += snprintf(buf + offset, size - offset,
            "rswitch_rx_packets{node=\"%s\",iface=\"%s\"} %lu\n",
            ctx->snapshot.node,
            ctx->snapshot.iface[i].ifname,
            ctx->snapshot.iface[i].rx_packets);
    }
    
    offset += snprintf(buf + offset, size - offset,
        "# HELP rswitch_rx_bytes Total received bytes\n"
        "# TYPE rswitch_rx_bytes counter\n");
    
    for (uint32_t i = 0; i < ctx->snapshot.num_ifaces; i++) {
        offset += snprintf(buf + offset, size - offset,
            "rswitch_rx_bytes{node=\"%s\",iface=\"%s\"} %lu\n",
            ctx->snapshot.node,
            ctx->snapshot.iface[i].ifname,
            ctx->snapshot.iface[i].rx_bytes);
    }
    
    /* VOQd metrics */
    offset += snprintf(buf + offset, size - offset,
        "# HELP rswitch_voqd_mode VOQd operating mode (0=BYPASS, 1=SHADOW, 2=ACTIVE)\n"
        "# TYPE rswitch_voqd_mode gauge\n"
        "rswitch_voqd_mode{node=\"%s\"} %u\n",
        ctx->snapshot.node, ctx->snapshot.voqd.mode);
    
    offset += snprintf(buf + offset, size - offset,
        "# HELP rswitch_voqd_failovers Total automatic failovers\n"
        "# TYPE rswitch_voqd_failovers counter\n"
        "rswitch_voqd_failovers{node=\"%s\"} %u\n",
        ctx->snapshot.node, ctx->snapshot.voqd.failover_count);
    
    /* System metrics */
    offset += snprintf(buf + offset, size - offset,
        "# HELP rswitch_cpu_percent CPU usage percentage\n"
        "# TYPE rswitch_cpu_percent gauge\n"
        "rswitch_cpu_percent{node=\"%s\"} %.2f\n",
        ctx->snapshot.node, ctx->snapshot.system.cpu_percent);
    
    offset += snprintf(buf + offset, size - offset,
        "# HELP rswitch_memory_mb Memory usage in MB\n"
        "# TYPE rswitch_memory_mb gauge\n"
        "rswitch_memory_mb{node=\"%s\"} %lu\n",
        ctx->snapshot.node, ctx->snapshot.system.rss_mb);

    offset += snprintf(buf + offset, size - offset,
        "# HELP rswitch_obs_config_level Observability level\n"
        "# TYPE rswitch_obs_config_level gauge\n"
        "rswitch_obs_config_level{node=\"%s\"} %u\n"
        "# HELP rswitch_obs_config_sample_ppm Observability sample ppm\n"
        "# TYPE rswitch_obs_config_sample_ppm gauge\n"
        "rswitch_obs_config_sample_ppm{node=\"%s\"} %u\n"
        "# HELP rswitch_obs_config_event_mask Observability event mask\n"
        "# TYPE rswitch_obs_config_event_mask gauge\n"
        "rswitch_obs_config_event_mask{node=\"%s\"} %llu\n"
        "# HELP rswitch_obs_config_burst_limit Observability burst limit\n"
        "# TYPE rswitch_obs_config_burst_limit gauge\n"
        "rswitch_obs_config_burst_limit{node=\"%s\"} %u\n",
        ctx->snapshot.node, ctx->snapshot.obs_config.level,
        ctx->snapshot.node, ctx->snapshot.obs_config.sample_ppm,
        ctx->snapshot.node, (unsigned long long)ctx->snapshot.obs_config.event_mask,
        ctx->snapshot.node, ctx->snapshot.obs_config.burst_limit);

    offset += snprintf(buf + offset, size - offset,
        "# HELP rswitch_top_drop_packets Top drop packets by reason/stage/module\n"
        "# TYPE rswitch_top_drop_packets counter\n");
    for (uint32_t i = 0; i < ctx->snapshot.num_top_drops; i++) {
        offset += snprintf(buf + offset, size - offset,
            "rswitch_top_drop_packets{node=\"%s\",reason=\"%s\",stage_id=\"%u\",module_id=\"%u\"} %llu\n",
            ctx->snapshot.node,
            drop_reason_to_name(ctx->snapshot.top_drops[i].reason),
            ctx->snapshot.top_drops[i].stage_id,
            ctx->snapshot.top_drops[i].module_id,
            (unsigned long long)ctx->snapshot.top_drops[i].packets);
    }
    
    return offset;
}

int telemetry_export_json(struct telemetry_ctx *ctx, char *buf, size_t size)
{
    int offset = 0;
    
    offset += snprintf(buf + offset, size - offset,
        "{\n"
        "  \"ts\": \"%s\",\n"
        "  \"node\": \"%s\",\n"
        "  \"version\": \"%s\",\n"
        "  \"ifaces\": [\n",
        ctx->snapshot.timestamp_iso8601,
        ctx->snapshot.node,
        ctx->snapshot.version);
    
    for (uint32_t i = 0; i < ctx->snapshot.num_ifaces; i++) {
        offset += snprintf(buf + offset, size - offset,
            "    {\n"
            "      \"name\": \"%s\",\n"
            "      \"ifindex\": %u,\n"
            "      \"rx_packets\": %lu,\n"
            "      \"rx_bytes\": %lu,\n"
            "      \"tx_packets\": %lu,\n"
            "      \"tx_bytes\": %lu,\n"
            "      \"rx_drops\": %lu,\n"
            "      \"tx_drops\": %lu\n"
            "    }%s\n",
            ctx->snapshot.iface[i].ifname,
            ctx->snapshot.iface[i].ifindex,
            ctx->snapshot.iface[i].rx_packets,
            ctx->snapshot.iface[i].rx_bytes,
            ctx->snapshot.iface[i].tx_packets,
            ctx->snapshot.iface[i].tx_bytes,
            ctx->snapshot.iface[i].rx_drops,
            ctx->snapshot.iface[i].tx_drops,
            (i < ctx->snapshot.num_ifaces - 1) ? "," : "");
    }
    
    offset += snprintf(buf + offset, size - offset,
        "  ],\n"
        "  \"voqd\": {\n"
        "    \"mode\": %u,\n"
        "    \"running\": %u,\n"
        "    \"prio_mask\": \"0x%02x\",\n"
        "    \"failover_count\": %u,\n"
        "    \"overload_drops\": %u\n"
        "  },\n"
        "  \"system\": {\n"
        "    \"cpu_pct\": %.2f,\n"
        "    \"rss_mb\": %lu\n"
        "  },\n"
        "  \"obs\": {\n"
        "    \"config\": {\n"
        "      \"level\": %u,\n"
        "      \"sample_ppm\": %u,\n"
        "      \"event_mask\": \"0x%llx\",\n"
        "      \"burst_limit\": %u\n"
        "    },\n"
        "    \"stage_hits\": [\n",
        ctx->snapshot.voqd.mode,
        ctx->snapshot.voqd.running,
        ctx->snapshot.voqd.prio_mask,
        ctx->snapshot.voqd.failover_count,
        ctx->snapshot.voqd.overload_drops,
        ctx->snapshot.system.cpu_percent,
        ctx->snapshot.system.rss_mb,
        ctx->snapshot.obs_config.level,
        ctx->snapshot.obs_config.sample_ppm,
        (unsigned long long)ctx->snapshot.obs_config.event_mask,
        ctx->snapshot.obs_config.burst_limit);

    for (uint32_t i = 0; i < ctx->snapshot.num_stage_hits; i++) {
        offset += snprintf(buf + offset, size - offset,
            "      {\"stage_id\": %u, \"module_id\": %u, \"hits\": %llu}%s\n",
            ctx->snapshot.stage_hits[i].stage_id,
            ctx->snapshot.stage_hits[i].module_id,
            (unsigned long long)ctx->snapshot.stage_hits[i].hits,
            (i + 1 < ctx->snapshot.num_stage_hits) ? "," : "");
    }

    offset += snprintf(buf + offset, size - offset,
        "    ],\n"
        "    \"top_drops\": [\n");

    for (uint32_t i = 0; i < ctx->snapshot.num_top_drops; i++) {
        offset += snprintf(buf + offset, size - offset,
            "      {\"reason\": \"%s\", \"stage_id\": %u, \"module_id\": %u, \"packets\": %llu}%s\n",
            drop_reason_to_name(ctx->snapshot.top_drops[i].reason),
            ctx->snapshot.top_drops[i].stage_id,
            ctx->snapshot.top_drops[i].module_id,
            (unsigned long long)ctx->snapshot.top_drops[i].packets,
            (i + 1 < ctx->snapshot.num_top_drops) ? "," : "");
    }

    offset += snprintf(buf + offset, size - offset,
        "    ]\n"
        "  }\n"
        "}\n");
    
    return offset;
}

/* Prometheus HTTP server - simple implementation */
static void *prometheus_server_thread(void *arg)
{
    struct telemetry_ctx *ctx = arg;
    struct sockaddr_in addr;
    int server_fd, client_fd;
    char buf[65536];
    char response[65536];
    
    /* Create socket */
    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        perror("socket");
        return NULL;
    }
    
    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    
    /* Parse bind address */
    char *colon = strchr(ctx->config.prometheus_bind, ':');
    int port = 9090;
    if (colon) {
        port = atoi(colon + 1);
    }
    
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);
    
    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(server_fd);
        return NULL;
    }
    
    listen(server_fd, 5);
    printf("Prometheus exporter listening on :%d\n", port);
    
    while (ctx->running) {
        client_fd = accept(server_fd, NULL, NULL);
        if (client_fd < 0)
            continue;
        
        /* Read HTTP request (we don't parse it, just respond) */
        read(client_fd, buf, sizeof(buf));
        
        /* Collect fresh metrics */
        telemetry_collect_snapshot(ctx);
        
        /* Export as Prometheus format */
        int len = telemetry_export_prometheus(ctx, response, sizeof(response));
        
        /* Send HTTP response */
        char header[512];
        snprintf(header, sizeof(header),
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/plain; version=0.0.4\r\n"
            "Content-Length: %d\r\n"
            "\r\n", len);
        
        write(client_fd, header, strlen(header));
        write(client_fd, response, len);
        
        close(client_fd);
    }
    
    close(server_fd);
    return NULL;
}

/* Collection thread */
static void *collection_thread(void *arg)
{
    struct telemetry_ctx *ctx = arg;
    
    while (ctx->running) {
        telemetry_collect_snapshot(ctx);
        
        /* Send to Kafka if enabled */
        if (ctx->config.kafka_enabled) {
            telemetry_send_kafka(ctx);
        }
        
        sleep(ctx->config.interval_sec);
    }
    
    return NULL;
}

int telemetry_init(struct telemetry_ctx *ctx, const struct telemetry_config *config)
{
    memset(ctx, 0, sizeof(*ctx));
    memcpy(&ctx->config, config, sizeof(*config));
    
    /* Set node name */
    if (strlen(config->node_name) > 0) {
        strncpy(ctx->snapshot.node, config->node_name, sizeof(ctx->snapshot.node) - 1);
    } else {
        gethostname(ctx->snapshot.node, sizeof(ctx->snapshot.node) - 1);
    }
    
    strncpy(ctx->snapshot.version, "1.0.0", sizeof(ctx->snapshot.version) - 1);
    
    return 0;
}

int telemetry_start(struct telemetry_ctx *ctx)
{
    ctx->running = 1;
    
    /* Start Prometheus HTTP server */
    if (ctx->config.prometheus_enabled) {
        pthread_create(&ctx->thread, NULL, prometheus_server_thread, ctx);
    }
    
    /* Start collection thread for Kafka */
    if (ctx->config.kafka_enabled) {
        /* Kafka implementation would go here */
        RS_LOG_WARN("Kafka export not yet implemented");
    }
    
    return 0;
}

void telemetry_stop(struct telemetry_ctx *ctx)
{
    ctx->running = 0;
    
    if (ctx->config.prometheus_enabled) {
        pthread_join(ctx->thread, NULL);
    }
}

void telemetry_destroy(struct telemetry_ctx *ctx)
{
    /* Cleanup resources */
    if (ctx->kafka_producer) {
        /* Free Kafka producer */
    }
}

int telemetry_send_kafka(struct telemetry_ctx *ctx)
{
    /* Kafka implementation requires librdkafka */
    /* For now, just export JSON to stdout */
    char buf[65536];
    telemetry_export_json(ctx, buf, sizeof(buf));
    
    /* In production, send via Kafka producer */
    // rd_kafka_produce(...);
    
    return 0;
}

/* Main entry point - standalone telemetry exporter */
int main(int argc, char **argv)
{
    rs_log_init("rswitch-telemetry", RS_LOG_LEVEL_INFO);

    struct telemetry_config config = {
        .prometheus_enabled = 1,
        .kafka_enabled = 0,
        .interval_sec = 5,
    };
    
    strncpy(config.prometheus_bind, "0.0.0.0:9090", sizeof(config.prometheus_bind) - 1);
    strncpy(config.kafka_topic, "rswitch-metrics", sizeof(config.kafka_topic) - 1);
    
    /* Get hostname */
    gethostname(config.node_name, sizeof(config.node_name) - 1);
    
    int opt;
    while ((opt = getopt(argc, argv, "p:i:h")) != -1) {
        switch (opt) {
        case 'p':
            strncpy(config.prometheus_bind, optarg, sizeof(config.prometheus_bind) - 1);
            break;
        case 'i':
            config.interval_sec = atoi(optarg);
            break;
        case 'h':
        default:
            printf("Usage: %s [options]\n", argv[0]);
            printf("\n");
            printf("Options:\n");
            printf("  -p ADDR:PORT  Prometheus bind address (default: %s)\n", config.prometheus_bind);
            printf("  -i INTERVAL   Collection interval in seconds (default: %u)\n", config.interval_sec);
            printf("  -h            Show this help\n");
            printf("\n");
            printf("Examples:\n");
            printf("  %s                      # Prometheus on default port 9090\n", argv[0]);
            printf("  %s -p 127.0.0.1:9090   # Bind to localhost\n", argv[0]);
            printf("  %s -i 10               # Collect every 10 seconds\n", argv[0]);
            return (opt == 'h') ? 0 : 1;
        }
    }
    
    printf("rSwitch Telemetry Exporter\n");
    printf("  Node: %s\n", config.node_name);
    printf("  Prometheus: http://%s/metrics\n", config.prometheus_bind);
    printf("  Collection interval: %u sec\n", config.interval_sec);
    printf("\n");
    
    struct telemetry_ctx ctx;
    if (telemetry_init(&ctx, &config) < 0) {
        RS_LOG_ERROR("Failed to initialize telemetry");
        return 1;
    }

    if (telemetry_start(&ctx) < 0) {
        RS_LOG_ERROR("Failed to start telemetry exporter");
        telemetry_destroy(&ctx);
        return 1;
    }

    show_module_stats();
    
    printf("Telemetry exporter running. Press Ctrl+C to stop.\n");
    
    /* Run until interrupted */
    while (1) {
        sleep(60);
    }
    
    telemetry_stop(&ctx);
    telemetry_destroy(&ctx);
    return 0;
}
