/**
 * output.c — JSONL output writer for NetWatch samples.
 * Each record is one JSON object per line following the MetricSample schema v2.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include "output.h"
#include "rate_calc.h"

/* Generate a simple UUID-like ID from metric name + timestamp */
static void make_sample_id(char *buf, size_t len, const char *ts, const char *metric) {
    /* Simple deterministic id — in real use libcalltrace uses uuid4; here we
       combine metric name and timestamp to avoid uuid4 dependency in C */
    unsigned hash = 2166136261u;
    for (const char *p = ts;     *p; p++) hash = (hash ^ (unsigned char)*p) * 16777619u;
    for (const char *p = metric; *p; p++) hash = (hash ^ (unsigned char)*p) * 16777619u;
    snprintf(buf, len, "%08x-%04x-%04x-%04x-%012x",
             hash, hash>>8 & 0xFFFF, hash>>16 & 0xFFFF,
             hash>>24 & 0xFFFF, hash & 0xFFFFFFFF);
}

/* Emit one MetricSample JSON line */
static void emit(FILE *out,
                 const char *sample_id,
                 const char *timestamp_utc,
                 const char *session_id,
                 const char *metric_name,
                 double value,
                 const char *unit,
                 const char *source_scope,
                 const char *metric_category,
                 const char *host_id,
                 const char *labels_json)   /* extra k=v or NULL */
{
    fprintf(out,
        "{\"schema_version\":\"2.0.0\","
        "\"sample_id\":\"%s\","
        "\"session_id\":\"%s\","
        "\"timestamp_utc\":\"%s\","
        "\"metric_name\":\"%s\","
        "\"value\":%.6g,"
        "\"unit\":\"%s\","
        "\"source_scope\":\"%s\","
        "\"metric_category\":\"%s\","
        "\"environment\":\"linux_wsl2\","
        "\"host_id\":\"%s\","
        "\"labels\":{%s}}\n",
        sample_id, session_id ? session_id : "",
        timestamp_utc, metric_name,
        value, unit, source_scope, metric_category,
        host_id ? host_id : "localhost",
        labels_json ? labels_json : "");
}

#define EMIT(metric, value, unit, cat, extra) do { \
    char sid[64]; \
    make_sample_id(sid, sizeof(sid), s->timestamp_utc, (metric)); \
    emit(out, sid, s->timestamp_utc, session_id, (metric), (value), \
         (unit), NW_SCOPE_LIVE, (cat), host_id, (extra)); \
} while(0)

/* ── system ─────────────────────────────────────────────────────────── */
void output_system(FILE *out, const nw_system_sample_t *s,
                   const nw_system_sample_t *prev,
                   const char *session_id, const char *host_id) {
    /* CPU util */
    if (prev) {
        double pct = 0;
        if (rate_cpu_util(prev, s, &pct))
            EMIT("system.cpu.utilization_pct", pct, "percent", NW_CAT_SYSTEM, NULL);
    }

    /* Load averages */
    if (s->load_avail == NW_AVAILABLE) {
        EMIT("system.load.avg1",  s->load_avg_1,  "",    NW_CAT_SYSTEM, NULL);
        EMIT("system.load.avg5",  s->load_avg_5,  "",    NW_CAT_SYSTEM, NULL);
        EMIT("system.load.avg15", s->load_avg_15, "",    NW_CAT_SYSTEM, NULL);
    }

    /* Memory */
    if (s->mem_avail == NW_AVAILABLE) {
        EMIT("system.memory.total_bytes",     (double)s->mem_total_bytes,     "bytes", NW_CAT_SYSTEM, NULL);
        EMIT("system.memory.available_bytes", (double)s->mem_available_bytes, "bytes", NW_CAT_SYSTEM, NULL);
        EMIT("system.memory.used_bytes",      (double)s->mem_used_bytes,      "bytes", NW_CAT_SYSTEM, NULL);
        if (s->swap_total_bytes >= 0) {
            EMIT("system.memory.swap_total_bytes", (double)s->swap_total_bytes, "bytes", NW_CAT_SYSTEM, NULL);
            EMIT("system.memory.swap_free_bytes",  (double)s->swap_free_bytes,  "bytes", NW_CAT_SYSTEM, NULL);
        }
    }

    /* Uptime */
    if (s->uptime_avail == NW_AVAILABLE)
        EMIT("system.uptime_seconds", s->uptime_s, "seconds", NW_CAT_SYSTEM, NULL);
}

/* ── process ─────────────────────────────────────────────────────────── */
void output_process(FILE *out, const nw_process_sample_t *s,
                    const nw_process_sample_t *prev,
                    const char *session_id, const char *host_id) {
    char labels[256];
    snprintf(labels, sizeof(labels),
             "\"pid\":\"%d\",\"comm\":\"%s\",\"state\":\"%c\"",
             s->pid, s->comm, s->state);

    /* CPU util */
    if (prev && prev->pid == s->pid) {
        double pct = 0;
        if (rate_process_cpu(prev, s, &pct)) {
            char sid[64];
            make_sample_id(sid, sizeof(sid), s->timestamp_utc, "process.cpu.utilization_pct");
            emit(out, sid, s->timestamp_utc, session_id,
                 "process.cpu.utilization_pct", pct, "percent",
                 NW_SCOPE_LIVE, NW_CAT_PROCESS, host_id, labels);
        }
    }

    /* Memory */
    if (s->mem_avail == NW_AVAILABLE) {
        char sid[64];
        make_sample_id(sid, sizeof(sid), s->timestamp_utc, "process.memory.rss_bytes");
        emit(out, sid, s->timestamp_utc, session_id,
             "process.memory.rss_bytes", (double)s->rss_bytes, "bytes",
             NW_SCOPE_LIVE, NW_CAT_PROCESS, host_id, labels);
        make_sample_id(sid, sizeof(sid), s->timestamp_utc, "process.memory.virtual_bytes");
        emit(out, sid, s->timestamp_utc, session_id,
             "process.memory.virtual_bytes", (double)s->virt_bytes, "bytes",
             NW_SCOPE_LIVE, NW_CAT_PROCESS, host_id, labels);
    }

    /* Threads */
    if (s->threads_avail == NW_AVAILABLE) {
        char sid[64];
        make_sample_id(sid, sizeof(sid), s->timestamp_utc, "process.threads");
        emit(out, sid, s->timestamp_utc, session_id,
             "process.threads", (double)s->threads, "count",
             NW_SCOPE_LIVE, NW_CAT_PROCESS, host_id, labels);
    }

    /* Runtime */
    if (s->runtime_avail == NW_AVAILABLE) {
        char sid[64];
        make_sample_id(sid, sizeof(sid), s->timestamp_utc, "process.runtime_seconds");
        emit(out, sid, s->timestamp_utc, session_id,
             "process.runtime_seconds", s->runtime_s, "seconds",
             NW_SCOPE_LIVE, NW_CAT_PROCESS, host_id, labels);
    }

    /* I/O */
    if (s->io_avail == NW_AVAILABLE) {
        char sid[64];
        if (s->read_bytes >= 0) {
            make_sample_id(sid, sizeof(sid), s->timestamp_utc, "process.io.read_bytes_total");
            emit(out, sid, s->timestamp_utc, session_id,
                 "process.io.read_bytes_total", (double)s->read_bytes, "bytes",
                 NW_SCOPE_LIVE, NW_CAT_PROCESS, host_id, labels);
        }
        if (s->write_bytes >= 0) {
            make_sample_id(sid, sizeof(sid), s->timestamp_utc, "process.io.write_bytes_total");
            emit(out, sid, s->timestamp_utc, session_id,
                 "process.io.write_bytes_total", (double)s->write_bytes, "bytes",
                 NW_SCOPE_LIVE, NW_CAT_PROCESS, host_id, labels);
        }
        if (s->read_ops >= 0) {
            make_sample_id(sid, sizeof(sid), s->timestamp_utc, "process.io.read_ops_total");
            emit(out, sid, s->timestamp_utc, session_id,
                 "process.io.read_ops_total", (double)s->read_ops, "count",
                 NW_SCOPE_LIVE, NW_CAT_PROCESS, host_id, labels);
        }
        if (s->write_ops >= 0) {
            make_sample_id(sid, sizeof(sid), s->timestamp_utc, "process.io.write_ops_total");
            emit(out, sid, s->timestamp_utc, session_id,
                 "process.io.write_ops_total", (double)s->write_ops, "count",
                 NW_SCOPE_LIVE, NW_CAT_PROCESS, host_id, labels);
        }
    }

    /* FD count */
    if (s->fd_avail == NW_AVAILABLE) {
        char sid[64];
        make_sample_id(sid, sizeof(sid), s->timestamp_utc, "process.fd_count");
        emit(out, sid, s->timestamp_utc, session_id,
             "process.fd_count", (double)s->fd_count, "count",
             NW_SCOPE_LIVE, NW_CAT_PROCESS, host_id, labels);
    }
}

/* ── network ─────────────────────────────────────────────────────────── */
/* Find matching prev entry by interface name */
static const nw_net_sample_t *find_prev_net(const char *iface,
                                             const nw_net_sample_t *prev, int pc) {
    for (int i = 0; i < pc; i++)
        if (strcmp(prev[i].interface, iface) == 0) return &prev[i];
    return NULL;
}

void output_net(FILE *out, const nw_net_sample_t *arr, int count,
                const nw_net_sample_t *prev_arr, int prev_count,
                const char *session_id, const char *host_id) {
    for (int i = 0; i < count; i++) {
        /* Copy so we can call rate_net which mutates cur */
        nw_net_sample_t cur = arr[i];
        char labels[128];
        snprintf(labels, sizeof(labels), "\"interface\":\"%s\"", cur.interface);

        if (prev_arr) {
            const nw_net_sample_t *pv = find_prev_net(cur.interface, prev_arr, prev_count);
            if (pv) rate_net(pv, &cur);
        }

        char sid[64];
        /* Cumulative counters */
        make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "network.rx_bytes_total");
        emit(out, sid, cur.timestamp_utc, session_id,
             "network.rx_bytes_total", (double)cur.rx_bytes, "bytes",
             NW_SCOPE_LIVE, NW_CAT_NETWORK, host_id, labels);

        make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "network.tx_bytes_total");
        emit(out, sid, cur.timestamp_utc, session_id,
             "network.tx_bytes_total", (double)cur.tx_bytes, "bytes",
             NW_SCOPE_LIVE, NW_CAT_NETWORK, host_id, labels);

        make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "network.rx_packets_total");
        emit(out, sid, cur.timestamp_utc, session_id,
             "network.rx_packets_total", (double)cur.rx_packets, "packets",
             NW_SCOPE_LIVE, NW_CAT_NETWORK, host_id, labels);

        make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "network.tx_packets_total");
        emit(out, sid, cur.timestamp_utc, session_id,
             "network.tx_packets_total", (double)cur.tx_packets, "packets",
             NW_SCOPE_LIVE, NW_CAT_NETWORK, host_id, labels);

        make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "network.rx_errors_total");
        emit(out, sid, cur.timestamp_utc, session_id,
             "network.rx_errors_total", (double)cur.rx_errors, "count",
             NW_SCOPE_LIVE, NW_CAT_NETWORK, host_id, labels);

        make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "network.tx_errors_total");
        emit(out, sid, cur.timestamp_utc, session_id,
             "network.tx_errors_total", (double)cur.tx_errors, "count",
             NW_SCOPE_LIVE, NW_CAT_NETWORK, host_id, labels);

        make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "network.rx_dropped_total");
        emit(out, sid, cur.timestamp_utc, session_id,
             "network.rx_dropped_total", (double)cur.rx_dropped, "count",
             NW_SCOPE_LIVE, NW_CAT_NETWORK, host_id, labels);

        make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "network.tx_dropped_total");
        emit(out, sid, cur.timestamp_utc, session_id,
             "network.tx_dropped_total", (double)cur.tx_dropped, "count",
             NW_SCOPE_LIVE, NW_CAT_NETWORK, host_id, labels);

        /* Rates (only if available) */
        if (cur.rate_avail == NW_AVAILABLE) {
            make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "network.rx_bytes_per_s");
            emit(out, sid, cur.timestamp_utc, session_id,
                 "network.rx_bytes_per_s", cur.rx_bytes_per_s, "bytes/s",
                 NW_SCOPE_LIVE, NW_CAT_NETWORK, host_id, labels);

            make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "network.tx_bytes_per_s");
            emit(out, sid, cur.timestamp_utc, session_id,
                 "network.tx_bytes_per_s", cur.tx_bytes_per_s, "bytes/s",
                 NW_SCOPE_LIVE, NW_CAT_NETWORK, host_id, labels);

            make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "network.rx_bits_per_s");
            emit(out, sid, cur.timestamp_utc, session_id,
                 "network.rx_bits_per_s", cur.rx_bits_per_s, "bits/s",
                 NW_SCOPE_LIVE, NW_CAT_NETWORK, host_id, labels);

            make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "network.tx_bits_per_s");
            emit(out, sid, cur.timestamp_utc, session_id,
                 "network.tx_bits_per_s", cur.tx_bits_per_s, "bits/s",
                 NW_SCOPE_LIVE, NW_CAT_NETWORK, host_id, labels);
        }
    }
}

/* ── disk ────────────────────────────────────────────────────────────── */
static const nw_disk_sample_t *find_prev_disk(const char *dev,
                                               const nw_disk_sample_t *prev, int pc) {
    for (int i = 0; i < pc; i++)
        if (strcmp(prev[i].device, dev) == 0) return &prev[i];
    return NULL;
}

void output_disk(FILE *out, const nw_disk_sample_t *arr, int count,
                 const nw_disk_sample_t *prev_arr, int prev_count,
                 const char *session_id, const char *host_id) {
    for (int i = 0; i < count; i++) {
        nw_disk_sample_t cur = arr[i];
        char labels[128];
        snprintf(labels, sizeof(labels), "\"device\":\"%s\"", cur.device);

        if (prev_arr) {
            const nw_disk_sample_t *pv = find_prev_disk(cur.device, prev_arr, prev_count);
            if (pv) rate_disk(pv, &cur);
        }

        char sid[64];
        make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "disk.reads_total");
        emit(out, sid, cur.timestamp_utc, session_id,
             "disk.reads_completed_total", (double)cur.reads_completed, "count",
             NW_SCOPE_LIVE, NW_CAT_DISK, host_id, labels);

        make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "disk.writes_total");
        emit(out, sid, cur.timestamp_utc, session_id,
             "disk.writes_completed_total", (double)cur.writes_completed, "count",
             NW_SCOPE_LIVE, NW_CAT_DISK, host_id, labels);

        make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "disk.read_bytes_total");
        emit(out, sid, cur.timestamp_utc, session_id,
             "disk.read_bytes_total", (double)cur.read_bytes, "bytes",
             NW_SCOPE_LIVE, NW_CAT_DISK, host_id, labels);

        make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "disk.write_bytes_total");
        emit(out, sid, cur.timestamp_utc, session_id,
             "disk.write_bytes_total", (double)cur.write_bytes, "bytes",
             NW_SCOPE_LIVE, NW_CAT_DISK, host_id, labels);

        if (cur.rate_avail == NW_AVAILABLE) {
            make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "disk.read_bytes_per_s");
            emit(out, sid, cur.timestamp_utc, session_id,
                 "disk.read_bytes_per_s", cur.read_bytes_per_s, "bytes/s",
                 NW_SCOPE_LIVE, NW_CAT_DISK, host_id, labels);

            make_sample_id(sid, sizeof(sid), cur.timestamp_utc, "disk.write_bytes_per_s");
            emit(out, sid, cur.timestamp_utc, session_id,
                 "disk.write_bytes_per_s", cur.write_bytes_per_s, "bytes/s",
                 NW_SCOPE_LIVE, NW_CAT_DISK, host_id, labels);
        }
    }
}
