/**
 * netwatch.h — Public types for the NetWatch native C metrics collector.
 * Linux /proc-based system, process and network telemetry.
 */
#pragma once
#ifndef NETWATCH_H
#define NETWATCH_H

#include <stdint.h>
#include <time.h>
#include <stdbool.h>

/* ── metric availability ─────────────────────────────────────────────── */
#define NW_AVAILABLE    0   /* metric was read successfully */
#define NW_UNAVAILABLE -1   /* metric not available on this kernel/config */
#define NW_NOPERM      -2   /* insufficient permissions */
#define NW_NOTFOUND    -3   /* PID no longer exists */

/* ── sampling configuration ─────────────────────────────────────────── */
typedef struct {
    bool    collect_system;
    bool    collect_process;
    bool    collect_network;
    bool    collect_disk;
    int     pid;                /* -1 = no process */
    char    interface[64];      /* "" = all interfaces */
    char    launch_cmd[1024];   /* "" = no launch */
    double  interval_s;         /* seconds between samples */
    double  duration_s;         /* 0 = run until SIGINT */
    char    output_file[512];   /* "" = stdout */
    char    backend_url[512];   /* "" = no upload */
    char    backend_token[256]; /* bearer token */
    int     buffer_max;         /* max offline JSONL lines */
} nw_config_t;

/* ── system sample ───────────────────────────────────────────────────── */
typedef struct {
    /* monotonic timestamp (ns) for rate calculation */
    int64_t  monotonic_ns;
    char     timestamp_utc[32];

    /* CPU — NW_UNAVAILABLE if not computable yet (first sample) */
    double   cpu_util_pct;      /* 0–100 */
    int      cpu_util_avail;    /* NW_AVAILABLE / NW_UNAVAILABLE */

    /* Load averages */
    double   load_avg_1;
    double   load_avg_5;
    double   load_avg_15;
    int      load_avail;

    /* Memory (bytes) */
    int64_t  mem_total_bytes;
    int64_t  mem_available_bytes;
    int64_t  mem_used_bytes;
    int64_t  swap_total_bytes;
    int64_t  swap_free_bytes;
    int      mem_avail;

    /* Uptime (seconds) */
    double   uptime_s;
    int      uptime_avail;

    /* Raw CPU tick counters (for diff) */
    uint64_t cpu_user;
    uint64_t cpu_nice;
    uint64_t cpu_system;
    uint64_t cpu_idle;
    uint64_t cpu_iowait;
    uint64_t cpu_irq;
    uint64_t cpu_softirq;
    uint64_t cpu_steal;
} nw_system_sample_t;

/* ── process sample ─────────────────────────────────────────────────── */
typedef struct {
    int64_t  monotonic_ns;
    char     timestamp_utc[32];

    int      pid;
    char     comm[256];         /* process name */
    char     state;             /* R/S/D/Z/T/t */

    double   cpu_util_pct;
    int      cpu_util_avail;

    int64_t  rss_bytes;
    int64_t  virt_bytes;
    int      mem_avail;

    int64_t  threads;
    int      threads_avail;

    double   runtime_s;
    int      runtime_avail;

    int64_t  read_bytes;
    int64_t  write_bytes;
    int64_t  read_ops;
    int64_t  write_ops;
    int      io_avail;

    int64_t  fd_count;
    int      fd_avail;

    /* Raw for diff */
    uint64_t utime_ticks;
    uint64_t stime_ticks;
} nw_process_sample_t;

/* ── per-interface network sample ───────────────────────────────────── */
typedef struct {
    int64_t  monotonic_ns;
    char     timestamp_utc[32];

    char     interface[64];

    /* Cumulative counters from /proc/net/dev */
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t rx_packets;
    uint64_t tx_packets;
    uint64_t rx_errors;
    uint64_t tx_errors;
    uint64_t rx_dropped;
    uint64_t tx_dropped;

    /* Rates (NW_UNAVAILABLE on first sample) */
    double   rx_bytes_per_s;
    double   tx_bytes_per_s;
    double   rx_bits_per_s;
    double   tx_bits_per_s;
    int      rate_avail;
} nw_net_sample_t;

/* ── disk I/O sample ─────────────────────────────────────────────────── */
typedef struct {
    int64_t  monotonic_ns;
    char     timestamp_utc[32];

    char     device[64];

    uint64_t reads_completed;
    uint64_t writes_completed;
    uint64_t read_bytes;
    uint64_t write_bytes;

    double   read_bytes_per_s;
    double   write_bytes_per_s;
    int      rate_avail;
} nw_disk_sample_t;

#endif /* NETWATCH_H */
