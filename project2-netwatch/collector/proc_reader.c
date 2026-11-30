/**
 * proc_reader.c — Linux /proc filesystem reader for NetWatch.
 * Target: Linux x86-64 (WSL2). Reads /proc to avoid ptrace.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
#include <dirent.h>
#include <sys/types.h>
#include <stdint.h>
#include <inttypes.h>
#include <ctype.h>

#include "proc_reader.h"

/* ── helpers ─────────────────────────────────────────────────────────── */

int64_t proc_monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

void proc_utc_timestamp(char *buf, size_t len) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm;
    gmtime_r(&ts.tv_sec, &tm);
    snprintf(buf, len, "%04d-%02d-%02dT%02d:%02d:%02d.%06ldZ",
             tm.tm_year+1900, tm.tm_mon+1, tm.tm_mday,
             tm.tm_hour, tm.tm_min, tm.tm_sec,
             ts.tv_nsec / 1000L);
}

/* Read a whole file into static buffer; returns pointer or NULL */
static const char *read_proc_file(const char *path) {
    static __thread char buf[65536];
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    size_t n = fread(buf, 1, sizeof(buf)-1, f);
    buf[n] = '\0';
    fclose(f);
    return buf;
}

/* ── /proc/stat ──────────────────────────────────────────────────────── */
static int parse_proc_stat(nw_system_sample_t *out) {
    const char *buf = read_proc_file("/proc/stat");
    if (!buf) return -1;
    unsigned long long user, nice, system, idle, iowait, irq, softirq, steal;
    if (sscanf(buf, "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
               &user, &nice, &system, &idle, &iowait, &irq, &softirq, &steal) < 4)
        return -1;
    out->cpu_user    = (uint64_t)user;
    out->cpu_nice    = (uint64_t)nice;
    out->cpu_system  = (uint64_t)system;
    out->cpu_idle    = (uint64_t)idle;
    out->cpu_iowait  = (uint64_t)iowait;
    out->cpu_irq     = (uint64_t)irq;
    out->cpu_softirq = (uint64_t)softirq;
    out->cpu_steal   = (uint64_t)steal;
    return 0;
}

/* ── /proc/meminfo ───────────────────────────────────────────────────── */
static int parse_proc_meminfo(nw_system_sample_t *out) {
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f) return -1;

    char key[64];
    long long val;
    char unit[8];
    int found = 0;

    out->mem_total_bytes = -1;
    out->mem_available_bytes = -1;
    out->swap_total_bytes = -1;
    out->swap_free_bytes = -1;

    while (fscanf(f, "%63s %lld %7s\n", key, &val, unit) >= 2) {
        long long bytes = val;
        if (strstr(unit, "kB")) bytes = val * 1024LL;
        if (strcmp(key, "MemTotal:") == 0)     { out->mem_total_bytes     = bytes; found++; }
        if (strcmp(key, "MemAvailable:") == 0) { out->mem_available_bytes = bytes; found++; }
        if (strcmp(key, "SwapTotal:") == 0)    { out->swap_total_bytes    = bytes; found++; }
        if (strcmp(key, "SwapFree:") == 0)     { out->swap_free_bytes     = bytes; found++; }
    }
    fclose(f);

    if (out->mem_total_bytes >= 0 && out->mem_available_bytes >= 0)
        out->mem_used_bytes = out->mem_total_bytes - out->mem_available_bytes;
    else
        out->mem_used_bytes = -1;

    return (found >= 2) ? 0 : -1;
}

/* ── /proc/loadavg ───────────────────────────────────────────────────── */
static int parse_proc_loadavg(nw_system_sample_t *out) {
    const char *buf = read_proc_file("/proc/loadavg");
    if (!buf) return -1;
    if (sscanf(buf, "%lf %lf %lf", &out->load_avg_1, &out->load_avg_5, &out->load_avg_15) == 3)
        return 0;
    return -1;
}

/* ── /proc/uptime ────────────────────────────────────────────────────── */
static int parse_proc_uptime(nw_system_sample_t *out) {
    const char *buf = read_proc_file("/proc/uptime");
    if (!buf) return -1;
    if (sscanf(buf, "%lf", &out->uptime_s) == 1) return 0;
    return -1;
}

/* ── public: system ─────────────────────────────────────────────────── */
int proc_read_system(nw_system_sample_t *out) {
    memset(out, 0, sizeof(*out));
    out->monotonic_ns  = proc_monotonic_ns();
    out->cpu_util_avail = NW_UNAVAILABLE; /* set to AVAILABLE by rate_calc after diff */
    proc_utc_timestamp(out->timestamp_utc, sizeof(out->timestamp_utc));

    int rc = 0;
    if (parse_proc_stat(out) != 0) rc = -1;
    out->mem_avail    = (parse_proc_meminfo(out) == 0) ? NW_AVAILABLE : NW_UNAVAILABLE;
    out->load_avail   = (parse_proc_loadavg(out) == 0) ? NW_AVAILABLE : NW_UNAVAILABLE;
    out->uptime_avail = (parse_proc_uptime(out)  == 0) ? NW_AVAILABLE : NW_UNAVAILABLE;
    return rc;
}

/* ── /proc/PID/stat ──────────────────────────────────────────────────── */
static int parse_pid_stat(int pid, nw_process_sample_t *out) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE *f = fopen(path, "r");
    if (!f) return (errno == ENOENT) ? NW_NOTFOUND : NW_NOPERM;

    /* Format: pid (comm) state ppid pgroup session tty_nr ... utime stime ... */
    int ipid; char comm[256]; char state;
    /* Read comm which may contain spaces but is wrapped in () */
    if (fscanf(f, "%d (%255[^)]) %c", &ipid, comm, &state) < 3) {
        fclose(f); return -1;
    }
    out->pid = ipid;
    strncpy(out->comm, comm, sizeof(out->comm)-1);
    out->state = state;

    /* Skip to field 14 (utime) — 11 fields after state */
    long long ppid, pgrp, session, tty_nr, tpgid, flags, minflt, cminflt, majflt, cmajflt;
    unsigned long long utime, stime;
    long long cutime, cstime, priority, nice_val, num_threads, itrealvalue;
    unsigned long long starttime;
    unsigned long long vsize;
    long rss;

    if (fscanf(f, "%lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %llu %llu %lld %lld %lld %lld %lld %lld %llu %llu %ld",
               &ppid, &pgrp, &session, &tty_nr, &tpgid, &flags,
               &minflt, &cminflt, &majflt, &cmajflt,
               &utime, &stime, &cutime, &cstime,
               &priority, &nice_val, &num_threads, &itrealvalue,
               &starttime, &vsize, &rss) < 21) {
        fclose(f); return -1;
    }
    fclose(f);

    out->utime_ticks = (uint64_t)utime;
    out->stime_ticks = (uint64_t)stime;
    out->threads     = num_threads;
    out->threads_avail = NW_AVAILABLE;
    out->virt_bytes  = (int64_t)vsize;

    long page_size = sysconf(_SC_PAGESIZE);
    out->rss_bytes  = (int64_t)rss * page_size;
    out->mem_avail  = NW_AVAILABLE;

    /* Runtime: uptime - starttime/HZ */
    double uptime_s = 0;
    const char *upbuf = read_proc_file("/proc/uptime");
    if (upbuf) sscanf(upbuf, "%lf", &uptime_s);
    long hz = sysconf(_SC_CLK_TCK);
    if (hz <= 0) hz = 100;
    out->runtime_s = uptime_s - ((double)starttime / hz);
    out->runtime_avail = NW_AVAILABLE;

    out->cpu_util_avail = NW_UNAVAILABLE; /* needs diff */
    return NW_AVAILABLE;
}

/* ── /proc/PID/status ────────────────────────────────────────────────── */
static int parse_pid_status(int pid, nw_process_sample_t *out) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    FILE *f = fopen(path, "r");
    if (!f) return NW_NOPERM;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "Threads:", 8) == 0) {
            long long th = 1;
            sscanf(line + 8, "%lld", &th);
            out->threads = (int64_t)th;
            out->threads_avail = NW_AVAILABLE;
        }
    }
    fclose(f);
    return NW_AVAILABLE;
}

/* ── /proc/PID/io ────────────────────────────────────────────────────── */
static int parse_pid_io(int pid, nw_process_sample_t *out) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/io", pid);
    FILE *f = fopen(path, "r");
    if (!f) {
        out->io_avail = NW_NOPERM;
        return NW_NOPERM;
    }
    char key[64]; long long val;
    out->read_bytes = -1; out->write_bytes = -1;
    out->read_ops   = -1; out->write_ops   = -1;
    while (fscanf(f, "%63s %lld\n", key, &val) == 2) {
        if (strcmp(key, "read_bytes:") == 0)    out->read_bytes  = val;
        if (strcmp(key, "write_bytes:") == 0)   out->write_bytes = val;
        if (strcmp(key, "syscr:") == 0)         out->read_ops    = val;
        if (strcmp(key, "syscw:") == 0)         out->write_ops   = val;
    }
    fclose(f);
    out->io_avail = NW_AVAILABLE;
    return NW_AVAILABLE;
}

/* ── /proc/PID/fd count ──────────────────────────────────────────────── */
static int parse_pid_fd_count(int pid, nw_process_sample_t *out) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/fd", pid);
    DIR *d = opendir(path);
    if (!d) { out->fd_avail = NW_NOPERM; return NW_NOPERM; }
    int count = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.') count++;
    }
    closedir(d);
    out->fd_count = count;
    out->fd_avail = NW_AVAILABLE;
    return NW_AVAILABLE;
}

/* ── public: process ─────────────────────────────────────────────────── */
int proc_read_process(int pid, nw_process_sample_t *out) {
    memset(out, 0, sizeof(*out));
    out->monotonic_ns = proc_monotonic_ns();
    proc_utc_timestamp(out->timestamp_utc, sizeof(out->timestamp_utc));

    int rc = parse_pid_stat(pid, out);
    if (rc == NW_NOTFOUND) return NW_NOTFOUND;

    parse_pid_status(pid, out);
    parse_pid_io(pid, out);
    parse_pid_fd_count(pid, out);
    return NW_AVAILABLE;
}

/* ── /proc/net/dev ───────────────────────────────────────────────────── */
int proc_read_network(const char *iface_filter, nw_net_sample_t *out_arr, int max_ifaces) {
    FILE *f = fopen("/proc/net/dev", "r");
    if (!f) return 0;

    /* Skip 2 header lines */
    char line[512];
    fgets(line, sizeof(line), f);
    fgets(line, sizeof(line), f);

    int count = 0;
    int64_t now = proc_monotonic_ns();
    char ts[32]; proc_utc_timestamp(ts, sizeof(ts));

    while (fgets(line, sizeof(line), f) && count < max_ifaces) {
        char iface[64];
        unsigned long long rx_b, rx_p, rx_e, rx_d, rx_f, rx_c, rx_x, rx_m;
        unsigned long long tx_b, tx_p, tx_e, tx_d, tx_f, tx_c, tx_x, tx_m;

        /* Format: "  iface: rx_bytes packets errs drop fifo frame compressed multicast tx_bytes ..." */
        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = '\0';
        char *ifp = line;
        while (isspace((unsigned char)*ifp)) ifp++;
        strncpy(iface, ifp, sizeof(iface)-1);
        iface[sizeof(iface)-1] = '\0';

        if (sscanf(colon+1, "%llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
                   &rx_b, &rx_p, &rx_e, &rx_d, &rx_f, &rx_c, &rx_x, &rx_m,
                   &tx_b, &tx_p, &tx_e, &tx_d, &tx_f, &tx_c, &tx_x, &tx_m) < 16)
            continue;

        /* Filter */
        if (iface_filter && iface_filter[0] != '\0' && strcmp(iface, iface_filter) != 0)
            continue;
        /* Skip loopback when collecting all */
        if (strcmp(iface, "lo") == 0 && (!iface_filter || iface_filter[0] == '\0'))
            continue;

        nw_net_sample_t *s = &out_arr[count++];
        memset(s, 0, sizeof(*s));
        s->monotonic_ns = now;
        memcpy(s->timestamp_utc, ts, sizeof(s->timestamp_utc));
        strncpy(s->interface, iface, sizeof(s->interface)-1);
        s->rx_bytes   = (uint64_t)rx_b;
        s->tx_bytes   = (uint64_t)tx_b;
        s->rx_packets = (uint64_t)rx_p;
        s->tx_packets = (uint64_t)tx_p;
        s->rx_errors  = (uint64_t)rx_e;
        s->tx_errors  = (uint64_t)tx_e;
        s->rx_dropped = (uint64_t)rx_d;
        s->tx_dropped = (uint64_t)tx_d;
        s->rate_avail = NW_UNAVAILABLE; /* set by rate_calc */
    }
    fclose(f);
    return count;
}

/* ── /proc/diskstats ─────────────────────────────────────────────────── */
int proc_read_disk(nw_disk_sample_t *out_arr, int max_devs) {
    FILE *f = fopen("/proc/diskstats", "r");
    if (!f) return 0;

    char line[256];
    int count = 0;
    int64_t now = proc_monotonic_ns();
    char ts[32]; proc_utc_timestamp(ts, sizeof(ts));

    while (fgets(line, sizeof(line), f) && count < max_devs) {
        int major, minor;
        char dev[64];
        unsigned long long rd_ios, rd_merges, rd_sectors, rd_ticks;
        unsigned long long wr_ios, wr_merges, wr_sectors, wr_ticks;
        unsigned long long in_flight, io_ticks, time_in_queue;

        if (sscanf(line, "%d %d %63s %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
                   &major, &minor, dev,
                   &rd_ios, &rd_merges, &rd_sectors, &rd_ticks,
                   &wr_ios, &wr_merges, &wr_sectors, &wr_ticks,
                   &in_flight, &io_ticks, &time_in_queue) < 14)
            continue;

        /* Skip partition entries (minor != 0 for most partitions) and ram/loop */
        if (strncmp(dev, "ram", 3) == 0 || strncmp(dev, "loop", 4) == 0)
            continue;
        /* Only include whole disks (minor == 0) or if no whole disk available */
        if (minor != 0) continue;

        nw_disk_sample_t *s = &out_arr[count++];
        memset(s, 0, sizeof(*s));
        s->monotonic_ns = now;
        memcpy(s->timestamp_utc, ts, sizeof(s->timestamp_utc));
        strncpy(s->device, dev, sizeof(s->device)-1);
        s->reads_completed  = (uint64_t)rd_ios;
        s->writes_completed = (uint64_t)wr_ios;
        s->read_bytes       = (uint64_t)rd_sectors * 512ULL;
        s->write_bytes      = (uint64_t)wr_sectors * 512ULL;
        s->rate_avail       = NW_UNAVAILABLE;
    }
    fclose(f);
    return count;
}
