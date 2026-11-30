/**
 * rate_calc.c — Rate calculation from successive cumulative counter samples.
 */
#include <unistd.h>
#include <string.h>
#include "rate_calc.h"

/* Convert monotonic ns delta to seconds */
static double ns_to_s(int64_t prev_ns, int64_t cur_ns) {
    return (double)(cur_ns - prev_ns) / 1e9;
}

bool rate_cpu_util(const nw_system_sample_t *prev, const nw_system_sample_t *cur,
                   double *out_pct) {
    if (!prev || !cur) return false;

    double dt = ns_to_s(prev->monotonic_ns, cur->monotonic_ns);
    if (dt <= 0.0) return false;

    /* Total CPU ticks in both samples */
    uint64_t prev_total = prev->cpu_user + prev->cpu_nice + prev->cpu_system +
                          prev->cpu_idle + prev->cpu_iowait + prev->cpu_irq +
                          prev->cpu_softirq + prev->cpu_steal;
    uint64_t cur_total  = cur->cpu_user  + cur->cpu_nice  + cur->cpu_system  +
                          cur->cpu_idle  + cur->cpu_iowait + cur->cpu_irq    +
                          cur->cpu_softirq + cur->cpu_steal;

    uint64_t delta_total = cur_total - prev_total;
    if (delta_total == 0) { *out_pct = 0.0; return true; }

    /* Counter reset detection */
    if (cur_total < prev_total) return false;

    uint64_t delta_idle  = cur->cpu_idle  - prev->cpu_idle;
    uint64_t delta_iowait = cur->cpu_iowait - prev->cpu_iowait;

    /* Handle possible iowait counter reset separately */
    if (cur->cpu_idle < prev->cpu_idle) return false;

    uint64_t delta_active = delta_total - delta_idle - delta_iowait;
    *out_pct = 100.0 * (double)delta_active / (double)delta_total;
    if (*out_pct < 0.0) *out_pct = 0.0;
    if (*out_pct > 100.0) *out_pct = 100.0;
    return true;
}

bool rate_process_cpu(const nw_process_sample_t *prev, const nw_process_sample_t *cur,
                      double *out_pct) {
    if (!prev || !cur) return false;
    if (prev->pid != cur->pid) return false; /* PID reuse guard */

    double dt = ns_to_s(prev->monotonic_ns, cur->monotonic_ns);
    if (dt <= 0.0) return false;

    long hz = sysconf(_SC_CLK_TCK);
    if (hz <= 0) hz = 100;

    uint64_t prev_ticks = prev->utime_ticks + prev->stime_ticks;
    uint64_t cur_ticks  = cur->utime_ticks  + cur->stime_ticks;

    /* Counter reset / PID reuse detection */
    if (cur_ticks < prev_ticks) return false;

    double delta_ticks = (double)(cur_ticks - prev_ticks);
    *out_pct = 100.0 * (delta_ticks / hz) / dt;
    if (*out_pct < 0.0) *out_pct = 0.0;
    /* Clamp to num_cpus * 100 — don't clamp here, let caller decide */
    return true;
}

bool rate_net(const nw_net_sample_t *prev, nw_net_sample_t *cur) {
    if (!prev || !cur) return false;
    if (strcmp(prev->interface, cur->interface) != 0) return false;

    double dt = ns_to_s(prev->monotonic_ns, cur->monotonic_ns);
    if (dt <= 0.0) return false;

    /* Counter reset detection (32-bit counters on some kernels wrap) */
    if (counter_reset(prev->rx_bytes, cur->rx_bytes) ||
        counter_reset(prev->tx_bytes, cur->tx_bytes)) {
        cur->rate_avail = NW_UNAVAILABLE;
        return false;
    }

    uint64_t rx_delta = cur->rx_bytes - prev->rx_bytes;
    uint64_t tx_delta = cur->tx_bytes - prev->tx_bytes;

    cur->rx_bytes_per_s = (double)rx_delta / dt;
    cur->tx_bytes_per_s = (double)tx_delta / dt;
    cur->rx_bits_per_s  = cur->rx_bytes_per_s * 8.0;
    cur->tx_bits_per_s  = cur->tx_bytes_per_s * 8.0;
    cur->rate_avail     = NW_AVAILABLE;
    return true;
}

bool rate_disk(const nw_disk_sample_t *prev, nw_disk_sample_t *cur) {
    if (!prev || !cur) return false;
    if (strcmp(prev->device, cur->device) != 0) return false;

    double dt = ns_to_s(prev->monotonic_ns, cur->monotonic_ns);
    if (dt <= 0.0) return false;

    if (counter_reset(prev->read_bytes, cur->read_bytes) ||
        counter_reset(prev->write_bytes, cur->write_bytes)) {
        cur->rate_avail = NW_UNAVAILABLE;
        return false;
    }

    uint64_t rd_delta = cur->read_bytes  - prev->read_bytes;
    uint64_t wr_delta = cur->write_bytes - prev->write_bytes;
    cur->read_bytes_per_s  = (double)rd_delta / dt;
    cur->write_bytes_per_s = (double)wr_delta / dt;
    cur->rate_avail = NW_AVAILABLE;
    return true;
}
