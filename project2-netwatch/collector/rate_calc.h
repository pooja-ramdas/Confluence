/**
 * rate_calc.h — Rate calculation from successive cumulative counter samples.
 * Handles first-sample, counter resets, and monotonic elapsed time.
 */
#pragma once
#ifndef RATE_CALC_H
#define RATE_CALC_H

#include "netwatch.h"
#include <stdbool.h>

/**
 * Compute CPU utilization from two successive system samples.
 * Sets prev->cpu_util_pct and prev->cpu_util_avail = NW_AVAILABLE.
 * Returns false if either sample is invalid or delta is zero.
 */
bool rate_cpu_util(const nw_system_sample_t *prev, const nw_system_sample_t *cur,
                   double *out_pct);

/**
 * Compute per-process CPU utilization from two successive process samples.
 * Returns false if first sample.
 */
bool rate_process_cpu(const nw_process_sample_t *prev, const nw_process_sample_t *cur,
                      double *out_pct);

/**
 * Compute network interface rates from two successive net samples.
 * Populates out_* fields in cur (modifies via pointer cast — caller owns cur).
 * Returns false if first sample or counter reset.
 */
bool rate_net(const nw_net_sample_t *prev, nw_net_sample_t *cur);

/**
 * Compute disk I/O rates from two successive disk samples.
 */
bool rate_disk(const nw_disk_sample_t *prev, nw_disk_sample_t *cur);

/**
 * Detect counter reset: returns true if cur < prev (wrap/reset).
 */
static inline bool counter_reset(uint64_t prev_val, uint64_t cur_val) {
    return cur_val < prev_val;
}

#endif /* RATE_CALC_H */
