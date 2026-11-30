/**
 * output.h — JSONL output writer for NetWatch samples using MetricSample schema.
 */
#pragma once
#ifndef OUTPUT_H
#define OUTPUT_H

#include <stdio.h>
#include "netwatch.h"

/* Source scope labels */
#define NW_SCOPE_LIVE  "LIVE"
#define NW_SCOPE_DEMO  "DEMO"

/* Metric category labels */
#define NW_CAT_SYSTEM   "SYSTEM"
#define NW_CAT_PROCESS  "PROCESS"
#define NW_CAT_NETWORK  "NETWORK"
#define NW_CAT_DISK     "DISK"

/**
 * Write system sample as JSONL MetricSample records to file.
 * prev may be NULL (first sample); rates are only written if available.
 * session_id identifies the collection session.
 */
void output_system(FILE *out, const nw_system_sample_t *s,
                   const nw_system_sample_t *prev,
                   const char *session_id, const char *host_id);

void output_process(FILE *out, const nw_process_sample_t *s,
                    const nw_process_sample_t *prev,
                    const char *session_id, const char *host_id);

void output_net(FILE *out, const nw_net_sample_t *arr, int count,
                const nw_net_sample_t *prev_arr, int prev_count,
                const char *session_id, const char *host_id);

void output_disk(FILE *out, const nw_disk_sample_t *arr, int count,
                 const nw_disk_sample_t *prev_arr, int prev_count,
                 const char *session_id, const char *host_id);

#endif /* OUTPUT_H */
