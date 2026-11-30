/**
 * proc_reader.h — Linux /proc filesystem reader for NetWatch.
 */
#pragma once
#ifndef PROC_READER_H
#define PROC_READER_H

#include "netwatch.h"

/**
 * Read a complete system snapshot from /proc/stat, /proc/meminfo,
 * /proc/loadavg, /proc/uptime. Returns 0 on success.
 */
int proc_read_system(nw_system_sample_t *out);

/**
 * Read a process snapshot from /proc/PID/stat, /proc/PID/status,
 * /proc/PID/io for the given pid. Returns NW_NOTFOUND if the pid
 * no longer exists, NW_NOPERM if io is unreadable.
 */
int proc_read_process(int pid, nw_process_sample_t *out);

/**
 * Read all interfaces from /proc/net/dev. Returns the count written
 * into out_arr (up to max_ifaces). Pass interface="" for all.
 */
int proc_read_network(const char *interface, nw_net_sample_t *out_arr, int max_ifaces);

/**
 * Read disk I/O counters from /proc/diskstats.
 * Returns count written into out_arr (up to max_devs).
 */
int proc_read_disk(nw_disk_sample_t *out_arr, int max_devs);

/** Return monotonic ns */
int64_t proc_monotonic_ns(void);

/** Fill timestamp_utc in ISO-8601 UTC */
void proc_utc_timestamp(char *buf, size_t len);

#endif /* PROC_READER_H */
