#ifndef CALLTRACE_MEM_TRACKER_H
#define CALLTRACE_MEM_TRACKER_H

#include "internal.h"
#include "ring_buffer.h"

#define CT_MEM_HASH_BUCKETS 4096
#define CT_TOMBSTONE_CAPACITY 8192

typedef struct ct_alloc_node {
    void                 *ptr;
    size_t                size;
    char                  file[128];
    int                   line;
    uint64_t              timestamp_us;
    char                  event_id[40];
    struct ct_alloc_node *next;
} ct_alloc_node_t;

typedef struct {
    void    *ptr;
    uint64_t freed_timestamp_us;
    char     freed_file[128];
    int      freed_line;
} ct_tombstone_t;

typedef struct {
    ct_alloc_node_t   *buckets[CT_MEM_HASH_BUCKETS];
    ct_tombstone_t     tombstones[CT_TOMBSTONE_CAPACITY];
    size_t             tombstone_head;
    size_t             tombstone_count;
    ct_mem_stats_t     stats;
    ct_mutex_t         lock;
} ct_mem_tracker_t;

int   ct_mem_tracker_init(ct_mem_tracker_t *tracker);
void *ct_mem_track_malloc(ct_mem_tracker_t *tracker, ct_event_buffer_t *buf, size_t size, const char *file, int line);
void *ct_mem_track_calloc(ct_mem_tracker_t *tracker, ct_event_buffer_t *buf, size_t nmemb, size_t size, const char *file, int line);
void *ct_mem_track_realloc(ct_mem_tracker_t *tracker, ct_event_buffer_t *buf, void *ptr, size_t size, const char *file, int line);
void  ct_mem_track_free(ct_mem_tracker_t *tracker, ct_event_buffer_t *buf, void *ptr, const char *file, int line);
int   ct_mem_tracker_get_stats(ct_mem_tracker_t *tracker, ct_mem_stats_t *out_stats);
size_t ct_mem_tracker_dump_leaks(ct_mem_tracker_t *tracker, ct_event_buffer_t *buf);
void  ct_mem_tracker_destroy(ct_mem_tracker_t *tracker);

#endif /* CALLTRACE_MEM_TRACKER_H */
