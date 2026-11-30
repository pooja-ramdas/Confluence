#include "mem_tracker.h"

extern ct_thread_local bool g_ct_in_tracing;
extern const char *g_ct_session_id;
extern const char *g_ct_environment;
extern const char *g_ct_host_id;
extern _Atomic uint64_t g_ct_sequence_counter;

static inline size_t hash_ptr(const void *ptr) {
    uintptr_t v = (uintptr_t)ptr;
    v = (~v) + (v << 18);
    v = v ^ (v >> 31);
    v = v * 21;
    v = v ^ (v >> 11);
    v = v + (v << 6);
    v = v ^ (v >> 22);
    return (size_t)(v % CT_MEM_HASH_BUCKETS);
}

int ct_mem_tracker_init(ct_mem_tracker_t *tracker) {
    if (!tracker) return CT_ERR_INVALID_ARG;
    memset(tracker, 0, sizeof(*tracker));
    ct_mutex_init(&tracker->lock);
    return CT_OK;
}

static void emit_mem_event(ct_event_buffer_t *buf, const char *event_type, const char *event_id,
                           const void *ptr, size_t size, const char *file, int line,
                           int error_code, const char *msg, uint64_t lifetime_us) {
    if (!buf || g_ct_in_tracing) return;
    g_ct_in_tracing = true;

    char uuid[40];
    if (event_id && strlen(event_id) > 0) {
        strncpy(uuid, event_id, sizeof(uuid) - 1);
        uuid[sizeof(uuid) - 1] = '\0';
    } else {
        ct_generate_uuid_v4(uuid, sizeof(uuid));
    }

    uint64_t ts = ct_get_timestamp_us();
    uint64_t mono = ct_get_monotonic_ns();
    uint32_t pid = ct_get_process_id();
    uint64_t tid = ct_get_thread_id();
    uint64_t seq = ++g_ct_sequence_counter;

    char iso_time[32];
    ct_format_iso8601_utc(ts, iso_time, sizeof(iso_time));

    char line_buf[1024];
    snprintf(line_buf, sizeof(line_buf),
             "{\"schema_version\":\"1.0.0\",\"event_id\":\"%s\",\"session_id\":\"%s\","
             "\"sequence_number\":%" PRIu64 ",\"timestamp_utc\":\"%s\",\"timestamp_us\":%" PRIu64 ","
             "\"monotonic_ns\":%" PRIu64 ",\"pid\":%u,\"tid\":%" PRIu64 ",\"environment\":\"%s\","
             "\"host_id\":\"%s\",\"event_type\":\"%s\",\"payload\":{\"pointer\":\"%p\","
             "\"size\":%zu,\"file\":\"%s\",\"line\":%d,\"error_code\":%d,\"message\":\"%s\","
             "\"lifetime_us\":%" PRIu64 "}}",
             uuid, g_ct_session_id ? g_ct_session_id : "default", seq,
             iso_time, ts, mono, pid, tid,
             g_ct_environment ? g_ct_environment : "unknown",
             g_ct_host_id ? g_ct_host_id : "localhost",
             event_type, ptr, size, file ? file : "", line,
             error_code, msg ? msg : "", lifetime_us);

    ct_buffer_push(buf, line_buf);
    g_ct_in_tracing = false;
}

void *ct_mem_track_malloc(ct_mem_tracker_t *tracker, ct_event_buffer_t *buf, size_t size, const char *file, int line) {
    if (!tracker) return malloc(size);

    void *ptr = malloc(size);
    if (!ptr && size > 0) {
        ct_mutex_lock(&tracker->lock);
        tracker->stats.allocation_failures++;
        ct_mutex_unlock(&tracker->lock);
        emit_mem_event(buf, "MEMORY_ALLOC_FAIL", NULL, NULL, size, file, line,
                       CT_ERR_ALLOC_FAILED, "Allocation failed (out of memory)", 0);
        return NULL;
    }

    if (!ptr) return NULL;

    ct_alloc_node_t *node = (ct_alloc_node_t *)malloc(sizeof(ct_alloc_node_t));
    if (!node) {
        /* Failed to track internal node, return original ptr */
        return ptr;
    }

    node->ptr = ptr;
    node->size = size;
    strncpy(node->file, file ? file : "unknown", sizeof(node->file) - 1);
    node->file[sizeof(node->file) - 1] = '\0';
    node->line = line;
    node->timestamp_us = ct_get_timestamp_us();
    ct_generate_uuid_v4(node->event_id, sizeof(node->event_id));

    size_t bucket = hash_ptr(ptr);

    ct_mutex_lock(&tracker->lock);
    node->next = tracker->buckets[bucket];
    tracker->buckets[bucket] = node;

    tracker->stats.total_allocated_bytes += size;
    tracker->stats.current_outstanding_bytes += size;
    if (tracker->stats.current_outstanding_bytes > tracker->stats.peak_outstanding_bytes) {
        tracker->stats.peak_outstanding_bytes = tracker->stats.current_outstanding_bytes;
    }
    tracker->stats.active_allocation_count++;
    tracker->stats.total_allocation_count++;
    ct_mutex_unlock(&tracker->lock);

    emit_mem_event(buf, "MEMORY_ALLOC", node->event_id, ptr, size, file, line, CT_OK, "Memory allocated", 0);
    return ptr;
}

void *ct_mem_track_calloc(ct_mem_tracker_t *tracker, ct_event_buffer_t *buf, size_t nmemb, size_t size, const char *file, int line) {
    size_t total = nmemb * size;
    void *ptr = ct_mem_track_malloc(tracker, buf, total, file, line);
    if (ptr) {
        memset(ptr, 0, total);
    }
    return ptr;
}

void *ct_mem_track_realloc(ct_mem_tracker_t *tracker, ct_event_buffer_t *buf, void *ptr, size_t size, const char *file, int line) {
    if (!tracker) return realloc(ptr, size);

    if (!ptr) {
        return ct_mem_track_malloc(tracker, buf, size, file, line);
    }
    if (size == 0) {
        ct_mem_track_free(tracker, buf, ptr, file, line);
        return NULL;
    }

    ct_mutex_lock(&tracker->lock);
    size_t bucket = hash_ptr(ptr);
    ct_alloc_node_t **curr = &tracker->buckets[bucket];
    ct_alloc_node_t *found = NULL;

    while (*curr) {
        if ((*curr)->ptr == ptr) {
            found = *curr;
            break;
        }
        curr = &(*curr)->next;
    }

    if (!found) {
        /* Untracked pointer passed to realloc */
        tracker->stats.invalid_free_attempts++;
        ct_mutex_unlock(&tracker->lock);
        emit_mem_event(buf, "INVALID_REALLOC", NULL, ptr, size, file, line,
                       CT_ERR_INVALID_FREE, "Realloc on untracked pointer", 0);
        return NULL;
    }

    size_t old_size = found->size;
    ct_mutex_unlock(&tracker->lock);

    /* Perform realloc */
    void *new_ptr = realloc(ptr, size);
    if (!new_ptr) {
        /* Realloc failed: according to specification, original ptr is untouched */
        ct_mutex_lock(&tracker->lock);
        tracker->stats.allocation_failures++;
        ct_mutex_unlock(&tracker->lock);

        emit_mem_event(buf, "MEMORY_REALLOC_FAIL", NULL, ptr, size, file, line,
                       CT_ERR_ALLOC_FAILED, "Realloc failed; original allocation preserved", 0);
        return NULL;
    }

    ct_mutex_lock(&tracker->lock);
    /* Remove old node from bucket */
    *curr = found->next;

    /* Re-insert with new pointer & new size */
    found->ptr = new_ptr;
    found->size = size;
    strncpy(found->file, file ? file : "unknown", sizeof(found->file) - 1);
    found->line = line;

    size_t new_bucket = hash_ptr(new_ptr);
    found->next = tracker->buckets[new_bucket];
    tracker->buckets[new_bucket] = found;

    if (size > old_size) {
        size_t diff = size - old_size;
        tracker->stats.total_allocated_bytes += diff;
        tracker->stats.current_outstanding_bytes += diff;
        if (tracker->stats.current_outstanding_bytes > tracker->stats.peak_outstanding_bytes) {
            tracker->stats.peak_outstanding_bytes = tracker->stats.current_outstanding_bytes;
        }
    } else {
        size_t diff = old_size - size;
        tracker->stats.total_freed_bytes += diff;
        tracker->stats.current_outstanding_bytes -= diff;
    }
    ct_mutex_unlock(&tracker->lock);

    emit_mem_event(buf, "MEMORY_REALLOC", found->event_id, new_ptr, size, file, line,
                   CT_OK, "Memory reallocated", 0);
    return new_ptr;
}

void ct_mem_track_free(ct_mem_tracker_t *tracker, ct_event_buffer_t *buf, void *ptr, const char *file, int line) {
    if (!ptr) return;
    if (!tracker) {
        free(ptr);
        return;
    }

    ct_mutex_lock(&tracker->lock);
    size_t bucket = hash_ptr(ptr);
    ct_alloc_node_t **curr = &tracker->buckets[bucket];
    ct_alloc_node_t *found = NULL;

    while (*curr) {
        if ((*curr)->ptr == ptr) {
            found = *curr;
            *curr = found->next;
            break;
        }
        curr = &(*curr)->next;
    }

    if (found) {
        /* Valid Free */
        size_t freed_size = found->size;
        uint64_t lifetime = ct_get_timestamp_us() - found->timestamp_us;
        char orig_event_id[40];
        strncpy(orig_event_id, found->event_id, sizeof(orig_event_id));

        tracker->stats.total_freed_bytes += freed_size;
        tracker->stats.current_outstanding_bytes -= freed_size;
        tracker->stats.active_allocation_count--;

        /* Store in tombstone ring buffer to detect subsequent double-frees */
        size_t idx = tracker->tombstone_head;
        tracker->tombstones[idx].ptr = ptr;
        tracker->tombstones[idx].freed_timestamp_us = ct_get_timestamp_us();
        strncpy(tracker->tombstones[idx].freed_file, file ? file : "unknown", sizeof(tracker->tombstones[idx].freed_file) - 1);
        tracker->tombstones[idx].freed_line = line;
        tracker->tombstone_head = (idx + 1) % CT_TOMBSTONE_CAPACITY;
        if (tracker->tombstone_count < CT_TOMBSTONE_CAPACITY) {
            tracker->tombstone_count++;
        }

        free(found);
        ct_mutex_unlock(&tracker->lock);

        /* Emit event */
        emit_mem_event(buf, "MEMORY_FREE", orig_event_id, ptr, freed_size, file, line,
                       CT_OK, "Memory freed legitimately", lifetime);

        /* Actual system free */
        free(ptr);
        return;
    }

    /* Not in active table: Check tombstone ring for Double Free */
    bool is_double_free = false;
    for (size_t i = 0; i < tracker->tombstone_count; i++) {
        if (tracker->tombstones[i].ptr == ptr) {
            is_double_free = true;
            break;
        }
    }

    if (is_double_free) {
        tracker->stats.double_free_attempts++;
        ct_mutex_unlock(&tracker->lock);

        emit_mem_event(buf, "DOUBLE_FREE_ATTEMPT", NULL, ptr, 0, file, line,
                       CT_ERR_DOUBLE_FREE, "Intercepted double-free attempt", 0);
        /* DO NOT call free(ptr) to preserve process integrity */
        return;
    }

    /* Untracked pointer / invalid free */
    tracker->stats.invalid_free_attempts++;
    ct_mutex_unlock(&tracker->lock);

    emit_mem_event(buf, "INVALID_FREE_ATTEMPT", NULL, ptr, 0, file, line,
                   CT_ERR_INVALID_FREE, "Intercepted invalid free on untracked pointer", 0);
}

int ct_mem_tracker_get_stats(ct_mem_tracker_t *tracker, ct_mem_stats_t *out_stats) {
    if (!tracker || !out_stats) return CT_ERR_INVALID_ARG;
    ct_mutex_lock(&tracker->lock);
    memcpy(out_stats, &tracker->stats, sizeof(ct_mem_stats_t));
    ct_mutex_unlock(&tracker->lock);
    return CT_OK;
}

size_t ct_mem_tracker_dump_leaks(ct_mem_tracker_t *tracker, ct_event_buffer_t *buf) {
    if (!tracker) return 0;
    ct_mutex_lock(&tracker->lock);

    size_t leaks = 0;
    uint64_t now = ct_get_timestamp_us();

    for (size_t i = 0; i < CT_MEM_HASH_BUCKETS; i++) {
        ct_alloc_node_t *node = tracker->buckets[i];
        while (node) {
            leaks++;
            uint64_t lifetime = now - node->timestamp_us;
            emit_mem_event(buf, "MEMORY_LEAK", node->event_id, node->ptr, node->size,
                           node->file, node->line, CT_ERR_MEM_LEAK, "Tracked memory leak detected at shutdown", lifetime);
            node = node->next;
        }
    }

    ct_mutex_unlock(&tracker->lock);
    return leaks;
}

void ct_mem_tracker_destroy(ct_mem_tracker_t *tracker) {
    if (!tracker) return;
    ct_mutex_lock(&tracker->lock);

    for (size_t i = 0; i < CT_MEM_HASH_BUCKETS; i++) {
        ct_alloc_node_t *node = tracker->buckets[i];
        while (node) {
            ct_alloc_node_t *tmp = node;
            node = node->next;
            free(tmp->ptr); /* Cleanup leaked memory */
            free(tmp);
        }
        tracker->buckets[i] = NULL;
    }

    ct_mutex_unlock(&tracker->lock);
    ct_mutex_destroy(&tracker->lock);
}
