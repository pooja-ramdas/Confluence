#ifndef CALLTRACE_RING_BUFFER_H
#define CALLTRACE_RING_BUFFER_H

#include "internal.h"

typedef struct {
    char   *json_payload;
    size_t  length;
} ct_raw_event_t;

typedef struct {
    ct_raw_event_t *events;
    size_t          capacity;
    size_t          head;
    size_t          tail;
    size_t          count;
    size_t          dropped_count;
    FILE           *out_file;
    char            output_path[512];
    ct_mutex_t      lock;
    bool            auto_flush;
} ct_event_buffer_t;

int  ct_buffer_init(ct_event_buffer_t *buf, const char *output_path, size_t capacity, bool auto_flush);
int  ct_buffer_push(ct_event_buffer_t *buf, const char *json_line);
int  ct_buffer_flush(ct_event_buffer_t *buf);
int  ct_buffer_export(ct_event_buffer_t *buf, const char *dest_path);
void ct_buffer_destroy(ct_event_buffer_t *buf);

#endif /* CALLTRACE_RING_BUFFER_H */
