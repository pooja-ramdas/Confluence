#include "ring_buffer.h"

int ct_buffer_init(ct_event_buffer_t *buf, const char *output_path, size_t capacity, bool auto_flush) {
    if (!buf) return CT_ERR_INVALID_ARG;
    if (capacity == 0) capacity = 65536;

    memset(buf, 0, sizeof(*buf));
    buf->capacity = capacity;
    buf->auto_flush = auto_flush;
    ct_mutex_init(&buf->lock);

    buf->events = (ct_raw_event_t *)calloc(capacity, sizeof(ct_raw_event_t));
    if (!buf->events) {
        return CT_ERR_ALLOC_FAILED;
    }

    if (output_path && strlen(output_path) > 0) {
        strncpy(buf->output_path, output_path, sizeof(buf->output_path) - 1);
        buf->out_file = fopen(output_path, "a+");
        if (!buf->out_file) {
            fprintf(stderr, "[CallTrace] Warning: unable to open output trace file '%s'\n", output_path);
        }
    }

    return CT_OK;
}

int ct_buffer_push(ct_event_buffer_t *buf, const char *json_line) {
    if (!buf || !json_line) return CT_ERR_INVALID_ARG;

    ct_mutex_lock(&buf->lock);

    /* If direct file writing is active, stream to file directly */
    if (buf->out_file) {
        fputs(json_line, buf->out_file);
        fputc('\n', buf->out_file);
        if (buf->auto_flush) {
            fflush(buf->out_file);
        }
    }

    /* Store in circular buffer */
    if (buf->count >= buf->capacity) {
        /* Drop oldest element */
        if (buf->events[buf->head].json_payload) {
            free(buf->events[buf->head].json_payload);
            buf->events[buf->head].json_payload = NULL;
        }
        buf->head = (buf->head + 1) % buf->capacity;
        buf->count--;
        buf->dropped_count++;
    }

    size_t len = strlen(json_line);
    char *copy = (char *)malloc(len + 1);
    if (copy) {
        memcpy(copy, json_line, len + 1);
        buf->events[buf->tail].json_payload = copy;
        buf->events[buf->tail].length = len;
        buf->tail = (buf->tail + 1) % buf->capacity;
        buf->count++;
    } else {
        buf->dropped_count++;
    }

    ct_mutex_unlock(&buf->lock);
    return CT_OK;
}

int ct_buffer_flush(ct_event_buffer_t *buf) {
    if (!buf) return CT_ERR_INVALID_ARG;
    ct_mutex_lock(&buf->lock);
    if (buf->out_file) {
        fflush(buf->out_file);
    }
    ct_mutex_unlock(&buf->lock);
    return CT_OK;
}

int ct_buffer_export(ct_event_buffer_t *buf, const char *dest_path) {
    if (!buf || !dest_path) return CT_ERR_INVALID_ARG;

    ct_mutex_lock(&buf->lock);
    FILE *dest = fopen(dest_path, "w");
    if (!dest) {
        ct_mutex_unlock(&buf->lock);
        return CT_ERR_INVALID_ARG;
    }

    size_t idx = buf->head;
    for (size_t i = 0; i < buf->count; i++) {
        if (buf->events[idx].json_payload) {
            fputs(buf->events[idx].json_payload, dest);
            fputc('\n', dest);
        }
        idx = (idx + 1) % buf->capacity;
    }

    fclose(dest);
    ct_mutex_unlock(&buf->lock);
    return CT_OK;
}

void ct_buffer_destroy(ct_event_buffer_t *buf) {
    if (!buf) return;
    ct_mutex_lock(&buf->lock);

    if (buf->out_file) {
        fflush(buf->out_file);
        fclose(buf->out_file);
        buf->out_file = NULL;
    }

    if (buf->events) {
        for (size_t i = 0; i < buf->capacity; i++) {
            if (buf->events[i].json_payload) {
                free(buf->events[i].json_payload);
                buf->events[i].json_payload = NULL;
            }
        }
        free(buf->events);
        buf->events = NULL;
    }

    ct_mutex_unlock(&buf->lock);
    ct_mutex_destroy(&buf->lock);
}
