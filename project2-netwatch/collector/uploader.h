/**
 * uploader.h — Transmits MetricSample JSONL records to FastAPI backend.
 * Provides bounded in-memory buffering, retry with backoff, and offline JSONL fallback.
 */
#pragma once
#ifndef UPLOADER_H
#define UPLOADER_H

#include <stddef.h>
#include <stdbool.h>

typedef struct {
    char backend_url[512];    /* e.g. http://localhost:8000/api/v2/metrics/ingest */
    char auth_token[256];     /* Bearer token */
    char offline_file[512];   /* Fallback JSONL file path if backend is unreachable */
    int  max_buffer_records;  /* In-memory buffer size before flushing */
    int  timeout_seconds;
} nw_uploader_config_t;

typedef struct nw_uploader nw_uploader_t;

/**
 * Initialize uploader. Returns NULL on allocation failure.
 */
nw_uploader_t *uploader_init(const nw_uploader_config_t *cfg);

/**
 * Queue a JSON formatted MetricSample line to the uploader.
 */
int uploader_push_json(nw_uploader_t *up, const char *json_line);

/**
 * Flush all buffered samples to the backend or fallback file.
 */
int uploader_flush(nw_uploader_t *up);

/**
 * Free resources and flush remaining buffer.
 */
void uploader_destroy(nw_uploader_t *up);

#endif /* UPLOADER_H */
