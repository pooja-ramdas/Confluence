# Confluence API Reference

## 1. CallTrace-C Native C API (`calltrace.h`)

### Core Initialization & Lifecycle
```c
int  ct_init(const ct_config_t *config);
void ct_enter(const char *func_name, const char *file, int line, uint64_t timeout_ms);
void ct_exit(const char *func_name, const char *file, int line);
void ct_log(ct_log_level_t level, const char *file, int line, int error_code, const char *fmt, ...);
int  ct_export_json(const char *destination_file);
void ct_shutdown(void);
```

### Memory Tracking API
```c
void *ct_malloc(size_t size, const char *file, int line);
void *ct_calloc(size_t nmemb, size_t size, const char *file, int line);
void *ct_realloc(void *ptr, size_t size, const char *file, int line);
void  ct_free(void *ptr, const char *file, int line);
int   ct_get_memory_stats(ct_mem_stats_t *out_stats);
```

### Diagnostics & Bounds Checking API
```c
int  ct_get_callstack(ct_callstack_t *out_stack);
int  ct_get_native_backtrace(void **buffer, int max_frames, char ***symbols_out);
int  ct_check_bounds(const void *array_base, size_t elem_size, size_t num_elems, size_t access_index, const char *var_name, const char *file, int line);
void ct_record_var_metadata(const char *var_name, const char *type_name, const char *value_repr, const char *file, int line);
```

### Convenience Macros
- `CT_ENTER(func)`
- `CT_ENTER_TIMEOUT(func, ms)`
- `CT_EXIT(func)`
- `CT_LOG_I(...)`, `CT_LOG_W(...)`, `CT_LOG_E(code, ...)`
- `CT_MALLOC(sz)`, `CT_CALLOC(n, sz)`, `CT_REALLOC(ptr, sz)`, `CT_FREE(ptr)`
- `CT_CHECK_BOUNDS(arr, idx)`
- `CT_RECORD_VAR(var, type, val_str)`

---

## 2. Confluence REST API (`FastAPI`)

| Method | Endpoint | Description | Auth Required |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Service health status. | No |
| `GET` | `/ready` | Database connection readiness. | No |
| `POST` | `/api/v1/traces/ingest` | Ingest batch of JSONL trace events. | **Yes** (`Bearer` or `X-API-Key`) |
| `GET` | `/api/v1/traces/sessions` | List recorded trace sessions with pagination. | No |
| `GET` | `/api/v1/traces/sessions/{id}` | Retrieve metadata for a single session. | No |
| `GET` | `/api/v1/traces/sessions/{id}/events` | Retrieve raw trace events for a session. | No |
| `GET` | `/api/v1/traces/sessions/{id}/call-tree` | Reconstruct hierarchical call tree for session. | No |
| `GET` | `/api/v1/traces/sessions/{id}/memory-stats`| Extract memory lifecycles and leaks. | No |
| `POST` | `/api/v1/rca/analyze` | Trigger root-cause investigation for session. | No |
| `GET` | `/api/v1/rca/{id}` | Retrieve computed investigation report. | No |
| `GET` | `/api/v1/reports/{session_id}` | Consolidated diagnostic report. | No |
