#include "internal.h"
#include "ring_buffer.h"
#include "mem_tracker.h"

#if defined(__has_include)
  #if __has_include(<execinfo.h>)
    #include <execinfo.h>
    #define HAVE_EXECINFO 1
  #endif
#endif

#if defined(__GNUC__) || defined(__clang__)
    #include <unwind.h>
    #define HAVE_UNWIND 1
#endif

#if defined(__linux__) || defined(__APPLE__)
    #include <dlfcn.h>
#endif

/* Global State */
typedef struct {
    bool              initialized;
    ct_config_t       config;
    char              session_id[64];
    char              environment[64];
    char              host_id[64];
    char              output_path[512];
    ct_event_buffer_t buffer;
    ct_mem_tracker_t  mem_tracker;
    ct_mutex_t        global_lock;
} ct_global_state_t;

static ct_global_state_t g_ct_state = {0};

/* Exported symbols for internal translation units */
ct_thread_local bool g_ct_in_tracing = false;
const char *g_ct_session_id = NULL;
const char *g_ct_environment = NULL;
const char *g_ct_host_id = NULL;
_Atomic uint64_t g_ct_sequence_counter = 0;

/* Thread-local callstack */
static ct_thread_local ct_callstack_t t_callstack = {0};

static void emit_generic_event(const char *event_type, const char *payload_json) {
    if (!g_ct_state.initialized || g_ct_in_tracing) return;
    g_ct_in_tracing = true;

    char uuid[40];
    ct_generate_uuid_v4(uuid, sizeof(uuid));

    uint64_t ts = ct_get_timestamp_us();
    uint64_t mono = ct_get_monotonic_ns();
    uint32_t pid = ct_get_process_id();
    uint64_t tid = ct_get_thread_id();
    uint64_t seq = ++g_ct_sequence_counter;

    char iso_time[32];
    ct_format_iso8601_utc(ts, iso_time, sizeof(iso_time));

    char line_buf[2048];
    snprintf(line_buf, sizeof(line_buf),
             "{\"schema_version\":\"1.0.0\",\"event_id\":\"%s\",\"session_id\":\"%s\","
             "\"sequence_number\":%" PRIu64 ",\"timestamp_utc\":\"%s\",\"timestamp_us\":%" PRIu64 ","
             "\"monotonic_ns\":%" PRIu64 ",\"pid\":%u,\"tid\":%" PRIu64 ",\"environment\":\"%s\","
             "\"host_id\":\"%s\",\"event_type\":\"%s\",\"payload\":%s}",
             uuid, g_ct_session_id, seq, iso_time, ts, mono, pid, tid,
             g_ct_environment, g_ct_host_id, event_type, payload_json);

    ct_buffer_push(&g_ct_state.buffer, line_buf);
    g_ct_in_tracing = false;
}

int ct_init(const ct_config_t *config) {
    if (g_ct_state.initialized) {
        return CT_ERR_ALREADY_INIT;
    }

    memset(&g_ct_state, 0, sizeof(g_ct_state));
    ct_mutex_init(&g_ct_state.global_lock);

    if (config) {
        memcpy(&g_ct_state.config, config, sizeof(ct_config_t));
    }

    /* Session ID */
    if (g_ct_state.config.session_id && strlen(g_ct_state.config.session_id) > 0) {
        strncpy(g_ct_state.session_id, g_ct_state.config.session_id, sizeof(g_ct_state.session_id) - 1);
    } else {
        ct_generate_uuid_v4(g_ct_state.session_id, sizeof(g_ct_state.session_id));
    }
    g_ct_session_id = g_ct_state.session_id;

    /* Environment */
    if (g_ct_state.config.environment && strlen(g_ct_state.config.environment) > 0) {
        strncpy(g_ct_state.environment, g_ct_state.config.environment, sizeof(g_ct_state.environment) - 1);
    } else {
#if defined(__linux__)
        strncpy(g_ct_state.environment, "linux_wsl2", sizeof(g_ct_state.environment) - 1);
#elif defined(_WIN32)
        strncpy(g_ct_state.environment, "windows_host", sizeof(g_ct_state.environment) - 1);
#else
        strncpy(g_ct_state.environment, "generic_posix", sizeof(g_ct_state.environment) - 1);
#endif
    }
    g_ct_environment = g_ct_state.environment;

    /* Host ID */
    if (g_ct_state.config.host_id && strlen(g_ct_state.config.host_id) > 0) {
        strncpy(g_ct_state.host_id, g_ct_state.config.host_id, sizeof(g_ct_state.host_id) - 1);
    } else {
        strncpy(g_ct_state.host_id, "localhost", sizeof(g_ct_state.host_id) - 1);
    }
    g_ct_host_id = g_ct_state.host_id;

    /* Output trace file */
    if (g_ct_state.config.output_path && strlen(g_ct_state.config.output_path) > 0) {
        strncpy(g_ct_state.output_path, g_ct_state.config.output_path, sizeof(g_ct_state.output_path) - 1);
    } else {
        snprintf(g_ct_state.output_path, sizeof(g_ct_state.output_path), "trace-%s.jsonl", g_ct_state.session_id);
    }

    size_t cap = g_ct_state.config.buffer_capacity > 0 ? g_ct_state.config.buffer_capacity : 65536;
    int rc = ct_buffer_init(&g_ct_state.buffer, g_ct_state.output_path, cap, true);
    if (rc != CT_OK) {
        return rc;
    }

    rc = ct_mem_tracker_init(&g_ct_state.mem_tracker);
    if (rc != CT_OK) {
        ct_buffer_destroy(&g_ct_state.buffer);
        return rc;
    }

    g_ct_state.initialized = true;

    /* Emit Session Start Event */
    char start_payload[256];
    snprintf(start_payload, sizeof(start_payload),
             "{\"action\":\"SESSION_START\",\"default_timeout_ms\":%" PRIu64 ",\"buffer_capacity\":%zu}",
             g_ct_state.config.default_timeout_ms, cap);
    emit_generic_event("SESSION_START", start_payload);

    return CT_OK;
}

void ct_enter(const char *func_name, const char *file, int line, uint64_t timeout_ms) {
    if (!g_ct_state.initialized || g_ct_in_tracing) return;

    if (timeout_ms == 0 && g_ct_state.config.default_timeout_ms > 0) {
        timeout_ms = g_ct_state.config.default_timeout_ms;
    }

    uint64_t entry_ts = ct_get_timestamp_us();
    uint64_t entry_mono = ct_get_monotonic_ns();

    size_t depth = t_callstack.depth;
    if (depth < sizeof(t_callstack.frames) / sizeof(t_callstack.frames[0])) {
        ct_stack_frame_t *frame = &t_callstack.frames[depth];
        strncpy(frame->function_name, func_name ? func_name : "unknown", sizeof(frame->function_name) - 1);
        frame->function_name[sizeof(frame->function_name) - 1] = '\0';
        strncpy(frame->file_name, file ? file : "", sizeof(frame->file_name) - 1);
        frame->file_name[sizeof(frame->file_name) - 1] = '\0';
        frame->line_number = line;
        frame->entry_timestamp_us = entry_ts;
        frame->entry_monotonic_ns = entry_mono;
        frame->timeout_threshold_ms = timeout_ms;
        t_callstack.depth++;
    }

    char payload[512];
    snprintf(payload, sizeof(payload),
             "{\"function\":\"%s\",\"file\":\"%s\",\"line\":%d,\"call_depth\":%zu,\"timeout_threshold_ms\":%" PRIu64 "}",
             func_name ? func_name : "unknown", file ? file : "", line, depth, timeout_ms);
    emit_generic_event("FUNCTION_ENTER", payload);
}

void ct_exit(const char *func_name, const char *file, int line) {
    if (!g_ct_state.initialized || g_ct_in_tracing) return;

    uint64_t exit_mono = ct_get_monotonic_ns();
    uint64_t duration_us = 0;
    uint64_t timeout_ms = 0;
    size_t depth = t_callstack.depth;

    if (depth > 0) {
        t_callstack.depth--;
        ct_stack_frame_t *frame = &t_callstack.frames[t_callstack.depth];
        if (exit_mono >= frame->entry_monotonic_ns) {
            duration_us = (exit_mono - frame->entry_monotonic_ns) / 1000ULL;
        }
        timeout_ms = frame->timeout_threshold_ms;
    }

    /* Check for timeout */
    bool exceeded_timeout = false;
    if (timeout_ms > 0 && duration_us > (timeout_ms * 1000ULL)) {
        exceeded_timeout = true;
    }

    char payload[512];
    snprintf(payload, sizeof(payload),
             "{\"function\":\"%s\",\"file\":\"%s\",\"line\":%d,\"call_depth\":%zu,\"duration_us\":%" PRIu64 ","
             "\"timeout_exceeded\":%s}",
             func_name ? func_name : "unknown", file ? file : "", line,
             t_callstack.depth, duration_us, exceeded_timeout ? "true" : "false");
    emit_generic_event("FUNCTION_EXIT", payload);

    if (exceeded_timeout) {
        char warn_payload[512];
        snprintf(warn_payload, sizeof(warn_payload),
                 "{\"function\":\"%s\",\"duration_us\":%" PRIu64 ",\"threshold_ms\":%" PRIu64 ","
                 "\"error_code\":%d,\"message\":\"Function exceeded configured timeout threshold\"}",
                 func_name ? func_name : "unknown", duration_us, timeout_ms, CT_ERR_TIMEOUT);
        emit_generic_event("TIMEOUT_WARNING", warn_payload);
    }
}

void ct_log(ct_log_level_t level, const char *file, int line, int error_code, const char *fmt, ...) {
    if (!g_ct_state.initialized || g_ct_in_tracing) return;

    char msg[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);

    /* JSON sanitize quotes in message */
    char clean_msg[1024];
    size_t ci = 0;
    for (size_t i = 0; msg[i] != '\0' && ci < sizeof(clean_msg) - 2; i++) {
        if (msg[i] == '"' || msg[i] == '\\') {
            clean_msg[ci++] = '\\';
        }
        clean_msg[ci++] = msg[i];
    }
    clean_msg[ci] = '\0';

    char payload[1536];
    snprintf(payload, sizeof(payload),
             "{\"level\":%d,\"file\":\"%s\",\"line\":%d,\"error_code\":%d,\"message\":\"%s\"}",
             level, file ? file : "", line, error_code, clean_msg);
    emit_generic_event("LOG", payload);
}

void *ct_malloc(size_t size, const char *file, int line) {
    if (!g_ct_state.initialized) return malloc(size);
    return ct_mem_track_malloc(&g_ct_state.mem_tracker, &g_ct_state.buffer, size, file, line);
}

void *ct_calloc(size_t nmemb, size_t size, const char *file, int line) {
    if (!g_ct_state.initialized) return calloc(nmemb, size);
    return ct_mem_track_calloc(&g_ct_state.mem_tracker, &g_ct_state.buffer, nmemb, size, file, line);
}

void *ct_realloc(void *ptr, size_t size, const char *file, int line) {
    if (!g_ct_state.initialized) return realloc(ptr, size);
    return ct_mem_track_realloc(&g_ct_state.mem_tracker, &g_ct_state.buffer, ptr, size, file, line);
}

void ct_free(void *ptr, const char *file, int line) {
    if (!g_ct_state.initialized) {
        free(ptr);
        return;
    }
    ct_mem_track_free(&g_ct_state.mem_tracker, &g_ct_state.buffer, ptr, file, line);
}

int ct_get_callstack(ct_callstack_t *out_stack) {
    if (!out_stack) return CT_ERR_INVALID_ARG;
    memcpy(out_stack, &t_callstack, sizeof(ct_callstack_t));
    return CT_OK;
}

#if defined(HAVE_UNWIND)
struct ct_unwind_state {
    void **buffer;
    int max_frames;
    int count;
};

static _Unwind_Reason_Code ct_unwind_callback(struct _Unwind_Context *ctx, void *arg) {
    struct ct_unwind_state *s = (struct ct_unwind_state *)arg;
    uintptr_t ip = _Unwind_GetIP(ctx);
    if (s->count < s->max_frames) {
        s->buffer[s->count++] = (void *)ip;
        return _URC_NO_REASON;
    }
    return _URC_END_OF_STACK;
}
#endif

int ct_get_native_backtrace(void **buffer, int max_frames, char ***symbols_out) {
    if (!buffer || max_frames <= 0) return CT_ERR_INVALID_ARG;

#if defined(HAVE_EXECINFO)
    int frames = backtrace(buffer, max_frames);
    if (symbols_out) {
        *symbols_out = backtrace_symbols(buffer, frames);
    }
    return frames;
#elif defined(HAVE_UNWIND)
    struct ct_unwind_state s = { .buffer = buffer, .max_frames = max_frames, .count = 0 };
    _Unwind_Backtrace(ct_unwind_callback, &s);
    int frames = s.count;

    if (symbols_out) {
        char **syms = (char **)malloc(frames * sizeof(char *));
        if (syms) {
            for (int i = 0; i < frames; i++) {
                char buf[512];
#if defined(__linux__) || defined(__APPLE__)
                Dl_info info;
                if (dladdr(buffer[i], &info) && info.dli_sname) {
                    snprintf(buf, sizeof(buf), "%s (%s+%p) [%p]",
                             info.dli_fname ? info.dli_fname : "unknown",
                             info.dli_sname,
                             (void *)((uintptr_t)buffer[i] - (uintptr_t)info.dli_saddr),
                             buffer[i]);
                } else {
                    snprintf(buf, sizeof(buf), "[%p]", buffer[i]);
                }
#else
                snprintf(buf, sizeof(buf), "[%p]", buffer[i]);
#endif
                syms[i] = strdup(buf);
            }
        }
        *symbols_out = syms;
    }
    return frames;
#else
    if (symbols_out) *symbols_out = NULL;
    return 0;
#endif
}

int ct_get_memory_stats(ct_mem_stats_t *out_stats) {
    if (!g_ct_state.initialized) return CT_ERR_NOT_INIT;
    return ct_mem_tracker_get_stats(&g_ct_state.mem_tracker, out_stats);
}

int ct_check_bounds(const void *array_base, size_t elem_size, size_t num_elems, size_t access_index, const char *var_name, const char *file, int line) {
    (void)array_base;
    (void)elem_size;

    if (access_index >= num_elems) {
        /* Violation detected! */
        ct_mutex_lock(&g_ct_state.mem_tracker.lock);
        g_ct_state.mem_tracker.stats.bounds_violations++;
        ct_mutex_unlock(&g_ct_state.mem_tracker.lock);

        char payload[512];
        snprintf(payload, sizeof(payload),
                 "{\"variable\":\"%s\",\"file\":\"%s\",\"line\":%d,\"access_index\":%zu,"
                 "\"bound_size\":%zu,\"error_code\":%d,\"message\":\"Array bounds violation intercepted\"}",
                 var_name ? var_name : "array", file ? file : "", line,
                 access_index, num_elems, CT_ERR_BOUNDS_VIOLATION);
        emit_generic_event("BOUNDS_VIOLATION", payload);
        return CT_ERR_BOUNDS_VIOLATION;
    }

    return CT_OK;
}

void ct_record_var_metadata(const char *var_name, const char *type_name, const char *value_repr, const char *file, int line) {
    if (!g_ct_state.initialized || g_ct_in_tracing) return;

    char payload[512];
    snprintf(payload, sizeof(payload),
             "{\"variable\":\"%s\",\"type\":\"%s\",\"value\":\"%s\",\"file\":\"%s\",\"line\":%d}",
             var_name ? var_name : "", type_name ? type_name : "",
             value_repr ? value_repr : "", file ? file : "", line);
    emit_generic_event("VAR_METADATA", payload);
}

int ct_export_json(const char *destination_file) {
    if (!g_ct_state.initialized) return CT_ERR_NOT_INIT;
    return ct_buffer_export(&g_ct_state.buffer, destination_file);
}

void ct_shutdown(void) {
    if (!g_ct_state.initialized) return;

    /* Scan and dump any remaining memory leaks */
    size_t leaks = ct_mem_tracker_dump_leaks(&g_ct_state.mem_tracker, &g_ct_state.buffer);

    /* Emit Session End Event */
    char end_payload[256];
    snprintf(end_payload, sizeof(end_payload),
             "{\"action\":\"SESSION_END\",\"unmatched_leaks\":%zu,\"total_events\":%" PRIu64 "}",
             leaks, (uint64_t)g_ct_sequence_counter);
    emit_generic_event("SESSION_END", end_payload);

    ct_buffer_flush(&g_ct_state.buffer);
    ct_buffer_destroy(&g_ct_state.buffer);
    ct_mem_tracker_destroy(&g_ct_state.mem_tracker);
    ct_mutex_destroy(&g_ct_state.global_lock);

    g_ct_state.initialized = false;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((no_instrument_function))
void __cyg_profile_func_enter(void *this_fn, void *call_site) {
    (void)call_site;
    if (!g_ct_state.initialized || g_ct_in_tracing) return;

    const char *name = "unknown_func";
#if defined(__linux__) || defined(__APPLE__)
    Dl_info info;
    if (dladdr(this_fn, &info) && info.dli_sname) {
        name = info.dli_sname;
    }
#endif
    ct_enter(name, "compiler_hook", 0, 0);
}

__attribute__((no_instrument_function))
void __cyg_profile_func_exit(void *this_fn, void *call_site) {
    (void)call_site;
    if (!g_ct_state.initialized || g_ct_in_tracing) return;

    const char *name = "unknown_func";
#if defined(__linux__) || defined(__APPLE__)
    Dl_info info;
    if (dladdr(this_fn, &info) && info.dli_sname) {
        name = info.dli_sname;
    }
#endif
    ct_exit(name, "compiler_hook", 0);
}
#endif
