/**
 * @file calltrace.h
 * @brief CallTrace-C: High-performance, thread-safe function execution and memory lifecycle tracing library.
 * @version 1.0.0
 */

#ifndef CALLTRACE_H
#define CALLTRACE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32) || defined(__CYGWIN__)
  #if defined(CALLTRACE_EXPORTS)
    #define CT_API __declspec(dllexport)
  #elif defined(CALLTRACE_SHARED)
    #define CT_API __declspec(dllimport)
  #else
    #define CT_API
  #endif
#else
  #if defined(CALLTRACE_EXPORTS)
    #define CT_API __attribute__((visibility("default")))
  #else
    #define CT_API
  #endif
#endif

/* Severity Levels */
typedef enum {
    CT_LOG_DEBUG    = 10,
    CT_LOG_INFO     = 20,
    CT_LOG_WARN     = 30,
    CT_LOG_ERROR    = 40,
    CT_LOG_CRITICAL = 50
} ct_log_level_t;

/* Standard Error / Diagnostic Codes */
typedef enum {
    CT_OK                     = 0,
    CT_ERR_INIT_FAILED        = 1001,
    CT_ERR_ALREADY_INIT       = 1002,
    CT_ERR_NOT_INIT           = 1003,
    CT_ERR_INVALID_ARG        = 1004,
    CT_ERR_BUFFER_FULL        = 1005,
    CT_ERR_MEM_LEAK           = 2001,
    CT_ERR_DOUBLE_FREE        = 2002,
    CT_ERR_INVALID_FREE       = 2003,
    CT_ERR_ALLOC_FAILED       = 2004,
    CT_ERR_BOUNDS_VIOLATION   = 3001,
    CT_ERR_TIMEOUT            = 4001,
    CT_ERR_UNWIND_FAILED      = 5001,
    CT_ERR_PTRACE_DENIED      = 6001
} ct_error_code_t;

/* Configuration for Initialization */
typedef struct {
    const char *session_id;          /**< Unique session identifier (UUID), auto-generated if NULL */
    const char *output_path;         /**< Target JSONL output file path */
    size_t      buffer_capacity;     /**< Ring buffer maximum event capacity (default: 65536) */
    uint64_t    default_timeout_ms;  /**< Default function timeout in milliseconds (0 for unlimited) */
    const char *environment;         /**< e.g. "linux_wsl2" or "windows_host" */
    const char *host_id;             /**< Host identifier */
    bool        enable_native_unwind;/**< Collect native backtrace on errors */
    bool        flush_on_exit;       /**< Flush remaining buffer at exit */
} ct_config_t;

/* Logical Stack Frame Representation */
typedef struct {
    char     function_name[128];
    char     file_name[256];
    int      line_number;
    uint64_t entry_timestamp_us;
    uint64_t entry_monotonic_ns;
    uint64_t timeout_threshold_ms;
} ct_stack_frame_t;

/* Logical Call Stack */
typedef struct {
    size_t           depth;
    ct_stack_frame_t frames[64];
} ct_callstack_t;

/* Memory Tracking Statistics */
typedef struct {
    size_t total_allocated_bytes;
    size_t total_freed_bytes;
    size_t current_outstanding_bytes;
    size_t peak_outstanding_bytes;
    size_t active_allocation_count;
    size_t total_allocation_count;
    size_t double_free_attempts;
    size_t invalid_free_attempts;
    size_t allocation_failures;
    size_t bounds_violations;
} ct_mem_stats_t;

/* Public Core API */
CT_API int  ct_init(const ct_config_t *config);
CT_API void ct_enter(const char *func_name, const char *file, int line, uint64_t timeout_ms);
CT_API void ct_exit(const char *func_name, const char *file, int line);
CT_API void ct_log(ct_log_level_t level, const char *file, int line, int error_code, const char *fmt, ...);

CT_API void *ct_malloc(size_t size, const char *file, int line);
CT_API void *ct_calloc(size_t nmemb, size_t size, const char *file, int line);
CT_API void *ct_realloc(void *ptr, size_t size, const char *file, int line);
CT_API void  ct_free(void *ptr, const char *file, int line);

CT_API int  ct_get_callstack(ct_callstack_t *out_stack);
CT_API int  ct_get_native_backtrace(void **buffer, int max_frames, char ***symbols_out);
CT_API int  ct_get_memory_stats(ct_mem_stats_t *out_stats);
CT_API int  ct_check_bounds(const void *array_base, size_t elem_size, size_t num_elems, size_t access_index, const char *var_name, const char *file, int line);
CT_API void ct_record_var_metadata(const char *var_name, const char *type_name, const char *value_repr, const char *file, int line);

CT_API int  ct_export_json(const char *destination_file);
CT_API void ct_shutdown(void);

/* Compiler Instrumentation Hooks (GCC/Clang -finstrument-functions) */
#if defined(__GNUC__) || defined(__clang__)
CT_API void __cyg_profile_func_enter(void *this_fn, void *call_site) __attribute__((no_instrument_function));
CT_API void __cyg_profile_func_exit(void *this_fn, void *call_site) __attribute__((no_instrument_function));
#endif

/* Convenience Instrumentation Macros */
#define CT_ENTER(func)                     ct_enter((func), __FILE__, __LINE__, 0)
#define CT_ENTER_TIMEOUT(func, timeout_ms) ct_enter((func), __FILE__, __LINE__, (timeout_ms))
#define CT_EXIT(func)                      ct_exit((func), __FILE__, __LINE__)

#define CT_LOG_D(...)                      ct_log(CT_LOG_DEBUG, __FILE__, __LINE__, CT_OK, __VA_ARGS__)
#define CT_LOG_I(...)                      ct_log(CT_LOG_INFO, __FILE__, __LINE__, CT_OK, __VA_ARGS__)
#define CT_LOG_W(...)                      ct_log(CT_LOG_WARN, __FILE__, __LINE__, CT_OK, __VA_ARGS__)
#define CT_LOG_E(code, ...)                ct_log(CT_LOG_ERROR, __FILE__, __LINE__, (code), __VA_ARGS__)
#define CT_LOG_C(code, ...)                ct_log(CT_LOG_CRITICAL, __FILE__, __LINE__, (code), __VA_ARGS__)

#define CT_MALLOC(sz)                      ct_malloc((sz), __FILE__, __LINE__)
#define CT_CALLOC(n, sz)                   ct_calloc((n), (sz), __FILE__, __LINE__)
#define CT_REALLOC(ptr, sz)                ct_realloc((ptr), (sz), __FILE__, __LINE__)
#define CT_FREE(ptr)                       ct_free((ptr), __FILE__, __LINE__)

#define CT_CHECK_BOUNDS(arr, idx) \
    ct_check_bounds((arr), sizeof((arr)[0]), sizeof(arr)/sizeof((arr)[0]), (idx), #arr, __FILE__, __LINE__)

#define CT_RECORD_VAR(var, type, val_str) \
    ct_record_var_metadata(#var, (type), (val_str), __FILE__, __LINE__)

#ifdef __cplusplus
}
#endif

#endif /* CALLTRACE_H */
