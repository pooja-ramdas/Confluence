/**
 * @file consumer_dlopen.c
 * @brief Independent consumer demonstrating dynamic loading (dlopen/dlsym) of CallTrace-C.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <calltrace/calltrace.h>

#if defined(_WIN32)
#include <windows.h>
#define LIB_HANDLE HMODULE
#define LOAD_LIB(name) LoadLibraryA(name)
#define GET_SYM(h, sym) GetProcAddress(h, sym)
#define CLOSE_LIB(h) FreeLibrary(h)
#define LIB_NAME "calltrace.dll"
#else
#include <dlfcn.h>
#define LIB_HANDLE void*
#define LOAD_LIB(name) dlopen(name, RTLD_NOW)
#define GET_SYM(h, sym) dlsym(h, sym)
#define CLOSE_LIB(h) dlclose(h)
#define LIB_NAME "libcalltrace.so"
#endif

typedef int  (*fn_ct_init)(const ct_config_t *);
typedef void (*fn_ct_enter)(const char *, const char *, int, uint64_t);
typedef void (*fn_ct_exit)(const char *, const char *, int);
typedef void (*fn_ct_log)(ct_log_level_t, const char *, int, int, const char *, ...);
typedef void*(*fn_ct_malloc)(size_t, const char *, int);
typedef void (*fn_ct_free)(void *, const char *, int);
typedef int  (*fn_ct_get_callstack)(ct_callstack_t *);
typedef int  (*fn_ct_export_json)(const char *);
typedef void (*fn_ct_shutdown)(void);

int main(int argc, char **argv) {
    const char *lib_path = (argc > 1) ? argv[1] : LIB_NAME;
    printf("[Consumer-dlopen] Dynamically loading %s...\n", lib_path);

    LIB_HANDLE handle = LOAD_LIB(lib_path);
    if (!handle) {
#if defined(_WIN32)
        fprintf(stderr, "Failed to load library %s (Error: %lu)\n", lib_path, GetLastError());
#else
        fprintf(stderr, "Failed to load library %s: %s\n", lib_path, dlerror());
#endif
        return 1;
    }

    fn_ct_init ct_init_ptr = (fn_ct_init)GET_SYM(handle, "ct_init");
    fn_ct_enter ct_enter_ptr = (fn_ct_enter)GET_SYM(handle, "ct_enter");
    fn_ct_exit ct_exit_ptr = (fn_ct_exit)GET_SYM(handle, "ct_exit");
    fn_ct_log ct_log_ptr = (fn_ct_log)GET_SYM(handle, "ct_log");
    fn_ct_malloc ct_malloc_ptr = (fn_ct_malloc)GET_SYM(handle, "ct_malloc");
    fn_ct_free ct_free_ptr = (fn_ct_free)GET_SYM(handle, "ct_free");
    fn_ct_get_callstack ct_get_callstack_ptr = (fn_ct_get_callstack)GET_SYM(handle, "ct_get_callstack");
    fn_ct_export_json ct_export_json_ptr = (fn_ct_export_json)GET_SYM(handle, "ct_export_json");
    fn_ct_shutdown ct_shutdown_ptr = (fn_ct_shutdown)GET_SYM(handle, "ct_shutdown");

    if (!ct_init_ptr || !ct_enter_ptr || !ct_exit_ptr || !ct_shutdown_ptr) {
        fprintf(stderr, "Failed to resolve one or more required symbols\n");
        CLOSE_LIB(handle);
        return 1;
    }

    ct_config_t config = {
        .session_id = "consumer-dlopen-session",
        .output_path = "consumer_dlopen_trace.jsonl",
        .default_timeout_ms = 5000,
        .environment = "linux_wsl2",
        .host_id = "client-dlopen-host"
    };

    printf("[Consumer-dlopen] Successfully resolved symbols. Initializing...\n");
    ct_init_ptr(&config);

    ct_enter_ptr("dynamic_consumer_task", __FILE__, __LINE__, 2000);
    ct_log_ptr(CT_LOG_INFO, __FILE__, __LINE__, 0, "Hello from dynamically loaded CallTrace-C!");

    void *mem = ct_malloc_ptr(512, __FILE__, __LINE__);
    ct_callstack_t stack;
    if (ct_get_callstack_ptr && ct_get_callstack_ptr(&stack) == CT_OK) {
        printf("[Consumer-dlopen] Callstack verified dynamically: depth=%zu, top frame=%s\n",
               stack.depth, stack.frames[0].function_name);
    }
    ct_free_ptr(mem, __FILE__, __LINE__);

    ct_exit_ptr("dynamic_consumer_task", __FILE__, __LINE__);

    if (ct_export_json_ptr) {
        ct_export_json_ptr("consumer_dlopen_export.jsonl");
    }

    ct_shutdown_ptr();
    CLOSE_LIB(handle);

    printf("[Consumer-dlopen] Finished dynamic run cleanly.\n");
    return 0;
}
