#ifndef CALLTRACE_INTERNAL_H
#define CALLTRACE_INTERNAL_H

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <inttypes.h>

#if defined(_WIN32)
    #include <windows.h>
    #include <process.h>
    typedef CRITICAL_SECTION ct_mutex_t;
    #define ct_mutex_init(m)   InitializeCriticalSection(m)
    #define ct_mutex_lock(m)   EnterCriticalSection(m)
    #define ct_mutex_unlock(m) LeaveCriticalSection(m)
    #define ct_mutex_destroy(m) DeleteCriticalSection(m)
    #define ct_thread_local    __declspec(thread)
#else
    #include <pthread.h>
    #include <unistd.h>
    #include <sys/syscall.h>
    #include <sys/types.h>
    typedef pthread_mutex_t ct_mutex_t;
    #define ct_mutex_init(m)   pthread_mutex_init((m), NULL)
    #define ct_mutex_lock(m)   pthread_mutex_lock(m)
    #define ct_mutex_unlock(m) pthread_mutex_unlock(m)
    #define ct_mutex_destroy(m) pthread_mutex_destroy(m)
    #define ct_thread_local    _Thread_local
#endif

#include "calltrace/calltrace.h"

/* Platform utility functions */
uint64_t ct_get_timestamp_us(void);
uint64_t ct_get_monotonic_ns(void);
uint32_t ct_get_process_id(void);
uint64_t ct_get_thread_id(void);
void     ct_format_iso8601_utc(uint64_t us, char *buf, size_t buflen);
void     ct_generate_uuid_v4(char *buf, size_t buflen);

#endif /* CALLTRACE_INTERNAL_H */
