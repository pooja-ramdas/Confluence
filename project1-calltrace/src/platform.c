#include "internal.h"

uint64_t ct_get_timestamp_us(void) {
#if defined(_WIN32)
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    /* 100-nanosecond intervals since Jan 1, 1601 to microseconds since Jan 1, 1970 */
    return (uint64_t)((uli.QuadPart - 116444736000000000ULL) / 10ULL);
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return ((uint64_t)ts.tv_sec * 1000000ULL) + ((uint64_t)ts.tv_nsec / 1000ULL);
#endif
}

uint64_t ct_get_monotonic_ns(void) {
#if defined(_WIN32)
    static LARGE_INTEGER freq;
    static int initialized = 0;
    if (!initialized) {
        QueryPerformanceFrequency(&freq);
        initialized = 1;
    }
    LARGE_INTEGER counter;
    QueryPerformanceCounter(&counter);
    return (uint64_t)((counter.QuadPart * 1000000000ULL) / freq.QuadPart);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
#endif
}

uint32_t ct_get_process_id(void) {
#if defined(_WIN32)
    return (uint32_t)GetCurrentProcessId();
#else
    return (uint32_t)getpid();
#endif
}

uint64_t ct_get_thread_id(void) {
#if defined(_WIN32)
    return (uint64_t)GetCurrentThreadId();
#elif defined(__linux__) && defined(SYS_gettid)
    return (uint64_t)syscall(SYS_gettid);
#else
    return (uint64_t)(uintptr_t)pthread_self();
#endif
}

void ct_format_iso8601_utc(uint64_t us, char *buf, size_t buflen) {
    time_t sec = (time_t)(us / 1000000ULL);
    uint32_t micros = (uint32_t)(us % 1000000ULL);
    struct tm tm_utc;
#if defined(_WIN32)
    gmtime_s(&tm_utc, &sec);
#else
    gmtime_r(&sec, &tm_utc);
#endif
    snprintf(buf, buflen, "%04d-%02d-%02dT%02d:%02d:%02d.%06uZ",
             tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
             tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec, micros);
}

void ct_generate_uuid_v4(char *buf, size_t buflen) {
    static _Atomic uint32_t counter = 1;
    uint32_t cnt = ++counter;
    uint64_t ts = ct_get_timestamp_us();
    uint32_t pid = ct_get_process_id();
    uint64_t tid = ct_get_thread_id();
    
    /* Pseudorandom UUIDv4 derived from entropy */
    uint32_t r1 = (uint32_t)(ts ^ (cnt * 2654435761U));
    uint16_t r2 = (uint16_t)((ts >> 32) ^ pid);
    uint16_t r3 = (uint16_t)((0x4000) | ((cnt ^ (uint32_t)tid) & 0x0FFF)); /* version 4 */
    uint16_t r4 = (uint16_t)((0x8000) | ((r1 >> 16) & 0x3FFF));            /* variant 1 */
    uint64_t r5 = ((uint64_t)r1 << 16) ^ (uint64_t)cnt ^ ts;

    snprintf(buf, buflen, "%08x-%04x-%04x-%04x-%012" PRIx64,
             r1, r2, r3, r4, (uint64_t)(r5 & 0xFFFFFFFFFFFFULL));
}
