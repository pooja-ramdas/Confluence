#include "calltrace/calltrace.h"
#include <stdio.h>
#include <time.h>
#include <assert.h>

#define BENCHMARK_ITERATIONS 100000

static uint64_t get_nanos(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

volatile int g_dummy = 0;

static void uninstrumented_func(int i) {
    g_dummy += (i & 0x01);
}

static void instrumented_func(int i) {
    CT_ENTER("instrumented_func");
    g_dummy += (i & 0x01);
    CT_EXIT("instrumented_func");
}

int main(void) {
    /* 1. Baseline Run */
    uint64_t t0 = get_nanos();
    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        uninstrumented_func(i);
    }
    uint64_t t1 = get_nanos();
    double baseline_total_ms = (double)(t1 - t0) / 1000000.0;
    double baseline_per_call_ns = (double)(t1 - t0) / (double)BENCHMARK_ITERATIONS;

    /* 2. Instrumented Run */
    ct_config_t cfg = {
        .session_id = "test-bench-001",
        .output_path = "test_benchmark.jsonl",
        .buffer_capacity = 10000
    };
    assert(ct_init(&cfg) == CT_OK);

    uint64_t t2 = get_nanos();
    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        instrumented_func(i);
    }
    uint64_t t3 = get_nanos();
    double instrumented_total_ms = (double)(t3 - t2) / 1000000.0;
    double instrumented_per_call_ns = (double)(t3 - t2) / (double)BENCHMARK_ITERATIONS;

    ct_shutdown();

    double overhead_per_call_ns = instrumented_per_call_ns - baseline_per_call_ns;
    double overhead_per_call_us = overhead_per_call_ns / 1000.0;

    printf("\n=== CallTrace-C Instrumentation Overhead Benchmark ===\n");
    printf("Iterations: %d\n", BENCHMARK_ITERATIONS);
    printf("Uninstrumented Baseline Total : %.3f ms (%.2f ns/call)\n", baseline_total_ms, baseline_per_call_ns);
    printf("Instrumented Total            : %.3f ms (%.2f ns/call)\n", instrumented_total_ms, instrumented_per_call_ns);
    printf("Measured Net Overhead Per Call: %.3f us (%.2f ns)\n", overhead_per_call_us, overhead_per_call_ns);
    printf("======================================================\n");
    printf("PASS: test_benchmark\n");
    return 0;
}
