/**
 * @file main.c
 * @brief Controlled Fault Demonstration Application for CallTrace-C
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <calltrace/calltrace.h>

static void scenario_normal(void) {
    CT_ENTER("scenario_normal");
    CT_LOG_I("Executing normal scenario without faults");
    void *buf = CT_MALLOC(512);
    if (buf) {
        memset(buf, 0x42, 512);
        CT_FREE(buf);
    }
    CT_LOG_I("Normal scenario completed cleanly");
    CT_EXIT("scenario_normal");
}

static void level_c(int depth) {
    CT_ENTER("level_c");
    CT_LOG_I("Reached deepest call stack level %d", depth);
    ct_callstack_t stack;
    if (ct_get_callstack(&stack) == CT_OK) {
        printf("  [CallStack Depth %zu]:\n", stack.depth);
        for (size_t i = 0; i < stack.depth; i++) {
            printf("    -> %s (%s:%d)\n", stack.frames[i].function_name,
                   stack.frames[i].file_name, stack.frames[i].line_number);
        }
    }
    CT_EXIT("level_c");
}

static void level_b(int depth) {
    CT_ENTER("level_b");
    level_c(depth + 1);
    CT_EXIT("level_b");
}

static void level_a(int depth) {
    CT_ENTER("level_a");
    level_b(depth + 1);
    CT_EXIT("level_a");
}

static void scenario_nested(void) {
    CT_ENTER("scenario_nested");
    CT_LOG_I("Executing nested function calls scenario");
    level_a(1);
    CT_EXIT("scenario_nested");
}

static void scenario_timeout(void) {
    CT_ENTER_TIMEOUT("scenario_timeout", 30); /* 30ms threshold */
    CT_LOG_W("Executing slow task (simulating 60ms delay against 30ms threshold)");
    usleep(60000); /* 60ms */
    CT_EXIT("scenario_timeout");
}

static void scenario_leak(void) {
    CT_ENTER("scenario_leak");
    CT_LOG_W("Simulating intentional tracked memory leak");
    void *leaked_buf = CT_MALLOC(2048);
    if (leaked_buf) {
        memset(leaked_buf, 0xEE, 2048);
        CT_LOG_I("Allocated 2048 bytes at %p; intentionally omitting free()", leaked_buf);
    }
    /* Deliberately omitted CT_FREE(leaked_buf) to test leak detector */
    CT_EXIT("scenario_leak");
}

static void scenario_alloc_fail(void) {
    CT_ENTER("scenario_alloc_fail");
    CT_LOG_W("Simulating allocation failure scenario");
    /* Request astronomical size that cannot be fulfilled */
    size_t huge_size = (size_t)-1 / 2;
    void *ptr = CT_MALLOC(huge_size);
    if (!ptr) {
        CT_LOG_E(CT_ERR_ALLOC_FAILED, "Allocation of %zu bytes safely failed and was intercepted", huge_size);
    } else {
        CT_FREE(ptr);
    }
    CT_EXIT("scenario_alloc_fail");
}

static void scenario_double_free(void) {
    CT_ENTER("scenario_double_free");
    CT_LOG_W("Simulating intercepted double-free attempt");
    void *p = CT_MALLOC(128);
    if (p) {
        CT_LOG_I("Initial legitimate free for pointer %p", p);
        CT_FREE(p);

        CT_LOG_W("Attempting second free on same pointer %p (safe wrapper interception)", p);
        CT_FREE(p); /* Intercepted by CallTrace-C tombstone guard */
    }
    CT_EXIT("scenario_double_free");
}

static void scenario_bounds(void) {
    CT_ENTER("scenario_bounds");
    CT_LOG_W("Simulating intercepted array bounds violation");
    int numbers[8] = {1, 2, 3, 4, 5, 6, 7, 8};

    /* In-bounds access */
    CT_CHECK_BOUNDS(numbers, 3);

    /* Out-of-bounds access safely caught before memory corrupting */
    int bad_idx = 15;
    if (CT_CHECK_BOUNDS(numbers, bad_idx) != CT_OK) {
        CT_LOG_E(CT_ERR_BOUNDS_VIOLATION, "Array bounds check prevented out-of-bounds index %d (max %zu)",
                 bad_idx, sizeof(numbers)/sizeof(numbers[0]));
    }
    CT_EXIT("scenario_bounds");
}

static void *worker_func(void *arg) {
    int tid = *(int *)arg;
    char fname[64];
    snprintf(fname, sizeof(fname), "thread_worker_%d", tid);
    CT_ENTER(fname);

    void *mem = CT_MALLOC(256);
    CT_LOG_I("Worker thread %d active with allocated block %p", tid, mem);
    usleep(10000);
    CT_FREE(mem);

    CT_EXIT(fname);
    return NULL;
}

static void scenario_threads(void) {
    CT_ENTER("scenario_threads");
    CT_LOG_I("Simulating multithreaded concurrent tracing scenario");
    pthread_t th[4];
    int ids[4] = {1, 2, 3, 4};

    for (int i = 0; i < 4; i++) {
        pthread_create(&th[i], NULL, worker_func, &ids[i]);
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
    }
    CT_EXIT("scenario_threads");
}

static void scenario_combined(void) {
    CT_ENTER("scenario_combined");
    CT_LOG_W("Running composite fault scenario");
    scenario_normal();
    scenario_nested();
    scenario_timeout();
    scenario_bounds();
    scenario_double_free();
    scenario_alloc_fail();
    scenario_leak();
    CT_LOG_I("Composite fault scenario finished");
    CT_EXIT("scenario_combined");
}

int main(int argc, char **argv) {
    const char *scenario = "normal";
    const char *output_file = "demo_trace.jsonl";

    for (int i = 1; i < argc; i++) {
        if ((strcmp(argv[i], "--scenario") == 0 || strcmp(argv[i], "-s") == 0) && i + 1 < argc) {
            scenario = argv[++i];
        } else if ((strcmp(argv[i], "--output") == 0 || strcmp(argv[i], "-o") == 0) && i + 1 < argc) {
            output_file = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: %s [options]\n", argv[0]);
            printf("Options:\n");
            printf("  -s, --scenario <name>   Scenario: normal, nested, timeout, leak, alloc_fail,\n");
            printf("                          double_free, bounds, threads, combined, all\n");
            printf("  -o, --output <file>     Target JSONL trace output path\n");
            return 0;
        }
    }

    printf("=== CallTrace-C Fault Demonstration Harness ===\n");
    printf("Scenario: %s\n", scenario);
    printf("Output:   %s\n", output_file);

    ct_config_t config = {
        .session_id = NULL,
        .output_path = output_file,
        .default_timeout_ms = 50,
        .environment = "linux_wsl2",
        .host_id = "demo-node-01",
        .enable_native_unwind = true,
        .flush_on_exit = true
    };

    if (ct_init(&config) != CT_OK) {
        fprintf(stderr, "Failed to initialize CallTrace library.\n");
        return 1;
    }

    if (strcmp(scenario, "normal") == 0) {
        scenario_normal();
    } else if (strcmp(scenario, "nested") == 0) {
        scenario_nested();
    } else if (strcmp(scenario, "timeout") == 0) {
        scenario_timeout();
    } else if (strcmp(scenario, "leak") == 0) {
        scenario_leak();
    } else if (strcmp(scenario, "alloc_fail") == 0) {
        scenario_alloc_fail();
    } else if (strcmp(scenario, "double_free") == 0) {
        scenario_double_free();
    } else if (strcmp(scenario, "bounds") == 0) {
        scenario_bounds();
    } else if (strcmp(scenario, "threads") == 0) {
        scenario_threads();
    } else if (strcmp(scenario, "combined") == 0) {
        scenario_combined();
    } else if (strcmp(scenario, "all") == 0) {
        scenario_normal();
        scenario_nested();
        scenario_timeout();
        scenario_bounds();
        scenario_double_free();
        scenario_alloc_fail();
        scenario_threads();
        scenario_leak();
    } else {
        fprintf(stderr, "Unknown scenario: %s\n", scenario);
        ct_shutdown();
        return 1;
    }

    ct_shutdown();
    printf("Demo scenario '%s' finished successfully.\n", scenario);
    return 0;
}
