#include "calltrace/calltrace.h"
#include "test_harness.h"
#include <pthread.h>

#define NUM_THREADS 4
#define ITERS_PER_THREAD 100

void *worker(void *arg) {
    (void)arg;
    for (int i = 0; i < ITERS_PER_THREAD; i++) {
        CT_ENTER("worker_task");
        void *p = CT_MALLOC(128);
        TEST_ASSERT(p != NULL);
        CT_LOG_I("Allocated block %d in worker thread", i);
        CT_FREE(p);
        CT_EXIT("worker_task");
    }
    return NULL;
}

int main(void) {
    ct_config_t cfg = {
        .session_id = "test-mt-001",
        .output_path = "test_mt.jsonl"
    };
    int rc = ct_init(&cfg);
    TEST_ASSERT(rc == CT_OK);

    pthread_t threads[NUM_THREADS];
    for (int i = 0; i < NUM_THREADS; i++) {
        rc = pthread_create(&threads[i], NULL, worker, NULL);
        TEST_ASSERT(rc == 0);
    }

    for (int i = 0; i < NUM_THREADS; i++) {
        pthread_join(threads[i], NULL);
    }

    ct_mem_stats_t stats;
    TEST_ASSERT(ct_get_memory_stats(&stats) == CT_OK);
    TEST_ASSERT(stats.active_allocation_count == 0);
    TEST_ASSERT(stats.total_allocation_count == NUM_THREADS * ITERS_PER_THREAD);

    ct_shutdown();
    printf("PASS: test_multithreaded\n");
    return 0;
}
