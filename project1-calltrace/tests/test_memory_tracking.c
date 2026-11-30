#include "calltrace/calltrace.h"
#include "test_harness.h"
#include <string.h>

int main(void) {
    ct_config_t cfg = {
        .session_id = "test-mem-001",
        .output_path = "test_mem.jsonl"
    };
    int rc = ct_init(&cfg);
    TEST_ASSERT(rc == CT_OK);

    /* 1. Malloc and free */
    void *p1 = CT_MALLOC(256);
    TEST_ASSERT(p1 != NULL);
    memset(p1, 0xAA, 256);

    ct_mem_stats_t stats;
    TEST_ASSERT(ct_get_memory_stats(&stats) == CT_OK);
    TEST_ASSERT(stats.active_allocation_count == 1);
    TEST_ASSERT(stats.current_outstanding_bytes == 256);

    CT_FREE(p1);
    TEST_ASSERT(ct_get_memory_stats(&stats) == CT_OK);
    TEST_ASSERT(stats.active_allocation_count == 0);
    TEST_ASSERT(stats.current_outstanding_bytes == 0);
    TEST_ASSERT(stats.total_freed_bytes == 256);

    /* 2. Double-free interception */
    CT_FREE(p1); /* Should be caught by tombstone tracker without crashing */
    TEST_ASSERT(ct_get_memory_stats(&stats) == CT_OK);
    TEST_ASSERT(stats.double_free_attempts == 1);

    /* 3. Invalid free interception */
    void *bogus = (void *)0xDEADBEEF;
    CT_FREE(bogus);
    TEST_ASSERT(ct_get_memory_stats(&stats) == CT_OK);
    TEST_ASSERT(stats.invalid_free_attempts == 1);

    /* 4. Realloc expansion and contraction */
    void *p2 = CT_MALLOC(100);
    TEST_ASSERT(p2 != NULL);
    void *p2_expanded = CT_REALLOC(p2, 500);
    TEST_ASSERT(p2_expanded != NULL);
    TEST_ASSERT(ct_get_memory_stats(&stats) == CT_OK);
    TEST_ASSERT(stats.current_outstanding_bytes == 500);

    void *p2_shrunk = CT_REALLOC(p2_expanded, 50);
    TEST_ASSERT(p2_shrunk != NULL);
    TEST_ASSERT(ct_get_memory_stats(&stats) == CT_OK);
    TEST_ASSERT(stats.current_outstanding_bytes == 50);

    /* 5. Intended leak for leak detector check */
    void *leaked = CT_MALLOC(32);
    TEST_ASSERT(leaked != NULL);
    (void)leaked;

    CT_FREE(p2_shrunk);

    ct_shutdown(); /* Leaked block should be reported in shutdown JSONL */
    printf("PASS: test_memory_tracking\n");
    return 0;
}
