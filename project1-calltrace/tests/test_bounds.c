#include "calltrace/calltrace.h"
#include "test_harness.h"

int main(void) {
    ct_config_t cfg = {
        .session_id = "test-bounds-001",
        .output_path = "test_bounds.jsonl"
    };
    int rc = ct_init(&cfg);
    TEST_ASSERT(rc == CT_OK);

    int buffer[10] = {0};

    /* In-bounds access check */
    TEST_ASSERT(CT_CHECK_BOUNDS(buffer, 5) == CT_OK);

    /* Out-of-bounds access check */
    TEST_ASSERT(CT_CHECK_BOUNDS(buffer, 12) == CT_ERR_BOUNDS_VIOLATION);

    ct_mem_stats_t stats;
    TEST_ASSERT(ct_get_memory_stats(&stats) == CT_OK);
    TEST_ASSERT(stats.bounds_violations == 1);

    ct_shutdown();
    printf("PASS: test_bounds\n");
    return 0;
}
