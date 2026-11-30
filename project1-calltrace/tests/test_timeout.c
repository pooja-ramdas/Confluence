#include "calltrace/calltrace.h"
#include "test_harness.h"
#include <unistd.h>

void slow_function(void) {
    CT_ENTER_TIMEOUT("slow_function", 20); /* 20ms timeout */
    usleep(40000); /* 40ms sleep */
    CT_EXIT("slow_function");
}

int main(void) {
    ct_config_t cfg = {
        .session_id = "test-timeout-001",
        .output_path = "test_timeout.jsonl"
    };
    int rc = ct_init(&cfg);
    TEST_ASSERT(rc == CT_OK);

    slow_function();

    ct_shutdown();
    printf("PASS: test_timeout\n");
    return 0;
}
