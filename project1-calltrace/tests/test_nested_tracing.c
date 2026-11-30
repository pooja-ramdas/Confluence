#include "calltrace/calltrace.h"
#include "test_harness.h"
#include <string.h>

void func_level3(void) {
    CT_ENTER("func_level3");
    ct_callstack_t cs;
    TEST_ASSERT(ct_get_callstack(&cs) == CT_OK);
    TEST_ASSERT(cs.depth == 3);
    TEST_ASSERT(strcmp(cs.frames[2].function_name, "func_level3") == 0);
    TEST_ASSERT(strcmp(cs.frames[1].function_name, "func_level2") == 0);
    TEST_ASSERT(strcmp(cs.frames[0].function_name, "func_level1") == 0);
    CT_EXIT("func_level3");
}

void func_level2(void) {
    CT_ENTER("func_level2");
    ct_callstack_t cs;
    TEST_ASSERT(ct_get_callstack(&cs) == CT_OK);
    TEST_ASSERT(cs.depth == 2);
    func_level3();
    CT_EXIT("func_level2");
}

void func_level1(void) {
    CT_ENTER("func_level1");
    ct_callstack_t cs;
    TEST_ASSERT(ct_get_callstack(&cs) == CT_OK);
    TEST_ASSERT(cs.depth == 1);
    func_level2();
    CT_EXIT("func_level1");
}

int main(void) {
    ct_config_t cfg = {
        .session_id = "test-nested-001",
        .output_path = "test_nested.jsonl",
        .default_timeout_ms = 1000
    };
    int rc = ct_init(&cfg);
    TEST_ASSERT(rc == CT_OK);

    func_level1();

    ct_callstack_t cs;
    TEST_ASSERT(ct_get_callstack(&cs) == CT_OK);
    TEST_ASSERT(cs.depth == 0); /* Unwound completely */

    ct_shutdown();
    printf("PASS: test_nested_tracing\n");
    return 0;
}
