/**
 * @file consumer_linked.c
 * @brief Independent consumer demonstrating normal shared-library linking against CallTrace-C.
 */

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <calltrace/calltrace.h>

void perform_business_logic(void) {
    CT_ENTER("perform_business_logic");

    CT_LOG_I("Executing critical transaction step 1");

    void *buffer = CT_MALLOC(1024);
    assert(buffer != NULL);

    ct_callstack_t stack;
    if (ct_get_callstack(&stack) == CT_OK) {
        printf("[Consumer-Linked] Active callstack depth: %zu\n", stack.depth);
        for (size_t i = 0; i < stack.depth; i++) {
            printf("  [%zu] %s (%s:%d)\n", i, stack.frames[i].function_name,
                   stack.frames[i].file_name, stack.frames[i].line_number);
        }
    }

    CT_FREE(buffer);

    CT_LOG_I("Completed business logic successfully");
    CT_EXIT("perform_business_logic");
}

int main(void) {
    printf("[Consumer-Linked] Initializing CallTrace via linked library...\n");
    ct_config_t config = {
        .session_id = "consumer-linked-session",
        .output_path = "consumer_linked_trace.jsonl",
        .default_timeout_ms = 3000,
        .environment = "linux_wsl2",
        .host_id = "client-app-host"
    };

    if (ct_init(&config) != CT_OK) {
        fprintf(stderr, "Failed to initialize CallTrace library.\n");
        return 1;
    }

    CT_ENTER("consumer_main");
    perform_business_logic();
    CT_EXIT("consumer_main");

    ct_export_json("consumer_linked_export.jsonl");
    ct_shutdown();

    printf("[Consumer-Linked] Execution finished successfully. Trace exported.\n");
    return 0;
}
