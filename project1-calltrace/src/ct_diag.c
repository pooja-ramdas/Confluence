/**
 * @file ct_diag.c
 * @brief Diagnostic external stack snapshot utility for Linux processes.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#if defined(__linux__)
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <unistd.h>
#endif

static void print_proc_stack(int pid) {
    char path[128];
    snprintf(path, sizeof(path), "/proc/%d/stack", pid);

    FILE *f = fopen(path, "r");
    if (!f) {
        printf("[CallTrace-Diag] Note: Kernel stack not accessible at %s (%s)\n", path, strerror(errno));
        return;
    }

    printf("--- Kernel Call Stack for PID %d ---\n", pid);
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        printf("  %s", line);
    }
    fclose(f);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <pid>\n", argv[0]);
        return 1;
    }

    int pid = atoi(argv[1]);
    if (pid <= 0) {
        fprintf(stderr, "Invalid PID: %s\n", argv[1]);
        return 1;
    }

    printf("[CallTrace-Diag] Inspecting target process PID %d...\n", pid);

#if defined(__linux__)
    print_proc_stack(pid);

    printf("--- Attaching ptrace to PID %d ---\n", pid);
    long res = ptrace(PTRACE_ATTACH, pid, NULL, NULL);
    if (res < 0) {
        if (errno == EPERM) {
            fprintf(stderr, "[CallTrace-Diag] ptrace attachment denied (EPERM). Check kernel.yama.ptrace_scope or user authorization.\n");
        } else if (errno == ESRCH) {
            fprintf(stderr, "[CallTrace-Diag] Process %d not found (ESRCH).\n", pid);
        } else {
            fprintf(stderr, "[CallTrace-Diag] ptrace error: %s (errno %d)\n", strerror(errno), errno);
        }
        return 0; /* Graceful diagnostic exit */
    }

    int status = 0;
    waitpid(pid, &status, WUNTRACED);

    struct user_regs_struct regs;
    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) == 0) {
#if defined(__x86_64__)
        printf("  RIP: 0x%016llx  RSP: 0x%016llx  RBP: 0x%016llx\n",
               (unsigned long long)regs.rip, (unsigned long long)regs.rsp, (unsigned long long)regs.rbp);
#endif
    } else {
        printf("  Failed to read registers: %s\n", strerror(errno));
    }

    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    printf("[CallTrace-Diag] Detached cleanly from PID %d.\n", pid);
#else
    printf("[CallTrace-Diag] Process inspection is only supported on Linux.\n");
#endif

    return 0;
}
