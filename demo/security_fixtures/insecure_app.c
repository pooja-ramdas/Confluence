/*
 * insecure_app.c — Controlled security fixture containing intentional vulnerabilities
 * for DevSecOps scanner verification and automated remediation testing.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void process_user_input(const char *input) {
    char buffer[64];
    /* Vulnerability 1: Buffer overflow via unsafe strcpy (CWE-120) */
    strcpy(buffer, input);
    printf("Buffer content: %s\n", buffer);
}

void print_user_message(const char *msg) {
    /* Vulnerability 2: Format string vulnerability (CWE-134) */
    printf("%s", msg);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        process_user_input(argv[1]);
        print_user_message(argv[1]);
    } else {
        process_user_input("Default safe payload");
    }
    return 0;
}
