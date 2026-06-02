/*
 * targets/format_string.c
 *
 * Deliberately vulnerable program: format string attack.
 * User input is passed directly as the format argument to printf.
 *
 * Vulnerability class: CWE-134 (Use of Externally-Controlled Format String)
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void log_event(const char *user_input) {
    /* BUG: user_input used directly as format string */
    printf(user_input);
    printf("\n");
}

void admin_only() {
    printf("[!] admin_only() reached via format string exploit!\n");
    exit(1);
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: %s <message>\n", argv[0]);
        printf("Try: %s '%%p %%p %%p %%p %%p %%p'\n", argv[0]);
        return 1;
    }

    printf("Logging: ");
    log_event(argv[1]);

    return 0;
}
