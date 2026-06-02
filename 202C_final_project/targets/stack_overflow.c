/*
 * targets/stack_overflow.c
 *
 * Deliberately vulnerable program: classic stack buffer overflow.
 * Gets user input into a fixed buffer with no bounds checking.
 * Compiled WITHOUT protections to demonstrate the vulnerability,
 * then recompiled WITH protections to demonstrate the defense.
 *
 * Vulnerability class: CWE-121 (Stack-based Buffer Overflow)
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void secret() {
    printf("[!] secret() called — control flow hijacked!\n");
    exit(1);
}

void vulnerable_copy(char *input) {
    char buffer[64];
    /* BUG: strcpy has no bounds check — overflow if input > 64 bytes */
    strcpy(buffer, input);
    printf("Copied: %s\n", buffer);
}

void process_request(char *data) {
    /* BUG: no length validation before passing to vulnerable_copy */
    vulnerable_copy(data);
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: %s <input>\n", argv[0]);
        return 1;
    }
    process_request(argv[1]);
    return 0;
}
