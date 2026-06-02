/*
 * targets/heap_uaf.c
 *
 * Deliberately vulnerable program: use-after-free on heap.
 * Frees an object then calls a function pointer through it.
 *
 * Vulnerability class: CWE-416 (Use After Free)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char name[32];
    void (*process)(const char *);
} Handler;

void legitimate_handler(const char *msg) {
    printf("[+] legitimate: %s\n", msg);
}

void backdoor(const char *msg) {
    printf("[!] backdoor() called — UAF exploited! msg=%s\n", msg);
    exit(1);
}

int main(int argc, char *argv[]) {
    Handler *h = malloc(sizeof(Handler));
    strncpy(h->name, "default", sizeof(h->name));
    h->process = legitimate_handler;

    /* Normal use */
    h->process("init");

    /* BUG: free the object but keep the pointer */
    free(h);

    /* BUG: allocate attacker-controlled chunk in same slot */
    /* In a real exploit, attacker fills freed slot with crafted data */
    /* Here we simulate by writing a new function pointer into freed memory */
    void **fake = malloc(sizeof(Handler));
    memset(fake, 0, sizeof(Handler));
    /* overwrite what was the function pointer slot */
    fake[sizeof(Handler)/sizeof(void*) - 1] = (void*)backdoor;

    /* BUG: use h after free — h->process now points to backdoor */
    if (argc > 1 && strcmp(argv[1], "--trigger") == 0) {
        h->process("triggered");   /* UAF: h is freed, slot reused */
    } else {
        printf("Run with --trigger to demonstrate UAF\n");
    }

    return 0;
}
