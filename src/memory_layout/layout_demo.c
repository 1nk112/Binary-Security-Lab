/*
 * Binary-Security-Lab - memory layout demo.
 *
 * Prints one representative address from each region of a running x86-64
 * Linux process: code (.text), read-only data (.rodata), initialized data
 * (.data), zero-initialized data (.bss), the heap and the stack.
 *
 * This program is a teaching aid, not an exploit target. It is built with
 * -no-pie so that code/data addresses are stable enough to compare with
 * `readelf -S` / `nm` output; heap and stack addresses still vary with ASLR.
 */

#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Initialized global: lives in .data. "unsigned long long" is 64-bit on both
 * LP64 (Linux x86-64) and LLP64 (MinGW), which keeps this file warning-free
 * under the Windows syntax check as well.
 */
static unsigned long long g_data = 0x1122334455667788ULL;

/* Zero-initialized global: lives in .bss (no bytes in the ELF file image). */
static unsigned long long g_bss;

/* Read-only string: lives in .rodata. */
static const char g_rodata[] = "read-only data";

int main(void)
{
    int stack_var = 0x5a5a;
    char *heap;

    setbuf(stdout, NULL);

    heap = malloc(64);
    if (heap == NULL) {
        perror("malloc");
        return 1;
    }
    memcpy(heap, "heap buffer", sizeof("heap buffer"));
    g_bss = 0xfeedfaceUL;

    printf("=== memory layout demo (no PIE, no stack protector) ===\n");
    printf("%-24s %p\n", "code      (main)", (const void *)(uintptr_t)&main);
    printf("%-24s %p\n", "rodata    (g_rodata)", (const void *)g_rodata);
    printf("%-24s %p\n", "data      (g_data)", (const void *)&g_data);
    printf("%-24s %p\n", "bss       (g_bss)", (const void *)&g_bss);
    printf("%-24s %p\n", "heap      (malloc)", (const void *)heap);
    printf("%-24s %p\n", "stack     (&stack_var)", (const void *)&stack_var);
    printf("\n");
    printf("g_data    = 0x%llx\n", g_data);
    printf("g_bss     = 0x%llx\n", g_bss);
    printf("g_rodata  = \"%s\"\n", g_rodata);
    printf("stack_var = 0x%x\n", stack_var);
    printf("heap      = \"%s\"\n", heap);
    printf("\n");
    printf("Typical x86-64 Linux layout (low -> high): "
           "code < rodata < data < bss < heap << stack\n");
    printf("ASLR randomizes the stack/heap (and, for PIE, the code) between "
           "runs; the relative order of the regions stays the same.\n");

    free(heap);
    return 0;
}
