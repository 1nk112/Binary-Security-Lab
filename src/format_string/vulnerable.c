/*
 * Binary-Security-Lab - format string lab: VULNERABLE target.
 *
 * TEACHING TARGET ONLY. Run it in a local, isolated lab environment and never
 * expose it on a network. The weakness below is intentional.
 *
 * Deliberate weakness:
 *   The user's input is passed as the format string of vprintf(). Contrary to
 *   the stack overflow lab, this target keeps PIE, NX, full RELRO and stack
 *   protection enabled: it shows that those mitigations do not fix a
 *   format-string bug.
 *
 * Build requirement: FORTIFY_SOURCE must be disabled for this target.
 * glibc's fortified printf/vprintf (__printf_chk) rejects %n when the format
 * string is in writable memory, which would mask the bug this lab demonstrates.
 */

#define _POSIX_C_SOURCE 200809L

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#if defined(__USE_FORTIFY_LEVEL) && (__USE_FORTIFY_LEVEL > 0)
#error "format_string/vulnerable.c must be built with FORTIFY_SOURCE disabled"
#endif

/*
 * Controlled target of the write: the first variadic argument passed to
 * show_banner() is &g_authorized. Therefore "%1$p" leaks this address and
 * "%1$hn" writes the number of characters printed so far into it.
 */
volatile unsigned long g_authorized = 0;

__attribute__((noinline))
static void show_banner(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap); /* Deliberate vulnerability: fmt is attacker-controlled. */
    va_end(ap);
    putchar('\n');
}

int main(void)
{
    char input[256];

    setbuf(stdout, NULL);

    if (write(STDOUT_FILENO, "Enter banner text: ",
              sizeof("Enter banner text: ") - 1) < 0) {
        return 0;
    }

    if (fgets(input, sizeof(input), stdin) == NULL) {
        return 0;
    }
    input[strcspn(input, "\n")] = '\0';

    /* &g_authorized is variadic argument 1; see experiments/format_string/. */
    show_banner(input, &g_authorized);

    if (g_authorized == 0x1337) {
        puts("[+] Access granted.");
        puts("FLAG{format_string_lab_local_only}");
    } else {
        puts("[-] Access denied.");
    }
    return 0;
}
