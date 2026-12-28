/*
 * Binary-Security-Lab - format string lab: FIXED target.
 *
 * The untrusted input is only ever printed as data. There is no variadic
 * banner helper and no authorization pointer for the user to address, so
 * "%n" style payloads are just ordinary characters in the output.
 *
 * Build: same hardening profile as the stack fixed target (PIE, stack
 * protector, NX, full RELRO, FORTIFY_SOURCE, -Wformat=2, -Werror=format-security).
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <string.h>
#include <unistd.h>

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

    /*
     * Fix: input is a %s argument, never the format string. The length is
     * printed as well so this stays a real printf call that FORTIFY_SOURCE
     * turns into __printf_chk at -O2 (instead of gcc folding "%s\n" to puts).
     */
    printf("You said: %s (length=%zu)\n", input, strlen(input));

    /* This lab target grants nothing; keep the failure marker for tests. */
    puts("[-] Access denied.");
    return 0;
}
