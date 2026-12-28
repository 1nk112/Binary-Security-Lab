/*
 * Binary-Security-Lab - stack overflow lab: FIXED target.
 *
 * The interaction is the same as the vulnerable target, but the input is
 * bounded with fgets(name, sizeof(name), stdin) and the trailing newline is
 * removed before printing. The build enables PIE, stack protector, NX,
 * full RELRO and FORTIFY_SOURCE.
 *
 * win() is kept only as a functional contrast to vulnerable.c. Normal program
 * logic never calls it, and bounded input makes it unreachable from user data.
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define NAME_SIZE 64

/* Never reached from user input; kept so the target still contains win(). */
__attribute__((noinline, used)) void win(void)
{
    puts("[+] WIN: reached win() - spawning local /bin/sh");
    execl("/bin/sh", "sh", (char *)NULL);
    perror("execl");
    _exit(1);
}

__attribute__((noinline)) void handle_input(void)
{
    char name[NAME_SIZE];

    if (write(STDOUT_FILENO, "Enter your name: ",
              sizeof("Enter your name: ") - 1) < 0) {
        return;
    }

    /* Fix: read at most NAME_SIZE-1 bytes and always NUL-terminate. */
    if (fgets(name, sizeof(name), stdin) == NULL) {
        return;
    }
    name[strcspn(name, "\n")] = '\0';

    /*
     * The length is printed on purpose: it keeps the call as a real printf
     * with a non-trivial format, so FORTIFY_SOURCE can resolve it to
     * __printf_chk instead of gcc folding a lone "%s\n" into puts().
     * The format string is a literal and cannot be influenced by input.
     */
    printf("Hello, %s! (name length: %zu bytes)\n", name, strlen(name));
}

int main(void)
{
    setbuf(stdout, NULL);
    handle_input();
    return 0;
}
