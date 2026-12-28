/*
 * Binary-Security-Lab - stack overflow lab: VULNERABLE target.
 *
 * TEACHING TARGET ONLY. Run it in a local, isolated lab environment and never
 * expose it on a network. The weakness below is intentional.
 *
 * Deliberate weakness:
 *   read(STDIN_FILENO, name, 256) copies up to 256 bytes into a 64-byte stack
 *   buffer. The build intentionally disables the stack protector and PIE, and
 *   marks the stack executable.
 *
 * Frame-layout contract (x86-64 SysV, gcc -O0 -fno-omit-frame-pointer):
 *   name[64]  -> rbp-0x40
 *   saved rbp -> rbp+0x00   (name + 64)
 *   saved rip -> rbp+0x08   (name + 72 = 0x48)
 * Keep handle_input() free of additional local variables so the offset stays
 * at 72 bytes. Re-check the real offset with the GDB scripts under
 * experiments/stack_overflow/gdb/ before trusting it on a new compiler.
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <unistd.h>

#define NAME_SIZE 64
#define READ_SIZE 256

/*
 * "Winning" function for the ret2win exercise. It is never called by normal
 * program logic; it is only reachable by overwriting handle_input()'s saved
 * return address.
 */
__attribute__((noinline)) void win(void)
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

    /*
     * Deliberate vulnerability: up to 256 bytes are read into a 64-byte
     * buffer. Do not add local variables to this function: the lab contract
     * is that name lives at rbp-0x40 (saved RIP at name + 72).
     */
    if (read(STDIN_FILENO, name, READ_SIZE) <= 0) {
        return;
    }

    printf("Hello, %s!\n", name);
}

int main(void)
{
    setbuf(stdout, NULL);
    handle_input();
    return 0;
}
