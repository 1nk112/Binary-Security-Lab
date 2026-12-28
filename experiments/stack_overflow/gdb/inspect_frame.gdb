# experiments/stack_overflow/gdb/inspect_frame.gdb
#
# Usage (from the repository root):
#   gdb -q -batch -x experiments/stack_overflow/gdb/inspect_frame.gdb \
#       --args build/stack_overflow/vulnerable
#
# What it shows:
#   * stop 1: handle_input() right after its prologue.
#   * stop 2: the printf("Hello, %s!\n", name) call, reached with the benign
#     input from safe_input.txt ("Alice").
#   * the handle_input frame at that call: &name, rbp, the distance between
#     them, and the stack contents from name through saved RBP and saved RIP.
#
# No source line numbers are hard-coded: the first breakpoint is the
# handle_input symbol, the second is the printf symbol. The vulnerable target
# prints its prompt with write(), so the first printf reached after entering
# handle_input is the one that prints name.
#
# The final GDB_EVIDENCE_OK line is a sentinel for scripts/verify_linux.sh.
# It is printed only if name really sits 0x40 bytes below rbp (which puts the
# saved RIP 0x48 bytes after name); otherwise the script exits non-zero.

set pagination off
set confirm off
set disassembly-flavor intel

echo \n=== [stack_overflow] stop 1: handle_input (after prologue) ===\n
break handle_input
run < experiments/stack_overflow/gdb/safe_input.txt

bt
printf "handle_input rbp = %p, &name = %p\n", $rbp, (void *)&name

echo \n=== [stack_overflow] stop 2: printf called from handle_input ===\n
break printf
continue

bt
up

echo \n=== [stack_overflow] handle_input frame at the printf call ===\n
p/x $rbp
p/x (void *)&name
p/x (long)$rbp - (long)&name
p/x (long)$rbp + 8 - (long)&name
echo --- stack from name through saved RBP and saved RIP ---\n
x/12gx $rbp - 0x40
echo --- first 16 bytes of name ---\n
x/16bx &name
echo --- name as a C string (read() did not append a NUL byte) ---\n
x/s &name

if ((long)$rbp - (long)&name) == 0x40
  echo === GDB_EVIDENCE_OK: stack_frame ===\n
else
  echo === GDB_EVIDENCE_FAIL: rbp - name is not 0x40 ===\n
  quit 1
end
