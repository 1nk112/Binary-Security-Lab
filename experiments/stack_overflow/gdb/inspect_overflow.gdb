# experiments/stack_overflow/gdb/inspect_overflow.gdb
#
# Usage (from the repository root):
#   gdb -q -batch -x experiments/stack_overflow/gdb/inspect_overflow.gdb \
#       --args build/stack_overflow/vulnerable
#
# What it shows:
#   1. handle_input() disassembly: the read() call and the buffer address.
#   2. The SIGSEGV caused by overflow_input.bin (A*72 + B*8: 64-byte buffer,
#      saved RBP = A*8, saved RIP = B*8 = 0x4242424242424242).
#   3. Registers and the overwritten stack at the moment of the crash.
#
# No source line numbers are hard-coded. The breakpoint is at the raw function
# entry (`break *handle_input`), before the prologue, so the return-address
# slot is simply the current top of stack and the buffer will be 72 bytes
# (0x48) below it under the documented frame-layout contract.
#
# The final GDB_EVIDENCE_OK line is a sentinel for scripts/verify_linux.sh.
# It is printed only if the saved return-address slot really holds B*8 at the
# crash; otherwise the script exits with a non-zero status.

set pagination off
set confirm off
set disassembly-flavor intel

echo \n=== [stack_overflow] handle_input disassembly ===\n
disassemble handle_input

echo \n=== [stack_overflow] run with overflow_input.bin (A*72 + B*8) ===\n
break *handle_input
run < experiments/stack_overflow/gdb/overflow_input.bin

# Raw function entry: [$rsp] is the saved return address. The documented
# layout puts name at saved-RIP slot - 72.
set $ret_slot = (unsigned long long *)$rsp
set $name_slot = (char *)$rsp - 72
printf "entry: saved-RIP slot = %p, name slot = %p (saved-RIP slot - 72)\n", $ret_slot, $name_slot
continue

echo \n=== [stack_overflow] crash state ===\n
info registers
echo \n=== [stack_overflow] backtrace (frame #1 should be 0x4242424242424242) ===\n
bt
echo \n=== [stack_overflow] overwritten stack: name (A*64), saved RBP (A*8), saved RIP (B*8) ===\n
x/10gx $name_slot
printf "saved-RIP slot [%p] = 0x%llx\n", $ret_slot, *(unsigned long long *)$ret_slot

if *(unsigned long long *)$ret_slot == 0x4242424242424242
  echo === GDB_EVIDENCE_OK: stack_overflow ===\n
else
  echo === GDB_EVIDENCE_FAIL: saved-RIP slot does not contain 0x4242424242424242 ===\n
  quit 1
end
