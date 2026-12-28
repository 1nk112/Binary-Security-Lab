# experiments/format_string/gdb/inspect_vprintf.gdb
#
# Usage (from the repository root):
#   gdb -q -batch -x experiments/format_string/gdb/inspect_vprintf.gdb \
#       --args build/format_string/vulnerable
#
# Uses safe_input.txt (a benign banner line) and stops at vprintf() inside
# show_banner(). It shows that:
#   * vprintf's format pointer ($rdi) is main's input[] buffer, i.e. the
#     format string is not a literal (only the first 20 chars are user
#     controlled here; the real exploit sends "%1$p" or "%4919c%1$hn");
#   * show_banner's va_list has gp_offset == 8 (fmt consumed one GP register)
#     and its first variadic argument is &g_authorized.
#
# No source line numbers are hard-coded: the breakpoints are the show_banner
# and vprintf symbols. The target is PIE, so ASLR moves the addresses between
# runs; compare the *values*, not the absolute addresses, with other runs.
#
# The final GDB_EVIDENCE_OK line is a sentinel for scripts/verify_linux.sh.
# It is printed only if fmt == &input and the first variadic argument is
# &g_authorized; otherwise the script exits with a non-zero status.
#
# This script uses the x86-64 SysV va_list layout (gp_offset/fp_offset/
# overflow_arg_area/reg_save_area), which is what Linux x86-64 gcc/glibc use.

set pagination off
set confirm off
set disassembly-flavor intel

echo \n=== [format_string] stop 1: show_banner (after prologue) ===\n
break show_banner
run < experiments/format_string/gdb/safe_input.txt

bt
info args

# Remember main's input[] address, then return to show_banner.
up
set $input_addr = (void *)&input
printf "main's input[] buffer address: %p\n", $input_addr
down

echo \n=== [format_string] stop 2: inside vprintf ===\n
# "*vprintf" targets the function entry itself, so $rdi is still the format
# argument even on systems that ship libc debug info (a plain "break vprintf"
# can stop after the prologue, where rdi may already have been reused).
break *vprintf
continue

bt
echo --- vprintf argument 1: format string pointer ($rdi) ---\n
p/x $rdi
x/s $rdi

up
echo \n=== [format_string] show_banner frame: fmt and va_list ===\n
echo --- show_banner's fmt argument ---\n
p/x fmt
echo --- ap (x86-64 SysV va_list) ---\n
info locals
p ap
p/x ap[0].gp_offset
p/x ap[0].fp_offset
p/x ap[0].overflow_arg_area
p/x ap[0].reg_save_area
echo --- first variadic argument (reg_save_area + gp_offset) ---\n
p/x *(void **)((char *)ap[0].reg_save_area + ap[0].gp_offset)
echo --- address of the controlled global ---\n
p/x &g_authorized

if (void *)fmt != $input_addr
  echo === GDB_EVIDENCE_FAIL: show_banner fmt is not main's input buffer ===\n
  quit 1
end
if *(void **)((char *)ap[0].reg_save_area + ap[0].gp_offset) != (void *)&g_authorized
  echo === GDB_EVIDENCE_FAIL: first variadic argument is not &g_authorized ===\n
  quit 1
end
echo === GDB_EVIDENCE_OK: format_string ===\n
