#!/usr/bin/env python3
"""Negative control for the fixed stack-overflow target.

Sends the same ret2win payload that exploit.py sends to the vulnerable target
(offset + p64(ret) + p64(win)) to build/stack_overflow/fixed and verifies that:

  * the process exits normally (exit code 0) within a bounded timeout;
  * no winning marker, PWNED token or lab flag appears in its output;
  * the fixed target still ran and printed its greeting.

The fixed target reads with fgets(name, sizeof(name), stdin), so it consumes
at most 63 bytes and the overflow never happens. A trailing newline is added
to the payload here to suit the fixed target's line-based input; the overflow
bytes themselves are identical to exploit.py's payload (same offset, same
win()/ret addresses from the vulnerable binary).

The payload is built from build/stack_overflow/vulnerable because those are
the addresses of the non-PIE vulnerable target, i.e. the payload that would
succeed there. The fixed target is PIE + canary + FORTIFY, so these absolute
non-PIE addresses do not fit its layout. This script is therefore a negative
control: it shows that the same overflow bytes leave the fixed target's
bounded fgets() path and normal output intact, not a complete proof that the
fixed build resists every payload that could be computed for it.

This script never waits forever: subprocess.communicate() has a timeout and
the child is killed if it expires.

Usage:
    python3 experiments/stack_overflow/check_fixed.py
    python3 experiments/stack_overflow/check_fixed.py --offset 72 --timeout 5

Exit status: 0 when the fixed target blocked the overflow, 1 otherwise.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VULNERABLE = ROOT / "build" / "stack_overflow" / "vulnerable"
FIXED = ROOT / "build" / "stack_overflow" / "fixed"
FLAG_FILE = ROOT / "experiments" / "stack_overflow" / "flag.txt"

DEFAULT_OFFSET = 72
MIN_OFFSET = 72
READ_SIZE = 256

WIN_MARKER = b"[+] WIN: reached win() - spawning local /bin/sh"
PWN_TOKEN = b"PWNED_BY_RET2WIN"


def install_hint() -> str:
    return (
        "[!] pwntools is required to build the ret2win payload but could not be imported.\n"
        "    Install the lab's Python dependencies with:\n"
        "        python3 -m pip install -r requirements.txt\n"
        "    (or directly: python3 -m pip install 'pwntools>=4.12,<5.0')"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Send the ret2win payload to build/stack_overflow/fixed and check "
            "that the fixed target ignores the overflow."
        )
    )
    parser.add_argument(
        "--offset",
        type=int,
        default=DEFAULT_OFFSET,
        metavar="N",
        help=(
            "saved-RIP offset to use for the overflow attempt; keep it equal to "
            f"the value used for exploit.py (default: {DEFAULT_OFFSET})"
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        metavar="SECONDS",
        help="maximum time to wait for the fixed target to exit (default: 5.0)",
    )
    return parser


def run_fixed(payload: bytes, timeout: float):
    """Run the fixed target with ``payload + newline``.

    Returns (exit_code, output, timed_out). On timeout the child is killed and
    exit_code is None. No call in here can block for longer than about
    ``timeout + 2`` seconds.
    """
    proc = subprocess.Popen(
        [str(FIXED)],
        cwd=str(ROOT),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        out, _ = proc.communicate(input=payload + b"\n", timeout=timeout)
        return proc.returncode, out, False
    except subprocess.TimeoutExpired as exc:
        out = exc.output or b""
        proc.kill()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
        # Best-effort cleanup; never call communicate() again, because a child
        # that inherited the pipes could otherwise keep us waiting.
        for stream in (proc.stdin, proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        return None, out, True


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.timeout <= 0:
        print("[!] --timeout must be greater than 0", file=sys.stderr)
        return 2
    if args.offset < MIN_OFFSET or args.offset + 16 > READ_SIZE:
        print(
            f"[!] --offset must be in the range {MIN_OFFSET}..{READ_SIZE - 16} "
            "(64-byte buffer + 8-byte saved RBP; payload must fit the 256-byte read)",
            file=sys.stderr,
        )
        return 2

    try:
        from pwn import ELF, ROP, p64
    except ImportError:
        print(install_hint(), file=sys.stderr)
        return 1

    if not VULNERABLE.is_file():
        print(f"[!] vulnerable target not found: {VULNERABLE}", file=sys.stderr)
        print("    Build all lab targets first: make all", file=sys.stderr)
        print("    (check_fixed.py reuses exploit.py's payload, so it needs the "
              "vulnerable binary as well as the fixed one.)", file=sys.stderr)
        return 1
    if not FIXED.is_file():
        print(f"[!] fixed target not found: {FIXED}", file=sys.stderr)
        print("    Build all lab targets first: make all", file=sys.stderr)
        return 1
    if not FLAG_FILE.is_file():
        print(f"[!] flag file not found: {FLAG_FILE}", file=sys.stderr)
        return 1

    expected_flag = FLAG_FILE.read_text(encoding="utf-8").strip()
    if not expected_flag:
        print(f"[!] flag file is empty: {FLAG_FILE}", file=sys.stderr)
        return 1

    try:
        elf = ELF(str(VULNERABLE), checksec=False)
    except Exception as exc:  # noqa: BLE001 - report parse failures clearly
        print(f"[!] could not parse {VULNERABLE} as an ELF file: {exc}", file=sys.stderr)
        print("    Is this the Linux build produced by `make all`?", file=sys.stderr)
        return 1

    win_addr = elf.symbols.get("win")
    if win_addr is None:
        print("[!] symbol 'win' not found in the vulnerable target; cannot build "
              "the same payload as exploit.py", file=sys.stderr)
        return 1

    try:
        ret_gadget = ROP(elf).find_gadget(["ret"])
    except Exception as exc:  # noqa: BLE001
        print(f"[!] could not build a ROP chain for the vulnerable target: {exc}",
              file=sys.stderr)
        return 1
    if ret_gadget is None:
        print("[!] no 'ret' gadget found in the vulnerable target", file=sys.stderr)
        return 1

    payload = b"A" * args.offset + p64(ret_gadget.address) + p64(win_addr)

    print("[*] fixed-target negative control")
    print(f"[*] fixed target : {FIXED.relative_to(ROOT)}")
    print(f"[*] payload      : {len(payload)} bytes, same bytes as exploit.py "
          f"(offset={args.offset}, ret={ret_gadget.address:#x}, win={win_addr:#x}) + '\\n'")
    print(f"[*] timeout      : {args.timeout:.1f}s")

    try:
        code, out, timed_out = run_fixed(payload, args.timeout)
    except OSError as exc:
        print(f"[!] could not start the fixed target: {exc}", file=sys.stderr)
        return 1

    if timed_out:
        print(f"[!] FAIL: the fixed target did not exit within {args.timeout:.1f}s; "
              "it was killed (timeout guard).", file=sys.stderr)
        if out:
            print(f"    partial output ({len(out)} bytes): {out[:300]!r}", file=sys.stderr)
        return 1

    if code != 0:
        print(f"[!] FAIL: the fixed target exited with status {code} "
              "(expected a normal exit with status 0).", file=sys.stderr)
        if out:
            print(f"    output ({len(out)} bytes): {out[:300]!r}", file=sys.stderr)
        return 1

    flag_bytes = expected_flag.encode("utf-8")
    forbidden = (
        ("win marker", WIN_MARKER),
        ("PWNED token", PWN_TOKEN),
        ("lab flag", flag_bytes),
    )
    for label, marker in forbidden:
        if marker in out:
            print(f"[!] FAIL: fixed target output contains the {label}; "
                  "the oversized input was not confined.", file=sys.stderr)
            print(f"    output ({len(out)} bytes): {out[:300]!r}", file=sys.stderr)
            return 1

    if b"Hello," not in out:
        print("[!] FAIL: fixed target output does not contain the expected greeting; "
              "cannot confirm it processed the payload normally.", file=sys.stderr)
        print(f"    output ({len(out)} bytes): {out[:300]!r}", file=sys.stderr)
        return 1

    length_match = re.search(rb"\(name length: (\d+) bytes\)", out)
    if length_match:
        name_length = int(length_match.group(1))
        if name_length > 63:
            print(f"[!] FAIL: fixed target reports a name length of {name_length} bytes; "
                  "expected at most 63 (sizeof(name) - 1).", file=sys.stderr)
            return 1
        print(f"[*] fixed target reported name length = {name_length} bytes "
              "(the 72-byte filler was truncated by fgets).")

    print("[*] target output:")
    sys.stdout.write(out.decode("utf-8", errors="replace"))
    if not out.endswith(b"\n"):
        print()
    print("[*] exit code: 0")
    print("[+] PASS: the fixed target exited normally and did not execute the overflow "
          "or spawn a shell.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
