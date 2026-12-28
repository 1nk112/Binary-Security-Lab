#!/usr/bin/env python3
"""Negative control for the fixed format-string target.

Sends the exploit payloads to build/format_string/fixed and verifies that the
fixed program treats them as plain text:

  probe 1: "%1$p"        (the leak payload)
  probe 2: "%4919c%1$hn"  (the write payload)

For each probe the script requires:
  * a normal exit with status 0 within a bounded timeout;
  * the echoed input appears literally in the output (it was data, not a format);
  * "[-] Access denied." is printed and no grant line, "Access granted" wording
    or the lab flag (read from experiments/format_string/flag.txt) appears.

This script uses only the Python standard library (no pwntools needed). It
never waits forever: subprocess.communicate() has a timeout and the child is
killed if it expires.

Usage:
    python3 experiments/format_string/check_fixed.py
    python3 experiments/format_string/check_fixed.py --timeout 5

Exit status: 0 when the fixed target blocked both payloads, 1 otherwise.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXED = ROOT / "build" / "format_string" / "fixed"
FLAG_FILE = ROOT / "experiments" / "format_string" / "flag.txt"

PROBES = (
    ("leak probe", b"%1$p"),
    ("write probe", b"%4919c%1$hn"),
)

DENIED = b"[-] Access denied."
ECHO_PREFIX = b"You said:"
# Any of these appearing in the fixed target's output means the input was
# interpreted as a format string or the success path was reached.
FORBIDDEN = (
    ("a grant line", b"[+] Access granted."),
    ("the words 'Access granted'", b"Access granted"),
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Send the format-string exploit payloads to build/format_string/fixed "
            "and check that it never grants access."
        )
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        metavar="SECONDS",
        help="maximum time to wait for each fixed target run (default: 5.0)",
    )
    return parser


def run_fixed(payload: bytes, timeout: float):
    """Run the fixed target once with ``payload + newline``.

    Returns (exit_code, output, timed_out). On timeout the child is killed and
    exit_code is None. This function cannot block for much longer than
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


def check_probe(name: str, payload: bytes, timeout: float, lab_flag: bytes) -> bool:
    print(f"[*] probe: {name} -> {payload.decode('ascii')}")
    try:
        code, out, timed_out = run_fixed(payload, timeout)
    except OSError as exc:
        print(f"[!] could not start the fixed target: {exc}", file=sys.stderr)
        return False

    if timed_out:
        print(f"[!] FAIL: fixed target did not exit within {timeout:.1f}s for the "
              f"{name}; it was killed (timeout guard).", file=sys.stderr)
        if out:
            print(f"    partial output ({len(out)} bytes): {out[:300]!r}", file=sys.stderr)
        return False

    if code != 0:
        print(f"[!] FAIL: fixed target exited with status {code} for the {name} "
              "(expected a normal exit with status 0).", file=sys.stderr)
        if out:
            print(f"    output ({len(out)} bytes): {out[:300]!r}", file=sys.stderr)
        return False

    for label, marker in FORBIDDEN:
        if marker in out:
            print(f"[!] FAIL: fixed target output contains {label} for the {name}; "
                  "the input was apparently interpreted as a format string.",
                  file=sys.stderr)
            print(f"    output ({len(out)} bytes): {out[:300]!r}", file=sys.stderr)
            return False

    # The expected lab flag comes from flag.txt (the C target hardcodes the
    # same placeholder). Seeing it would mean the fixed target granted access.
    if lab_flag in out:
        print(f"[!] FAIL: fixed target output contains the lab flag from flag.txt "
              f"for the {name}; the access path was reached.", file=sys.stderr)
        print(f"    output ({len(out)} bytes): {out[:300]!r}", file=sys.stderr)
        return False

    if DENIED not in out:
        print(f"[!] FAIL: fixed target did not print the expected denial line for "
              f"the {name}.", file=sys.stderr)
        print(f"    output ({len(out)} bytes): {out[:300]!r}", file=sys.stderr)
        return False

    if ECHO_PREFIX not in out or payload not in out:
        print(f"[!] FAIL: fixed target did not echo the {name} payload literally as "
              "data; cannot confirm the fixed output path was exercised.",
              file=sys.stderr)
        print(f"    output ({len(out)} bytes): {out[:300]!r}", file=sys.stderr)
        return False

    print(f"[*] exit code: {code}")
    print("[*] target output:")
    sys.stdout.write(out.decode("utf-8", errors="replace"))
    if not out.endswith(b"\n"):
        print()
    print(f"[+] {name}: input echoed literally as data; denial path only.")
    return True


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.timeout <= 0:
        print("[!] --timeout must be greater than 0", file=sys.stderr)
        return 2

    if not FIXED.is_file():
        print(f"[!] fixed target not found: {FIXED}", file=sys.stderr)
        print("    Build the lab targets first: make all", file=sys.stderr)
        return 1
    if not FLAG_FILE.is_file():
        print(f"[!] flag file not found: {FLAG_FILE}", file=sys.stderr)
        return 1
    lab_flag = FLAG_FILE.read_text(encoding="utf-8").strip().encode("utf-8")
    if not lab_flag:
        print(f"[!] flag file is empty: {FLAG_FILE}", file=sys.stderr)
        return 1

    print("[*] fixed-target negative control")
    print(f"[*] fixed target : {FIXED.relative_to(ROOT)}")
    print(f"[*] timeout      : {args.timeout:.1f}s")

    for name, payload in PROBES:
        if not check_probe(name, payload, args.timeout, lab_flag):
            return 1

    print("[+] PASS: both payloads were echoed as ordinary data; the fixed target "
          "exited normally and only the denial path was printed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
