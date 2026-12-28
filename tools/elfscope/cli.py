"""Command-line interface for ELFScope."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__
from .analysis import collect_inventory, describe
from .elf import ELFFile, ELFError
from .render import render_compare, render_info, render_inventory, render_security

FORMATS = ("text", "markdown", "json")


def _add_format(parser: argparse.ArgumentParser, help_text: str) -> None:
    parser.add_argument(
        "--format",
        choices=FORMATS,
        default="text",
        help=help_text + " (default: text)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="elfscope",
        description=(
            "Inspect ELF headers, program/section headers, dynamic metadata, symbols, "
            "and common exploit-mitigation properties. Pure Python standard library."
        ),
        epilog=(
            "Examples:\n"
            "  python tools/run_elfscope.py info build/stack_overflow/vulnerable\n"
            "  python tools/run_elfscope.py security build/stack_overflow/* --format markdown\n"
            "  python tools/run_elfscope.py compare build/stack_overflow/vulnerable "
            "build/stack_overflow/fixed\n"
            "  python tools/run_elfscope.py inventory build --format json\n"
            "Exit status: 0 on success, 1 on I/O or parse error, 2 on CLI usage error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", metavar="{info,security,compare,inventory}")
    sub.required = True

    info = sub.add_parser("info", help="show full ELF information for one file")
    info.add_argument("path", help="ELF file")
    _add_format(info, "output format")

    security = sub.add_parser(
        "security", help="show PIE/NX/Canary/RELRO/FORTIFY and related checks"
    )
    security.add_argument("paths", nargs="+", help="one or more ELF files")
    _add_format(security, "output format")

    compare = sub.add_parser(
        "compare", help="compare headers and protections of two ELF files"
    )
    compare.add_argument("left", help="first ELF file (A)")
    compare.add_argument("right", help="second ELF file (B)")
    _add_format(compare, "output format")

    inventory = sub.add_parser(
        "inventory", help="recursively find ELF files and summarise their protections"
    )
    inventory.add_argument("path", help="directory (or a single file) to scan")
    _add_format(inventory, "output format")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "info":
            output = render_info(describe(ELFFile.from_path(args.path)), args.format)
        elif args.command == "security":
            descriptions = [describe(ELFFile.from_path(path)) for path in args.paths]
            output = render_security(descriptions, args.format)
        elif args.command == "compare":
            desc_a = describe(ELFFile.from_path(args.left))
            desc_b = describe(ELFFile.from_path(args.right))
            output = render_compare(desc_a, desc_b, args.format)
        elif args.command == "inventory":
            output = render_inventory(collect_inventory(args.path), args.format)
        else:  # pragma: no cover - argparse should prevent this
            parser.error(f"unknown command {args.command!r}")
            return 2
    except ELFError as exc:
        print(f"elfscope: error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"elfscope: error: {exc}", file=sys.stderr)
        return 1

    sys.stdout.write(output)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
