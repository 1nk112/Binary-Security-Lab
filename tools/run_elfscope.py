#!/usr/bin/env python3
"""Launcher for ELFScope that works without installing the package.

Usage examples:
    python tools/run_elfscope.py info build/stack_overflow/vulnerable
    python tools/run_elfscope.py security build/stack_overflow/* --format json
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from elfscope.cli import main  # noqa: E402  (path setup must come first)

if __name__ == "__main__":
    raise SystemExit(main())
