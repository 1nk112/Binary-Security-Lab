"""Turn parsed ELF objects into the stable dictionaries used by the CLI."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .elf import (
    ELFFile,
    ELFError,
    ET_DYN,
    ET_EXEC,
    ET_REL,
    PF_W,
    PF_X,
    PT_GNU_RELRO,
    PT_GNU_STACK,
    PT_INTERP,
    PT_LOAD,
    SHT_SYMTAB,
    _hex,
    permissions,
)

# Symbols that are useful when reading this lab and most ordinary binaries.
INTERESTING_SYMBOLS = {
    "_start",
    "main",
    "win",
    "g_authorized",
    "__libc_start_main",
    "__stack_chk_fail",
    "__stack_chk_guard",
    "__stack_chk_fail_local",
    "printf",
    "__printf_chk",
    "vprintf",
    "read",
    "fgets",
    "__fgets_chk",
    "execl",
    "system",
    "execve",
}

# Protection checks that appear in the comparison matrix.
PROTECTION_KEYS: List[Tuple[str, str]] = [
    ("pie", "PIE"),
    ("nx", "NX"),
    ("canary", "Stack Canary"),
    ("relro", "RELRO"),
    ("fortify", "FORTIFY"),
    ("stripped", "Stripped"),
]


def _check(status: str, evidence: str) -> Dict[str, str]:
    return {"status": status, "evidence": evidence}


def _program_headers(elf: ELFFile) -> List[Dict[str, Any]]:
    return [
        {
            "type": ph.type_name,
            "type_value": ph.type,
            "flags": permissions(ph.flags),
            "flags_value": ph.flags,
            "offset": _hex(ph.offset),
            "vaddr": _hex(ph.vaddr),
            "paddr": _hex(ph.paddr),
            "filesz": _hex(ph.filesz),
            "memsz": _hex(ph.memsz),
            "align": _hex(ph.align),
        }
        for ph in elf.program_headers
    ]


def _sections(elf: ELFFile) -> List[Dict[str, Any]]:
    return [
        {
            "index": sec.index,
            "name": sec.name,
            "type": sec.type_name,
            "type_value": sec.type,
            "flags": _hex(sec.flags),
            "addr": _hex(sec.addr),
            "offset": _hex(sec.offset),
            "size": _hex(sec.size),
            "link": sec.link,
            "info": sec.info,
            "addralign": _hex(sec.addralign),
            "entsize": _hex(sec.entsize),
        }
        for sec in elf.sections
    ]


def _dynamic_dict(elf: ELFFile) -> Dict[str, Any]:
    dyn = elf.dynamic
    return {
        "present": dyn.present,
        "needed": list(dyn.needed),
        "soname": dyn.soname,
        "rpath": dyn.rpath,
        "runpath": dyn.runpath,
        "flags": _hex(dyn.flags),
        "flags_1": _hex(dyn.flags_1),
        "bind_now": dyn.bind_now,
        "textrel": dyn.textrel,
        "pie_flag": dyn.pie_flag,
    }


def _selected_symbols(elf: ELFFile) -> List[Dict[str, Any]]:
    seen: set[Tuple[str, str, int]] = set()
    selected: List[Dict[str, Any]] = []

    # Include entry-point symbols even in unusual binaries.
    entry_names = {
        s.name
        for s in elf.symbols
        if s.name and s.value == elf.entry and elf.entry != 0
    }

    for sym in elf.symbols:
        if not sym.name:
            continue
        if sym.name not in INTERESTING_SYMBOLS and sym.name not in entry_names:
            continue
        key = (sym.name, sym.source, sym.value)
        if key in seen:
            continue
        seen.add(key)
        selected.append(
            {
                "name": sym.name,
                "value": _hex(sym.value),
                "size": sym.size,
                "type": sym.type_name,
                "bind": sym.bind_name,
                "source": sym.source,
            }
        )
    selected.sort(key=lambda item: (item["name"], item["source"], item["value"]))
    return selected


def _security(elf: ELFFile) -> Dict[str, Dict[str, str]]:
    checks: Dict[str, Dict[str, str]] = {}

    has_phdrs = bool(elf.program_headers)
    interp = elf.interpreter is not None or any(
        ph.type == PT_INTERP for ph in elf.program_headers
    )

    # PIE -------------------------------------------------------------
    if elf.type == ET_EXEC:
        checks["pie"] = _check("disabled", "e_type is ET_EXEC")
    elif elf.type == ET_DYN:
        if interp and elf.dynamic.pie_flag:
            checks["pie"] = _check(
                "enabled", "ET_DYN + PT_INTERP + DF_1_PIE"
            )
        elif interp:
            checks["pie"] = _check("enabled", "ET_DYN + PT_INTERP")
        elif elf.dynamic.pie_flag:
            checks["pie"] = _check("enabled", "ET_DYN + DF_1_PIE")
        else:
            checks["pie"] = _check(
                "n/a", "ET_DYN without PT_INTERP/DF_1_PIE (shared object)"
            )
    elif elf.type == ET_REL:
        checks["pie"] = _check("n/a", "e_type is ET_REL")
    else:
        checks["pie"] = _check("n/a", f"e_type is {elf.type_name}")

    # NX --------------------------------------------------------------
    stack = next((ph for ph in elf.program_headers if ph.type == PT_GNU_STACK), None)
    if not has_phdrs:
        checks["nx"] = _check("n/a", "no program headers")
        checks["executable_stack"] = _check("n/a", "no program headers")
    elif stack is None:
        checks["nx"] = _check("unknown", "no PT_GNU_STACK segment")
        checks["executable_stack"] = _check("unknown", "no PT_GNU_STACK segment")
    else:
        if stack.flags & PF_X:
            checks["nx"] = _check("disabled", "PT_GNU_STACK has PF_X")
            checks["executable_stack"] = _check("yes", "PT_GNU_STACK has PF_X")
        else:
            checks["nx"] = _check("enabled", "PT_GNU_STACK lacks PF_X")
            checks["executable_stack"] = _check("no", "PT_GNU_STACK lacks PF_X")

    # RELRO -----------------------------------------------------------
    relro = next((ph for ph in elf.program_headers if ph.type == PT_GNU_RELRO), None)
    if not has_phdrs:
        checks["relro"] = _check("n/a", "no program headers")
        checks["bind_now"] = _check("n/a", "no program headers")
    elif relro is None:
        checks["relro"] = _check("none", "no PT_GNU_RELRO segment")
        checks["bind_now"] = _check(
            "yes" if elf.dynamic.bind_now else "no",
            "DT_BIND_NOW/DT_FLAGS NOW present" if elf.dynamic.bind_now else "lazy binding (no BIND_NOW)",
        )
    else:
        checks["relro"] = _check(
            "full" if elf.dynamic.bind_now else "partial",
            "PT_GNU_RELRO + BIND_NOW" if elf.dynamic.bind_now else "PT_GNU_RELRO without BIND_NOW",
        )
        checks["bind_now"] = _check(
            "yes" if elf.dynamic.bind_now else "no",
            "DT_BIND_NOW/DT_FLAGS NOW present" if elf.dynamic.bind_now else "lazy binding (no BIND_NOW)",
        )

    # Canary ----------------------------------------------------------
    canary_names = [
        name
        for name in ("__stack_chk_fail", "__stack_chk_guard", "__stack_chk_fail_local")
        if name in elf.symbol_names
    ]
    if canary_names:
        checks["canary"] = _check("enabled", "symbols: " + ", ".join(canary_names))
    else:
        checks["canary"] = _check(
            "disabled", "no __stack_chk_fail/__stack_chk_guard symbol found"
        )

    # FORTIFY ---------------------------------------------------------
    fortify_names = sorted(
        {
            name
            for name in elf.symbol_names
            if name.startswith("__") and name.endswith("_chk")
        }
    )
    if fortify_names:
        shown = ", ".join(fortify_names[:12])
        if len(fortify_names) > 12:
            shown += f", ... (+{len(fortify_names) - 12} more)"
        checks["fortify"] = _check("enabled", "fortified symbols: " + shown)
    else:
        checks["fortify"] = _check(
            "disabled", "no __*_chk symbols found (heuristic)"
        )

    # Other information ----------------------------------------------
    checks["rpath"] = _check(
        "present" if elf.dynamic.rpath else "none",
        f"DT_RPATH={elf.dynamic.rpath!r}" if elf.dynamic.rpath else "DT_RPATH absent",
    )
    checks["runpath"] = _check(
        "present" if elf.dynamic.runpath else "none",
        f"DT_RUNPATH={elf.dynamic.runpath!r}" if elf.dynamic.runpath else "DT_RUNPATH absent",
    )
    checks["textrel"] = _check(
        "enabled" if elf.dynamic.textrel else "disabled",
        "DT_TEXTREL or DF_TEXTREL set" if elf.dynamic.textrel else "no text relocations",
    )
    w_x = [
        ph for ph in elf.program_headers if ph.type == PT_LOAD and (ph.flags & PF_W) and (ph.flags & PF_X)
    ]
    checks["writable_executable_segments"] = _check(
        "present" if w_x else "none",
        f"{len(w_x)} PT_LOAD segment(s) with W+X" if w_x else "no W+X PT_LOAD segment",
    )

    # Stripped: based on .symtab, not on debug information.
    symtab_sections = [sec for sec in elf.sections if sec.type == SHT_SYMTAB]
    if elf.sections:
        if symtab_sections:
            checks["stripped"] = _check("no", "SHT_SYMTAB section present")
        else:
            checks["stripped"] = _check("yes", "no SHT_SYMTAB section")
    else:
        checks["stripped"] = _check(
            "yes", "no section headers; cannot confirm absence of .symtab"
        )

    return checks


def describe(elf: ELFFile) -> Dict[str, Any]:
    """Return a JSON-serialisable description of an ELF image."""
    return {
        "file": {
            "path": elf.path,
            "size": elf.size,
            "sha256": elf.sha256,
        },
        "elf": {
            "class": elf.class_name,
            "bits": elf.bits,
            "endianness": elf.endianness,
            "ident_version": elf.ident_version,
            "osabi": elf.osabi_name,
            "abi_version": elf.abi_version,
            "type": elf.type_name,
            "type_value": elf.type,
            "machine": elf.machine_name,
            "machine_value": elf.machine,
            "entry": _hex(elf.entry),
            "flags": _hex(elf.flags),
            "header_size": elf.header_size,
            "interpreter": elf.interpreter,
            "build_id": elf.build_id,
            "comment": elf.comment,
            "stripped": elf.stripped,
        },
        "program_headers": _program_headers(elf),
        "sections": _sections(elf),
        "dynamic": _dynamic_dict(elf),
        "symbols": {
            "symtab_count": len(elf.symtab_symbols),
            "dynsym_count": len(elf.dynsym_symbols),
            "selected": _selected_symbols(elf),
        },
        "security": _security(elf),
    }


def inventory_summary(description: Dict[str, Any]) -> Dict[str, Any]:
    """Shorten a full description for directory inventories."""
    elf = description["elf"]
    return {
        "path": description["file"]["path"],
        "size": description["file"]["size"],
        "sha256": description["file"]["sha256"],
        "class": elf["class"],
        "machine": elf["machine"],
        "type": elf["type"],
        "entry": elf["entry"],
        "interpreter": elf["interpreter"],
        "security": description["security"],
    }


def collect_inventory(root: str | Path) -> Dict[str, Any]:
    """Recursively find ELF files under *root* and summarise them.

    Non-ELF files are counted and skipped.  A corrupt file that starts with the
    ELF magic is recorded in ``errors`` and does not abort the scan.
    """
    root_path = Path(root)
    if not root_path.exists():
        raise ELFError(f"path does not exist: {root_path}")

    # A single explicitly named file is parsed strictly: if it is not a valid
    # ELF, report an error to the caller instead of silently skipping it.
    if root_path.is_file():
        if not ELFFile.looks_like_elf(root_path):
            raise ELFError(f"not an ELF file: {root_path}")
        parsed = ELFFile.from_path(root_path)
        description = describe(parsed)
        summary = inventory_summary(description)
        summary["path"] = root_path.name
        return {
            "root": str(root_path),
            "elf_count": 1,
            "skipped_non_elf": 0,
            "elf_files": [summary],
            "errors": [],
        }

    files: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
        dirnames.sort()
        for filename in sorted(filenames):
            files.append(Path(dirpath) / filename)

    skipped_non_elf = 0
    elf_files: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    for path in files:
        if not ELFFile.looks_like_elf(path):
            skipped_non_elf += 1
            continue
        try:
            parsed = ELFFile.from_path(path)
            display = str(path.relative_to(root_path))
            description = describe(parsed)
            summary = inventory_summary(description)
            summary["path"] = display
            elf_files.append(summary)
        except (ELFError, OSError) as exc:
            try:
                display = str(path.relative_to(root_path))
            except ValueError:
                display = str(path)
            errors.append({"path": display, "error": str(exc)})

    return {
        "root": str(root_path),
        "elf_count": len(elf_files),
        "skipped_non_elf": skipped_non_elf,
        "elf_files": elf_files,
        "errors": errors,
    }
