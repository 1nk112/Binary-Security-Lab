"""Human-readable (text/Markdown) and JSON renderers for ELFScope."""

from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List

from .analysis import PROTECTION_KEYS

# Order and labels for the detailed protection report and comparisons.
SECURITY_ORDER = [
    ("pie", "PIE"),
    ("nx", "NX"),
    ("canary", "Stack Canary"),
    ("relro", "RELRO"),
    ("fortify", "FORTIFY"),
    ("stripped", "Stripped"),
    ("bind_now", "BIND_NOW"),
    ("executable_stack", "Executable stack"),
    ("rpath", "RPATH"),
    ("runpath", "RUNPATH"),
    ("textrel", "TEXTREL"),
    ("writable_executable_segments", "W+X segment"),
]

INVENTORY_COLUMNS = [
    ("pie", "PIE"),
    ("nx", "NX"),
    ("canary", "Canary"),
    ("relro", "RELRO"),
    ("fortify", "FORTIFY"),
    ("stripped", "Stripped"),
]


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def _escape_md(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _status_by_key(description: Dict[str, Any]) -> Dict[str, str]:
    return {key: val["status"] for key, val in description["security"].items()}


def _matrix_row(description: Dict[str, Any]) -> Dict[str, str]:
    row = {"path": description["file"]["path"]}
    row.update(_status_by_key(description))
    return row


def _security_table(descriptions: List[Dict[str, Any]]) -> List[str]:
    lines = [
        "| File | PIE | NX | Canary | RELRO | FORTIFY | Stripped |",
        "|---|---|---|---|---|---|---|",
    ]
    for desc in descriptions:
        s = _status_by_key(desc)
        lines.append(
            "| `{path}` | {pie} | {nx} | {canary} | {relro} | {fortify} | {stripped} |".format(
                path=_escape_md(desc["file"]["path"]),
                pie=_escape_md(s.get("pie", "")),
                nx=_escape_md(s.get("nx", "")),
                canary=_escape_md(s.get("canary", "")),
                relro=_escape_md(s.get("relro", "")),
                fortify=_escape_md(s.get("fortify", "")),
                stripped=_escape_md(s.get("stripped", "")),
            )
        )
    return lines


def _security_text_table(descriptions: List[Dict[str, Any]]) -> List[str]:
    headers = ["File", "PIE", "NX", "Canary", "RELRO", "FORTIFY", "Stripped"]
    rows: List[List[str]] = []
    for desc in descriptions:
        s = _status_by_key(desc)
        rows.append(
            [
                desc["file"]["path"],
                s.get("pie", ""),
                s.get("nx", ""),
                s.get("canary", ""),
                s.get("relro", ""),
                s.get("fortify", ""),
                s.get("stripped", ""),
            ]
        )
    widths = [len(h) for h in headers]
    for row in rows:
        for i, value in enumerate(row):
            widths[i] = max(widths[i], len(value))
    lines = ["  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))]
    lines.append("  ".join("-" * w for w in widths))
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(len(row))))
    return lines


def _evidence_lines(description: Dict[str, Any], markdown: bool, indent: str = "  ") -> List[str]:
    lines: List[str] = []
    for key, label in SECURITY_ORDER:
        item = description["security"].get(key)
        if item is None:
            continue
        if markdown:
            lines.append(f"- **{label}**: `{item['status']}` — {_escape_md(item['evidence'])}")
        else:
            lines.append(f"{indent}{label:<16}: {item['status']:<8} ({item['evidence']})")
    return lines


# ---------------------------------------------------------------------------
# info
# ---------------------------------------------------------------------------
def _info_header_lines(desc: Dict[str, Any], markdown: bool) -> List[str]:
    meta = desc["elf"]
    lines: List[str] = []
    if markdown:
        lines += [
            f"# ELFScope report: `{_escape_md(desc['file']['path'])}`",
            "",
            "## File",
            "",
            "| Property | Value |",
            "|---|---|",
            f"| Size | {desc['file']['size']} bytes |",
            f"| SHA-256 | `{desc['file']['sha256']}` |",
            f"| Class | {meta['class']} ({meta['endianness']}-endian, {meta['bits']}-bit) |",
            f"| Type | {meta['type']} |",
            f"| Machine | {meta['machine']} |",
            f"| Entry | `{meta['entry']}` |",
            f"| Interpreter | {('`' + str(meta['interpreter']) + '`') if meta['interpreter'] else '(none)'} |",
            f"| Build ID | {('`' + str(meta['build_id']) + '`') if meta['build_id'] else '(none)'} |",
            f"| Compiler | {_escape_md(meta['comment']) if meta['comment'] else '(no .comment)'} |",
            f"| Stripped | {'yes' if meta['stripped'] else 'no'} |",
            "",
            "## Security checks",
            "",
        ]
    else:
        lines += [
            "=== ELFScope report ===",
            f"File        : {desc['file']['path']}",
            f"Size        : {desc['file']['size']} bytes",
            f"SHA-256     : {desc['file']['sha256']}",
            f"Class       : {meta['class']} ({meta['endianness']}-endian, {meta['bits']}-bit)",
            f"Type        : {meta['type']}",
            f"Machine     : {meta['machine']}",
            f"Entry       : {meta['entry']}",
            f"Interpreter : {meta['interpreter'] or '(none)'}",
            f"Build ID    : {meta['build_id'] or '(none)'}",
            f"Compiler    : {meta['comment'] or '(no .comment)'}",
            f"Stripped    : {'yes' if meta['stripped'] else 'no'}",
            "",
            "--- Security checks ---",
        ]
    return lines


def _program_headers_markdown(desc: Dict[str, Any]) -> List[str]:
    if not desc["program_headers"]:
        return ["_No program headers._", ""]
    lines = [
        "| # | Type | Perm | Offset | Vaddr | Filesz | Memsz | Align |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for i, ph in enumerate(desc["program_headers"]):
        lines.append(
            f"| {i} | {ph['type']} | {ph['flags']} | {ph['offset']} | {ph['vaddr']} | "
            f"{ph['filesz']} | {ph['memsz']} | {ph['align']} |"
        )
    return lines + [""]


def _program_headers_text(desc: Dict[str, Any]) -> List[str]:
    if not desc["program_headers"]:
        return ["No program headers.", ""]
    headers = ["Idx", "Type", "Perm", "Offset", "Vaddr", "Filesz", "Memsz", "Align"]
    rows = []
    for i, ph in enumerate(desc["program_headers"]):
        rows.append(
            [
                str(i),
                ph["type"],
                ph["flags"],
                ph["offset"],
                ph["vaddr"],
                ph["filesz"],
                ph["memsz"],
                ph["align"],
            ]
        )
    widths = [len(h) for h in headers]
    for row in rows:
        for i, value in enumerate(row):
            widths[i] = max(widths[i], len(value))
    lines = ["  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))]
    lines.append("  ".join("-" * w for w in widths))
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(len(row))))
    return lines + [""]


def _sections_markdown(desc: Dict[str, Any]) -> List[str]:
    if not desc["sections"]:
        return ["_No section headers._", ""]
    lines = [
        "| # | Name | Type | Flags | Addr | Offset | Size | Link | Info | Align | EntSize |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for sec in desc["sections"]:
        lines.append(
            f"| {sec['index']} | `{_escape_md(sec['name'])}` | {sec['type']} | {sec['flags']} | "
            f"{sec['addr']} | {sec['offset']} | {sec['size']} | {sec['link']} | {sec['info']} | "
            f"{sec['addralign']} | {sec['entsize']} |"
        )
    return lines + [""]


def _sections_text(desc: Dict[str, Any]) -> List[str]:
    if not desc["sections"]:
        return ["No section headers.", ""]
    headers = ["Idx", "Name", "Type", "Flags", "Addr", "Offset", "Size", "Lk", "Inf", "Al", "Ent"]
    rows = []
    for sec in desc["sections"]:
        rows.append(
            [
                str(sec["index"]),
                sec["name"],
                sec["type"],
                sec["flags"],
                sec["addr"],
                sec["offset"],
                sec["size"],
                str(sec["link"]),
                str(sec["info"]),
                sec["addralign"],
                sec["entsize"],
            ]
        )
    widths = [len(h) for h in headers]
    for row in rows:
        for i, value in enumerate(row):
            widths[i] = max(widths[i], len(value))
    lines = ["  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))]
    lines.append("  ".join("-" * w for w in widths))
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(len(row))))
    return lines + [""]


def _dynamic_markdown(desc: Dict[str, Any]) -> List[str]:
    dyn = desc["dynamic"]
    if not dyn["present"]:
        return ["_No dynamic section or PT_DYNAMIC segment._", ""]
    lines = [
        f"- DT_NEEDED: {', '.join(f'`{_escape_md(x)}`' for x in dyn['needed']) if dyn['needed'] else '(none)'}",
        f"- DT_SONAME: {('`' + _escape_md(dyn['soname']) + '`') if dyn['soname'] else '(none)'}",
        f"- DT_RPATH: {('`' + _escape_md(dyn['rpath']) + '`') if dyn['rpath'] else '(none)'}",
        f"- DT_RUNPATH: {('`' + _escape_md(dyn['runpath']) + '`') if dyn['runpath'] else '(none)'}",
        f"- BIND_NOW: {'yes' if dyn['bind_now'] else 'no'}",
        f"- TEXTREL: {'yes' if dyn['textrel'] else 'no'}",
        f"- FLAGS: `{dyn['flags']}`; FLAGS_1: `{dyn['flags_1']}`; DF_1_PIE: {'yes' if dyn['pie_flag'] else 'no'}",
    ]
    return lines + [""]


def _dynamic_text(desc: Dict[str, Any]) -> List[str]:
    dyn = desc["dynamic"]
    if not dyn["present"]:
        return ["No dynamic section or PT_DYNAMIC segment.", ""]
    return [
        f"DT_NEEDED   : {', '.join(dyn['needed']) if dyn['needed'] else '(none)'}",
        f"DT_SONAME   : {dyn['soname'] or '(none)'}",
        f"DT_RPATH    : {dyn['rpath'] or '(none)'}",
        f"DT_RUNPATH  : {dyn['runpath'] or '(none)'}",
        f"BIND_NOW    : {'yes' if dyn['bind_now'] else 'no'}",
        f"TEXTREL     : {'yes' if dyn['textrel'] else 'no'}",
        f"FLAGS       : {dyn['flags']}; FLAGS_1: {dyn['flags_1']}; DF_1_PIE: {'yes' if dyn['pie_flag'] else 'no'}",
        "",
    ]


def _symbols_markdown(desc: Dict[str, Any]) -> List[str]:
    selected = desc["symbols"]["selected"]
    if not selected:
        return ["_No selected symbols._", ""]
    lines = [
        "| Symbol | Value | Size | Type | Bind | Source |",
        "|---|---|---|---|---|---|",
    ]
    for sym in selected:
        lines.append(
            f"| `{_escape_md(sym['name'])}` | {sym['value']} | {sym['size']} | {sym['type']} | "
            f"{sym['bind']} | {sym['source']} |"
        )
    return lines + [""]


def _symbols_text(desc: Dict[str, Any]) -> List[str]:
    selected = desc["symbols"]["selected"]
    if not selected:
        return ["No selected symbols.", ""]
    headers = ["Symbol", "Value", "Size", "Type", "Bind", "Source"]
    rows = [
        [sym["name"], sym["value"], str(sym["size"]), sym["type"], sym["bind"], sym["source"]]
        for sym in selected
    ]
    widths = [len(h) for h in headers]
    for row in rows:
        for i, value in enumerate(row):
            widths[i] = max(widths[i], len(value))
    lines = ["  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))]
    lines.append("  ".join("-" * w for w in widths))
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(len(row))))
    return lines + [""]


def render_info(desc: Dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return _json(desc)

    markdown = fmt == "markdown"
    lines = _info_header_lines(desc, markdown)
    if markdown:
        lines += _evidence_lines(desc, markdown=True)
        lines += ["", "## Program headers", ""] + _program_headers_markdown(desc)
        lines += ["## Section headers", ""] + _sections_markdown(desc)
        lines += ["## Dynamic section", ""] + _dynamic_markdown(desc)
        lines += [
            "## Selected symbols",
            "",
            f"Symbol tables: .symtab={desc['symbols']['symtab_count']} entries, "
            f".dynsym={desc['symbols']['dynsym_count']} entries.",
            "",
        ] + _symbols_markdown(desc)
    else:
        lines += _evidence_lines(desc, markdown=False)
        lines += ["", "--- Program headers ---"] + _program_headers_text(desc)
        lines += ["--- Section headers ---"] + _sections_text(desc)
        lines += ["--- Dynamic section ---"] + _dynamic_text(desc)
        lines += [
            "--- Selected symbols ---",
            f".symtab={desc['symbols']['symtab_count']} entries; "
            f".dynsym={desc['symbols']['dynsym_count']} entries",
        ] + _symbols_text(desc)

    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# security
# ---------------------------------------------------------------------------
def render_security(descriptions: List[Dict[str, Any]], fmt: str) -> str:
    if fmt == "json":
        return _json(
            {
                "files": descriptions,
                "matrix": [_matrix_row(desc) for desc in descriptions],
            }
        )

    markdown = fmt == "markdown"
    lines: List[str] = []
    if markdown:
        lines += ["# ELFScope security summary", ""]
        lines += _security_table(descriptions)
        lines += ["", "## Evidence", ""]
        for desc in descriptions:
            lines += [f"### `{_escape_md(desc['file']['path'])}`", ""]
            lines += _evidence_lines(desc, markdown=True)
            lines.append("")
    else:
        lines += ["=== ELFScope security summary ===", ""]
        lines += _security_text_table(descriptions)
        lines += ["", "--- Evidence ---", ""]
        for desc in descriptions:
            lines += [f"[{desc['file']['path']}]"]
            lines += _evidence_lines(desc, markdown=False)
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# compare
# ---------------------------------------------------------------------------
def _compare_metadata(desc_a: Dict[str, Any], desc_b: Dict[str, Any]) -> List[tuple]:
    meta_a, meta_b = desc_a["elf"], desc_b["elf"]
    return [
        ("Class", meta_a["class"], meta_b["class"]),
        ("Type", meta_a["type"], meta_b["type"]),
        ("Machine", meta_a["machine"], meta_b["machine"]),
        ("Entry", meta_a["entry"], meta_b["entry"]),
        ("Interpreter", meta_a["interpreter"] or "(none)", meta_b["interpreter"] or "(none)"),
        ("Build ID", meta_a["build_id"] or "(none)", meta_b["build_id"] or "(none)"),
        ("Stripped", "yes" if meta_a["stripped"] else "no", "yes" if meta_b["stripped"] else "no"),
    ]


def _compare_differences(desc_a: Dict[str, Any], desc_b: Dict[str, Any]) -> List[Dict[str, Any]]:
    differences: List[Dict[str, Any]] = []
    meta_fields = [
        ("type", desc_a["elf"]["type"], desc_b["elf"]["type"]),
        ("machine", desc_a["elf"]["machine"], desc_b["elf"]["machine"]),
        ("class", desc_a["elf"]["class"], desc_b["elf"]["class"]),
        ("endianness", desc_a["elf"]["endianness"], desc_b["elf"]["endianness"]),
        ("entry", desc_a["elf"]["entry"], desc_b["elf"]["entry"]),
        ("interpreter", desc_a["elf"]["interpreter"], desc_b["elf"]["interpreter"]),
        ("build_id", desc_a["elf"]["build_id"], desc_b["elf"]["build_id"]),
        ("dynamic.needed", desc_a["dynamic"]["needed"], desc_b["dynamic"]["needed"]),
    ]
    for field, value_a, value_b in meta_fields:
        if value_a != value_b:
            differences.append({"field": field, "a": value_a, "b": value_b})
    for key, label in SECURITY_ORDER:
        item_a = desc_a["security"].get(key)
        item_b = desc_b["security"].get(key)
        if item_a is None or item_b is None:
            continue
        if item_a["status"] != item_b["status"]:
            differences.append(
                {
                    "field": f"security.{key}",
                    "label": label,
                    "a": item_a["status"],
                    "b": item_b["status"],
                }
            )
    return differences


def render_compare(desc_a: Dict[str, Any], desc_b: Dict[str, Any], fmt: str) -> str:
    differences = _compare_differences(desc_a, desc_b)
    if fmt == "json":
        return _json({"left": desc_a, "right": desc_b, "differences": differences})

    markdown = fmt == "markdown"
    lines: List[str] = []
    if markdown:
        lines += ["# ELFScope comparison", ""]
        lines += [f"- A: `{_escape_md(desc_a['file']['path'])}`", f"- B: `{_escape_md(desc_b['file']['path'])}`"]
        lines += ["", "## ELF metadata", "", "| Property | A | B |", "|---|---|---|"]
        for label, value_a, value_b in _compare_metadata(desc_a, desc_b):
            lines.append(f"| {label} | {_escape_md(value_a)} | {_escape_md(value_b)} |")
        lines += ["", "## Protection checks", "", "| Check | A | B |", "|---|---|---|"]
        for key, label in SECURITY_ORDER:
            item_a = desc_a["security"].get(key)
            item_b = desc_b["security"].get(key)
            if item_a is None or item_b is None:
                continue
            lines.append(f"| {label} | {_escape_md(item_a['status'])} | {_escape_md(item_b['status'])} |")
        lines += ["", "## Dynamic dependencies", ""]
        needed_a, needed_b = desc_a["dynamic"]["needed"], desc_b["dynamic"]["needed"]
        if not needed_a and not needed_b:
            lines.append("_No DT_NEEDED entries in either file._")
        else:
            lines += ["| A | B |", "|---|---|"]
            for i in range(max(len(needed_a), len(needed_b))):
                left = f"`{_escape_md(needed_a[i])}`" if i < len(needed_a) else ""
                right = f"`{_escape_md(needed_b[i])}`" if i < len(needed_b) else ""
                lines.append(f"| {left} | {right} |")
        lines += ["", "## Key differences", ""]
        if differences:
            for diff in differences:
                if "label" in diff:
                    lines.append(f"- {diff['label']}: `{diff['a']}` -> `{diff['b']}`")
                else:
                    lines.append(
                        f"- `{diff['field']}`: `{_escape_md(diff['a'])}` -> `{_escape_md(diff['b'])}`"
                    )
        else:
            lines.append("_No differences in the compared fields._")
    else:
        lines += ["=== ELFScope comparison ==="]
        lines += [f"A: {desc_a['file']['path']}", f"B: {desc_b['file']['path']}", ""]
        lines += ["--- ELF metadata ---"]
        meta_rows = _compare_metadata(desc_a, desc_b)
        label_width = max(len(row[0]) for row in meta_rows)
        val_a_width = max(len(str(row[1])) for row in meta_rows)
        for label, value_a, value_b in meta_rows:
            lines.append(f"{label:<{label_width}} : {str(value_a):<{val_a_width}} | {value_b}")
        lines += ["", "--- Protection checks ---"]
        for key, label in SECURITY_ORDER:
            item_a = desc_a["security"].get(key)
            item_b = desc_b["security"].get(key)
            if item_a is None or item_b is None:
                continue
            lines.append(f"{label:<16}: {item_a['status']:<9} -> {item_b['status']}")
        lines += ["", "--- Dynamic dependencies ---"]
        needed_a, needed_b = desc_a["dynamic"]["needed"], desc_b["dynamic"]["needed"]
        if not needed_a and not needed_b:
            lines.append("(none)")
        else:
            lines.append(f"A: {', '.join(needed_a) or '(none)'}")
            lines.append(f"B: {', '.join(needed_b) or '(none)'}")
        lines += ["", "--- Key differences ---"]
        if differences:
            for diff in differences:
                if "label" in diff:
                    lines.append(f"- {diff['label']}: {diff['a']} -> {diff['b']}")
                else:
                    lines.append(f"- {diff['field']}: {diff['a']} -> {diff['b']}")
        else:
            lines.append("(none in compared fields)")
    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# inventory
# ---------------------------------------------------------------------------
def _inventory_table(inv: Dict[str, Any]) -> List[str]:
    lines = [
        "| File | Class | Machine | Type | PIE | NX | Canary | RELRO | FORTIFY |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for item in inv["elf_files"]:
        s = {key: val["status"] for key, val in item["security"].items()}
        lines.append(
            f"| `{_escape_md(item['path'])}` | {item['class']} | {item['machine']} | {item['type']} | "
            f"{s.get('pie', '')} | {s.get('nx', '')} | {s.get('canary', '')} | "
            f"{s.get('relro', '')} | {s.get('fortify', '')} |"
        )
    return lines


def _inventory_text_table(inv: Dict[str, Any]) -> List[str]:
    headers = ["File", "Class", "Machine", "Type", "PIE", "NX", "Canary", "RELRO", "FORTIFY"]
    rows = []
    for item in inv["elf_files"]:
        s = {key: val["status"] for key, val in item["security"].items()}
        rows.append(
            [
                item["path"],
                item["class"],
                item["machine"],
                item["type"],
                s.get("pie", ""),
                s.get("nx", ""),
                s.get("canary", ""),
                s.get("relro", ""),
                s.get("fortify", ""),
            ]
        )
    widths = [len(h) for h in headers]
    for row in rows:
        for i, value in enumerate(row):
            widths[i] = max(widths[i], len(value))
    lines = ["  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))]
    lines.append("  ".join("-" * w for w in widths))
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(len(row))))
    return lines


def render_inventory(inv: Dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return _json(inv)

    markdown = fmt == "markdown"
    lines: List[str] = []
    if markdown:
        lines += [
            "# ELFScope inventory",
            "",
            f"- Root: `{_escape_md(inv['root'])}`",
            f"- ELF files found: **{inv['elf_count']}**",
            f"- Non-ELF files skipped: {inv['skipped_non_elf']}",
            f"- Parse errors: {len(inv['errors'])}",
            "",
        ]
        if inv["elf_files"]:
            lines += _inventory_table(inv) + [""]
        else:
            lines += ["_No ELF files found._", ""]
        if inv["errors"]:
            lines += ["## Errors", ""]
            for err in inv["errors"]:
                lines.append(f"- `{_escape_md(err['path'])}`: {_escape_md(err['error'])}")
            lines.append("")
    else:
        lines += [
            "=== ELFScope inventory ===",
            f"Root: {inv['root']}",
            f"ELF files found: {inv['elf_count']}",
            f"Non-ELF files skipped: {inv['skipped_non_elf']}",
            f"Parse errors: {len(inv['errors'])}",
            "",
        ]
        if inv["elf_files"]:
            lines += _inventory_text_table(inv) + [""]
        else:
            lines += ["No ELF files found.", ""]
        if inv["errors"]:
            lines += ["Errors:"]
            for err in inv["errors"]:
                lines.append(f"  {err['path']}: {err['error']}")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"
