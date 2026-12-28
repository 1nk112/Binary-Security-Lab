"""Unit and CLI tests for ELFScope.

Run from the repository root:
    py -3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT / "tools", ROOT / "tests"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from elf_fixtures import build_elf  # noqa: E402
from elfscope.analysis import collect_inventory, describe  # noqa: E402
from elfscope.cli import main  # noqa: E402
from elfscope.elf import (  # noqa: E402
    ELFError,
    ELFFile,
    PT_GNU_STACK,
    PT_INTERP,
    PT_LOAD,
)


def _run_cli(args):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(args)
    return code, stdout.getvalue(), stderr.getvalue()


class FixtureCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pie_full = build_elf(
            kind="pie",
            bind_now=True,
            canary=True,
            fortify=True,
            needed=["libc.so.6", "libm.so.6"],
            rpath="/tmp/rpath",
            runpath="/tmp/runpath",
            imports=["puts"],
            build_id=bytes.fromhex("0102030405060708"),
            comment="GCC: (fixture) 13.3.0",
            pt_load=True,
        )
        cls.exec_weak = build_elf(
            kind="exec",
            gnu_stack="exec",
            relro=False,
            interp=False,
            dynamic=False,
        )
        cls.exec_healthy = build_elf(
            kind="exec",
            gnu_stack="noexec",
            relro=True,
            bind_now=True,
            canary=True,
            fortify=True,
            interp=True,
            dynamic=True,
        )
        cls.shared = build_elf(kind="shared")
        cls.elf32be = build_elf(
            bits=32,
            endian="big",
            kind="exec",
            machine=40,
            interp=False,
            dynamic=False,
        )
        cls.elf32le = build_elf(
            bits=32,
            endian="little",
            kind="exec",
            machine=3,
            interp=False,
            dynamic=False,
            comment="GCC: (fixture32) 13.3.0",
        )
        cls.no_stack = build_elf(kind="pie", gnu_stack="absent")
        cls.pie_df1_only = build_elf(kind="shared", df_1_pie=True)
        cls.pie_no_df1 = build_elf(kind="pie", df_1_pie=False)
        cls.textrel = build_elf(
            kind="shared", rpath="/opt/x", runpath="/opt/y", textrel=True
        )


class TestELFParser(FixtureCase):
    def test_elf64_pie_header_and_metadata(self):
        elf = ELFFile.from_bytes(self.pie_full, "pie_full")
        self.assertEqual(elf.bits, 64)
        self.assertEqual(elf.class_name, "ELF64")
        self.assertTrue(elf.is_little_endian)
        self.assertEqual(elf.endianness, "little")
        self.assertEqual(elf.type_name, "ET_DYN")
        self.assertEqual(elf.type, 3)
        self.assertEqual(elf.machine_name, "EM_X86_64")
        self.assertEqual(elf.machine, 62)
        self.assertEqual(elf.entry, 0x1000)
        self.assertEqual(elf.interpreter, "/lib64/ld-linux-x86-64.so.2")
        self.assertEqual(elf.build_id, "0102030405060708")
        self.assertEqual(elf.comment, "GCC: (fixture) 13.3.0")
        self.assertFalse(elf.stripped)
        self.assertEqual(elf.path, "pie_full")
        self.assertEqual(elf.size, len(self.pie_full))
        self.assertEqual(len(elf.sha256), 64)
        self.assertEqual(elf.header_size, 64)
        self.assertEqual(len(elf.sha256), 64)

    def test_program_headers_and_load_mapping(self):
        elf = ELFFile.from_bytes(self.pie_full)
        types = [ph.type_name for ph in elf.program_headers]
        for expected in (
            "PT_LOAD",
            "PT_INTERP",
            "PT_DYNAMIC",
            "PT_NOTE",
            "PT_GNU_STACK",
            "PT_GNU_RELRO",
        ):
            self.assertIn(expected, types)
        self.assertEqual(len(elf.program_headers), 6)
        interp = next(ph for ph in elf.program_headers if ph.type == PT_INTERP)
        self.assertEqual(interp.perms, "r--")
        load = next(ph for ph in elf.program_headers if ph.type == PT_LOAD)
        self.assertEqual(load.perms, "r-x")
        text = elf.section(".text")
        assert text is not None
        self.assertEqual(elf.vaddr_to_offset(text.addr), text.offset)
        self.assertEqual(elf.vaddr_to_offset(text.addr + 4), text.offset + 4)
        self.assertIsNone(elf.vaddr_to_offset(0xDEADBEEF))

    def test_sections_names_types_and_links(self):
        elf = ELFFile.from_bytes(self.pie_full)
        names = [sec.name for sec in elf.sections]
        for name in (
            "",
            ".text",
            ".data",
            ".comment",
            ".note.gnu.build-id",
            ".interp",
            ".dynstr",
            ".dynsym",
            ".dynamic",
            ".strtab",
            ".symtab",
            ".shstrtab",
        ):
            self.assertIn(name, names)
        self.assertEqual(elf.sections[0].type_name, "SHT_NULL")
        self.assertEqual(elf.section(".text").flags & 0x6, 0x6)
        self.assertEqual(elf.section(".symtab").type_name, "SHT_SYMTAB")
        self.assertEqual(elf.section(".dynsym").type_name, "SHT_DYNSYM")
        self.assertEqual(elf.section(".symtab").link, elf.section(".strtab").index)
        self.assertEqual(elf.section(".dynsym").link, elf.section(".dynstr").index)
        self.assertEqual(elf.section(".dynamic").link, elf.section(".dynstr").index)
        self.assertEqual(elf.section(".dynamic").entsize, 16)
        self.assertIn("GCC", elf.section_data(elf.section(".comment"))[0:4].decode())
        self.assertEqual(elf.e_shstrndx, elf.section(".shstrtab").index)

    def test_dynamic_entries(self):
        elf = ELFFile.from_bytes(self.pie_full)
        dyn = elf.dynamic
        self.assertTrue(dyn.present)
        self.assertEqual(dyn.needed, ["libc.so.6", "libm.so.6"])
        self.assertEqual(dyn.rpath, "/tmp/rpath")
        self.assertEqual(dyn.runpath, "/tmp/runpath")
        self.assertTrue(dyn.bind_now)
        self.assertFalse(dyn.textrel)
        self.assertTrue(dyn.pie_flag)
        self.assertEqual(dyn.flags, 0x8)  # DF_BIND_NOW
        self.assertEqual(dyn.flags_1, 0x1 | 0x08000000)  # DF_1_NOW | DF_1_PIE
        self.assertIsNone(dyn.soname)
        self.assertEqual(dyn.strtab_addr, elf.section(".dynstr").addr)
        self.assertEqual(dyn.strtab_size, elf.section(".dynstr").size)

    def test_symbol_tables(self):
        elf = ELFFile.from_bytes(self.pie_full)
        self.assertTrue(elf.has_symtab)
        symtab_names = [sym.name for sym in elf.symtab_symbols]
        dynsym_names = [sym.name for sym in elf.dynsym_symbols]
        self.assertEqual(
            symtab_names, ["", "_start", "main", "win", "g_authorized"]
        )
        self.assertEqual(
            dynsym_names,
            ["", "__libc_start_main", "puts", "__stack_chk_fail", "__printf_chk"],
        )
        by_name = {sym.name: sym for sym in elf.symbols if sym.name}
        self.assertEqual(by_name["_start"].value, 0x1000)
        self.assertEqual(by_name["main"].value, 0x1010)
        self.assertEqual(by_name["win"].value, 0x1020)
        self.assertEqual(by_name["g_authorized"].value, 0x2000)
        self.assertEqual(by_name["g_authorized"].type_name, "OBJECT")
        self.assertEqual(by_name["_start"].source, ".symtab")
        self.assertEqual(by_name["puts"].source, ".dynsym")
        self.assertEqual(by_name["puts"].shndx, 0)
        self.assertIn("__stack_chk_fail", elf.symbol_names)
        self.assertEqual(len(elf.symtab_symbols), 5)
        self.assertEqual(len(elf.dynsym_symbols), 5)

    def test_selected_symbols(self):
        desc = describe(ELFFile.from_bytes(self.pie_full))
        selected = {sym["name"]: sym for sym in desc["symbols"]["selected"]}
        for name in ("_start", "main", "win", "g_authorized", "__stack_chk_fail", "__printf_chk"):
            self.assertIn(name, selected)
        self.assertEqual(selected["win"]["value"], "0x1020")
        self.assertEqual(selected["win"]["source"], ".symtab")
        self.assertEqual(selected["__printf_chk"]["source"], ".dynsym")
        self.assertEqual(selected["g_authorized"]["type"], "OBJECT")

    def test_elf32_big_endian(self):
        elf = ELFFile.from_bytes(self.elf32be)
        self.assertEqual(elf.bits, 32)
        self.assertEqual(elf.class_name, "ELF32")
        self.assertFalse(elf.is_little_endian)
        self.assertEqual(elf.endianness, "big")
        self.assertEqual(elf.type_name, "ET_EXEC")
        self.assertEqual(elf.machine_name, "EM_ARM")
        self.assertEqual(elf.entry, 0x08049000)
        self.assertIsNone(elf.interpreter)
        self.assertFalse(elf.dynamic.present)
        self.assertFalse(elf.stripped)
        self.assertEqual(elf.section(".text").addr, 0x08049000)
        self.assertEqual(elf.section(".symtab").link, elf.section(".strtab").index)
        self.assertEqual(
            [sec.name for sec in elf.sections],
            ["", ".text", ".data", ".strtab", ".symtab", ".shstrtab"],
        )
        by_name = {sym.name: sym for sym in elf.symbols if sym.name}
        self.assertEqual(by_name["_start"].value, 0x08049000)
        self.assertEqual(by_name["win"].value, 0x08049020)
        self.assertEqual(by_name["g_authorized"].value, 0x0804A000)
        desc = describe(elf)
        self.assertEqual(desc["elf"]["class"], "ELF32")
        self.assertEqual(desc["elf"]["endianness"], "big")
        self.assertEqual(desc["security"]["nx"]["status"], "enabled")
        self.assertEqual(desc["security"]["canary"]["status"], "disabled")

    def test_elf32_little_endian(self):
        elf = ELFFile.from_bytes(self.elf32le)
        self.assertEqual(elf.bits, 32)
        self.assertEqual(elf.class_name, "ELF32")
        self.assertTrue(elf.is_little_endian)
        self.assertEqual(elf.endianness, "little")
        self.assertEqual(elf.type_name, "ET_EXEC")
        self.assertEqual(elf.machine_name, "EM_386")
        self.assertEqual(elf.entry, 0x08049000)
        self.assertEqual(elf.comment, "GCC: (fixture32) 13.3.0")
        self.assertIsNone(elf.interpreter)
        self.assertFalse(elf.dynamic.present)
        self.assertFalse(elf.stripped)
        self.assertEqual(elf.section(".symtab").link, elf.section(".strtab").index)
        by_name = {sym.name: sym for sym in elf.symbols if sym.name}
        self.assertEqual(by_name["win"].value, 0x08049020)
        self.assertEqual(by_name["g_authorized"].value, 0x0804A000)
        desc = describe(elf)
        self.assertEqual(desc["elf"]["class"], "ELF32")
        self.assertEqual(desc["security"]["pie"]["status"], "disabled")
        self.assertEqual(desc["security"]["nx"]["status"], "enabled")

    def test_shared_object_stripped(self):
        elf = ELFFile.from_bytes(self.shared)
        self.assertEqual(elf.type_name, "ET_DYN")
        self.assertIsNone(elf.interpreter)
        self.assertTrue(elf.stripped)
        self.assertFalse(elf.has_symtab)
        self.assertEqual(elf.symtab_symbols, [])
        self.assertEqual([sym.name for sym in elf.dynsym_symbols], ["", "__libc_start_main"])
        self.assertEqual(elf.dynamic.soname, "libtest.so")
        self.assertEqual(elf.dynamic.needed, ["libc.so.6"])
        self.assertEqual(elf.entry, 0)
        self.assertEqual(len([ph for ph in elf.program_headers if ph.type == PT_INTERP]), 0)
        desc = describe(elf)
        self.assertEqual(desc["security"]["pie"]["status"], "n/a")
        self.assertIn("shared object", desc["security"]["pie"]["evidence"])
        self.assertEqual(desc["security"]["stripped"]["status"], "yes")
        self.assertEqual(desc["security"]["canary"]["status"], "disabled")
        self.assertEqual(desc["security"]["relro"]["status"], "partial")
        self.assertEqual(desc["elf"]["stripped"], True)

    def test_exec_weak_fixture_statuses(self):
        elf = ELFFile.from_bytes(self.exec_weak)
        desc = describe(elf)
        s = desc["security"]
        self.assertEqual(s["pie"]["status"], "disabled")
        self.assertEqual(s["nx"]["status"], "disabled")
        self.assertEqual(s["executable_stack"]["status"], "yes")
        self.assertEqual(s["relro"]["status"], "none")
        self.assertEqual(s["canary"]["status"], "disabled")
        self.assertEqual(s["fortify"]["status"], "disabled")
        self.assertEqual(s["stripped"]["status"], "no")
        self.assertEqual(s["bind_now"]["status"], "no")
        stack = next(ph for ph in elf.program_headers if ph.type == PT_GNU_STACK)
        self.assertTrue(stack.flags & 0x1)
        self.assertEqual([ph.type_name for ph in elf.program_headers], ["PT_GNU_STACK"])

    def test_healthy_exec_full_protections(self):
        desc = describe(ELFFile.from_bytes(self.exec_healthy))
        s = desc["security"]
        self.assertEqual(s["pie"]["status"], "disabled")
        self.assertEqual(s["nx"]["status"], "enabled")
        self.assertEqual(s["canary"]["status"], "enabled")
        self.assertEqual(s["relro"]["status"], "full")
        self.assertEqual(s["bind_now"]["status"], "yes")
        self.assertEqual(s["fortify"]["status"], "enabled")
        self.assertEqual(s["stripped"]["status"], "no")
        dyn = desc["dynamic"]
        self.assertTrue(dyn["present"])
        self.assertEqual(dyn["needed"], ["libc.so.6"])
        self.assertTrue(dyn["bind_now"])
        self.assertEqual(desc["elf"]["interpreter"], "/lib64/ld-linux-x86-64.so.2")

    def test_missing_gnu_stack_reports_unknown_nx(self):
        desc = describe(ELFFile.from_bytes(self.no_stack))
        self.assertEqual(desc["security"]["nx"]["status"], "unknown")
        self.assertEqual(desc["security"]["executable_stack"]["status"], "unknown")
        self.assertIn("no PT_GNU_STACK", desc["security"]["nx"]["evidence"])
        self.assertEqual(desc["security"]["pie"]["status"], "enabled")

    def test_pie_flag_and_interpreter_variants(self):
        desc = describe(ELFFile.from_bytes(self.pie_df1_only))
        self.assertIsNone(desc["elf"]["interpreter"])
        self.assertEqual(desc["security"]["pie"]["status"], "enabled")
        self.assertEqual(desc["security"]["pie"]["evidence"], "ET_DYN + DF_1_PIE")

        desc2 = describe(ELFFile.from_bytes(self.pie_no_df1))
        self.assertEqual(desc2["security"]["pie"]["status"], "enabled")
        self.assertEqual(desc2["security"]["pie"]["evidence"], "ET_DYN + PT_INTERP")

    def test_rpath_runpath_and_textrel(self):
        elf = ELFFile.from_bytes(self.textrel)
        desc = describe(elf)
        s = desc["security"]
        self.assertEqual(s["rpath"]["status"], "present")
        self.assertEqual(s["runpath"]["status"], "present")
        self.assertEqual(s["textrel"]["status"], "enabled")
        self.assertTrue(elf.dynamic.textrel)
        self.assertEqual(elf.dynamic.rpath, "/opt/x")
        self.assertEqual(elf.dynamic.runpath, "/opt/y")
        self.assertIn("/opt/x", s["rpath"]["evidence"])
        self.assertIn("/opt/y", s["runpath"]["evidence"])

    def test_describe_is_json_serialisable(self):
        desc = describe(ELFFile.from_bytes(self.pie_full))
        text = json.dumps(desc)
        self.assertGreater(len(text), 1000)
        self.assertEqual(desc["file"]["path"], "<memory>")
        self.assertEqual(desc["security"]["pie"]["status"], "enabled")


class TestErrors(FixtureCase):
    def test_non_elf_is_rejected(self):
        with self.assertRaises(ELFError) as ctx:
            ELFFile.from_bytes(b"this is not an ELF file")
        self.assertIn("magic", str(ctx.exception))

    def test_too_small_is_rejected(self):
        with self.assertRaises(ELFError):
            ELFFile.from_bytes(b"\x7fELF")

    def test_bad_class_is_rejected(self):
        raw = bytearray(self.exec_weak)
        raw[4] = 3
        with self.assertRaises(ELFError) as ctx:
            ELFFile.from_bytes(bytes(raw))
        self.assertIn("class", str(ctx.exception))

    def test_bad_endianness_is_rejected(self):
        raw = bytearray(self.exec_weak)
        raw[5] = 0
        with self.assertRaises(ELFError) as ctx:
            ELFFile.from_bytes(bytes(raw))
        self.assertIn("data encoding", str(ctx.exception))

    def test_truncated_program_header_table(self):
        with self.assertRaises(ELFError) as ctx:
            ELFFile.from_bytes(self.pie_full[:70])
        self.assertIn("past end", str(ctx.exception))

    def test_section_table_outside_file(self):
        raw = bytearray(self.exec_weak)
        # e_shoff is at offset 40 in an ELF64 header.
        struct.pack_into("<Q", raw, 40, len(raw) + 0x10000)
        with self.assertRaises(ELFError) as ctx:
            ELFFile.from_bytes(bytes(raw))
        self.assertIn("section header table", str(ctx.exception))

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ELFError) as ctx:
                ELFFile.from_path(Path(tmp) / "does-not-exist")
        self.assertIn("cannot read", str(ctx.exception))

    def test_looks_like_elf(self):
        with tempfile.TemporaryDirectory() as tmp:
            elf_path = Path(tmp) / "a.elf"
            txt_path = Path(tmp) / "b.txt"
            elf_path.write_bytes(self.shared)
            txt_path.write_bytes(b"hello")
            self.assertTrue(ELFFile.looks_like_elf(elf_path))
            self.assertFalse(ELFFile.looks_like_elf(txt_path))
            self.assertFalse(ELFFile.looks_like_elf(Path(tmp) / "missing"))
            # Running from Windows stores CRLF in b.txt; just check that the
            # helper does not raise on ordinary text.
            self.assertEqual(elf_path.read_bytes(), self.shared)

    def test_inventory_handles_corrupt_elf(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "good.elf").write_bytes(self.shared)
            (root / "notes.txt").write_text("not an elf", encoding="utf-8")
            (root / "broken.elf").write_bytes(b"\x7fELF" + b"\x00" * 64)
            inv = collect_inventory(root)
            self.assertEqual(inv["elf_count"], 1)
            self.assertEqual(inv["skipped_non_elf"], 1)
            self.assertEqual(len(inv["errors"]), 1)
            self.assertEqual(inv["errors"][0]["path"], "broken.elf")
            self.assertEqual(inv["elf_files"][0]["path"], "good.elf")


class TestCLI(FixtureCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.pie_path = self.tmp / "pie_full.elf"
        self.weak_path = self.tmp / "exec_weak.elf"
        self.shared_path = self.tmp / "shared.elf"
        self.pie_path.write_bytes(self.pie_full)
        self.weak_path.write_bytes(self.exec_weak)
        self.shared_path.write_bytes(self.shared)

    def tearDown(self):
        self._tmp.cleanup()

    def test_info_json(self):
        code, out, err = _run_cli(["info", str(self.pie_path), "--format", "json"])
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["file"]["path"], str(self.pie_path))
        self.assertEqual(data["elf"]["class"], "ELF64")
        self.assertEqual(data["security"]["pie"]["status"], "enabled")
        self.assertEqual(data["security"]["relro"]["status"], "full")
        self.assertEqual(data["elf"]["build_id"], "0102030405060708")

    def test_info_text_and_markdown(self):
        code, out, err = _run_cli(["info", str(self.pie_path)])
        self.assertEqual(code, 0, err)
        self.assertIn("=== ELFScope report ===", out)
        self.assertIn("--- Program headers ---", out)
        self.assertIn("win", out)
        self.assertIn("__printf_chk", out)

        code, out, err = _run_cli(
            ["info", str(self.pie_path), "--format", "markdown"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("# ELFScope report:", out)
        self.assertIn("## Security checks", out)
        self.assertIn("| Symbol | Value | Size | Type | Bind | Source |", out)

    def test_security_text_markdown_and_json(self):
        args = ["security", str(self.weak_path), str(self.pie_path)]
        code, out, err = _run_cli(args)
        self.assertEqual(code, 0, err)
        self.assertIn("=== ELFScope security summary ===", out)
        self.assertIn("--- Evidence ---", out)
        self.assertIn("Stack Canary", out)
        self.assertIn("enabled", out)

        code, out, err = _run_cli(args + ["--format", "markdown"])
        self.assertEqual(code, 0, err)
        self.assertIn(
            "| File | PIE | NX | Canary | RELRO | FORTIFY | Stripped |", out
        )
        self.assertIn("## Evidence", out)
        self.assertIn("### `", out)
        self.assertIn("Stack Canary", out)

        code, out, err = _run_cli(args + ["--format", "json"])
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(len(data["files"]), 2)
        self.assertEqual(len(data["matrix"]), 2)
        self.assertEqual(data["matrix"][0]["pie"], "disabled")
        self.assertEqual(data["matrix"][1]["pie"], "enabled")
        self.assertEqual(data["matrix"][1]["relro"], "full")

    def test_compare_text_and_json(self):
        code, out, err = _run_cli(
            ["compare", str(self.weak_path), str(self.pie_path)]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("=== ELFScope comparison ===", out)
        self.assertIn("--- Protection checks ---", out)
        self.assertIn("--- Key differences ---", out)
        self.assertIn("disabled  -> enabled", out)
        self.assertIn("none      -> full", out)

        code, out, err = _run_cli(
            ["compare", str(self.weak_path), str(self.pie_path), "--format", "json"]
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["left"]["file"]["path"], str(self.weak_path))
        self.assertEqual(data["right"]["file"]["path"], str(self.pie_path))
        fields = {diff["field"] for diff in data["differences"]}
        for expected in (
            "type",
            "interpreter",
            "dynamic.needed",
            "security.pie",
            "security.nx",
            "security.canary",
            "security.relro",
            "security.fortify",
        ):
            self.assertIn(expected, fields)

    def test_compare_markdown(self):
        code, out, err = _run_cli(
            ["compare", str(self.weak_path), str(self.pie_path), "--format", "markdown"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("# ELFScope comparison", out)
        self.assertIn("- A: `", out)
        self.assertIn("## Protection checks", out)
        self.assertIn("| Check | A | B |", out)
        self.assertIn("## Key differences", out)
        self.assertIn("disabled", out)
        self.assertIn("enabled", out)

    def test_inventory_json_markdown_and_text(self):
        (self.tmp / "readme.txt").write_text("not an elf", encoding="utf-8")
        (self.tmp / "broken.bin").write_bytes(b"\x7fELF" + b"\x00" * 64)
        code, out, err = _run_cli(
            ["inventory", str(self.tmp), "--format", "json"]
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["elf_count"], 3)
        self.assertEqual(data["skipped_non_elf"], 1)
        self.assertEqual(len(data["errors"]), 1)
        self.assertEqual(data["errors"][0]["path"], "broken.bin")
        paths = {item["path"] for item in data["elf_files"]}
        self.assertEqual(paths, {"pie_full.elf", "exec_weak.elf", "shared.elf"})

        code, out, err = _run_cli(["inventory", str(self.tmp), "--format", "markdown"])
        self.assertEqual(code, 0, err)
        self.assertIn("# ELFScope inventory", out)
        self.assertIn("ELF files found: **3**", out)
        self.assertIn("Non-ELF files skipped: 1", out)
        self.assertIn("Parse errors: 1", out)
        self.assertIn("## Errors", out)

        code, out, err = _run_cli(["inventory", str(self.tmp)])
        self.assertEqual(code, 0, err)
        self.assertIn("=== ELFScope inventory ===", out)
        self.assertIn("Errors:", out)

    def test_missing_file_returns_1(self):
        code, out, err = _run_cli(["info", str(self.tmp / "missing.elf")])
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("elfscope: error:", err)

    def test_missing_inventory_root_returns_1(self):
        code, out, err = _run_cli(["inventory", str(self.tmp / "missing-dir")])
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("elfscope: error:", err)

    def test_inventory_single_file_semantics(self):
        code, out, err = _run_cli(
            ["inventory", str(self.shared_path), "--format", "json"]
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["elf_count"], 1)
        self.assertEqual(data["elf_files"][0]["path"], "shared.elf")
        self.assertEqual(data["skipped_non_elf"], 0)

        non_elf = self.tmp / "plain.txt"
        non_elf.write_text("hello", encoding="utf-8")
        code, out, err = _run_cli(["inventory", str(non_elf)])
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("not an ELF file", err)

    def test_launcher_script_entrypoint(self):
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "run_elfscope.py"),
                "info",
                str(self.pie_path),
                "--format",
                "json",
            ],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        data = json.loads(proc.stdout.decode("utf-8"))
        self.assertEqual(data["elf"]["type"], "ET_DYN")
        self.assertEqual(data["security"]["pie"]["status"], "enabled")

    def test_launcher_script_version(self):
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        proc = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "run_elfscope.py"), "--version"],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("elfscope 0.1.0", proc.stdout.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
