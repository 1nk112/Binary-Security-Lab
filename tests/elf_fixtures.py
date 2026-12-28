"""Synthetic ELF fixtures for the ELFScope unit tests.

The objects are intentionally parse-only: they have real ELF headers, program
headers, section headers, dynamic entries, symbol tables, and notes, but no
PT_LOAD segments and therefore are not intended to be executed by the kernel.
This keeps the fixtures small and their layout easy to audit.
"""

from __future__ import annotations

import struct
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

ELF_MAGIC = b"\x7fELF"

# ELF constants duplicated here so the tests do not depend on private parser
# details and so the fixture side can be checked independently.
ET_EXEC = 2
ET_DYN = 3
PT_LOAD = 1
PT_INTERP = 3
PT_DYNAMIC = 2
PT_NOTE = 4
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PF_X = 1
PF_W = 2
PF_R = 4
SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_NOTE = 7
SHT_DYNSYM = 11
SHF_WRITE = 1
SHF_ALLOC = 2
SHF_EXECINSTR = 4
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14
DT_RPATH = 15
DT_TEXTREL = 22
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DF_TEXTREL = 0x4
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000
STB_GLOBAL = 1
STT_FUNC = 2
STT_OBJECT = 1


def _align_up(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) // alignment * alignment


def _pack_string_table(strings: Sequence[str]) -> Tuple[bytes, Dict[str, int]]:
    data = bytearray(b"\x00")
    offsets: Dict[str, int] = {"": 0}
    for text in strings:
        if text in offsets:
            continue
        offsets[text] = len(data)
        data += text.encode("utf-8") + b"\x00"
    return bytes(data), offsets


def build_elf(
    *,
    bits: int = 64,
    endian: str = "little",
    kind: str = "pie",
    machine: Optional[int] = None,
    interp: Optional[bool] = None,
    dynamic: Optional[bool] = None,
    symtab: Optional[bool] = None,
    needed: Optional[Sequence[str]] = None,
    soname: Optional[str] = None,
    rpath: Optional[str] = None,
    runpath: Optional[str] = None,
    bind_now: bool = False,
    relro: bool = True,
    gnu_stack: str = "noexec",
    canary: bool = False,
    fortify: bool = False,
    imports: Sequence[str] = (),
    textrel: bool = False,
    text: bytes = b"\x90" * 16,
    data: bytes = b"\x00" * 8,
    build_id: Optional[bytes] = None,
    comment: Optional[str] = None,
    df_1_pie: Optional[bool] = None,
    pt_load: bool = False,
) -> bytes:
    """Build a small parseable ELF image.

    kind: "exec" (ET_EXEC), "pie" (ET_DYN + interpreter), or "shared"
    (ET_DYN shared object).  PIE fixtures set DF_1_PIE and PT_INTERP by default.
    """
    if bits not in (32, 64):
        raise ValueError("bits must be 32 or 64")
    if endian not in ("little", "big"):
        raise ValueError("endian must be 'little' or 'big'")
    if kind not in ("exec", "pie", "shared"):
        raise ValueError("kind must be exec, pie, or shared")
    little = endian == "little"
    prefix = "<" if little else ">"

    header_size = 64 if bits == 64 else 52
    phdr_size = 56 if bits == 64 else 32
    shdr_size = 64 if bits == 64 else 40
    sym_size = 24 if bits == 64 else 16
    dyn_size = 16 if bits == 64 else 8
    word = "Q" if bits == 64 else "I"
    cls = 2 if bits == 64 else 1
    data_enc = 1 if little else 2

    if machine is None:
        machine = 62 if bits == 64 else (40 if not little else 3)
    if interp is None:
        interp = kind == "pie"
    if dynamic is None:
        dynamic = kind in ("pie", "shared")
    if symtab is None:
        symtab = kind != "shared"
    if df_1_pie is None:
        df_1_pie = kind == "pie"
    if needed is None:
        needed = ["libc.so.6"] if dynamic else []
    if soname is None and kind == "shared" and dynamic:
        soname = "libtest.so"
    if gnu_stack not in ("noexec", "exec", "absent"):
        raise ValueError("gnu_stack must be noexec, exec, or absent")

    e_type = ET_EXEC if kind == "exec" else ET_DYN
    base = 0 if kind in ("pie", "shared") else (0x400000 if bits == 64 else 0x08048000)
    text_addr = base + 0x1000
    data_addr = base + 0x2000
    addresses = {
        ".text": text_addr,
        ".data": data_addr,
        ".comment": base + 0x3000,
        ".note.gnu.build-id": base + 0x3100,
        ".interp": base + 0x3200,
        ".dynstr": base + 0x3300,
        ".dynsym": base + 0x3400,
        ".dynamic": base + 0x3500,
        ".strtab": base + 0x3600,
        ".symtab": base + 0x3700,
      }

    # --------------------------------------------------------------
    # Dynamic strings, imports, and dynamic entries
    # --------------------------------------------------------------
    dyn_strings: List[str] = []
    if dynamic:
        dyn_strings.extend(needed)
        for value in (soname, rpath, runpath):
            if value is not None:
                dyn_strings.append(value)
    import_list: List[str] = list(imports)
    if dynamic:
        import_list.insert(0, "__libc_start_main")
    if canary:
        import_list.append("__stack_chk_fail")
    if fortify:
        import_list.append("__printf_chk")
    # Preserve a deterministic, duplicate-free order.
    import_list = list(dict.fromkeys(import_list))

    need_dynstr = bool(dynamic or import_list or soname or rpath or runpath)
    dynstr_data = b""
    dynstr_offsets: Dict[str, int] = {"": 0}
    if need_dynstr:
        strings = list(dyn_strings) + import_list
        dynstr_data, dynstr_offsets = _pack_string_table(strings)

    flags = 0
    flags_1 = 0
    if bind_now:
        flags |= DF_BIND_NOW
        flags_1 |= DF_1_NOW
    if textrel:
        flags |= DF_TEXTREL
    if df_1_pie:
        flags_1 |= DF_1_PIE

    dynamic_data = b""
    if dynamic:
        entries: List[Tuple[int, int]] = []
        for name in needed:
            entries.append((DT_NEEDED, dynstr_offsets[name]))
        if soname is not None:
            entries.append((DT_SONAME, dynstr_offsets[soname]))
        if rpath is not None:
            entries.append((DT_RPATH, dynstr_offsets[rpath]))
        if runpath is not None:
            entries.append((DT_RUNPATH, dynstr_offsets[runpath]))
        entries.append((DT_STRTAB, addresses[".dynstr"]))
        entries.append((DT_STRSZ, len(dynstr_data)))
        if flags:
            entries.append((DT_FLAGS, flags))
        if flags_1:
            entries.append((DT_FLAGS_1, flags_1))
        if textrel:
            entries.append((DT_TEXTREL, 0))
        entries.append((DT_NULL, 0))
        dynamic_data = b"".join(
            struct.pack(prefix + ("qQ" if bits == 64 else "iI"), tag, value)
            for tag, value in entries
        )

    # --------------------------------------------------------------
    # Sections (excluding dynamic symbols / symtab until indices exist)
    # --------------------------------------------------------------
    sections: List[Dict[str, object]] = []

    def add_section(
        name: str,
        section_type: int,
        flags_value: int,
        data_bytes: bytes,
        *,
        addr: Optional[int] = None,
        link: int = 0,
        info: int = 0,
        addralign: int = 1,
        entsize: int = 0,
    ) -> int:
        sec = {
            "name": name,
            "type": section_type,
            "flags": flags_value,
            "data": data_bytes,
            "addr": addresses.get(name, 0) if addr is None else addr,
            "link": link,
            "info": info,
            "addralign": addralign,
            "entsize": entsize,
        }
        sections.append(sec)
        return len(sections) - 1

    # Index 0: null section
    sections.append(
        {
            "name": "",
            "type": SHT_NULL,
            "flags": 0,
            "data": b"",
            "addr": 0,
            "link": 0,
            "info": 0,
            "addralign": 0,
            "entsize": 0,
        }
    )
    text_idx = add_section(".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text, addralign=16)
    data_idx = add_section(".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, data, addralign=16)
    if comment is not None:
        add_section(
            ".comment",
            SHT_PROGBITS,
            0,
            comment.encode("utf-8") + b"\x00",
            addralign=1,
        )
    if build_id is not None:
        note = (
            struct.pack(prefix + "III", 4, len(build_id), 3)
            + b"GNU\x00"
            + build_id
            + b"\x00" * ((4 - (len(build_id) % 4)) % 4)
        )
        add_section(
            ".note.gnu.build-id",
            SHT_NOTE,
            SHF_ALLOC,
            note,
            addralign=4,
        )
    if interp:
        interp_path = (
            b"/lib64/ld-linux-x86-64.so.2\x00"
            if bits == 64
            else b"/lib/ld-linux.so.2\x00"
        )
        add_section(".interp", SHT_PROGBITS, SHF_ALLOC, interp_path, addralign=1)

    dynstr_idx = 0
    if need_dynstr:
        dynstr_idx = add_section(".dynstr", SHT_STRTAB, SHF_ALLOC, dynstr_data, addralign=1)

    dynsym_idx = 0
    if import_list:
        dynsym_idx = add_section(
            ".dynsym",
            SHT_DYNSYM,
            SHF_ALLOC,
            b"",
            addralign=8 if bits == 64 else 4,
            entsize=sym_size,
            info=1,
        )
    dynamic_idx = 0
    if dynamic:
        dynamic_idx = add_section(
            ".dynamic",
            SHT_DYNAMIC,
            SHF_ALLOC | SHF_WRITE,
            dynamic_data,
            addralign=8 if bits == 64 else 4,
            entsize=dyn_size,
        )

    strtab_idx = 0
    symtab_idx = 0
    symbol_names = ["_start", "main", "win", "g_authorized"]
    if symtab:
        strtab_data, strtab_offsets = _pack_string_table(symbol_names)
        strtab_idx = add_section(".strtab", SHT_STRTAB, 0, strtab_data, addr=0, addralign=1)
        symtab_idx = add_section(
            ".symtab",
            SHT_SYMTAB,
            0,  # .symtab is not allocated
            b"",
            addr=0,
            link=strtab_idx,
            info=1,
            addralign=8 if bits == 64 else 4,
            entsize=sym_size,
        )

    # Build .dynsym now that dynstr index is known (link is a section header,
    # but symbol values/names only need dynstr offsets, which are already known).
    if dynsym_idx:
        data_parts = [b"\x00" * sym_size]
        for name in import_list:
            name_off = dynstr_offsets[name]
            info = (STB_GLOBAL << 4) | STT_FUNC
            if bits == 64:
                data_parts.append(struct.pack(prefix + "IBBHQQ", name_off, info, 0, 0, 0, 0))
            else:
                data_parts.append(struct.pack(prefix + "IIIBBH", name_off, 0, 0, info, 0, 0))
        sections[dynsym_idx]["data"] = b"".join(data_parts)
        sections[dynsym_idx]["link"] = dynstr_idx

    # Build .symtab.  Values use fixed section addresses; shndx uses indices.
    if symtab_idx:
        strtab_data = sections[strtab_idx]["data"]
        assert isinstance(strtab_data, bytes)
        _, strtab_offsets = _pack_string_table(symbol_names)
        entries: List[Tuple[str, int, int, int]] = [
            ("_start", text_addr, STT_FUNC, text_idx),
            ("main", text_addr + 0x10, STT_FUNC, text_idx),
            ("win", text_addr + 0x20, STT_FUNC, text_idx),
            ("g_authorized", data_addr, STT_OBJECT, data_idx),
        ]
        data_parts = [b"\x00" * sym_size]
        for name, value, st_type, shndx in entries:
            name_off = strtab_offsets[name]
            info = (STB_GLOBAL << 4) | st_type
            if bits == 64:
                data_parts.append(
                    struct.pack(prefix + "IBBHQQ", name_off, info, 0, shndx, value, 0)
                )
            else:
                data_parts.append(
                    struct.pack(prefix + "IIIBBH", name_off, value, 0, info, 0, shndx)
                )
        sections[symtab_idx]["data"] = b"".join(data_parts)

    if dynamic_idx:
        sections[dynamic_idx]["link"] = dynstr_idx

    # .shstrtab last; it needs the names of all sections.
    shstr_data = bytearray(b"\x00")
    name_offsets: Dict[str, int] = {"": 0}
    for sec in sections[1:]:
        name = str(sec["name"])
        if name not in name_offsets:
            name_offsets[name] = len(shstr_data)
            shstr_data += name.encode("utf-8") + b"\x00"
    name_offsets[".shstrtab"] = len(shstr_data)
    shstr_data += b".shstrtab\x00"
    shstrtab_idx = len(sections)
    sections.append(
        {
            "name": ".shstrtab",
            "type": SHT_STRTAB,
            "flags": 0,
            "data": bytes(shstr_data),
            "addr": 0,
            "link": 0,
            "info": 0,
            "addralign": 1,
            "entsize": 0,
        }
    )

    # --------------------------------------------------------------
    # Program headers (built after sections so references are known)
    # --------------------------------------------------------------
    # spec = (p_type, flags, section_name-or-None, align, explicit_size_or_None)
    phdr_specs: List[Tuple[int, int, Optional[str], int, Optional[int]]] = []
    if pt_load:
        phdr_specs.append((PT_LOAD, PF_R | PF_X, ".text", 0x1000, None))
    if interp:
        phdr_specs.append((PT_INTERP, PF_R, ".interp", 1, None))
    if dynamic:
        phdr_specs.append((PT_DYNAMIC, PF_R | PF_W, ".dynamic", 8 if bits == 64 else 4, None))
    if build_id is not None:
        phdr_specs.append((PT_NOTE, PF_R, ".note.gnu.build-id", 4, None))
    if gnu_stack != "absent":
        stack_flags = PF_R | PF_W | (PF_X if gnu_stack == "exec" else 0)
        phdr_specs.append((PT_GNU_STACK, stack_flags, None, 16, 0))
    if relro:
        relro_section = ".dynamic" if dynamic else ".data"
        phdr_specs.append((PT_GNU_RELRO, PF_R, relro_section, 1, None))

    # --------------------------------------------------------------
    # Layout: ELF header, program headers, section data, section headers
    # --------------------------------------------------------------
    phnum = len(phdr_specs)
    phoff = header_size
    phdr_table_size = phnum * phdr_size
    cursor = _align_up(header_size + phdr_table_size, 16)

    section_offsets: List[int] = [0] * len(sections)
    for index in range(1, len(sections)):
        sec = sections[index]
        align = max(1, int(sec["addralign"]))
        cursor = _align_up(cursor, align)
        section_offsets[index] = cursor
        data_bytes = sec["data"]
        assert isinstance(data_bytes, bytes)
        cursor += len(data_bytes)

    shoff = _align_up(cursor, 8 if bits == 64 else 4)
    total_size = shoff + len(sections) * shdr_size
    image = bytearray(total_size)

    # ELF header
    ident = bytearray(b"\x00" * 16)
    ident[0:4] = ELF_MAGIC
    ident[4] = cls
    ident[5] = data_enc
    ident[6] = 1  # EI_VERSION
    ident[7] = 0  # OSABI
    ident[8] = 0  # ABIVERSION
    image[0:16] = ident

    entry = text_addr if kind != "shared" else 0
    if bits == 64:
        header_body = struct.pack(
            prefix + "HHIQQQIHHHHHH",
            e_type,
            machine,
            1,
            entry,
            phoff,
            shoff,
            0,
            header_size,
            phdr_size,
            phnum,
            shdr_size,
            len(sections),
            shstrtab_idx,
        )
    else:
        header_body = struct.pack(
            prefix + "HHIIIIIHHHHHH",
            e_type,
            machine,
            1,
            entry,
            phoff,
            shoff,
            0,
            header_size,
            phdr_size,
            phnum,
            shdr_size,
            len(sections),
            shstrtab_idx,
        )
    image[16 : 16 + len(header_body)] = header_body

    # Program header table
    for i, (p_type, p_flags, sec_name, p_align, explicit_size) in enumerate(phdr_specs):
        if sec_name is not None:
            sec_index = next(
                idx for idx, sec in enumerate(sections) if sec["name"] == sec_name
            )
            sec = sections[sec_index]
            p_offset = section_offsets[sec_index]
            p_filesz = int(explicit_size) if explicit_size is not None else len(sec["data"])
            p_vaddr = int(sec["addr"])
            p_memsz = p_filesz
        else:
            p_offset = 0
            p_filesz = int(explicit_size or 0)
            p_vaddr = 0
            p_memsz = p_filesz
        p_paddr = p_vaddr
        if bits == 64:
            blob = struct.pack(
                prefix + "IIQQQQQQ",
                p_type,
                p_flags,
                p_offset,
                p_vaddr,
                p_paddr,
                p_filesz,
                p_memsz,
                p_align,
            )
        else:
            blob = struct.pack(
                prefix + "IIIIIIII",
                p_type,
                p_offset,
                p_vaddr,
                p_paddr,
                p_filesz,
                p_memsz,
                p_flags,
                p_align,
            )
        image[phoff + i * phdr_size : phoff + (i + 1) * phdr_size] = blob

    # Section data
    for index in range(1, len(sections)):
        sec = sections[index]
        data_bytes = sec["data"]
        assert isinstance(data_bytes, bytes)
        offset = section_offsets[index]
        image[offset : offset + len(data_bytes)] = data_bytes

    # Section headers
    for index, sec in enumerate(sections):
        data_bytes = sec["data"]
        assert isinstance(data_bytes, bytes)
        sh_name = name_offsets[str(sec["name"])]
        sh_offset = section_offsets[index]
        if bits == 64:
            blob = struct.pack(
                prefix + "IIQQQQIIQQ",
                sh_name,
                int(sec["type"]),
                int(sec["flags"]),
                int(sec["addr"]),
                sh_offset,
                len(data_bytes),
                int(sec["link"]),
                int(sec["info"]),
                int(sec["addralign"]),
                int(sec["entsize"]),
            )
        else:
            blob = struct.pack(
                prefix + "IIIIIIIIII",
                sh_name,
                int(sec["type"]),
                int(sec["flags"]),
                int(sec["addr"]),
                sh_offset,
                len(data_bytes),
                int(sec["link"]),
                int(sec["info"]),
                int(sec["addralign"]),
                int(sec["entsize"]),
            )
        image[shoff + index * shdr_size : shoff + (index + 1) * shdr_size] = blob

    return bytes(image)
