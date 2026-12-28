"""Low-level ELF parser used by ELFScope.

Only the Python standard library is used.  The parser is intentionally
read-only and forgiving in places where malformed metadata should not prevent
a useful error report, while table bounds and entry sizes are validated so
that truncated/corrupt files fail with a clear message instead of a traceback.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


class ELFError(Exception):
    """Raised when a file cannot be parsed as an ELF object."""


# ---------------------------------------------------------------------------
# Constants (selected from elf.h)
# ---------------------------------------------------------------------------
ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2
SHN_UNDEF = 0
SHN_XINDEX = 0xFFFF
PN_XNUM = 0xFFFF

ET_NONE = 0
ET_REL = 1
ET_EXEC = 2
ET_DYN = 3
ET_CORE = 4

PT_NULL = 0
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4
PT_SHLIB = 5
PT_PHDR = 6
PT_TLS = 7
PT_GNU_EH_FRAME = 0x6474E550
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PT_GNU_PROPERTY = 0x6474E553

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_HASH = 5
SHT_DYNAMIC = 6
SHT_NOTE = 7
SHT_NOBITS = 8
SHT_REL = 9
SHT_DYNSYM = 11
SHT_INIT_ARRAY = 14
SHT_FINI_ARRAY = 15
SHT_PREINIT_ARRAY = 16
SHT_GROUP = 17
SHT_SYMTAB_SHNDX = 18
SHT_GNU_HASH = 0x6FFFFFF6
SHT_GNU_VERDEF = 0x6FFFFFFD
SHT_GNU_VERNEED = 0x6FFFFFFE
SHT_GNU_VERSYM = 0x6FFFFFFF

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_SYMENT = 11
DT_SONAME = 14
DT_RPATH = 15
DT_SYMBOLIC = 16
DT_TEXTREL = 22
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB

DF_ORIGIN = 0x1
DF_SYMBOLIC = 0x2
DF_TEXTREL = 0x4
DF_BIND_NOW = 0x8
DF_STATIC_TLS = 0x10

DF_1_NOW = 0x1
DF_1_PIE = 0x08000000

STB_LOCAL = 0
STB_GLOBAL = 1
STB_WEAK = 2

STT_NOTYPE = 0
STT_OBJECT = 1
STT_FUNC = 2
STT_SECTION = 3
STT_FILE = 4
STT_COMMON = 5
STT_TLS = 6

# Keep malformed-table allocations bounded.
MAX_PROGRAM_HEADERS = 100_000
MAX_SECTION_HEADERS = 100_000
MAX_SYMBOLS = 2_000_000

PT_NAMES: Dict[int, str] = {
    PT_NULL: "PT_NULL",
    PT_LOAD: "PT_LOAD",
    PT_DYNAMIC: "PT_DYNAMIC",
    PT_INTERP: "PT_INTERP",
    PT_NOTE: "PT_NOTE",
    PT_SHLIB: "PT_SHLIB",
    PT_PHDR: "PT_PHDR",
    PT_TLS: "PT_TLS",
    PT_GNU_EH_FRAME: "PT_GNU_EH_FRAME",
    PT_GNU_STACK: "PT_GNU_STACK",
    PT_GNU_RELRO: "PT_GNU_RELRO",
    PT_GNU_PROPERTY: "PT_GNU_PROPERTY",
}

SHT_NAMES: Dict[int, str] = {
    SHT_NULL: "SHT_NULL",
    SHT_PROGBITS: "SHT_PROGBITS",
    SHT_SYMTAB: "SHT_SYMTAB",
    SHT_STRTAB: "SHT_STRTAB",
    SHT_RELA: "SHT_RELA",
    SHT_HASH: "SHT_HASH",
    SHT_DYNAMIC: "SHT_DYNAMIC",
    SHT_NOTE: "SHT_NOTE",
    SHT_NOBITS: "SHT_NOBITS",
    SHT_REL: "SHT_REL",
    SHT_DYNSYM: "SHT_DYNSYM",
    SHT_INIT_ARRAY: "SHT_INIT_ARRAY",
    SHT_FINI_ARRAY: "SHT_FINI_ARRAY",
    SHT_PREINIT_ARRAY: "SHT_PREINIT_ARRAY",
    SHT_GROUP: "SHT_GROUP",
    SHT_SYMTAB_SHNDX: "SHT_SYMTAB_SHNDX",
    SHT_GNU_HASH: "SHT_GNU_HASH",
    SHT_GNU_VERDEF: "SHT_GNU_VERDEF",
    SHT_GNU_VERNEED: "SHT_GNU_VERNEED",
    SHT_GNU_VERSYM: "SHT_GNU_VERSYM",
}

ET_NAMES: Dict[int, str] = {
    ET_NONE: "ET_NONE",
    ET_REL: "ET_REL",
    ET_EXEC: "ET_EXEC",
    ET_DYN: "ET_DYN",
    ET_CORE: "ET_CORE",
}

EM_NAMES: Dict[int, str] = {
    0: "EM_NONE",
    2: "EM_SPARC",
    3: "EM_386",
    8: "EM_MIPS",
    20: "EM_PPC",
    21: "EM_PPC64",
    22: "EM_S390",
    40: "EM_ARM",
    42: "EM_SH",
    50: "EM_IA_64",
    62: "EM_X86_64",
    183: "EM_AARCH64",
    243: "EM_RISCV",
    258: "EM_LOONGARCH",
}

EI_OSABI_NAMES: Dict[int, str] = {
    0: "UNIX - System V",
    1: "HP-UX",
    2: "NetBSD",
    3: "UNIX - GNU/Linux",
    6: "Solaris",
    9: "FreeBSD",
    12: "OpenBSD",
    97: "ARM",
}


def _hex(value: int) -> str:
    return f"0x{value:x}"


def _safe_name(table: Dict[int, str], value: int, default: str) -> str:
    return table.get(value, f"{default}(0x{value:x})")


def permissions(flags: int) -> str:
    """Return an rwx-style string for program-header/section flags."""
    return "".join(
        (
            "r" if flags & PF_R else "-",
            "w" if flags & PF_W else "-",
            "x" if flags & PF_X else "-",
        )
    )


@dataclass(frozen=True)
class ProgramHeader:
    type: int
    flags: int
    offset: int
    vaddr: int
    paddr: int
    filesz: int
    memsz: int
    align: int

    @property
    def type_name(self) -> str:
        return _safe_name(PT_NAMES, self.type, "PT_UNKNOWN")

    @property
    def perms(self) -> str:
        return permissions(self.flags)


@dataclass(frozen=True)
class SectionHeader:
    index: int
    name: str
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    info: int
    addralign: int
    entsize: int

    @property
    def type_name(self) -> str:
        return _safe_name(SHT_NAMES, self.type, "SHT_UNKNOWN")


@dataclass(frozen=True)
class Symbol:
    name: str
    value: int
    size: int
    info: int
    other: int
    shndx: int
    source: str

    @property
    def bind(self) -> int:
        return self.info >> 4

    @property
    def type(self) -> int:
        return self.info & 0xF

    @property
    def bind_name(self) -> str:
        return {STB_LOCAL: "LOCAL", STB_GLOBAL: "GLOBAL", STB_WEAK: "WEAK"}.get(
            self.bind, f"BIND({self.bind})"
        )

    @property
    def type_name(self) -> str:
        return {
            STT_NOTYPE: "NOTYPE",
            STT_OBJECT: "OBJECT",
            STT_FUNC: "FUNC",
            STT_SECTION: "SECTION",
            STT_FILE: "FILE",
            STT_COMMON: "COMMON",
            STT_TLS: "TLS",
        }.get(self.type, f"TYPE({self.type})")


@dataclass
class DynamicInfo:
    present: bool = False
    entries: List[Tuple[int, int]] = field(default_factory=list)
    needed: List[str] = field(default_factory=list)
    soname: Optional[str] = None
    rpath: Optional[str] = None
    runpath: Optional[str] = None
    flags: int = 0
    flags_1: int = 0
    bind_now: bool = False
    textrel: bool = False
    pie_flag: bool = False
    strtab_addr: Optional[int] = None
    strtab_size: Optional[int] = None


class ELFFile:
    """Parsed ELF image.

    `from_path()` / `from_bytes()` are the public constructors.  Parsing is
    eager so callers get a complete, consistent object or an ELFError.
    """

    def __init__(self, raw: bytes, path: Optional[str] = None) -> None:
        if not isinstance(raw, (bytes, bytearray)):
            raise TypeError("ELF input must be bytes")
        self.raw = bytes(raw)
        self.path = path or "<memory>"
        self.size = len(self.raw)
        self.sha256 = hashlib.sha256(self.raw).hexdigest()

        # Header fields populated by _parse()
        self.bits: int = 0
        self.class_name: str = ""
        self.is_little_endian: bool = True
        self.endianness: str = ""
        self.ident_version: int = 0
        self.osabi: int = 0
        self.abi_version: int = 0
        self.type: int = 0
        self.machine: int = 0
        self.entry: int = 0
        self.flags: int = 0
        self.header_size: int = 0
        self.phoff: int = 0
        self.shoff: int = 0
        self.phentsize: int = 0
        self.shentsize: int = 0
        self.e_phnum: int = 0
        self.e_shnum: int = 0
        self.e_shstrndx: int = 0

        self.program_headers: List[ProgramHeader] = []
        self.sections: List[SectionHeader] = []
        self.section_by_name: Dict[str, SectionHeader] = {}
        self.interpreter: Optional[str] = None
        self.dynamic = DynamicInfo()
        self.symbols: List[Symbol] = []
        self.symtab_symbols: List[Symbol] = []
        self.dynsym_symbols: List[Symbol] = []
        self.symbol_names: set[str] = set()
        self.has_symtab: bool = False
        self.build_id: Optional[str] = None
        self.comment: Optional[str] = None

        self._endian_prefix = "<"
        self._phdr_min_size = 0
        self._shdr_min_size = 0
        self._sym_min_size = 0
        self._dyn_min_size = 0

        self._parse()

    # ------------------------------------------------------------------
    # Constructors and helpers
    # ------------------------------------------------------------------
    @classmethod
    def from_path(cls, path: str | Path) -> "ELFFile":
        p = Path(path)
        try:
            raw = p.read_bytes()
        except OSError as exc:
            raise ELFError(f"cannot read {p}: {exc}") from exc
        return cls(raw, str(p))

    @classmethod
    def from_bytes(cls, raw: bytes, name: str = "<memory>") -> "ELFFile":
        return cls(raw, name)

    @staticmethod
    def looks_like_elf(path: str | Path) -> bool:
        try:
            with open(path, "rb") as handle:
                return handle.read(4) == ELF_MAGIC
        except OSError:
            return False

    @property
    def type_name(self) -> str:
        return _safe_name(ET_NAMES, self.type, "ET_UNKNOWN")

    @property
    def machine_name(self) -> str:
        return _safe_name(EM_NAMES, self.machine, "EM_UNKNOWN")

    @property
    def osabi_name(self) -> str:
        return _safe_name(EI_OSABI_NAMES, self.osabi, "OSABI")

    @property
    def stripped(self) -> bool:
        return not self.has_symtab

    def section(self, name: str) -> Optional[SectionHeader]:
        return self.section_by_name.get(name)

    def section_data(self, section: SectionHeader) -> bytes:
        if section.type == SHT_NOBITS:
            return b""
        return self._slice(section.offset, section.size, f"section {section.name!r}")

    def segment_data(self, segment: ProgramHeader) -> bytes:
        return self._slice(segment.offset, segment.filesz, f"segment {segment.type_name}")

    def vaddr_to_offset(self, vaddr: int) -> Optional[int]:
        for seg in self.program_headers:
            if seg.type != PT_LOAD:
                continue
            end = seg.vaddr + seg.filesz
            if seg.vaddr <= vaddr < end:
                return seg.offset + (vaddr - seg.vaddr)
        return None

    def _slice(self, offset: int, size: int, what: str) -> bytes:
        if offset < 0 or size < 0:
            raise ELFError(f"invalid negative range for {what}")
        if offset > self.size or offset + size > self.size:
            raise ELFError(
                f"{what} extends past end of file "
                f"(offset 0x{offset:x}, size 0x{size:x}, file 0x{self.size:x})"
            )
        return self.raw[offset : offset + size]

    def _unpack(self, fmt: str, offset: int, what: str) -> Tuple[int, ...]:
        full = self._endian_prefix + fmt
        need = struct.calcsize(full)
        if offset < 0 or offset + need > self.size:
            raise ELFError(
                f"truncated file while reading {what} "
                f"(offset 0x{offset:x}, need {need} bytes, file {self.size})"
            )
        return struct.unpack_from(full, self.raw, offset)

    # ------------------------------------------------------------------
    # Parsing
    # ------------------------------------------------------------------
    def _parse(self) -> None:
        raw = self.raw
        if len(raw) < 16:
            raise ELFError("file is too small to contain an ELF identification header")
        if raw[:4] != ELF_MAGIC:
            raise ELFError("not an ELF file (bad magic)")

        ei_class = raw[4]
        ei_data = raw[5]
        self.ident_version = raw[6]
        if ei_class == ELFCLASS32:
            self.bits = 32
            self.class_name = "ELF32"
            self._phdr_min_size = 32
            self._shdr_min_size = 40
            self._sym_min_size = 16
            self._dyn_min_size = 8
        elif ei_class == ELFCLASS64:
            self.bits = 64
            self.class_name = "ELF64"
            self._phdr_min_size = 56
            self._shdr_min_size = 64
            self._sym_min_size = 24
            self._dyn_min_size = 16
        else:
            raise ELFError(f"unsupported ELF class {ei_class} (expected 1 or 2)")

        if ei_data == ELFDATA2LSB:
            self.is_little_endian = True
            self.endianness = "little"
            self._endian_prefix = "<"
        elif ei_data == ELFDATA2MSB:
            self.is_little_endian = False
            self.endianness = "big"
            self._endian_prefix = ">"
        else:
            raise ELFError(f"unsupported ELF data encoding {ei_data} (expected 1 or 2)")

        self.osabi = raw[7]
        self.abi_version = raw[8]

        if self.bits == 32:
            header_fmt = "HHIIIIIHHHHHH"
            header_need = 52
        else:
            header_fmt = "HHIQQQIHHHHHH"
            header_need = 64
        if len(raw) < header_need:
            raise ELFError(
                f"truncated ELF header: need {header_need} bytes, file has {len(raw)}"
            )
        (
            self.type,
            self.machine,
            header_version,
            self.entry,
            self.phoff,
            self.shoff,
            self.flags,
            self.header_size,
            self.phentsize,
            phnum,
            self.shentsize,
            shnum,
            shstrndx,
        ) = self._unpack(header_fmt, 16, "ELF header")
        if header_version != 1:
            # e_version is normally 1.  Store it as ident_version is already set.
            self.ident_version = header_version

        self._resolve_extended_numbering(phnum, shnum, shstrndx)
        self._parse_program_headers()
        self._parse_section_headers()
        self._parse_interpreter()
        self._parse_dynamic()
        self._parse_symbols()
        self._parse_notes()
        self._parse_comment()

    def _resolve_extended_numbering(self, phnum: int, shnum: int, shstrndx: int) -> None:
        phnum_final = phnum
        shnum_final = shnum
        shstrndx_final = shstrndx

        need_section_zero = (
            (self.shoff != 0)
            and (
                shnum == 0
                or shstrndx == SHN_XINDEX
                or phnum == PN_XNUM
            )
        )
        if need_section_zero and self.shentsize >= self._shdr_min_size:
            fields = self._unpack_shdr_raw(self.shoff)
            if shnum == 0:
                shnum_final = fields[5]  # sh_size
            if shstrndx == SHN_XINDEX:
                shstrndx_final = fields[6]  # sh_link
            if phnum == PN_XNUM:
                phnum_final = fields[7]  # sh_info

        if phnum_final > MAX_PROGRAM_HEADERS:
            raise ELFError(
                f"unreasonable program header count {phnum_final} "
                f"(max supported {MAX_PROGRAM_HEADERS})"
            )
        if shnum_final > MAX_SECTION_HEADERS:
            raise ELFError(
                f"unreasonable section header count {shnum_final} "
                f"(max supported {MAX_SECTION_HEADERS})"
            )
        self.e_phnum = phnum_final
        self.e_shnum = shnum_final
        self.e_shstrndx = shstrndx_final

    def _unpack_phdr_raw(self, offset: int) -> Tuple[int, ...]:
        if self.bits == 32:
            return self._unpack("IIIIIIII", offset, "program header")
        return self._unpack("IIQQQQQQ", offset, "program header")

    def _unpack_shdr_raw(self, offset: int) -> Tuple[int, ...]:
        if self.bits == 32:
            return self._unpack("IIIIIIIIII", offset, "section header")
        return self._unpack("IIQQQQIIQQ", offset, "section header")

    def _parse_program_headers(self) -> None:
        if self.e_phnum == 0:
            return
        if self.phoff == 0:
            raise ELFError("program header count is nonzero but e_phoff is zero")
        if self.phentsize < self._phdr_min_size:
            raise ELFError(
                f"e_phentsize {self.phentsize} is smaller than {self._phdr_min_size}"
            )
        table_size = self.e_phnum * self.phentsize
        if self.phoff > self.size or self.phoff + table_size > self.size:
            raise ELFError(
                "program header table extends past end of file "
                f"(offset 0x{self.phoff:x}, entries {self.e_phnum}, entry size {self.phentsize})"
            )
        for index in range(self.e_phnum):
            fields = self._unpack_phdr_raw(self.phoff + index * self.phentsize)
            if self.bits == 32:
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = fields
            else:
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = fields
            self.program_headers.append(
                ProgramHeader(
                    type=p_type,
                    flags=p_flags,
                    offset=p_offset,
                    vaddr=p_vaddr,
                    paddr=p_paddr,
                    filesz=p_filesz,
                    memsz=p_memsz,
                    align=p_align,
                )
            )

    def _parse_section_headers(self) -> None:
        if self.e_shnum == 0:
            return
        if self.shoff == 0:
            raise ELFError("section header count is nonzero but e_shoff is zero")
        if self.shentsize < self._shdr_min_size:
            raise ELFError(
                f"e_shentsize {self.shentsize} is smaller than {self._shdr_min_size}"
            )
        table_size = self.e_shnum * self.shentsize
        if self.shoff > self.size or self.shoff + table_size > self.size:
            raise ELFError(
                "section header table extends past end of file "
                f"(offset 0x{self.shoff:x}, entries {self.e_shnum}, entry size {self.shentsize})"
            )

        rows = [
            self._unpack_shdr_raw(self.shoff + i * self.shentsize)
            for i in range(self.e_shnum)
        ]

        shstr_data = b""
        shstrndx = self.e_shstrndx
        if 0 < shstrndx < self.e_shnum:
            str_row = rows[shstrndx]
            shstr_data = self._slice(
                str_row[4], str_row[5], "section header string table"
            )

        for index, row in enumerate(rows):
            (
                sh_name,
                sh_type,
                sh_flags,
                sh_addr,
                sh_offset,
                sh_size,
                sh_link,
                sh_info,
                sh_addralign,
                sh_entsize,
            ) = row
            name = ""
            if index != 0:
                if shstr_data:
                    name = _string_at(shstr_data, sh_name)
                    if name is None:
                        name = f"<bad-name-0x{sh_name:x}>"
                else:
                    name = f"<section-{index}>"
            section = SectionHeader(
                index=index,
                name=name,
                type=sh_type,
                flags=sh_flags,
                addr=sh_addr,
                offset=sh_offset,
                size=sh_size,
                link=sh_link,
                info=sh_info,
                addralign=sh_addralign,
                entsize=sh_entsize,
            )
            self.sections.append(section)
            if name:
                self.section_by_name.setdefault(name, section)

    def _parse_interpreter(self) -> None:
        for seg in self.program_headers:
            if seg.type == PT_INTERP:
                data = self.segment_data(seg)
                self.interpreter = data.split(b"\x00", 1)[0].decode(
                    "utf-8", errors="replace"
                )
                return
        sec = self.section(".interp")
        if sec is not None and sec.size:
            data = self.section_data(sec)
            self.interpreter = data.split(b"\x00", 1)[0].decode(
                "utf-8", errors="replace"
            )

    # ------------------------------------------------------------------
    # Dynamic section
    # ------------------------------------------------------------------
    def _dynamic_location(self) -> Optional[Tuple[int, int]]:
        for seg in self.program_headers:
            if seg.type == PT_DYNAMIC and seg.filesz:
                return seg.offset, seg.filesz
        sec = self.section(".dynamic")
        if sec is not None and sec.size and sec.type != SHT_NOBITS:
            return sec.offset, sec.size
        return None

    def _parse_dynamic(self) -> None:
        location = self._dynamic_location()
        if location is None:
            return
        offset, size = location
        if size < self._dyn_min_size:
            return
        data = self._slice(offset, size, "dynamic table")
        entry_size = self._dyn_min_size
        entry_fmt = "iI" if self.bits == 32 else "qQ"
        count = len(data) // entry_size
        entries: List[Tuple[int, int]] = []
        for index in range(count):
            tag, value = struct.unpack_from(
                self._endian_prefix + entry_fmt, data, index * entry_size
            )
            entries.append((tag, value))
            if tag == DT_NULL:
                break
        if not entries:
            return

        dyn = DynamicInfo(present=True, entries=entries)
        raw_tags: Dict[int, List[int]] = {}
        for tag, value in entries:
            raw_tags.setdefault(tag, []).append(value)

        dyn.soname = None
        dyn.needed = []
        dyn.rpath = None
        dyn.runpath = None
        dyn.strtab_addr = raw_tags.get(DT_STRTAB, [None])[0]
        dyn.strtab_size = raw_tags.get(DT_STRSZ, [None])[0]
        dyn.flags = raw_tags.get(DT_FLAGS, [0])[0]
        dyn.flags_1 = raw_tags.get(DT_FLAGS_1, [0])[0]
        dyn.bind_now = (
            DT_BIND_NOW in raw_tags
            or bool(dyn.flags & DF_BIND_NOW)
            or bool(dyn.flags_1 & DF_1_NOW)
        )
        dyn.textrel = DT_TEXTREL in raw_tags or bool(dyn.flags & DF_TEXTREL)
        dyn.pie_flag = bool(dyn.flags_1 & DF_1_PIE)

        dynstr = self._dynamic_string_table(dyn)
        if dynstr is not None:
            def dyn_string(offset_value: int) -> Optional[str]:
                if offset_value >= len(dynstr):
                    return None
                return _string_at(dynstr, offset_value)

            for value in raw_tags.get(DT_NEEDED, []):
                name = dyn_string(value)
                if name is not None:
                    dyn.needed.append(name)
            for tag, attr in (
                (DT_SONAME, "soname"),
                (DT_RPATH, "rpath"),
                (DT_RUNPATH, "runpath"),
            ):
                values = raw_tags.get(tag)
                if values:
                    name = dyn_string(values[0])
                    if name is not None:
                        setattr(dyn, attr, name)

        self.dynamic = dyn

    def _dynamic_string_table(self, dyn: DynamicInfo) -> Optional[bytes]:
        sec = self.section(".dynstr")
        if sec is not None:
            try:
                return self.section_data(sec)
            except ELFError:
                return None
        if dyn.strtab_addr is None:
            return None
        offset = self.vaddr_to_offset(dyn.strtab_addr)
        if offset is None:
            return None
        if dyn.strtab_size is None:
            # Without DT_STRSZ we can still read to end of the containing
            # PT_LOAD segment; this is best-effort.
            containing = self._segment_containing_offset(offset)
            if containing is None:
                return None
            end = containing.offset + containing.filesz
            if end < offset:
                return None
            size = end - offset
        else:
            size = dyn.strtab_size
        try:
            return self._slice(offset, size, "dynamic string table")
        except ELFError:
            return None

    def _segment_containing_offset(self, offset: int) -> Optional[ProgramHeader]:
        for seg in self.program_headers:
            if seg.type == PT_LOAD and seg.offset <= offset < seg.offset + seg.filesz:
                return seg
        return None

    # ------------------------------------------------------------------
    # Symbol tables
    # ------------------------------------------------------------------
    def _parse_symbols(self) -> None:
        for sec in self.sections:
            if sec.type not in (SHT_SYMTAB, SHT_DYNSYM):
                continue
            if sec.type == SHT_SYMTAB:
                self.has_symtab = True
            symbols = self._read_symbol_table(sec)
            if sec.type == SHT_SYMTAB:
                self.symtab_symbols.extend(symbols)
            else:
                self.dynsym_symbols.extend(symbols)
        self.symbols = self.symtab_symbols + self.dynsym_symbols
        self.symbol_names = {s.name for s in self.symbols if s.name}

    def _read_symbol_table(self, sec: SectionHeader) -> List[Symbol]:
        if sec.size == 0:
            return []
        entry_size = sec.entsize or self._sym_min_size
        if entry_size < self._sym_min_size:
            raise ELFError(
                f"symbol table {sec.name!r} has invalid entry size {entry_size}"
            )
        if sec.size % entry_size != 0:
            raise ELFError(
                f"symbol table {sec.name!r} size {sec.size} is not a multiple of "
                f"entry size {entry_size}"
            )
        count = sec.size // entry_size
        if count > MAX_SYMBOLS:
            raise ELFError(f"symbol table {sec.name!r} has too many entries ({count})")
        data = self.section_data(sec)
        strtab = b""
        if 0 < sec.link < len(self.sections):
            try:
                strtab = self.section_data(self.sections[sec.link])
            except ELFError:
                strtab = b""

        symbols: List[Symbol] = []
        for index in range(count):
            base = index * entry_size
            if self.bits == 32:
                st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from(
                    self._endian_prefix + "IIIBBH", data, base
                )
            else:
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                    self._endian_prefix + "IBBHQQ", data, base
                )
            raw_name = strtab[st_name:] if 0 <= st_name < len(strtab) else b""
            if raw_name:
                name_bytes = raw_name.split(b"\x00", 1)[0]
                name = name_bytes.decode("utf-8", errors="replace")
            else:
                name = ""
            symbols.append(
                Symbol(
                    name=name,
                    value=st_value,
                    size=st_size,
                    info=st_info,
                    other=st_other,
                    shndx=st_shndx,
                    source=sec.name or sec.type_name,
                )
            )
        return symbols

    # ------------------------------------------------------------------
    # Notes, Build ID, compiler comment
    # ------------------------------------------------------------------
    def _parse_notes(self) -> None:
        blocks: List[bytes] = []
        for sec in self.sections:
            if sec.type == SHT_NOTE and sec.size:
                try:
                    blocks.append(self.section_data(sec))
                except ELFError:
                    pass
        for seg in self.program_headers:
            if seg.type == PT_NOTE and seg.filesz:
                try:
                    blocks.append(self.segment_data(seg))
                except ELFError:
                    pass

        for block in blocks:
            for name, note_type, desc in _iter_notes(block, self._endian_prefix):
                if note_type == 3 and name == "GNU" and desc:
                    self.build_id = desc.hex()
                    return

    def _parse_comment(self) -> None:
        sec = self.section(".comment")
        if sec is None:
            return
        try:
            data = self.section_data(sec)
        except ELFError:
            return
        parts = [
            part.decode("utf-8", errors="replace").strip()
            for part in data.split(b"\x00")
            if part.strip()
        ]
        if parts:
            self.comment = "; ".join(parts)


def _string_at(data: bytes, offset: int) -> Optional[str]:
    if offset < 0 or offset >= len(data):
        return None
    end = data.find(b"\x00", offset)
    if end == -1:
        end = len(data)
    return data[offset:end].decode("utf-8", errors="replace")


def _iter_notes(block: bytes, endian: str) -> List[Tuple[str, int, bytes]]:
    """Best-effort parser for the 32/64-bit note layout (both use 12-byte hdr)."""
    notes: List[Tuple[str, int, bytes]] = []
    offset = 0
    length = len(block)
    while offset + 12 <= length:
        namesz, descsz, n_type = struct.unpack_from(endian + "III", block, offset)
        offset += 12
        if namesz > length - offset:
            break
        name_raw = block[offset : offset + namesz]
        offset += namesz
        offset = (offset + 3) & ~3
        if descsz > length - offset:
            break
        desc = block[offset : offset + descsz]
        offset += descsz
        offset = (offset + 3) & ~3
        name = name_raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        notes.append((name, n_type, desc))
        if offset <= 0:
            break
    return notes
