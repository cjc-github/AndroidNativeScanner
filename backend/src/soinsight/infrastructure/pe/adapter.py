"""ELF-shaped view over a parsed PE image for shared code analyzers.

The disassembly, CFG, call-graph, data-flow and cross-reference analyzers were
written against :class:`ElfFile`. A PE image supplies the same facts (sections,
exported function symbols, image base) once its RVAs are rebased with
``ImageBase``. This adapter exposes that narrow surface so those analyzers can
run on DLL/EXE targets without duplicating the analysis code.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..elf import SectionHeader, Symbol
from . import constants as pe
from .parser import parse_pe_bytes
from .structures import PeFile


@dataclass(frozen=True)
class PeCodeHeader:
    """Header fields consumed by the shared disassembly layer."""

    machine: str
    machine_name: str
    elf_class: str
    endianness: str
    type: str
    flags: int
    entry_point: int
    image_base: int
    is_pe64: bool


_PE_MACHINE_NAMES = {
    "x86": "x86",
    "x86-64": "x86-64",
    "ARM": "ARM",
    "ARM Thumb-2": "ARM",
    "ARM64": "AArch64",
    "RISC-V 32": "RISC-V",
    "RISC-V 64": "RISC-V",
    "PowerPC": "PowerPC",
    "PowerPC64": "PowerPC64",
}

_SHF_ALLOC = 0x2
_SHF_EXECINSTR = 0x4
_SHT_PROGBITS = 1
_SHT_NOBITS = 8


class PeImage:
    """A parsed PE image with the small ELF-like surface the analyzers use."""

    def __init__(self, image: PeFile, data: bytes) -> None:
        self.pe = image
        self.data = data
        self.header = PeCodeHeader(
            machine=_PE_MACHINE_NAMES.get(
                image.header.machine_name, image.header.machine_name
            ),
            machine_name=image.header.machine_name,
            elf_class="ELF64" if image.header.is_pe64 else "ELF32",
            endianness="little",
            type="DYN" if image.header.is_dll else "EXEC",
            flags=0,
            entry_point=(
                image.header.image_base + image.header.address_of_entry_point
                if image.header.address_of_entry_point
                else 0
            ),
            image_base=image.header.image_base,
            is_pe64=image.header.is_pe64,
        )
        self.sections = tuple(
            self._section(index, section)
            for index, section in enumerate(image.sections)
        )
        self.symbols = self._symbols(image)
        self.import_slots = self._import_slots(image)
        self.program_headers = ()
        self.relocations = ()
        self.aarch64_feature_1 = None

        self._by_name: dict[str, SectionHeader] = {}
        for section in self.sections:
            self._by_name.setdefault(section.name, section)

    @property
    def is_64bit(self) -> bool:
        return self.header.elf_class == "ELF64"

    def section(self, name: str) -> SectionHeader | None:
        return self._by_name.get(name)

    def has_section(self, name: str) -> bool:
        return name in self._by_name

    def symbols_from(self, table: str) -> tuple[Symbol, ...]:
        return tuple(item for item in self.symbols if item.table == table)

    @property
    def symbol_tables(self) -> tuple[str, ...]:
        seen: list[str] = []
        for symbol in self.symbols:
            if symbol.table not in seen:
                seen.append(symbol.table)
        return tuple(seen)

    def _section(self, index: int, section) -> SectionHeader:
        flags = 0
        if section.virtual_address or section.raw_size:
            flags |= _SHF_ALLOC
        if section.characteristics & pe.SCN_MEM_EXECUTE:
            flags |= _SHF_EXECINSTR
        size = section.raw_size if section.raw_size > 0 else 0
        is_bss = section.raw_size == 0 and section.virtual_size > 0
        return SectionHeader(
            index=index,
            name=section.name,
            type="NOBITS" if is_bss else "PROGBITS",
            type_value=_SHT_NOBITS if is_bss else _SHT_PROGBITS,
            flags=flags,
            address=(
                self.header.image_base + section.virtual_address
                if section.virtual_address
                else 0
            ),
            offset=section.raw_pointer,
            size=size,
            link=0,
            info=0,
            alignment=0,
            entry_size=0,
        )

    def _symbols(self, image: PeFile) -> tuple[Symbol, ...]:
        if image.export_table is None:
            return ()
        result: list[Symbol] = []
        for function in image.export_table.functions:
            if function.forwarder or function.rva <= 0:
                continue
            name = function.name or f"ordinal_{function.ordinal}"
            result.append(
                Symbol(
                    name=name,
                    bind="GLOBAL",
                    type="FUNC",
                    type_value=2,
                    visibility="DEFAULT",
                    section_index=1,
                    value=self.header.image_base + function.rva,
                    size=0,
                    table="pe.export",
                )
            )
        return tuple(result)

    def _import_slots(self, image: PeFile) -> dict[int, str]:
        """IAT slot virtual address -> imported API name."""
        slots: dict[int, str] = {}
        base = image.header.image_base
        for group in image.imports:
            for function in group.functions:
                if function.iat_rva is None:
                    continue
                name = function.name or f"ordinal_{function.ordinal}"
                slots[base + function.iat_rva] = name
        return slots


def parse_pe_image(path: Path) -> PeImage:
    """Read and parse a PE image into the shared analyzer adapter."""
    data = Path(path).read_bytes()
    return PeImage(parse_pe_bytes(data), data)
