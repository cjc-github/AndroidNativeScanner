"""Normalized PE/COFF structures returned by the parser."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PeHeader:
    """COFF + optional header facts of one PE image."""

    machine: int
    machine_name: str
    timestamp: int
    characteristics: int
    characteristic_names: tuple[str, ...]
    is_dll: bool
    number_of_sections: int
    format: str
    is_pe64: bool
    linker_major: int
    linker_minor: int
    size_of_code: int
    size_of_initialized_data: int
    size_of_uninitialized_data: int
    address_of_entry_point: int
    image_base: int
    section_alignment: int
    file_alignment: int
    os_version: tuple[int, int]
    image_version: tuple[int, int]
    subsystem_version: tuple[int, int]
    size_of_image: int
    size_of_headers: int
    checksum: int
    subsystem: int
    subsystem_name: str
    dll_characteristics: int
    dll_characteristic_names: tuple[str, ...]
    number_of_rva_and_sizes: int


@dataclass(frozen=True)
class PeDataDirectory:
    index: int
    name: str
    rva: int
    size: int


@dataclass(frozen=True)
class PeSection:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_pointer: int
    characteristics: int
    characteristic_names: tuple[str, ...]
    permissions: str


@dataclass(frozen=True)
class PeImportFunction:
    name: str | None
    ordinal: int | None
    hint: int | None
    thunk_rva: int | None


@dataclass(frozen=True)
class PeImportDll:
    dll: str
    functions: tuple[PeImportFunction, ...]


@dataclass(frozen=True)
class PeExportFunction:
    name: str | None
    ordinal: int
    rva: int
    forwarder: str | None


@dataclass(frozen=True)
class PeExportTable:
    dll_name: str | None
    ordinal_base: int
    functions: tuple[PeExportFunction, ...]


@dataclass(frozen=True)
class PeResource:
    type: str
    name: str
    language: str
    data_rva: int
    size: int
    codepage: int


@dataclass(frozen=True)
class PeDebugEntry:
    debug_type: int
    size: int
    raw_pointer: int
    pdb_path: str | None


@dataclass(frozen=True)
class PeFile:
    """A parsed PE/COFF image."""

    header: PeHeader
    data_directories: tuple[PeDataDirectory, ...]
    sections: tuple[PeSection, ...]
    imports: tuple[PeImportDll, ...]
    export_table: PeExportTable | None
    resources: tuple[PeResource, ...]
    debug_entries: tuple[PeDebugEntry, ...]
    pdb_path: str | None
    has_signature: bool
    security_directory_offset: int
    security_directory_size: int
    has_dotnet: bool

    def directory(self, index: int) -> PeDataDirectory | None:
        for entry in self.data_directories:
            if entry.index == index:
                return entry
        return None
