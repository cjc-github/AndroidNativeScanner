"""Pure-Python PE/COFF image parser.

The parser reads Windows PE files (``.dll``, ``.exe``, ``.sys``, ...) without
external dependencies. Like the ELF parser, every read is bounds-checked: a
truncated or malformed image raises :class:`PeFormatError` instead of leaking
``struct`` errors. Missing optional directories (imports, exports, resources,
debug) are facts, not errors.
"""

from __future__ import annotations

import mmap
import struct
from pathlib import Path
from typing import Union

from . import constants as pe
from .structures import (
    PeDataDirectory,
    PeDebugEntry,
    PeExportFunction,
    PeExportTable,
    PeFile,
    PeHeader,
    PeImportDll,
    PeImportFunction,
    PeResource,
    PeSection,
)

_BytesLike = Union[bytes, bytearray, memoryview, mmap.mmap]

_MAX_IMPORT_DESCRIPTORS = 4096
_MAX_THUNK_ENTRIES = 65536
_MAX_EXPORT_FUNCTIONS = 65536
_MAX_EXPORT_NAMES = 65536
_MAX_RESOURCES = 4096
_MAX_DEBUG_ENTRIES = 64
_MAX_CSTRING = 4096


class PeFormatError(ValueError):
    """The target bytes are not a parseable PE/COFF image."""


def _unpack(fmt: str, data: _BytesLike, offset: int):
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(data):
        raise PeFormatError(
            f"truncated PE image at offset {offset} (need {size} bytes)"
        )
    return struct.unpack_from(fmt, data, offset)


def _u16(data: _BytesLike, offset: int) -> int:
    return _unpack("<H", data, offset)[0]


def _u32(data: _BytesLike, offset: int) -> int:
    return _unpack("<I", data, offset)[0]


def _u64(data: _BytesLike, offset: int) -> int:
    return _unpack("<Q", data, offset)[0]


def _decode_name(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


class _Image:
    """Bounds-checked reader with an RVA-to-file-offset map."""

    def __init__(self, data: _BytesLike, header: PeHeader, sections: tuple[PeSection, ...]):
        self.data = data
        self.header = header
        self.sections = sections

    def rva_to_offset(self, rva: int) -> int | None:
        if rva <= 0:
            return None
        if rva < self.header.size_of_headers and rva < len(self.data):
            if rva < 0x200 and not self.sections:
                return rva
            if rva < self.header.size_of_headers:
                return rva
        for section in self.sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva < section.virtual_address + span:
                delta = rva - section.virtual_address
                if delta >= section.raw_size:
                    return None
                offset = section.raw_pointer + delta
                if 0 <= offset < len(self.data):
                    return offset
                return None
        # A tiny synthetic image may place data before the first section.
        if rva < len(self.data):
            return rva
        return None

    def cstring(self, offset: int, limit: int = _MAX_CSTRING) -> str:
        if offset is None or offset < 0 or offset >= len(self.data):
            return ""
        end = min(len(self.data), offset + limit)
        chunk = bytes(self.data[offset:end])
        nul = chunk.find(b"\x00")
        if nul >= 0:
            chunk = chunk[:nul]
        return chunk.decode("utf-8", errors="replace")

    def rva_cstring(self, rva: int) -> str:
        offset = self.rva_to_offset(rva)
        if offset is None:
            return ""
        return self.cstring(offset)

    def rva_bytes(self, rva: int, size: int) -> bytes | None:
        offset = self.rva_to_offset(rva)
        if offset is None or size < 0 or offset + size > len(self.data):
            return None
        return bytes(self.data[offset : offset + size])


def parse_pe(path: Path) -> PeFile:
    """Parse the PE image at ``path``."""
    with open(path, "rb") as handle:
        mapped: _BytesLike | None = None
        try:
            mapped = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
        except (ValueError, OSError):
            mapped = handle.read()
        try:
            return parse_pe_bytes(mapped)
        finally:
            if isinstance(mapped, mmap.mmap):
                mapped.close()


def parse_pe_bytes(data: _BytesLike) -> PeFile:
    """Parse PE/COFF structures from an in-memory image."""
    if len(data) < 64:
        raise PeFormatError("file is too small to be a PE image")
    if bytes(data[:2]) != pe.PE_DOS_MAGIC:
        raise PeFormatError("missing MZ magic bytes")
    e_lfanew = _u32(data, 0x3C)
    if e_lfanew < 0 or e_lfanew + 24 > len(data):
        raise PeFormatError("invalid or truncated PE header offset")
    if bytes(data[e_lfanew : e_lfanew + 4]) != pe.PE_SIGNATURE:
        raise PeFormatError("missing PE signature")

    (
        machine,
        number_of_sections,
        timestamp,
        _ptr_symbols,
        _num_symbols,
        size_of_optional_header,
        characteristics,
    ) = _unpack("<HHIIIHH", data, e_lfanew + 4)

    optional_offset = e_lfanew + 24
    if size_of_optional_header < 2:
        raise PeFormatError("missing PE optional header")
    if optional_offset + size_of_optional_header > len(data):
        raise PeFormatError("truncated PE optional header")
    magic = _u16(data, optional_offset)
    format_name = pe.OPTIONAL_MAGIC_NAMES.get(magic)
    if format_name not in ("PE32", "PE32+"):
        raise PeFormatError(f"unsupported PE optional header magic 0x{magic:04x}")
    is64 = magic == pe.IMAGE_NT_OPTIONAL_HDR64_MAGIC
    if not is64 and magic != pe.IMAGE_NT_OPTIONAL_HDR32_MAGIC:
        raise PeFormatError(f"unsupported PE optional header magic 0x{magic:04x}")

    cursor = optional_offset + 2
    (
        linker_major,
        linker_minor,
        size_of_code,
        size_of_initialized_data,
        size_of_uninitialized_data,
        address_of_entry_point,
        _base_of_code,
    ) = _unpack("<BBIIIII", data, cursor)
    cursor += 2 + 4 * 5
    if is64:
        (image_base,) = _unpack("<Q", data, cursor)
        cursor += 8
    else:
        (_base_of_data, image_base) = _unpack("<II", data, cursor)
        cursor += 8
    (
        section_alignment,
        file_alignment,
        os_major,
        os_minor,
        image_major,
        image_minor,
        subsystem_major,
        subsystem_minor,
        _win32_version,
        size_of_image,
        size_of_headers,
        checksum,
        subsystem,
        dll_characteristics,
    ) = _unpack("<IIHHHHHHIIIIHH", data, cursor)
    cursor += 4 + 4 + 2 * 6 + 4 * 4 + 4
    # After win32_version: size_of_image, size_of_headers, checksum,
    # subsystem, dll_characteristics; stack/heap sizes follow.
    if is64:
        (_stack_reserve, _stack_commit, _heap_reserve, _heap_commit) = _unpack(
            "<QQQQ", data, cursor
        )
        cursor += 32
    else:
        (_stack_reserve, _stack_commit, _heap_reserve, _heap_commit) = _unpack(
            "<IIII", data, cursor
        )
        cursor += 16
    (_loader_flags, number_of_rva_and_sizes) = _unpack("<II", data, cursor)
    cursor += 8
    directories_offset = cursor
    if directories_offset - optional_offset > size_of_optional_header:
        raise PeFormatError("truncated PE optional header")

    directory_count = min(
        number_of_rva_and_sizes,
        len(pe.DATA_DIRECTORY_NAMES),
        max(0, (optional_offset + size_of_optional_header - directories_offset) // 8),
    )
    data_directories: list[PeDataDirectory] = []
    for index in range(directory_count):
        rva, size = _unpack("<II", data, directories_offset + index * 8)
        name = pe.DATA_DIRECTORY_NAMES[index]
        data_directories.append(
            PeDataDirectory(index=index, name=name, rva=rva, size=size)
        )

    section_table_offset = optional_offset + size_of_optional_header
    if section_table_offset + number_of_sections * 40 > len(data):
        raise PeFormatError("truncated PE section table")
    sections: list[PeSection] = []
    for index in range(number_of_sections):
        offset = section_table_offset + index * 40
        raw_name = bytes(data[offset : offset + 8])
        (
            virtual_size,
            virtual_address,
            raw_size,
            raw_pointer,
            _relocations,
            _line_numbers,
            _reloc_count,
            _line_count,
            section_characteristics,
        ) = _unpack("<IIIIIIHHI", data, offset + 8)
        sections.append(
            PeSection(
                name=_decode_name(raw_name),
                virtual_size=virtual_size,
                virtual_address=virtual_address,
                raw_size=raw_size,
                raw_pointer=raw_pointer,
                characteristics=section_characteristics,
                characteristic_names=pe.decode_flags(
                    section_characteristics, pe.SECTION_CHARACTERISTICS
                ),
                permissions=pe.section_permissions(section_characteristics),
            )
        )

    header = PeHeader(
        machine=machine,
        machine_name=pe.MACHINE_NAMES.get(machine, f"0x{machine:04x}"),
        timestamp=timestamp,
        characteristics=characteristics,
        characteristic_names=pe.decode_flags(
            characteristics, pe.COFF_CHARACTERISTICS
        ),
        is_dll=bool(characteristics & pe.IMAGE_FILE_DLL),
        number_of_sections=number_of_sections,
        format=format_name,
        is_pe64=is64,
        linker_major=linker_major,
        linker_minor=linker_minor,
        size_of_code=size_of_code,
        size_of_initialized_data=size_of_initialized_data,
        size_of_uninitialized_data=size_of_uninitialized_data,
        address_of_entry_point=address_of_entry_point,
        image_base=image_base,
        section_alignment=section_alignment,
        file_alignment=file_alignment,
        os_version=(os_major, os_minor),
        image_version=(image_major, image_minor),
        subsystem_version=(subsystem_major, subsystem_minor),
        size_of_image=size_of_image,
        size_of_headers=size_of_headers,
        checksum=checksum,
        subsystem=subsystem,
        subsystem_name=pe.SUBSYSTEM_NAMES.get(subsystem, f"0x{subsystem:04x}"),
        dll_characteristics=dll_characteristics,
        dll_characteristic_names=pe.decode_flags(
            dll_characteristics, pe.DLL_CHARACTERISTICS
        ),
        number_of_rva_and_sizes=number_of_rva_and_sizes,
    )
    sections_tuple = tuple(sections)
    image = _Image(data, header, sections_tuple)
    directories = tuple(data_directories)

    def directory(index: int) -> PeDataDirectory | None:
        return next((item for item in directories if item.index == index), None)

    imports = _parse_imports(image, directory(pe.IMPORT_DIRECTORY))
    export_table = _parse_exports(image, directory(pe.EXPORT_DIRECTORY))
    resources = _parse_resources(image, directory(pe.RESOURCE_DIRECTORY))
    debug_entries, pdb_path = _parse_debug(image, directory(pe.DEBUG_DIRECTORY))
    security = directory(pe.SECURITY_DIRECTORY)
    clr = directory(pe.CLR_RUNTIME_DIRECTORY)

    return PeFile(
        header=header,
        data_directories=directories,
        sections=sections_tuple,
        imports=imports,
        export_table=export_table,
        resources=resources,
        debug_entries=debug_entries,
        pdb_path=pdb_path,
        has_signature=bool(security and security.size > 0),
        security_directory_offset=security.rva if security else 0,
        security_directory_size=security.size if security else 0,
        has_dotnet=bool(clr and (clr.rva or clr.size)),
    )


def _parse_imports(
    image: _Image, directory: PeDataDirectory | None
) -> tuple[PeImportDll, ...]:
    if directory is None or not directory.rva:
        return ()
    descriptor_offset = image.rva_to_offset(directory.rva)
    if descriptor_offset is None:
        return ()
    is64 = image.header.is_pe64
    thunk_size = 8 if is64 else 4
    ordinal_flag = 1 << (63 if is64 else 31)
    results: list[PeImportDll] = []
    for index in range(_MAX_IMPORT_DESCRIPTORS):
        offset = descriptor_offset + index * 20
        if offset + 20 > len(image.data):
            break
        (original_first_thunk, _ts, _forwarder, name_rva, first_thunk) = _unpack(
            "<IIIII", image.data, offset
        )
        if not any((original_first_thunk, name_rva, first_thunk)):
            break
        dll_name = image.rva_cstring(name_rva) or f"import_{index}"
        thunk_rva = original_first_thunk or first_thunk
        functions: list[PeImportFunction] = []
        thunk_offset = image.rva_to_offset(thunk_rva) if thunk_rva else None
        if thunk_offset is not None:
            for entry_index in range(_MAX_THUNK_ENTRIES):
                entry_offset = thunk_offset + entry_index * thunk_size
                if entry_offset + thunk_size > len(image.data):
                    break
                value = _u64(image.data, entry_offset) if is64 else _u32(
                    image.data, entry_offset
                )
                if value == 0:
                    break
                entry_rva = thunk_rva + entry_index * thunk_size
                if value & ordinal_flag:
                    functions.append(
                        PeImportFunction(
                            name=None,
                            ordinal=value & 0xFFFF,
                            hint=None,
                            thunk_rva=entry_rva,
                        )
                    )
                    continue
                hint_offset = image.rva_to_offset(value & (ordinal_flag - 1))
                if hint_offset is None or hint_offset + 2 > len(image.data):
                    continue
                (hint,) = _unpack("<H", image.data, hint_offset)
                functions.append(
                    PeImportFunction(
                        name=image.cstring(hint_offset + 2),
                        ordinal=None,
                        hint=hint,
                        thunk_rva=entry_rva,
                    )
                )
        results.append(PeImportDll(dll=dll_name, functions=tuple(functions)))
    return tuple(results)


def _parse_exports(
    image: _Image, directory: PeDataDirectory | None
) -> PeExportTable | None:
    if directory is None or not directory.rva:
        return None
    export_offset = image.rva_to_offset(directory.rva)
    if export_offset is None or export_offset + 40 > len(image.data):
        return None
    (
        _characteristics,
        _timestamp,
        _major,
        _minor,
        name_rva,
        ordinal_base,
        number_of_functions,
        number_of_names,
        address_of_functions,
        address_of_names,
        address_of_ordinals,
    ) = _unpack("<IIHHIIIIIII", image.data, export_offset)
    dll_name = image.rva_cstring(name_rva) if name_rva else None

    names_by_index: dict[int, str] = {}
    names_offset = image.rva_to_offset(address_of_names) if address_of_names else None
    ordinals_offset = (
        image.rva_to_offset(address_of_ordinals) if address_of_ordinals else None
    )
    if names_offset is not None and ordinals_offset is not None:
        for index in range(min(number_of_names, _MAX_EXPORT_NAMES)):
            name_entry = names_offset + index * 4
            ordinal_entry = ordinals_offset + index * 2
            if name_entry + 4 > len(image.data) or ordinal_entry + 2 > len(image.data):
                break
            (name_rva_entry,) = _unpack("<I", image.data, name_entry)
            (name_ordinal,) = _unpack("<H", image.data, ordinal_entry)
            names_by_index[name_ordinal] = image.rva_cstring(name_rva_entry)

    functions: list[PeExportFunction] = []
    funcs_offset = (
        image.rva_to_offset(address_of_functions) if address_of_functions else None
    )
    if funcs_offset is not None:
        for index in range(min(number_of_functions, _MAX_EXPORT_FUNCTIONS)):
            entry_offset = funcs_offset + index * 4
            if entry_offset + 4 > len(image.data):
                break
            (function_rva,) = _unpack("<I", image.data, entry_offset)
            forwarder = None
            if function_rva == 0:
                continue
            if directory.rva <= function_rva < directory.rva + directory.size:
                forwarder = image.rva_cstring(function_rva)
            functions.append(
                PeExportFunction(
                    name=names_by_index.get(index),
                    ordinal=ordinal_base + index,
                    rva=function_rva,
                    forwarder=forwarder,
                )
            )
    return PeExportTable(
        dll_name=dll_name,
        ordinal_base=ordinal_base,
        functions=tuple(functions),
    )


def _read_resource_name(image: _Image, directory_rva: int, name_field: int) -> str:
    if name_field & 0x80000000:
        name_offset = image.rva_to_offset(
            directory_rva + (name_field & 0x7FFFFFFF)
        )
        if name_offset is None or name_offset + 2 > len(image.data):
            return ""
        (length,) = _unpack("<H", image.data, name_offset)
        length = min(length, 256)
        start = name_offset + 2
        end = min(len(image.data), start + length * 2)
        return bytes(image.data[start:end]).decode("utf-16le", errors="replace")
    return str(name_field & 0xFFFF)


_RESOURCE_TYPE_NAMES: dict[int, str] = {
    1: "CURSOR",
    2: "BITMAP",
    3: "ICON",
    4: "MENU",
    5: "DIALOG",
    6: "STRING",
    7: "FONT_DIRECTORY",
    8: "FONT",
    9: "ACCELERATOR",
    10: "RCDATA",
    11: "MESSAGE_TABLE",
    12: "GROUP_CURSOR",
    14: "GROUP_ICON",
    16: "VERSION",
    17: "DLGINCLUDE",
    19: "PLUGPLAY",
    20: "VXD",
    21: "ANICURSOR",
    22: "ANIICON",
    23: "HTML",
    24: "MANIFEST",
}


def _parse_resources(
    image: _Image, directory: PeDataDirectory | None
) -> tuple[PeResource, ...]:
    if directory is None or not directory.rva:
        return ()
    root_rva = directory.rva
    base_offset = image.rva_to_offset(root_rva)
    if base_offset is None:
        return ()
    results: list[PeResource] = []

    def walk(dir_rva: int, path: list[str], depth: int) -> None:
        if depth > 4 or len(results) >= _MAX_RESOURCES:
            return
        offset = image.rva_to_offset(dir_rva)
        if offset is None or offset + 16 > len(image.data):
            return
        (
            _characteristics,
            _timestamp,
            _major,
            _minor,
            named_count,
            id_count,
        ) = _unpack("<IIHHHH", image.data, offset)
        count = min(named_count + id_count, 1024)
        for index in range(count):
            entry_offset = offset + 16 + index * 8
            if entry_offset + 8 > len(image.data):
                break
            name_field, data_field = _unpack("<II", image.data, entry_offset)
            label = _read_resource_name(image, root_rva, name_field)
            if depth == 0 and name_field & 0x80000000 == 0:
                label = _RESOURCE_TYPE_NAMES.get(name_field & 0xFFFF, label)
            child_path = path + [label]
            if data_field & 0x80000000:
                walk(
                    root_rva + (data_field & 0x7FFFFFFF),
                    child_path,
                    depth + 1,
                )
                continue
            data_entry_rva = root_rva + (data_field & 0x7FFFFFFF)
            data_offset = image.rva_to_offset(data_entry_rva)
            if data_offset is None or data_offset + 16 > len(image.data):
                continue
            (data_rva, size, codepage, _reserved) = _unpack(
                "<IIII", image.data, data_offset
            )
            if len(results) >= _MAX_RESOURCES:
                return
            resource_type = child_path[0] if child_path else ""
            resource_name = child_path[1] if len(child_path) > 1 else ""
            language = child_path[2] if len(child_path) > 2 else ""
            results.append(
                PeResource(
                    type=resource_type,
                    name=resource_name,
                    language=language,
                    data_rva=data_rva,
                    size=size,
                    codepage=codepage,
                )
            )

    walk(directory.rva, [], 0)
    return tuple(results)


def _parse_debug(
    image: _Image, directory: PeDataDirectory | None
) -> tuple[tuple[PeDebugEntry, ...], str | None]:
    if directory is None or not directory.rva:
        return (), None
    offset = image.rva_to_offset(directory.rva)
    if offset is None:
        return (), None
    count = min(directory.size // 28 if directory.size else 0, _MAX_DEBUG_ENTRIES)
    entries: list[PeDebugEntry] = []
    pdb_path: str | None = None
    for index in range(count):
        entry_offset = offset + index * 28
        if entry_offset + 28 > len(image.data):
            break
        (
            _characteristics,
            _timestamp,
            _major,
            _minor,
            debug_type,
            size_of_data,
            _address_of_raw_data,
            pointer_to_raw_data,
        ) = _unpack("<IIHHIIII", image.data, entry_offset)
        pdb: str | None = None
        if (
            debug_type == pe.DEBUG_TYPE_CODEVIEW
            and size_of_data >= 24
            and pointer_to_raw_data + size_of_data <= len(image.data)
        ):
            raw = bytes(image.data[pointer_to_raw_data : pointer_to_raw_data + size_of_data])
            if raw[:4] in (b"RSDS", b"NB10"):
                text = raw[24:]
                nul = text.find(b"\x00")
                if nul >= 0:
                    text = text[:nul]
                pdb = text.decode("utf-8", errors="replace") or None
                if pdb and pdb_path is None:
                    pdb_path = pdb
        entries.append(
            PeDebugEntry(
                debug_type=debug_type,
                size=size_of_data,
                raw_pointer=pointer_to_raw_data,
                pdb_path=pdb,
            )
        )
    return tuple(entries), pdb_path
