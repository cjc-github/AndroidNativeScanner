"""Synthetic PE32+ image builder for tests."""

from __future__ import annotations

import struct


def build_pe64() -> bytes:
    """Return a small PE32+ DLL with sections, imports, exports, resource, debug."""
    file_size = 0xC00
    image = bytearray(file_size)
    e_lfanew = 0x40
    optional_offset = e_lfanew + 24
    optional_size = 240  # PE32+ with 16 data directories
    section_table_offset = optional_offset + optional_size

    # DOS header
    image[0:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, e_lfanew)
    image[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"

    # COFF header: machine x86-64, 2 sections, DLL characteristics.
    struct.pack_into(
        "<HHIIIHH",
        image,
        e_lfanew + 4,
        0x8664,
        2,
        1700000000,
        0,
        0,
        optional_size,
        0x2022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL
    )

    # Optional header PE32+
    opt = optional_offset
    struct.pack_into("<H", image, opt, 0x20B)
    image[opt + 2] = 14  # linker major
    image[opt + 3] = 20  # linker minor
    struct.pack_into("<I", image, opt + 4, 0x200)  # SizeOfCode
    struct.pack_into("<I", image, opt + 8, 0x600)  # SizeOfInitializedData
    struct.pack_into("<I", image, opt + 12, 0)  # SizeOfUninitializedData
    struct.pack_into("<I", image, opt + 16, 0x1010)  # AddressOfEntryPoint
    struct.pack_into("<I", image, opt + 20, 0x1000)  # BaseOfCode
    struct.pack_into("<Q", image, opt + 24, 0x180000000)  # ImageBase
    struct.pack_into("<I", image, opt + 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", image, opt + 36, 0x200)  # FileAlignment
    struct.pack_into("<HH", image, opt + 40, 6, 0)  # OS version
    struct.pack_into("<HH", image, opt + 44, 0, 0)  # Image version
    struct.pack_into("<HH", image, opt + 48, 6, 0)  # Subsystem version
    struct.pack_into("<I", image, opt + 52, 0)  # Win32VersionValue
    struct.pack_into("<I", image, opt + 56, 0x3000)  # SizeOfImage
    struct.pack_into("<I", image, opt + 60, 0x400)  # SizeOfHeaders
    struct.pack_into("<I", image, opt + 64, 0)  # CheckSum
    struct.pack_into("<H", image, opt + 68, 3)  # Subsystem: Windows CUI
    struct.pack_into(
        "<H", image, opt + 70, 0x4140
    )  # DYNAMIC_BASE | NX_COMPAT | GUARD_CF
    struct.pack_into("<Q", image, opt + 72, 0x100000)
    struct.pack_into("<Q", image, opt + 80, 0x1000)
    struct.pack_into("<Q", image, opt + 88, 0x100000)
    struct.pack_into("<Q", image, opt + 96, 0x1000)
    struct.pack_into("<I", image, opt + 104, 0)
    struct.pack_into("<I", image, opt + 108, 16)

    # Data directories: export, import, resource, security, debug.
    dd = opt + 112
    struct.pack_into("<II", image, dd + 0 * 8, 0x2000, 0x100)
    struct.pack_into("<II", image, dd + 1 * 8, 0x20C0, 0x28)
    struct.pack_into("<II", image, dd + 2 * 8, 0x2200, 0x100)
    struct.pack_into("<II", image, dd + 4 * 8, 0xA00, 16)
    struct.pack_into("<II", image, dd + 6 * 8, 0x2300, 28)

    # Section headers.
    struct.pack_into(
        "<8sIIIIIIHHI",
        image,
        section_table_offset,
        b".text\x00\x00\x00",
        0x200,
        0x1000,
        0x200,
        0x400,
        0,
        0,
        0,
        0,
        0x60000020,  # CODE | EXECUTE | READ
    )
    struct.pack_into(
        "<8sIIIIIIHHI",
        image,
        section_table_offset + 40,
        b".rdata\x00\x00",
        0x600,
        0x2000,
        0x600,
        0x600,
        0,
        0,
        0,
        0,
        0x40000040,  # INITIALIZED_DATA | READ
    )

    # .text payload: a couple of harmless bytes.
    image[0x400:0x408] = b"\x90" * 8

    # .rdata helper: RVA 0x2000 corresponds to file offset 0x600.
    def write_rva(rva: int, blob: bytes) -> None:
        offset = 0x600 + (rva - 0x2000)
        image[offset : offset + len(blob)] = blob

    # Export directory at RVA 0x2000
    struct.pack_into(
        "<IIHHIIIIIII",
        image,
        0x600,
        0,
        0,
        0,
        0,
        0x2060,
        1,
        2,
        2,
        0x2080,
        0x2088,
        0x2090,
    )
    write_rva(0x2060, b"test.dll\x00")
    struct.pack_into("<II", image, 0x600 + 0x80, 0x1010, 0x1030)
    struct.pack_into("<II", image, 0x600 + 0x88, 0x20A0, 0x20B0)
    struct.pack_into("<HH", image, 0x600 + 0x90, 0, 1)
    write_rva(0x20A0, b"ExportedAlpha\x00")
    write_rva(0x20B0, b"ExportedBeta\x00")

    # Import descriptor at RVA 0x20C0
    struct.pack_into(
        "<IIIII", image, 0x600 + 0xC0, 0x2120, 0, 0, 0x2100, 0x2140
    )
    write_rva(0x2100, b"KERNEL32.dll\x00")
    struct.pack_into("<QQQ", image, 0x600 + 0x120, 0x2160, 0x2170, 0)
    struct.pack_into("<QQQ", image, 0x600 + 0x140, 0x2160, 0x2170, 0)
    write_rva(0x2160, struct.pack("<H", 0x12) + b"CreateFileW\x00")
    write_rva(0x2170, struct.pack("<H", 0x34) + b"ReadFile\x00")

    # Resource tree at RVA 0x2200: VERSION -> 1 -> 1033 -> data entry.
    rsrc = 0x600 + 0x200
    struct.pack_into("<IIHHHH", image, rsrc, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", image, rsrc + 16, 16, 0x80000018)
    struct.pack_into("<IIHHHH", image, rsrc + 0x18, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", image, rsrc + 0x18 + 16, 1, 0x80000030)
    struct.pack_into("<IIHHHH", image, rsrc + 0x30, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", image, rsrc + 0x30 + 16, 0x409, 0x48)
    struct.pack_into("<IIII", image, rsrc + 0x48, 0x2260, 0x40, 0, 0)
    write_rva(0x2260, b"V" * 0x40)

    # Debug directory at RVA 0x2300 and CodeView data at RVA 0x2340.
    struct.pack_into(
        "<IIHHIIII",
        image,
        0x600 + 0x300,
        0,
        0,
        0,
        0,
        2,
        39,
        0,
        0x940,
    )
    pdb = b"RSDS" + bytes(range(16)) + struct.pack("<I", 1) + b"C:\\src\\test.pdb\x00"
    image[0x940 : 0x940 + len(pdb)] = pdb

    # A printable URL in .rdata for section-attribution tests.
    write_rva(0x23C0, b"https://pe.example.com/test\x00")

    return bytes(image)


def build_pe32_minimal() -> bytes:
    """Return a minimal PE32 image with no sections or directories."""
    image = bytearray(0x200)
    image[0:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x40)
    image[0x40:0x44] = b"PE\x00\x00"
    optional_size = 224
    struct.pack_into(
        "<HHIIIHH",
        image,
        0x44,
        0x014C,  # x86
        0,
        0,
        0,
        0,
        optional_size,
        0x0102,  # EXECUTABLE_IMAGE | 32BIT_MACHINE
    )
    opt = 0x40 + 24
    struct.pack_into("<H", image, opt, 0x10B)
    image[opt + 2] = 14
    image[opt + 3] = 0
    struct.pack_into("<I", image, opt + 28, 0x400000)  # ImageBase (PE32)
    struct.pack_into("<I", image, opt + 32, 0x1000)
    struct.pack_into("<I", image, opt + 36, 0x200)
    struct.pack_into("<I", image, opt + 56, 0x1000)
    struct.pack_into("<I", image, opt + 60, 0x200)
    struct.pack_into("<I", image, opt + 108, 0)
    return bytes(image)
