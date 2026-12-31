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

def _version_block(key: str, value: bytes, value_length: int, value_type: int, children=()) -> bytes:
    """Build one VS_VERSIONINFO node with 4-byte aligned value/children."""
    key_bytes = key.encode("utf-16le") + b"\x00\x00"
    body = key_bytes
    body += b"\x00" * ((-(6 + len(body))) % 4)
    body += value
    body += b"\x00" * ((-(6 + len(body))) % 4)
    for child in children:
        body += child
    total = 6 + len(body)
    return struct.pack("<HHH", total, value_length, value_type) + body


def _build_version_info_blob() -> bytes:
    fixed = struct.pack(
        "<13I",
        0xFEEF04BD,
        0x00010000,
        0x00010002,
        0x00030004,
        0x00050006,
        0x00070008,
        0x0000003F,
        0,
        0x00040004,
        1,
        0,
        0,
        0,
    )
    leaf_company = _version_block(
        "CompanyName",
        "SOInsight".encode("utf-16le") + b"\x00\x00",
        11,
        1,
    )
    leaf_product = _version_block(
        "ProductName",
        "SOInsight PE".encode("utf-16le") + b"\x00\x00",
        13,
        1,
    )
    table = _version_block("040904B0", b"", 0, 1, (leaf_company, leaf_product))
    string_info = _version_block("StringFileInfo", b"", 0, 1, (table,))
    translation = _version_block(
        "Translation",
        struct.pack("<HH", 0x0409, 0x04B0),
        4,
        0,
    )
    var_info = _version_block("VarFileInfo", b"", 0, 1, (translation,))
    return _version_block(
        "VS_VERSION_INFO",
        fixed,
        52,
        0,
        (string_info, var_info),
    )


def _der(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 0x80:
        header = bytes([length])
    else:
        encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
        header = bytes([0x80 | len(encoded)]) + encoded
    return bytes([tag]) + header + content


def _der_oid(text: str) -> bytes:
    parts = [int(item) for item in text.split(".")]
    body = bytes([parts[0] * 40 + parts[1]])
    for value in parts[2:]:
        stack = [value & 0x7F]
        value >>= 7
        while value:
            stack.append(0x80 | (value & 0x7F))
            value >>= 7
        body += bytes(reversed(stack))
    return _der(0x06, body)


def _der_name(common_name: str) -> bytes:
    atv = _der(0x30, _der_oid("2.5.4.3") + _der(0x0C, common_name.encode("utf-8")))
    return _der(0x30, _der(0x31, atv))


def _build_pkcs7_with_certificate() -> bytes:
    algorithm = _der(0x30, _der_oid("1.2.840.113549.1.1.11") + _der(0x05, b""))
    tbs = _der(
        0x30,
        _der(0x02, b"\x01")
        + algorithm
        + _der_name("SOInsight CA")
        + _der(0x30, _der(0x17, b"250101000000Z") + _der(0x17, b"260101000000Z"))
        + _der_name("SOInsight Test")
        + _der(0x30, b""),
    )
    certificate = _der(
        0x30,
        tbs + algorithm + _der(0x03, b"\x00\x00"),
    )
    signed_data = _der(
        0x30,
        _der(0x02, b"\x01")
        + _der(0x31, b"")
        + _der(0xA0, certificate),
    )
    content_info = _der(
        0x30,
        _der_oid("1.2.840.113549.1.7.2") + _der(0xA0, signed_data),
    )
    return content_info


def build_pe64_extended() -> bytes:
    """PE32+ DLL with delay import, TLS, load config, version info, CLR, cert."""
    image = bytearray(build_pe64())
    target_size = 0x1400
    image.extend(b"\x00" * (target_size - len(image)))

    # Extend .rdata so RVAs 0x2400..0x2E00 map to file offsets 0xA00..0x1400.
    section2 = 0x148 + 40
    struct.pack_into("<I", image, section2 + 8, 0xE00)   # VirtualSize
    struct.pack_into("<I", image, section2 + 16, 0xE00)  # SizeOfRawData

    directories = 0xC8

    def write_rva(rva: int, blob: bytes) -> None:
        offset = 0x600 + (rva - 0x2000)
        image[offset : offset + len(blob)] = blob

    # Code in .text at the exported function RVA 0x1010:
    # lea rax, [rip + disp] -> string at RVA 0x23C0
    # call qword ptr [rip + disp] -> IAT slot at RVA 0x2140 (CreateFileW)
    lea_disp = 0x23C0 - 0x1017
    call_disp = 0x2140 - 0x101D
    code = b"\x48\x8d\x05" + struct.pack("<i", lea_disp)
    code += b"\xff\x15" + struct.pack("<i", call_disp)
    image[0x400 + 0x10 : 0x400 + 0x10 + len(code)] = code

    # Delay import directory at RVA 0x2400.
    struct.pack_into(
        "<IIIIIIII",
        image, 0xA00,
        1, 0x2440, 0, 0x2460, 0x2450, 0, 0, 0,
    )
    write_rva(0x2440, b"USER32.dll\x00")
    write_rva(0x2450, struct.pack("<QQ", 0x2480, 0))
    write_rva(0x2460, struct.pack("<QQ", 0x2480, 0))
    write_rva(0x2480, struct.pack("<H", 0x10) + b"MessageBoxA\x00")
    struct.pack_into("<II", image, directories + 13 * 8, 0x2400, 0x40)

    # TLS directory at RVA 0x2500 with two callbacks at RVA 0x25A0.
    struct.pack_into(
        "<QQQQII",
        image, 0xB00,
        0x180002580, 0x180002590, 0x180002590, 0x1800025A0, 0, 0,
    )
    struct.pack_into(
        "<QQQ", image, 0xBA0, 0x180001010, 0x180001030, 0
    )
    struct.pack_into("<II", image, directories + 9 * 8, 0x2500, 0x28)

    # Load config at RVA 0x2600.
    load_config_size = 0xB0
    struct.pack_into("<I", image, 0xC00, load_config_size)
    struct.pack_into("<I", image, 0xC04, 0x12345678)
    struct.pack_into("<HH", image, 0xC08, 1, 2)
    struct.pack_into("<Q", image, 0xC00 + 88, 0x180002680)   # SecurityCookie
    struct.pack_into("<Q", image, 0xC00 + 96, 0x1800026A0)   # SEHandlerTable
    struct.pack_into("<Q", image, 0xC00 + 104, 2)            # SEHandlerCount
    struct.pack_into("<Q", image, 0xC00 + 112, 0x1800026C0)  # GuardCFCheck
    struct.pack_into("<Q", image, 0xC00 + 120, 0x1800026C8)  # GuardCFDispatch
    struct.pack_into("<Q", image, 0xC00 + 128, 0x180002700)  # GuardCFFunctionTable
    struct.pack_into("<Q", image, 0xC00 + 136, 4)            # GuardCFFunctionCount
    struct.pack_into("<I", image, 0xC00 + 144, 0x500)        # GuardFlags
    struct.pack_into("<II", image, directories + 10 * 8, 0x2600, load_config_size)

    # Version resource data at RVA 0x2700; update the resource data entry.
    version_blob = _build_version_info_blob()
    write_rva(0x2700, version_blob)
    image[0x848:0x84C] = struct.pack("<I", 0x2700)
    image[0x84C:0x850] = struct.pack("<I", len(version_blob))

    # CLR header at RVA 0x2B00 with metadata root at RVA 0x2B40.
    struct.pack_into(
        "<IHHIIII",
        image, 0x1100,
        72, 2, 5, 0x2B40, 0x80, 1, 0x06000001,
    )
    metadata = bytearray()
    metadata += struct.pack("<IHHI", 0x424A5342, 1, 1, 0)
    version = b"v4.0.30319\x00\x00"
    metadata += struct.pack("<I", len(version)) + version
    metadata += struct.pack("<HH", 0, 2)
    for offset, size, name in ((0x80, 0x20, b"#~\x00"), (0xA0, 0x10, b"#Strings\x00")):
        metadata += struct.pack("<II", offset, size)
        padded = name + b"\x00" * ((-len(name)) % 4)
        metadata += padded
    image[0x1140 : 0x1140 + len(metadata)] = metadata
    struct.pack_into("<II", image, directories + 14 * 8, 0x2B00, 72)

    # Authenticode WIN_CERTIFICATE at file offset 0x1200.
    pkcs7 = _build_pkcs7_with_certificate()
    cert_length = 8 + len(pkcs7)
    aligned = (cert_length + 7) & ~7
    struct.pack_into("<IHH", image, 0x1200, cert_length, 0x0200, 2)
    image[0x1208 : 0x1208 + len(pkcs7)] = pkcs7
    struct.pack_into("<II", image, directories + 4 * 8, 0x1200, aligned)

    return bytes(image)
