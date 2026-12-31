"""Minimal VS_VERSIONINFO resource parser for PE files."""

from __future__ import annotations

import struct

from .structures import PeResource

_FIXED_SIGNATURE = 0xFEEF04BD
_VS_FIXEDFILEINFO_SIZE = 52
_CONTAINER_KEYS = frozenset(
    {
        "VS_VERSION_INFO",
        "StringFileInfo",
        "StringTable",
        "VarFileInfo",
        "Var",
    }
)


def _align4(value: int) -> int:
    return (value + 3) & ~3


def _u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise ValueError("truncated")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ValueError("truncated")
    return struct.unpack_from("<I", data, offset)[0]


def _read_utf16z(data: bytes, offset: int, end: int) -> tuple[str, int] | None:
    if offset < 0 or offset >= end:
        return None
    cursor = offset
    raw = bytearray()
    while cursor + 2 <= end:
        chunk = data[cursor : cursor + 2]
        cursor += 2
        if chunk == b"\x00\x00":
            break
        raw.extend(chunk)
    else:
        return None
    return raw.decode("utf-16le", errors="replace"), cursor


def _version_string(ms: int, ls: int) -> str:
    return ".".join(
        str(part)
        for part in (ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)
    )


def _decode_fixed(data: bytes, offset: int) -> dict:
    if offset < 0 or offset + _VS_FIXEDFILEINFO_SIZE > len(data):
        return {}
    values = struct.unpack_from("<13I", data, offset)
    signature = values[0]
    if signature != _FIXED_SIGNATURE:
        return {}
    file_ms, file_ls = values[2], values[3]
    product_ms, product_ls = values[4], values[5]
    return {
        "signature": f"0x{signature:08x}",
        "struct_version": f"{values[1] >> 16}.{values[1] & 0xFFFF}",
        "file_version_ms": file_ms,
        "file_version_ls": file_ls,
        "product_version_ms": product_ms,
        "product_version_ls": product_ls,
        "file_version": _version_string(file_ms, file_ls),
        "product_version": _version_string(product_ms, product_ls),
        "file_flags_mask": f"0x{values[6]:08x}",
        "file_flags": f"0x{values[7]:08x}",
        "file_os": values[8],
        "file_type": values[9],
        "file_subtype": values[10],
        "file_date_ms": values[11],
        "file_date_ls": values[12],
    }


def parse_version_info(blob: bytes) -> dict | None:
    """Parse the first VS_VERSIONINFO block; return ``None`` when invalid."""
    if len(blob) < 6:
        return None
    result: dict = {
        "has_version_info": False,
        "strings": {},
        "translations": [],
    }

    def walk(start: int, end: int, depth: int) -> None:
        if depth > 8 or start + 6 > end:
            return
        try:
            length = _u16(blob, start)
            value_length = _u16(blob, start + 2)
            value_type = _u16(blob, start + 4)
        except ValueError:
            return
        if length < 6:
            return
        node_end = min(end, start + length)
        key = _read_utf16z(blob, start + 6, node_end)
        if key is None:
            return
        key_text, key_cursor = key
        cursor = _align4(key_cursor)
        value_start = cursor
        value_bytes = value_length * 2 if value_type == 1 else value_length
        value_end = min(node_end, value_start + value_bytes)
        if key_text == "VS_VERSION_INFO":
            result["has_version_info"] = True
            fixed = _decode_fixed(blob, value_start)
            result.update(fixed)
            if value_length == 0:
                result.update(_decode_fixed(blob, value_start))
        elif key_text == "Translation":
            words = []
            pos = value_start
            while pos + 4 <= value_end:
                words.append(f"{_u16(blob, pos + 2):04x}{_u16(blob, pos):04x}")
                pos += 4
            if words:
                result["translations"] = words
        elif key_text not in _CONTAINER_KEYS and value_type == 1:
            text = blob[value_start:value_end].decode("utf-16le", errors="replace")
            text = text.split("\x00", 1)[0].strip()
            if key_text and text:
                result["strings"][key_text] = text

        child_start = _align4(value_start + value_bytes)
        while child_start + 6 <= node_end:
            try:
                child_length = _u16(blob, child_start)
            except ValueError:
                break
            if child_length < 6 or child_start + child_length > node_end:
                break
            walk(child_start, child_start + child_length, depth + 1)
            child_start = _align4(child_start + child_length)

    walk(0, min(len(blob), _u16(blob, 0) or len(blob)), 0)
    if not result["has_version_info"]:
        return None
    if not result["strings"]:
        result.pop("strings")
    if not result["translations"]:
        result.pop("translations")
    return result


def find_version_info(image, resources: tuple[PeResource, ...]) -> dict | None:
    """Read and parse the VERSION resource of an image when present."""
    for resource in resources:
        if str(resource.type).upper() != "VERSION":
            continue
        offset = image.rva_to_offset(resource.data_rva)
        if offset is None or resource.size <= 0:
            continue
        end = min(len(image.data), offset + resource.size)
        parsed = parse_version_info(bytes(image.data[offset:end]))
        if parsed is not None:
            return parsed
    return None
