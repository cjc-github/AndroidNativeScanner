"""Authenticode / PKCS#7 certificate table parsing for PE images."""

from __future__ import annotations

import hashlib
import struct

from .structures import PeAuthenticodeInfo, PeCertificateEntry, PeCertificateInfo

_OID_NAMES = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "emailAddress",
}


class _DerError(ValueError):
    pass


def _read_length(data: bytes, pos: int, end: int) -> tuple[int, int]:
    if pos >= end:
        raise _DerError("missing length")
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    count = first & 0x7F
    if count == 0 or count > 4 or pos + count > end:
        raise _DerError("bad length")
    length = int.from_bytes(data[pos : pos + count], "big")
    return length, pos + count


def _read_tlv(data: bytes, pos: int, end: int) -> tuple[int, int, int, int]:
    """Return ``(tag, value_start, value_end, next_pos)``."""
    if pos + 2 > end:
        raise _DerError("truncated tlv")
    tag = data[pos]
    length, cursor = _read_length(data, pos + 1, end)
    value_start = cursor
    value_end = value_start + length
    if value_end > end:
        raise _DerError("truncated value")
    return tag, value_start, value_end, value_end


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int, int, int]]:
    items = []
    pos = start
    while pos < end:
        tag_pos = pos
        tag_value, value_start, value_end, next_pos = _read_tlv(data, pos, end)
        items.append((tag_value, tag_pos, value_start, value_end, next_pos))
        pos = next_pos
    return items


def _decode_oid(data: bytes, start: int, end: int) -> str:
    if start >= end:
        return ""
    raw = data[start:end]
    if not raw:
        return ""
    first = raw[0]
    parts = [str(first // 40), str(first % 40)]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _decode_string(data: bytes, tag: int, start: int, end: int) -> str:
    raw = data[start:end]
    if tag == 0x1E:  # BMPString
        return raw.decode("utf-16be", errors="replace")
    if tag in (0x0C, 0x13, 0x16, 0x14, 0x1A):
        return raw.decode("utf-8", errors="replace")
    return raw.hex()


def _parse_name(data: bytes, start: int, end: int) -> str:
    parts: list[str] = []
    try:
        for _tag, _pos, set_start, set_end, _next in _children(data, start, end):
            for _t2, _p2, atv_start, atv_end, _n2 in _children(data, set_start, set_end):
                kids = _children(data, atv_start, atv_end)
                if len(kids) < 2:
                    continue
                oid = _decode_oid(data, kids[0][2], kids[0][3])
                value_tag = kids[1][0]
                value = _decode_string(data, value_tag, kids[1][2], kids[1][3])
                key = _OID_NAMES.get(oid, oid)
                if key and value:
                    parts.append(f"{key}={value}")
    except _DerError:
        pass
    return ", ".join(parts)


def _parse_time(data: bytes, start: int, end: int, tag: int) -> str | None:
    raw = data[start:end].decode("ascii", errors="ignore").strip("\x00")
    if not raw:
        return None
    try:
        if tag == 0x17 and len(raw) >= 12:  # UTCTime
            year = int(raw[0:2])
            year += 2000 if year < 50 else 1900
            return (
                f"{year:04d}-{raw[2:4]}-{raw[4:6]}T"
                f"{raw[6:8]}:{raw[8:10]}:{raw[10:12]}Z"
            )
        if tag == 0x18 and len(raw) >= 14:  # GeneralizedTime
            return (
                f"{raw[0:4]}-{raw[4:6]}-{raw[6:8]}T"
                f"{raw[8:10]}:{raw[10:12]}:{raw[12:14]}Z"
            )
    except ValueError:
        return None
    return raw


def _parse_certificate(der: bytes) -> PeCertificateInfo | None:
    try:
        tag, vs, ve, _ = _read_tlv(der, 0, len(der))
        if tag != 0x30:
            return None
        cert_kids = _children(der, vs, ve)
        if not cert_kids or cert_kids[0][0] != 0x30:
            return None
        tbs_kids = _children(der, cert_kids[0][2], cert_kids[0][3])
        idx = 0
        if tbs_kids and tbs_kids[0][0] == 0xA0:
            idx = 1
        # serial, signature, issuer, validity, subject
        if len(tbs_kids) < idx + 5:
            return None
        issuer = _parse_name(der, tbs_kids[idx + 2][2], tbs_kids[idx + 2][3])
        validity = tbs_kids[idx + 3]
        validity_kids = _children(der, validity[2], validity[3])
        not_before = None
        not_after = None
        if len(validity_kids) >= 2:
            not_before = _parse_time(
                der, validity_kids[0][2], validity_kids[0][3], validity_kids[0][0]
            )
            not_after = _parse_time(
                der, validity_kids[1][2], validity_kids[1][3], validity_kids[1][0]
            )
        subject = _parse_name(der, tbs_kids[idx + 4][2], tbs_kids[idx + 4][3])
        return PeCertificateInfo(
            sha256=hashlib.sha256(der).hexdigest(),
            subject=subject,
            issuer=issuer,
            not_before=not_before,
            not_after=not_after,
        )
    except _DerError:
        return None


def _pkcs7_certificates(der: bytes) -> tuple[PeCertificateInfo, ...]:
    try:
        tag, vs, ve, _ = _read_tlv(der, 0, len(der))
        if tag != 0x30:
            return ()
        content_info = _children(der, vs, ve)
        if len(content_info) < 2:
            return ()
        # [0] EXPLICIT SignedData
        explicit = content_info[1]
        if explicit[0] != 0xA0:
            return ()
        inner = _children(der, explicit[2], explicit[3])
        if not inner or inner[0][0] != 0x30:
            return ()
        signed_children = _children(der, inner[0][2], inner[0][3])
        certificates: list[PeCertificateInfo] = []
        for child in signed_children:
            if child[0] != 0xA0:
                continue
            for cert_child in _children(der, child[2], child[3]):
                cert_der = der[cert_child[1] : cert_child[4]]
                parsed = _parse_certificate(cert_der)
                if parsed is not None:
                    certificates.append(parsed)
            break
        return tuple(certificates)
    except _DerError:
        return ()


def _align8(value: int) -> int:
    return (value + 7) & ~7


def parse_authenticode(data: bytes, offset: int, size: int) -> PeAuthenticodeInfo | None:
    """Parse the WIN_CERTIFICATE table referenced by the file security directory."""
    if offset <= 0 or size <= 0 or offset >= len(data):
        return None
    end = min(len(data), offset + size)
    entries: list[PeCertificateEntry] = []
    cursor = offset
    for _ in range(64):
        if cursor + 8 > end:
            break
        length, revision, cert_type = struct.unpack_from("<IHH", data, cursor)
        if length < 8 or cursor + length > len(data):
            break
        body = bytes(data[cursor + 8 : cursor + length])
        certificates = (
            _pkcs7_certificates(body) if cert_type == 2 and body else ()
        )
        entries.append(
            PeCertificateEntry(
                length=length,
                revision=revision,
                certificate_type=cert_type,
                sha256=hashlib.sha256(body).hexdigest() if body else "",
                certificates=certificates,
            )
        )
        next_cursor = _align8(cursor + length)
        if next_cursor <= cursor:
            break
        cursor = next_cursor
    if not entries:
        return None
    return PeAuthenticodeInfo(offset=offset, size=size, entries=tuple(entries))
