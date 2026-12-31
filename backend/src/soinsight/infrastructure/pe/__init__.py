"""PE/COFF parsing infrastructure used by the PE analyzer and file detection."""

from .parser import PeFormatError, parse_pe, parse_pe_bytes
from .structures import (
    PeAuthenticodeInfo,
    PeCertificateEntry,
    PeCertificateInfo,
    PeClrInfo,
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
    PeTlsInfo,
)

__all__ = [
    "PeAuthenticodeInfo",
    "PeCertificateEntry",
    "PeCertificateInfo",
    "PeClrInfo",
    "PeDataDirectory",
    "PeDebugEntry",
    "PeExportFunction",
    "PeExportTable",
    "PeFile",
    "PeFormatError",
    "PeHeader",
    "PeImportDll",
    "PeImportFunction",
    "PeResource",
    "PeSection",
    "PeTlsInfo",
    "parse_pe",
    "parse_pe_bytes",
]
