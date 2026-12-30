"""PE/COFF parsing infrastructure used by the PE analyzer and file detection."""

from .parser import PeFormatError, parse_pe, parse_pe_bytes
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

__all__ = [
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
    "parse_pe",
    "parse_pe_bytes",
]
