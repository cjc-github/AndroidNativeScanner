"""Target-format routing and shared image loading for analyzers."""

from __future__ import annotations

from ..core.models import AnalysisStatus
from ..infrastructure.elf import ElfFormatError, parse_elf
from ..infrastructure.formats import detect_file_format
from ..infrastructure.pe import PeFormatError
from ..infrastructure.pe.adapter import parse_pe_image


def resolve_target_format(target, context) -> str:
    """Resolve ``elf`` / ``pe`` from upstream facts, target type or magic."""
    file_result = context.optional("basic.file")
    if file_result is not None and file_result.status == AnalysisStatus.SUCCESS:
        fmt = (file_result.data or {}).get("format")
        if fmt in ("elf", "pe"):
            return fmt
    file_type = getattr(target, "file_type", "unknown")
    if file_type in ("elf", "pe"):
        return file_type
    try:
        detected = detect_file_format(target.real_path)
    except (OSError, TypeError):
        return "elf"
    return detected if detected in ("elf", "pe") else "elf"


def parse_target_image(target, context):
    """Return ``(format, image, error)`` where error is ``(code, message)``."""
    fmt = resolve_target_format(target, context)
    if fmt == "pe":
        try:
            return fmt, parse_pe_image(target.real_path), None
        except (PeFormatError, OSError) as exc:
            return fmt, None, ("INVALID_PE", str(exc))
    try:
        return fmt, parse_elf(target.real_path), None
    except (ElfFormatError, OSError) as exc:
        return fmt, None, ("INVALID_ELF", str(exc))
