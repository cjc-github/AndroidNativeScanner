"""Unit tests for the pure-Python PE/COFF parser and PE analyzer."""

from pathlib import Path

import pytest

from soinsight.analyzers import register_builtin_analyzers
from soinsight.analyzers.file_format import AdvancedFileFormatAnalyzer
from soinsight.analyzers.pe import BasicPeAnalyzer
from soinsight.application.target_resolver import TargetResolver
from soinsight.core.analyzer import AnalysisContext, AnalyzerRegistry
from soinsight.core.models import AnalysisStatus, AnalysisTarget
from soinsight.core.runtime import AnalysisRuntime, DependencyPlanner
from soinsight.infrastructure.config import RuntimeConfig
from soinsight.infrastructure.formats import detect_file_format, scan
from soinsight.infrastructure.pe import PeFormatError, parse_pe, parse_pe_bytes

from tests.unit.pe_builder import build_pe32_minimal, build_pe64


def _target(path: Path) -> AnalysisTarget:
    data = path.read_bytes()
    return AnalysisTarget(
        path=path,
        real_path=path.resolve(),
        name=path.name,
        size=len(data),
        sha256="test-sha256",
        file_type="pe",
    )


def _write(tmp_path: Path, blob: bytes, name: str = "sample.dll") -> Path:
    path = tmp_path / name
    path.write_bytes(blob)
    return path


def test_parse_pe64_extracts_headers_sections_imports_exports(tmp_path):
    path = _write(tmp_path, build_pe64())
    image = parse_pe(path)

    assert image.header.format == "PE32+"
    assert image.header.machine_name == "x86-64"
    assert image.header.is_dll is True
    assert image.header.subsystem_name == "Windows CUI"
    assert image.header.address_of_entry_point == 0x1010
    assert image.header.image_base == 0x180000000
    assert image.header.dll_characteristic_names == (
        "DYNAMIC_BASE",
        "NX_COMPAT",
        "GUARD_CF",
    )

    sections = {section.name: section for section in image.sections}
    assert set(sections) == {".text", ".rdata"}
    assert sections[".text"].permissions == "r-x"
    assert sections[".rdata"].permissions == "r--"
    assert sections[".text"].virtual_address == 0x1000

    assert len(image.imports) == 1
    kernel32 = image.imports[0]
    assert kernel32.dll == "KERNEL32.dll"
    assert [fn.name for fn in kernel32.functions] == ["CreateFileW", "ReadFile"]
    assert [fn.hint for fn in kernel32.functions] == [0x12, 0x34]

    assert image.export_table is not None
    assert image.export_table.dll_name == "test.dll"
    assert image.export_table.ordinal_base == 1
    assert [(fn.name, fn.ordinal) for fn in image.export_table.functions] == [
        ("ExportedAlpha", 1),
        ("ExportedBeta", 2),
    ]

    assert len(image.resources) == 1
    resource = image.resources[0]
    assert resource.type == "VERSION"
    assert resource.name == "1"
    assert resource.language == "1033"
    assert resource.size == 0x40

    assert image.pdb_path == "C:\\src\\test.pdb"
    assert len(image.debug_entries) == 1
    assert image.has_signature is True
    assert image.has_dotnet is False


def test_parse_pe32_supports_32bit_optional_header(tmp_path):
    path = _write(tmp_path, build_pe32_minimal(), "sample32.dll")
    image = parse_pe(path)

    assert image.header.format == "PE32"
    assert image.header.machine_name == "x86"
    assert image.header.image_base == 0x400000
    assert image.header.is_dll is False
    assert image.sections == ()
    assert image.imports == ()
    assert image.export_table is None


def test_parse_pe_rejects_non_pe_and_truncated_images(tmp_path):
    plain = _write(tmp_path, b"not a dll", "plain.txt")
    with pytest.raises(PeFormatError, match="too small"):
        parse_pe(plain)

    wrong_sig = bytearray(build_pe64())
    struct_offset = 0x40
    wrong_sig[struct_offset : struct_offset + 4] = b"XX\x00\x00"
    with pytest.raises(PeFormatError, match="PE signature"):
        parse_pe_bytes(wrong_sig)

    truncated = build_pe64()[:0x40]
    with pytest.raises(PeFormatError):
        parse_pe_bytes(truncated)


def test_detect_file_format_and_signature_scan_recognize_pe(tmp_path):
    pe_path = _write(tmp_path, build_pe64())
    assert detect_file_format(pe_path) == "pe"
    assert detect_file_format(_write(tmp_path, b"\x7fELF" + b"\x00" * 60, "a.so")) == "elf"
    assert detect_file_format(_write(tmp_path, b"plain", "a.txt")) == "unknown"

    hits = scan(build_pe64())
    pe_hits = [hit for hit in hits if hit.format == "pe"]
    assert pe_hits and pe_hits[0].offset == 0
    assert pe_hits[0].verified is True


def test_basic_pe_analyzer_emits_structured_facts(tmp_path):
    path = _write(tmp_path, build_pe64())
    analyzer = BasicPeAnalyzer()
    target = _target(path)
    result = analyzer.analyze(target, AnalysisContext("run", target, RuntimeConfig()))

    assert result.status == AnalysisStatus.SUCCESS
    assert result.diagnostics == []
    assert result.data["format"] == "PE32+"
    assert result.data["is_dll"] is True
    assert result.data["counts"]["sections"] == 2
    assert result.data["counts"]["import_dlls"] == 1
    assert result.data["counts"]["imported_functions"] == 2
    assert result.data["counts"]["exported_functions"] == 2
    assert result.data["counts"]["resources"] == 1
    assert result.data["security_flags"]["aslr"] is True
    assert result.data["security_flags"]["dep"] is True
    assert result.data["security_flags"]["cfg"] is True
    assert result.data["security_flags"]["signed"] is True

    text = analyzer.format_text(result)
    assert "PE / DLL 结构分析" in text
    assert "KERNEL32.dll" in text


def test_basic_pe_analyzer_rejects_non_pe(tmp_path):
    path = _write(tmp_path, b"not a PE image", "bad.dll")
    analyzer = BasicPeAnalyzer()
    target = _target(path)
    result = analyzer.analyze(target, AnalysisContext("run", target, RuntimeConfig()))

    assert result.status == AnalysisStatus.FAILED
    assert result.diagnostics[0].code == "INVALID_PE"


def test_planner_filters_elf_only_analyzers_for_pe_targets():
    registry = AnalyzerRegistry()
    register_builtin_analyzers(registry)

    pe_plan = DependencyPlanner().build(
        ("basic.file", "basic.pe", "basic.elf", "basic.symbols"),
        registry,
        target_format="pe",
    )
    elf_plan = DependencyPlanner().build(
        ("basic.file", "basic.pe", "basic.elf", "basic.symbols"),
        registry,
        target_format="elf",
    )

    assert pe_plan.resolved == ("basic.file", "basic.pe", "basic.symbols")
    assert pe_plan.skipped_unsupported == ("basic.elf",)
    assert set(elf_plan.resolved) == {
        "basic.file",
        "basic.elf",
        "basic.symbols",
    }


def test_runtime_scans_pe_without_invalid_elf_errors(tmp_path):
    path = _write(tmp_path, build_pe64())
    target = TargetResolver().resolve(path)
    assert target.file_type == "pe"

    registry = AnalyzerRegistry()
    register_builtin_analyzers(registry)
    result = AnalysisRuntime(registry).execute(
        target,
        (
            "basic.file",
            "basic.pe",
            "basic.elf",
            "basic.symbols",
            "advanced.strings",
            "advanced.file-format",
        ),
        RuntimeConfig(),
    )

    assert result.status is AnalysisStatus.SUCCESS
    assert set(result.results) == {
        "basic.file",
        "basic.pe",
        "basic.symbols",
        "advanced.strings",
        "advanced.file-format",
    }
    errors = [d for d in result.diagnostics if d.level.value == "error"]
    assert errors == []
    assert result.results["basic.file"].data["format"] == "pe"
    formats = result.results["advanced.file-format"].data
    assert formats["outer_format"] == "pe"
    assert any(
        entry["format"] == "pe" and entry["verified"]
        for entry in formats["formats"]
    )
    strings = result.results["advanced.strings"].data["strings"]
    url = next(item for item in strings if "pe.example.com" in item["value"])
    assert url["section"] == ".rdata"


def test_unsupported_only_request_reports_one_clear_warning(tmp_path):
    path = _write(tmp_path, build_pe64())
    target = TargetResolver().resolve(path)
    registry = AnalyzerRegistry()
    register_builtin_analyzers(registry)

    result = AnalysisRuntime(registry).execute(
        target, ("basic.elf",), RuntimeConfig()
    )

    assert result.results == {}
    assert result.status is AnalysisStatus.SUCCESS
    codes = [diagnostic.code for diagnostic in result.diagnostics]
    assert codes == ["UNSUPPORTED_TARGET_FORMAT"]

