"""Tests for extended PE structures and PE code-level analyzers."""

from pathlib import Path

from soinsight.analyzers import register_builtin_analyzers
from soinsight.analyzers.pe import BasicPeAnalyzer
from soinsight.core.analyzer import AnalysisContext, AnalyzerRegistry
from soinsight.core.models import AnalysisStatus, AnalysisTarget
from soinsight.core.runtime import AnalysisRuntime
from soinsight.infrastructure.config import RuntimeConfig
from soinsight.infrastructure.pe import parse_pe
from tests.unit.pe_builder import build_pe64_extended


def _write(tmp_path: Path, blob: bytes, name: str = "extended.dll") -> Path:
    path = tmp_path / name
    path.write_bytes(blob)
    return path


def test_parser_reads_delay_imports_tls_load_config(tmp_path):
    image = parse_pe(_write(tmp_path, build_pe64_extended()))

    assert len(image.delay_imports) == 1
    assert image.delay_imports[0].dll == "USER32.dll"
    assert [fn.name for fn in image.delay_imports[0].functions] == ["MessageBoxA"]
    assert image.delay_imports[0].functions[0].iat_rva == 0x2460

    assert image.tls is not None
    assert len(image.tls.callbacks) == 2
    assert image.tls.callback_rvas == (0x1010, 0x1030)

    assert image.load_config is not None
    assert image.load_config["guard_cf_function_count"] == 4
    assert "CF_INSTRUMENTED" in image.load_config["guard_flags_names"]
    assert "CF_FUNCTION_TABLE_PRESENT" in image.load_config["guard_flags_names"]


def test_parser_reads_version_info_clr_and_authenticode(tmp_path):
    image = parse_pe(_write(tmp_path, build_pe64_extended()))

    assert image.version_info is not None
    assert image.version_info["file_version"] == "1.2.3.4"
    assert image.version_info["product_version"] == "5.6.7.8"
    assert image.version_info["strings"]["CompanyName"] == "SOInsight"
    assert image.version_info["strings"]["ProductName"] == "SOInsight PE"

    assert image.clr is not None
    assert image.clr.metadata_version == "v4.0.30319"
    assert image.clr.streams == ("#~", "#Strings")

    assert image.authenticode is not None
    assert len(image.authenticode.entries) == 1
    entry = image.authenticode.entries[0]
    assert entry.certificate_type == 2
    assert len(entry.certificates) == 1
    cert = entry.certificates[0]
    assert cert.subject == "CN=SOInsight Test"
    assert cert.issuer == "CN=SOInsight CA"
    assert cert.not_before == "2025-01-01T00:00:00Z"
    assert cert.not_after == "2026-01-01T00:00:00Z"
    assert len(cert.sha256) == 64


def test_basic_pe_analyzer_serializes_extended_facts(tmp_path):
    path = _write(tmp_path, build_pe64_extended())
    target = AnalysisTarget(
        path=path,
        real_path=path.resolve(),
        name=path.name,
        size=path.stat().st_size,
        sha256="test",
        file_type="pe",
    )
    result = BasicPeAnalyzer().analyze(target, AnalysisContext("run", target, RuntimeConfig()))

    assert result.status == AnalysisStatus.SUCCESS
    data = result.data
    assert data["counts"]["delay_imported_functions"] == 1
    assert data["counts"]["tls_callbacks"] == 2
    assert data["counts"]["authenticode_certificates"] == 1
    assert data["tls"]["callbacks"] == ["0x180001010", "0x180001030"]
    assert data["load_config"]["guard_cf_function_count"] == 4
    assert data["version_info"]["file_version"] == "1.2.3.4"
    assert data["clr"]["streams"] == ["#~", "#Strings"]
    assert data["authenticode"]["entries"][0]["certificates"][0]["subject"] == "CN=SOInsight Test"
    assert "延迟导入" in BasicPeAnalyzer().format_text(result)
    assert "Authenticode" in BasicPeAnalyzer().format_text(result)


def test_pe_code_analyzers_run_on_dll(tmp_path):
    import pytest

    pytest.importorskip("capstone")
    path = _write(tmp_path, build_pe64_extended())
    target_payload = path.read_bytes()
    from soinsight.application.target_resolver import TargetResolver

    target = TargetResolver().resolve(path)
    assert target_payload.startswith(b"MZ")
    registry = AnalyzerRegistry()
    register_builtin_analyzers(registry)
    result = AnalysisRuntime(registry).execute(
        target,
        (
            "basic.disasm",
            "basic.cfg",
            "basic.callgraph",
            "basic.dataflow",
            "basic.xref",
        ),
        RuntimeConfig(),
    )

    assert result.status is AnalysisStatus.SUCCESS
    assert set(result.results) == {
        "basic.disasm",
        "basic.cfg",
        "basic.callgraph",
        "basic.dataflow",
        "basic.xref",
    }
    for analyzer_id in result.results:
        assert result.results[analyzer_id].status is AnalysisStatus.SUCCESS
    errors = [item for item in result.diagnostics if item.level.value == "error"]
    assert errors == []

    disasm = result.results["basic.disasm"].data
    assert disasm["code_region_count"] >= 1
    assert any(region["name"] == ".text" for region in disasm["code_regions"])
    assert disasm["function_count"] >= 2
    callgraph = result.results["basic.callgraph"].data
    external = {item["name"] for item in callgraph["external_calls"]}
    assert "CreateFileW" in external
    xrefs = result.results["basic.xref"].data
    assert xrefs["string_count"] > 0


def test_symbol_xref_resolves_pe_rip_relative_string(tmp_path):
    import pytest

    pytest.importorskip("capstone")
    path = _write(tmp_path, build_pe64_extended())
    from soinsight.analyzers.xref import BasicXrefAnalyzer
    from soinsight.analyzers.disasm import BasicDisasmAnalyzer

    target = AnalysisTarget(
        path=path,
        real_path=path.resolve(),
        name=path.name,
        size=path.stat().st_size,
        sha256="test",
        file_type="pe",
    )
    context = AnalysisContext("run", target, RuntimeConfig())
    context.add_result(BasicDisasmAnalyzer().analyze(target, context))
    result = BasicXrefAnalyzer().analyze(target, context)

    assert result.status == AnalysisStatus.SUCCESS
    values = {item["string"] for item in result.data["xrefs"]}
    assert any("pe.example.com" in value for value in values)
