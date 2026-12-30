"""End-to-end CLI checks for PE/DLL targets."""

import json
import os
import subprocess
import sys
from pathlib import Path

from tests.unit.pe_builder import build_pe64

REPO = Path(__file__).resolve().parents[2]


def _run_cli(*arguments):
    completed = subprocess.run(
        [sys.executable, "-m", "soinsight", *arguments],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=REPO,
        env={**os.environ, "PYTHONPATH": str(REPO / "src")},
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


def test_full_scan_of_a_dll_runs_pe_analyzers_without_elf_errors(tmp_path):
    dll = tmp_path / "sample.dll"
    dll.write_bytes(build_pe64())

    payload = _run_cli(
        "scan",
        str(dll),
        "--module-available",
        "basic,advanced,security",
        "--format",
        "json",
        "--no-cache",
        "--quiet",
    )
    result = payload["result"]

    assert result["status"] == "success"
    assert "basic.pe" in result["results"]
    assert "basic.elf" not in result["results"]
    assert result["results"]["basic.file"]["data"]["format"] == "pe"

    error_codes = [
        item["code"]
        for item in result["diagnostics"]
        if item.get("level") == "error"
    ]
    assert error_codes == []

    pe_data = result["results"]["basic.pe"]["data"]
    assert pe_data["format"] == "PE32+"
    assert pe_data["is_dll"] is True
    assert pe_data["counts"]["sections"] == 2
    assert pe_data["counts"]["import_dlls"] == 1
    assert pe_data["counts"]["imported_functions"] == 2
    assert pe_data["counts"]["exported_functions"] == 2

    formats = result["results"]["advanced.file-format"]["data"]
    assert formats["outer_format"] == "pe"


def test_basic_pe_capability_command_returns_pe_facts(tmp_path):
    dll = tmp_path / "sample.dll"
    dll.write_bytes(build_pe64())

    payload = _run_cli("basic", "pe", str(dll), "--format", "json", "--no-cache")

    assert payload["result"]["status"] == "success"
    results = payload["result"]["results"]
    assert set(results) == {"basic.file", "basic.pe"}
    assert results["basic.pe"]["data"]["exports"]["dll_name"] == "test.dll"

def test_full_scan_of_a_dll_runs_pe_security_chain(tmp_path):
    dll = tmp_path / "danger.dll"
    blob = build_pe64().replace(b"CreateFileW\x00", b"WinExec\x00\x00\x00\x00\x00")
    dll.write_bytes(blob)

    payload = _run_cli(
        "scan",
        str(dll),
        "--module-available",
        "basic,advanced,security",
        "--format",
        "json",
        "--no-cache",
        "--quiet",
    )
    result = payload["result"]
    results = result["results"]

    assert result["status"] == "success"
    for analyzer_id in (
        "basic.symbols",
        "security.hardening",
        "security.dangerous-api",
        "security.dynamic-loading",
        "security.vulnerability",
        "security.risk",
    ):
        assert analyzer_id in results, analyzer_id
        assert results[analyzer_id]["status"] == "success"

    symbols = results["basic.symbols"]["data"]
    assert symbols["format"] == "pe"
    assert symbols["counts"]["exported_functions"] == 2
    assert [item["name"] for item in symbols["imports"]] == ["WinExec", "ReadFile"]

    rule_ids = {finding["rule_id"] for finding in result["findings"]}
    assert "security.hardening.pe-no-high-entropy-va" in rule_ids
    assert "security.dangerous-api.winexec" in rule_ids
    assert "security.vulnerability.CWE-78" in rule_ids

    risk = results["security.risk"]["data"]
    assert risk["risk_score"] > 0
    assert risk["risk_level"] in ("low", "medium", "high", "critical")
