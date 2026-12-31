"""Tests for the opt-in real execution path of the dynamic collectors."""

import json
import subprocess
from pathlib import Path

from soinsight.analyzers.dynamic_memory import DynamicMemoryAnalyzer
from soinsight.analyzers.dynamic_trace import DynamicTraceAnalyzer
from soinsight.core.analyzer import AnalysisContext
from soinsight.core.models import AnalysisStatus, AnalysisTarget
from soinsight.infrastructure.config import RuntimeConfig
from soinsight.infrastructure.execution import SandboxSpec


def _target(tmp_path: Path) -> AnalysisTarget:
    sample = tmp_path / "libsample.so"
    sample.write_bytes(b"\x7fELF" + b"A" * 64)
    return AnalysisTarget(
        path=sample,
        real_path=sample,
        name=sample.name,
        size=sample.stat().st_size,
        sha256="test",
    )


def _install_fake_sandbox(monkeypatch):
    sandbox = SandboxSpec(name="bwrap", prefix=("bwrap", "--unshare-all"))
    monkeypatch.setattr(
        "soinsight.infrastructure.dynamic.collector.detect_sandbox",
        lambda: sandbox,
    )
    return sandbox


def test_execute_flag_runs_driver_and_parses_jsonl_events(tmp_path, monkeypatch):
    _install_fake_sandbox(monkeypatch)
    recorded = {}

    class _Completed:
        returncode = 0
        stdout = "\n".join(
            json.dumps(item)
            for item in (
                {"event": "start", "kind": "memory", "target": "libsample.so"},
                {"event": "module-loaded", "path": "libsample.so"},
                {"event": "completed", "new_mapping_count": 2},
            )
        )
        stderr = ""

    def fake_run(argv, **kwargs):
        recorded["argv"] = list(argv)
        recorded.update(kwargs)
        return _Completed()

    monkeypatch.setattr(subprocess, "run", fake_run)
    target = _target(tmp_path)
    context = AnalysisContext(
        "run",
        target,
        RuntimeConfig(
            extra={
                "dynamic_execution": {"authorized": True, "execute": True},
                "capability_options": {
                    "dynamic.memory": {"sandbox": "bwrap"}
                },
            }
        ),
    )

    result = DynamicMemoryAnalyzer().analyze(target, context)

    assert result.status == AnalysisStatus.SUCCESS
    assert result.data["executed"] is True
    assert result.data["state"] == "executed"
    assert result.data["event_count"] == 3
    assert result.data["events"][1]["event"] == "module-loaded"
    assert "DYNAMIC_EXECUTION_COMPLETED" in [item.code for item in result.diagnostics]
    assert recorded["argv"][0] == "bwrap"
    assert "--kind" in recorded["argv"]
    assert "memory" in recorded["argv"]
    assert "soinsight.infrastructure.dynamic.driver" in " ".join(recorded["argv"])


def test_trace_execute_flag_uses_the_same_opt_in_and_records_events(
    tmp_path, monkeypatch
):
    _install_fake_sandbox(monkeypatch)
    recorded = {}

    class _Completed:
        returncode = 0
        stdout = json.dumps({"event": "module-loaded", "path": "libsample.so"}) + "\n"
        stderr = ""

    def fake_run(argv, **kwargs):
        recorded["argv"] = list(argv)
        return _Completed()

    monkeypatch.setattr(subprocess, "run", fake_run)
    target = _target(tmp_path)
    context = AnalysisContext(
        "run",
        target,
        RuntimeConfig(
            extra={
                "dynamic_execution": {"authorized": True, "execute": True},
                "capability_options": {
                    "dynamic.trace": {"sandbox": "bwrap", "execute": True}
                },
            }
        ),
    )

    result = DynamicTraceAnalyzer().analyze(target, context)

    assert result.data["executed"] is True
    assert result.data["state"] == "executed"
    assert result.data["event_count"] == 1
    assert recorded["argv"][0] == "bwrap"


def test_missing_driver_is_reported_without_crashing(tmp_path, monkeypatch):
    _install_fake_sandbox(monkeypatch)

    def fake_run(argv, **kwargs):
        raise FileNotFoundError("driver missing")

    monkeypatch.setattr(subprocess, "run", fake_run)
    target = _target(tmp_path)
    context = AnalysisContext(
        "run",
        target,
        RuntimeConfig(
            extra={
                "dynamic_execution": {"authorized": True, "execute": True},
                "capability_options": {
                    "dynamic.memory": {"sandbox": "bwrap"}
                },
            }
        ),
    )

    result = DynamicMemoryAnalyzer().analyze(target, context)

    assert result.status == AnalysisStatus.SUCCESS
    assert result.data["executed"] is False
    assert result.data["state"] == "planned"
    assert "DYNAMIC_DRIVER_UNAVAILABLE" in [item.code for item in result.diagnostics]
    assert result.data["events"] == []


def test_driver_can_be_overridden_by_configuration(tmp_path, monkeypatch):
    _install_fake_sandbox(monkeypatch)
    recorded = {}

    class _Completed:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(argv, **kwargs):
        recorded["argv"] = list(argv)
        return _Completed()

    monkeypatch.setattr(subprocess, "run", fake_run)
    target = _target(tmp_path)
    context = AnalysisContext(
        "run",
        target,
        RuntimeConfig(
            extra={
                "dynamic_execution": {"authorized": True, "execute": True},
                "capability_options": {
                    "dynamic.memory": {
                        "sandbox": "bwrap",
                        "driver": "/opt/collectors/memory",
                    }
                },
            }
        ),
    )

    result = DynamicMemoryAnalyzer().analyze(target, context)

    assert result.data["executed"] is True
    argv = recorded["argv"]
    assert "/opt/collectors/memory" in argv
    assert "--kind" in argv and "memory" in argv
