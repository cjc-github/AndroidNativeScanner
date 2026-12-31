"""Unit tests for automation.workflow and automation.crash-cluster."""

from pathlib import Path

from soinsight.analyzers.crash_cluster import AutomationCrashClusterAnalyzer
from soinsight.analyzers.workflow import AutomationWorkflowAnalyzer
from soinsight.core.analyzer import AnalysisContext
from soinsight.core.models import (
    AnalysisResult,
    AnalysisStatus,
    AnalysisTarget,
    Finding,
    Severity,
)
from soinsight.infrastructure.config import RuntimeConfig


def _target(path: Path) -> AnalysisTarget:
    return AnalysisTarget(
        path=path,
        real_path=path,
        name=path.name,
        size=1,
        sha256="test",
    )


def _context(target, **extra) -> AnalysisContext:
    return AnalysisContext("run", target, RuntimeConfig(extra=extra))


# ---------------------------------------------------------------------------
# crash-cluster
# ---------------------------------------------------------------------------


def test_crash_cluster_groups_reports_by_signal_and_top_frame(tmp_path):
    corpus = tmp_path / "crashes"
    corpus.mkdir()
    (corpus / "a.txt").write_text(
        "signal SIGSEGV\n#0 parse_header+0x12\n#1 main+0x20\n", encoding="utf-8"
    )
    (corpus / "b.log").write_text(
        "SIGSEGV at parse_header+0x44\n", encoding="utf-8"
    )
    (corpus / "c.json").write_text(
        '{"signal": "SIGABRT", "frames": ["free_buffer", "worker"]}',
        encoding="utf-8",
    )

    target = _target(corpus / "dummy.bin")
    result = AutomationCrashClusterAnalyzer().analyze(
        target,
        _context(
            target,
            capability_options={"automation.crash-cluster": {"corpus_dir": str(corpus)}},
        ),
    )

    assert result.status == AnalysisStatus.SUCCESS
    data = result.data
    assert data["file_count"] == 3
    assert data["crash_count"] == 3
    assert data["cluster_count"] == 2
    top = data["clusters"][0]
    assert top["count"] == 2
    assert top["signal"] == "SIGSEGV"
    assert top["top_frame"] == "parse_header"
    assert set(top["files"]) == {"a.txt", "b.log"}
    assert "Crash 聚类" in AutomationCrashClusterAnalyzer().format_text(result)


def test_crash_cluster_warns_when_corpus_is_missing(tmp_path):
    target = _target(tmp_path / "sample.bin")
    result = AutomationCrashClusterAnalyzer().analyze(
        target, _context(target)
    )

    assert result.status == AnalysisStatus.SUCCESS
    assert result.data["configured"] is False
    assert [item.code for item in result.diagnostics] == ["CRASH_CORPUS_MISSING"]


# ---------------------------------------------------------------------------
# workflow
# ---------------------------------------------------------------------------


def _ok(analyzer_id: str, findings=()) -> AnalysisResult:
    return AnalysisResult(
        analyzer_id=analyzer_id,
        analyzer_version="1.0.0",
        status=AnalysisStatus.SUCCESS,
        findings=list(findings),
    )


def test_workflow_evaluates_stages_and_gate(tmp_path):
    target = _target(tmp_path / "sample.so")
    context = _context(
        target,
        capability_options={
            "automation.workflow": {
                "stages": [
                    {"name": "解析", "analyzers": ["basic.file", "basic.elf"]},
                    {
                        "name": "安全",
                        "analyzers": ["security.hardening", "security.risk"],
                        "fail_on": ["high"],
                    },
                ]
            }
        },
    )
    context.add_result(_ok("basic.file"))
    context.add_result(_ok("basic.elf"))
    context.add_result(_ok("security.hardening"))
    context.add_result(_ok("security.risk"))
    context.add_result(
        AnalysisResult(
            analyzer_id="security.hardening",
            analyzer_version="1.0.0",
            status=AnalysisStatus.SUCCESS,
            findings=[
                Finding(
                    rule_id="security.hardening.missing-cfi",
                    title="CFI missing",
                    category="hardening",
                    severity=Severity.HIGH,
                    confidence="medium",
                    message="missing",
                )
            ],
        )
    )

    result = AutomationWorkflowAnalyzer().analyze(target, context)

    assert result.status == AnalysisStatus.SUCCESS
    data = result.data
    assert data["configured"] is True
    assert data["stage_count"] == 2
    assert all(stage["status"] == "passed" for stage in data["stages"])
    assert data["gate_failed"] is True
    assert data["gate"] == "failed"
    assert data["gate_blocked_count"] == 1
    assert "WORKFLOW_GATE_FAILED" in [item.code for item in result.diagnostics]
    text = AutomationWorkflowAnalyzer().format_text(result)
    assert "工作流" in text and "failed" in text


def test_workflow_marks_missing_analyzers_incomplete(tmp_path):
    target = _target(tmp_path / "sample.so")
    context = _context(
        target,
        workflow={
            "stages": [
                {"name": "缺一步", "analyzers": ["basic.file", "basic.elf"]}
            ]
        },
    )
    context.add_result(_ok("basic.file"))
    context.add_result(
        AnalysisResult(
            analyzer_id="basic.elf",
            analyzer_version="1.0.0",
            status=AnalysisStatus.FAILED,
        )
    )

    result = AutomationWorkflowAnalyzer().analyze(target, context)

    stage = result.data["stages"][0]
    assert stage["status"] == "failed"
    assert stage["failed_analyzers"] == ["basic.elf"]
    assert result.data["status"] == "failed"


def test_workflow_without_configuration_warns(tmp_path):
    target = _target(tmp_path / "sample.so")
    result = AutomationWorkflowAnalyzer().analyze(target, _context(target))

    assert result.status == AnalysisStatus.SUCCESS
    assert result.data["configured"] is False
    assert [item.code for item in result.diagnostics] == ["WORKFLOW_NOT_CONFIGURED"]
