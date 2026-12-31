"""``automation.crash-cluster``: cluster a crash corpus by signal and top frame."""

from typing import Optional

from ..core.analyzer import Analyzer, AnalyzerKind, AnalyzerMetadata
from ..core.models import (
    AnalysisResult,
    AnalysisStatus,
    AnalysisTarget,
    Diagnostic,
    DiagnosticLevel,
)
from ..infrastructure.crash_cluster import cluster_crashes

ANALYZER_ID = "automation.crash-cluster"


class AutomationCrashClusterAnalyzer(Analyzer):
    """Group crash reports in a configured corpus directory."""

    metadata = AnalyzerMetadata(
        id=ANALYZER_ID,
        name="Crash Cluster Analyzer",
        version="1.0.0",
        description="Cluster crash corpus reports by signal and top stack frame.",
        kind=AnalyzerKind.COLLECTOR,
        requires=(),
        default_enabled=False,
        cacheable=False,
    )

    def analyze(self, target: AnalysisTarget, context) -> AnalysisResult:
        corpus = _corpus_dir(context, target)
        diagnostics: list[Diagnostic] = []
        if corpus is None:
            diagnostics.append(
                Diagnostic(
                    code="CRASH_CORPUS_MISSING",
                    level=DiagnosticLevel.WARNING,
                    message=(
                        "未配置崩溃语料目录；在 capability_options."
                        "automation.crash-cluster.corpus_dir 指向崩溃报告目录后重试。"
                    ),
                    analyzer_id=ANALYZER_ID,
                )
            )
            return AnalysisResult(
                analyzer_id=ANALYZER_ID,
                analyzer_version=self.metadata.version,
                status=AnalysisStatus.SUCCESS,
                data={
                    "configured": False,
                    "corpus_found": False,
                    "file_count": 0,
                    "crash_count": 0,
                    "cluster_count": 0,
                    "clusters": [],
                },
                diagnostics=diagnostics,
            )
        report = cluster_crashes(corpus)
        if not report["corpus_found"]:
            diagnostics.append(
                Diagnostic(
                    code="CRASH_CORPUS_MISSING",
                    level=DiagnosticLevel.WARNING,
                    message=f"崩溃语料目录不存在: {corpus}",
                    analyzer_id=ANALYZER_ID,
                )
            )
        elif report["file_count"] == 0:
            diagnostics.append(
                Diagnostic(
                    code="CRASH_CORPUS_EMPTY",
                    level=DiagnosticLevel.WARNING,
                    message=f"崩溃语料目录中没有可识别的报告文件: {corpus}",
                    analyzer_id=ANALYZER_ID,
                )
            )
        return AnalysisResult(
            analyzer_id=ANALYZER_ID,
            analyzer_version=self.metadata.version,
            status=AnalysisStatus.SUCCESS,
            data={
                "configured": True,
                **report,
            },
            diagnostics=diagnostics,
        )

    def format_text(self, result: AnalysisResult) -> Optional[str]:
        if result.status != AnalysisStatus.SUCCESS:
            return None
        data = result.data
        lines = [
            "=== Crash 聚类 ===",
            f"语料目录: {data.get('corpus_dir') or '未配置'}",
            f"报告文件: {data.get('file_count', 0)} 个",
            f"崩溃样本: {data.get('crash_count', 0)} 条",
            f"聚类数: {data.get('cluster_count', 0)} 个",
        ]
        clusters = data.get("clusters") or []
        if clusters:
            lines.append("")
            lines.append("聚类（按样本数）:")
            for cluster in clusters[:12]:
                lines.append(
                    f"  {cluster['id']}  ×{cluster['count']}  "
                    f"[{cluster['signal']}] {cluster['top_frame']}"
                )
                if cluster.get("files"):
                    lines.append("    样本: " + ", ".join(cluster["files"][:5]))
        return "\n".join(lines)


def _corpus_dir(context, target: AnalysisTarget):
    extra = getattr(getattr(context, "config", None), "extra", None) or {}
    options = extra.get("capability_options") or {}
    declared = options.get(ANALYZER_ID) if isinstance(options, dict) else None
    if isinstance(declared, dict) and declared.get("corpus_dir"):
        return declared["corpus_dir"]
    settings = extra.get("crash_cluster") or {}
    if isinstance(settings, dict) and settings.get("corpus_dir"):
        return settings["corpus_dir"]
    if target.real_path is not None:
        from pathlib import Path

        path = Path(target.real_path)
        if path.is_dir():
            return str(path)
    return None
