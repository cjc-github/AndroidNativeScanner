"""``automation.workflow``: evaluate a declarative multi-stage workflow definition."""

from typing import Optional

from ..core.analyzer import Analyzer, AnalyzerKind, AnalyzerMetadata
from ..core.models import (
    AnalysisResult,
    AnalysisStatus,
    AnalysisTarget,
    Diagnostic,
    DiagnosticLevel,
)
from ..infrastructure.workflow import evaluate_workflow, load_workflow_definition

ANALYZER_ID = "automation.workflow"


class AutomationWorkflowAnalyzer(Analyzer):
    """Evaluate a configured workflow definition against the current run."""

    metadata = AnalyzerMetadata(
        id=ANALYZER_ID,
        name="Workflow Analyzer",
        version="1.0.0",
        description="Evaluate declared workflow stages and apply a severity gate.",
        kind=AnalyzerKind.TRANSFORMER,
        requires=(),
        default_enabled=False,
        cacheable=False,
    )

    def analyze(self, target: AnalysisTarget, context) -> AnalysisResult:
        del target
        definition = load_workflow_definition(context.config)
        diagnostics: list[Diagnostic] = []
        if definition is None:
            diagnostics.append(
                Diagnostic(
                    code="WORKFLOW_NOT_CONFIGURED",
                    level=DiagnosticLevel.WARNING,
                    message=(
                        "未配置 workflow；在 extra.workflow.stages 或 "
                        "capability_options.automation.workflow.stages 中定义阶段。"
                    ),
                    analyzer_id=ANALYZER_ID,
                )
            )
        known = _known_capabilities()
        results = context.results
        findings = list(context.findings)
        for result in results.values():
            findings.extend(getattr(result, "findings", ()) or ())
        evaluation = evaluate_workflow(
            definition, results, findings, known_analyzers=known
        )
        if definition is not None and not evaluation["stages"]:
            diagnostics.append(
                Diagnostic(
                    code="WORKFLOW_NO_STAGES",
                    level=DiagnosticLevel.WARNING,
                    message="workflow 定义中没有任何有效阶段。",
                    analyzer_id=ANALYZER_ID,
                )
            )
        if evaluation.get("issues"):
            diagnostics.append(
                Diagnostic(
                    code="WORKFLOW_UNKNOWN_ANALYZER",
                    level=DiagnosticLevel.WARNING,
                    message="; ".join(evaluation["issues"][:5]),
                    analyzer_id=ANALYZER_ID,
                )
            )
        if evaluation.get("gate_failed"):
            diagnostics.append(
                Diagnostic(
                    code="WORKFLOW_GATE_FAILED",
                    level=DiagnosticLevel.WARNING,
                    message=(
                        f"工作流门禁未通过：{evaluation.get('gate_blocked_count', 0)} "
                        "个发现项达到 fail_on 阈值。"
                    ),
                    analyzer_id=ANALYZER_ID,
                )
            )
        return AnalysisResult(
            analyzer_id=ANALYZER_ID,
            analyzer_version=self.metadata.version,
            status=AnalysisStatus.SUCCESS,
            data=evaluation,
            diagnostics=diagnostics,
        )

    def format_text(self, result: AnalysisResult) -> Optional[str]:
        if result.status != AnalysisStatus.SUCCESS:
            return None
        data = result.data
        if not data.get("configured"):
            return "=== 工作流 ===\n未配置工作流定义"
        lines = [
            "=== 工作流 ===",
            f"阶段数: {data.get('stage_count', 0)}",
            f"门禁: {data.get('gate')}",
            f"整体状态: {data.get('status')}",
        ]
        for stage in data.get("stages") or []:
            lines.append(
                f"  {stage['index']}. {stage['name']}  [{stage['status']}]  "
                + ", ".join(stage.get("analyzers") or [])
            )
        if data.get("gate_blocked_findings"):
            lines.append("")
            lines.append("门禁命中发现项:")
            for item in data["gate_blocked_findings"][:10]:
                lines.append(f"  [{item['severity']}] {item['rule_id']}")
        return "\n".join(lines)


def _known_capabilities() -> set[str]:
    from ..modules import create_builtin_module_catalog

    return {
        capability.id
        for module in create_builtin_module_catalog().list()
        for capability in module.capabilities
    }
