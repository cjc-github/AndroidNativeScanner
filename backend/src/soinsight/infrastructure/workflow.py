"""Declarative workflow definitions and gate evaluation for automation.workflow.

A workflow is a small ordered list of stages; each stage names analyzer
capability IDs to require. The analyzer evaluates the current run's results
against that definition and applies a severity gate. It is deliberately a
plan/evaluator over the facts already in the run -- it does not start nested
scans or execute external commands.
"""

from __future__ import annotations

from typing import Iterable

__all__ = ["load_workflow_definition", "evaluate_workflow"]

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def load_workflow_definition(config) -> dict | None:
    """Read the workflow definition from ``config.extra``."""
    extra = getattr(config, "extra", None) or {}
    options = extra.get("capability_options") or {}
    candidate = options.get("automation.workflow") if isinstance(options, dict) else None
    if isinstance(candidate, dict) and ("stages" in candidate or "steps" in candidate):
        definition = candidate
    else:
        definition = extra.get("workflow")
    if definition is None:
        return None
    if isinstance(definition, list):
        return {"stages": definition}
    if isinstance(definition, dict):
        if "stages" not in definition and "steps" not in definition:
            return {"stages": []}
        return definition
    return {"stages": []}


def _stage_list(definition: dict) -> list[dict]:
    raw = definition.get("stages")
    if raw is None:
        raw = definition.get("steps")
    if not isinstance(raw, list):
        return []
    stages = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        analyzers = item.get("analyzers") or item.get("enable") or item.get("requires") or []
        if isinstance(analyzers, str):
            analyzers = [part.strip() for part in analyzers.split(",") if part.strip()]
        if not isinstance(analyzers, list):
            analyzers = []
        fail_on = item.get("fail_on") or definition.get("fail_on") or ["critical", "high"]
        if isinstance(fail_on, str):
            fail_on = [part.strip().lower() for part in fail_on.split(",") if part.strip()]
        stages.append(
            {
                "name": str(item.get("name") or f"stage-{len(stages) + 1}"),
                "analyzers": [str(name) for name in analyzers if name],
                "fail_on": [str(value).lower() for value in fail_on],
                "continue_on_error": bool(item.get("continue_on_error", False)),
            }
        )
    return stages


def _status_value(result) -> str:
    status = getattr(result, "status", None)
    return str(getattr(status, "value", status or "")).lower()


def evaluate_workflow(
    definition: dict | None,
    results: dict,
    findings: Iterable,
    *,
    known_analyzers: set[str] | None = None,
) -> dict:
    """Evaluate a workflow definition against the results of the current run."""
    if definition is None:
        return {
            "configured": False,
            "executed": False,
            "stage_count": 0,
            "stages": [],
            "gate": "not-configured",
            "gate_failed": False,
            "issues": [],
        }
    stages = _stage_list(definition)
    issues: list[str] = []
    evaluated_stages: list[dict] = []
    overall = "passed"
    seen: set[str] = set()
    for index, stage in enumerate(stages, 1):
        analyzers = stage["analyzers"]
        statuses: dict[str, str] = {}
        missing: list[str] = []
        failed: list[str] = []
        for analyzer_id in analyzers:
            if known_analyzers is not None and analyzer_id not in known_analyzers:
                issues.append(f"未知分析器: {analyzer_id}")
                missing.append(analyzer_id)
                statuses[analyzer_id] = "unknown"
                continue
            result = results.get(analyzer_id)
            if result is None:
                missing.append(analyzer_id)
                statuses[analyzer_id] = "not-run"
                continue
            status = _status_value(result)
            statuses[analyzer_id] = status or "unknown"
            if status in ("failed", "error", "timeout"):
                failed.append(analyzer_id)
            seen.add(analyzer_id)
        if failed:
            status = "failed"
        elif missing:
            status = "incomplete"
        elif analyzers:
            status = "passed"
        else:
            status = "empty"
        if status == "failed":
            overall = "failed"
        elif status == "incomplete" and overall == "passed":
            overall = "incomplete"
        evaluated_stages.append(
            {
                "index": index,
                "name": stage["name"],
                "analyzers": analyzers,
                "status": status,
                "analyzer_statuses": statuses,
                "failed_analyzers": failed,
                "missing_analyzers": missing,
                "continue_on_error": stage["continue_on_error"],
                "fail_on": stage["fail_on"],
            }
        )
    finding_list = list(findings)
    gate_thresholds = set()
    for stage in stages:
        gate_thresholds.update(stage["fail_on"])
    if not gate_thresholds:
        gate_thresholds = {"critical", "high"}
    blocked = []
    for finding in finding_list:
        severity = getattr(finding, "severity", None)
        severity_text = str(getattr(severity, "value", severity or "")).lower()
        threshold = _SEVERITY_RANK.get(severity_text)
        if threshold is None:
            continue
        if any(
            threshold >= _SEVERITY_RANK.get(limit, 99)
            for limit in gate_thresholds
            if limit in _SEVERITY_RANK
        ):
            blocked.append(
                {
                    "rule_id": getattr(finding, "rule_id", ""),
                    "severity": severity_text,
                }
            )
    gate_failed = bool(blocked)
    if gate_failed:
        overall = "failed"
    return {
        "configured": True,
        "executed": bool(seen),
        "stage_count": len(evaluated_stages),
        "stages": evaluated_stages,
        "evaluated_analyzers": sorted(seen),
        "gate": "failed" if gate_failed else ("passed" if evaluated_stages else "empty"),
        "gate_failed": gate_failed,
        "gate_fail_on": sorted(gate_thresholds),
        "gate_blocked_findings": blocked[:50],
        "gate_blocked_count": len(blocked),
        "status": overall,
        "issues": issues,
    }
