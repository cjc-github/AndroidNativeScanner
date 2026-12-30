"""Dependency-aware analysis plan builder."""

from ..analyzer import AnalyzerNotFoundError, AnalyzerRegistry
from .plan import AnalysisPlan, ExecutionStage


class PlanningError(ValueError):
    pass


class DependencyCycleError(PlanningError):
    pass


class DependencyPlanner:
    def build(
        self,
        requested: tuple[str, ...] | list[str],
        registry: AnalyzerRegistry,
        target_format: str | None = None,
    ) -> AnalysisPlan:
        requested_ids = tuple(dict.fromkeys(requested))
        graph: dict[str, set[str]] = {}
        soft: dict[str, tuple[str, ...]] = {}
        visiting: set[str] = set()
        visited: set[str] = set()

        compatibility: dict[str, bool] = {}

        def compatible(analyzer_id: str, stack: tuple[str, ...] = ()) -> bool:
            if analyzer_id in compatibility:
                return compatibility[analyzer_id]
            if analyzer_id in stack:
                # Let visit() report the dependency cycle with its full chain.
                return True
            try:
                analyzer = registry.get(analyzer_id)
            except AnalyzerNotFoundError:
                return True
            metadata = analyzer.metadata
            supported = getattr(metadata, "supported_formats", ())
            if (
                target_format
                and target_format != "unknown"
                and supported
                and target_format not in supported
            ):
                compatibility[analyzer_id] = False
                return False
            for dependency in metadata.requires:
                if not compatible(dependency, (*stack, analyzer_id)):
                    compatibility[analyzer_id] = False
                    return False
            compatibility[analyzer_id] = True
            return True

        supported_ids: list[str] = []
        skipped_unsupported: list[str] = []
        for analyzer_id in requested_ids:
            if compatible(analyzer_id):
                supported_ids.append(analyzer_id)
            else:
                skipped_unsupported.append(analyzer_id)

        def visit(analyzer_id: str, path: tuple[str, ...]) -> None:
            if analyzer_id in visiting:
                chain = " -> ".join((*path, analyzer_id))
                raise DependencyCycleError(f"Analyzer dependency cycle: {chain}")
            if analyzer_id in visited:
                return
            try:
                analyzer = registry.get(analyzer_id)
            except AnalyzerNotFoundError as exc:
                parent = path[-1] if path else "request"
                raise PlanningError(
                    f"Missing analyzer '{analyzer_id}' required by '{parent}'"
                ) from exc

            visiting.add(analyzer_id)
            # Hard dependencies pull analyzers into the plan and always run
            # first; soft ones only order what is already planned.
            dependencies = set(analyzer.metadata.requires)
            graph[analyzer_id] = set(dependencies)
            soft[analyzer_id] = tuple(
                dependency
                for dependency in analyzer.metadata.optional_requires
                if registry.contains(dependency)
            )
            for dependency_id in sorted(dependencies):
                visit(dependency_id, (*path, analyzer_id))
            visiting.remove(analyzer_id)
            visited.add(analyzer_id)

        for analyzer_id in supported_ids:
            visit(analyzer_id, ())

        # A soft dependency constrains the order only when it is planned for
        # another reason (requested directly or pulled in by a hard edge).
        for analyzer_id, dependencies in soft.items():
            graph[analyzer_id].update(
                dependency for dependency in dependencies if dependency in visited
            )

        remaining = {key: set(value) for key, value in graph.items()}
        stages: list[ExecutionStage] = []
        resolved: list[str] = []

        while remaining:
            ready = tuple(sorted(key for key, deps in remaining.items() if not deps))
            if not ready:
                raise DependencyCycleError("Unable to resolve analyzer dependency graph")
            stages.append(ExecutionStage(ready))
            resolved.extend(ready)
            for analyzer_id in ready:
                remaining.pop(analyzer_id)
            for dependencies in remaining.values():
                dependencies.difference_update(ready)

        return AnalysisPlan(
            requested=requested_ids,
            resolved=tuple(resolved),
            stages=tuple(stages),
            skipped_unsupported=tuple(skipped_unsupported),
        )
