"""Persistent project/task/run storage, settings and retention helpers."""

from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path


def _core():
    """Resolve the console module lazily so monkeypatched globals stay visible."""
    from . import console

    return console


def _state_path() -> Path:
    """Path of the local state document (same directory as the mirror DB)."""
    path = Path(_core().DB_PATH)
    if str(path).startswith("~"):
        path = path.expanduser()
    return path.with_name(_core().STATE_FILENAME)


def _results_dir() -> Path:
    return _state_path().parent / _core().RESULTS_DIRNAME


def _uploads_dir() -> Path:
    """Persistent storage for uploaded targets so tasks can be re-run."""
    return _state_path().parent / _core().UPLOADS_DIRNAME


_core()._PENDING_UPLOADS_LOCK = threading.Lock()
_core()._PENDING_UPLOADS: set[str] = set()


def _normalize_path_key(value: str | Path) -> str:
    try:
        return os.path.normcase(str(Path(value).resolve()))
    except OSError:
        return os.path.normcase(str(value))


def _register_pending_upload(path: Path) -> None:
    with _core()._PENDING_UPLOADS_LOCK:
        _core()._PENDING_UPLOADS.add(_normalize_path_key(path))


def _clear_pending_upload(path: str | Path | None) -> None:
    if not path:
        return
    with _core()._PENDING_UPLOADS_LOCK:
        _core()._PENDING_UPLOADS.discard(_normalize_path_key(path))


def _remove_upload_file(path_str: str | None) -> None:
    """Remove a stored upload, but only if it lives inside the uploads dir."""
    if not path_str:
        return
    try:
        target = Path(path_str).resolve()
        target.relative_to(_uploads_dir().resolve())
    except (OSError, ValueError):
        return
    try:
        target.unlink()
    except OSError:
        pass


def _prune_uploads() -> None:
    """Delete stored uploads no longer referenced by any task or in-flight job."""
    root = _uploads_dir()
    try:
        files = [item for item in root.iterdir() if item.is_file()]
    except OSError:
        return
    if not files:
        return
    referenced: set[str] = set()
    with _core()._STATE_LOCK:
        state = _state()
        for task in state.get("tasks", []):
            ref = task.get("target_path")
            if ref:
                referenced.add(_normalize_path_key(ref))
    with _core()._JOBS_LOCK:
        for job in _core()._JOBS.values():
            if not job.get("done"):
                ref = job.get("target")
                if ref:
                    referenced.add(_normalize_path_key(ref))
    with _core()._PENDING_UPLOADS_LOCK:
        referenced.update(_core()._PENDING_UPLOADS)
    for item in files:
        if _normalize_path_key(item) in referenced:
            continue
        try:
            item.unlink()
        except OSError:
            pass


def _coerce_setting(key: str, value: object) -> int:
    if key not in _core().SETTING_BOUNDS:
        raise ValueError(f"未知设置项: {key}")
    label = _core().SETTING_LABELS[key]
    low, high = _core().SETTING_BOUNDS[key]
    if isinstance(value, bool):
        raise ValueError(f"{label}必须是整数")
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError(f"{label}必须是整数")
    if number < low or number > high:
        raise ValueError(f"{label}必须在 {low}-{high} 之间")
    return number


def _clean_stored_settings(raw: object) -> dict:
    clean: dict[str, int] = {}
    if not isinstance(raw, dict):
        return clean
    for key in _core().SETTING_BOUNDS:
        if key in raw:
            try:
                clean[key] = _coerce_setting(key, raw[key])
            except ValueError:
                continue
    return clean


def _settings_snapshot() -> dict:
    with _core()._STATE_LOCK:
        state = _state()
        raw = state.get("settings") if isinstance(state.get("settings"), dict) else {}
    return {
        "analysis_timeout_seconds": int(raw.get("analysis_timeout_seconds", _core().ANALYSIS_TIMEOUT)),
        "max_upload_mb": int(raw.get("max_upload_mb", _core().MAX_UPLOAD_BYTES // (1024 * 1024))),
        "max_reports_kept": int(raw.get("max_reports_kept", _core().MAX_REPORTS_KEPT)),
        "max_concurrent_analyses": int(
            raw.get("max_concurrent_analyses", _core().DEFAULT_MAX_CONCURRENT_ANALYSES)
        ),
        "max_results_kept": int(raw.get("max_results_kept", _core().DEFAULT_MAX_RESULTS_KEPT)),
        "result_retention_days": int(raw.get("result_retention_days", 0)),
        "max_tasks_kept": int(raw.get("max_tasks_kept", 0)),
    }


def _update_settings(updates: dict) -> dict:
    clean = {key: _coerce_setting(key, value) for key, value in updates.items()}
    with _core()._STATE_LOCK:
        state = _state()
        current = dict(state.get("settings") or {})
        current.update(clean)
        state["settings"] = current
        _save_state()
    if "max_concurrent_analyses" in clean:
        with _core()._SLOT_COND:
            _core()._SLOT_COND.notify_all()
    if (
        "max_results_kept" in clean
        or "result_retention_days" in clean
        or "max_tasks_kept" in clean
    ):
        _prune_results()
    if "max_reports_kept" in clean:
        _core()._prune_reports()
    return _settings_snapshot()


def _upload_limit_bytes() -> int:
    return _settings_snapshot()["max_upload_mb"] * 1024 * 1024


def _empty_state() -> dict:
    return {
        "version": 1,
        "next": {"project": 1, "task": 1, "run": 1},
        "settings": {},
        "projects": [],
        "tasks": [],
        "runs": [],
    }


def _normalize_state(raw: dict) -> dict:
    """Fill in anything missing so an older or partial file still loads."""
    state = _empty_state()
    next_ids = raw.get("next") if isinstance(raw.get("next"), dict) else {}
    for kind in ("project", "task", "run"):
        try:
            state["next"][kind] = max(1, int(next_ids.get(kind, 1)))
        except (TypeError, ValueError):
            state["next"][kind] = 1
    for key in ("projects", "tasks", "runs"):
        items = raw.get(key)
        state[key] = (
            [item for item in items if isinstance(item, dict)]
            if isinstance(items, list)
            else []
        )
    state["settings"] = _clean_stored_settings(raw.get("settings"))
    # 自增游标必须越过已有记录的最大 id，否则会发出重复 id
    for kind, key in (("project", "projects"), ("task", "tasks"), ("run", "runs")):
        ids = [item["id"] for item in state[key] if isinstance(item.get("id"), int)]
        if ids:
            state["next"][kind] = max(state["next"][kind], max(ids) + 1)
    return state


def _state() -> dict:
    """Load the local state document once per path (tests switch _core().DB_PATH)."""
    path = _state_path()
    key = str(path)
    with _core()._STATE_LOCK:
        if _core()._STATE_CACHE is not None and _core()._STATE_CACHE_PATH == key:
            return _core()._STATE_CACHE
        loaded = _empty_state()
        try:
            raw = path.read_text(encoding="utf-8")
        except OSError:
            raw = ""
        if raw.strip():
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                loaded = _normalize_state(parsed)
        _core()._STATE_CACHE = loaded
        _core()._STATE_CACHE_PATH = key
        return loaded


def _save_state() -> None:
    """Write the in-memory state atomically (temp file + replace)."""
    path = _state_path()
    with _core()._STATE_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        tmp.write_text(
            json.dumps(_core()._STATE_CACHE or _empty_state(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        os.replace(tmp, path)


def _write_run_result(run_id: int, data) -> None:
    """Store one run's full result payload beside the state file."""
    directory = _results_dir()
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"run-{run_id}.json"
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def _read_run_result(run_id: int | None):
    if not run_id:
        return None
    try:
        raw = (_results_dir() / f"run-{run_id}.json").read_text(encoding="utf-8")
        return json.loads(raw)
    except (OSError, ValueError):
        return None


def _delete_run_result(run_id: int | None) -> None:
    if not run_id:
        return
    try:
        (_results_dir() / f"run-{run_id}.json").unlink()
    except OSError:
        pass


def _dir_stats(directory: Path) -> tuple[int, int]:
    count = 0
    total = 0
    try:
        for path in directory.iterdir():
            if not path.is_file():
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            count += 1
            total += size
    except OSError:
        pass
    return count, total


def _storage_stats() -> dict:
    results_count, results_bytes = _dir_stats(_results_dir())
    uploads_count, uploads_bytes = _dir_stats(_uploads_dir())
    reports_count, reports_bytes = _dir_stats(_core().REPORTS_DIR)
    return {
        "results_files": results_count,
        "results_bytes": results_bytes,
        "uploads_files": uploads_count,
        "uploads_bytes": uploads_bytes,
        "reports_files": reports_count,
        "reports_bytes": reports_bytes,
    }


def _prune_results() -> dict:
    """Apply result/task retention policy and remove orphan files."""
    settings = _settings_snapshot()
    keep = max(0, int(settings["max_results_kept"]))
    days = int(settings["result_retention_days"])
    max_tasks = max(0, int(settings["max_tasks_kept"]))
    cutoff = time.time() - days * 86400 if days > 0 else None
    removed_ids: list[int] = []
    valid_ids: set[int] = set()
    with _core()._STATE_LOCK:
        state = _state()
        removed_task_count = 0
        if max_tasks > 0 and len(state["tasks"]) > max_tasks:
            active_task_ids = {
                run.get("task_id")
                for run in state["runs"]
                if (run.get("status") or "") == "running"
            }
            ordered_tasks = sorted(
                state["tasks"],
                key=lambda item: (
                    item.get("updated_at") or item.get("created_at") or 0,
                    item.get("id") or 0,
                ),
                reverse=True,
            )
            kept_tasks = 0
            remove_task_ids: set[int] = set()
            for task in ordered_tasks:
                task_id = task.get("id")
                if task_id in active_task_ids:
                    kept_tasks += 1
                    continue
                if kept_tasks >= max_tasks:
                    if isinstance(task_id, int):
                        remove_task_ids.add(task_id)
                else:
                    kept_tasks += 1
            if remove_task_ids:
                removed_task_count = len(remove_task_ids)
                task_run_ids = {
                    run.get("id")
                    for run in state["runs"]
                    if run.get("task_id") in remove_task_ids
                    and isinstance(run.get("id"), int)
                }
                removed_ids.extend(sorted(task_run_ids))
                state["tasks"] = [
                    task
                    for task in state["tasks"]
                    if task.get("id") not in remove_task_ids
                ]
                state["runs"] = [
                    run
                    for run in state["runs"]
                    if run.get("task_id") not in remove_task_ids
                ]
                _save_state()
        finished = [
            run
            for run in state["runs"]
            if (run.get("status") or "") != "running"
        ]
        finished.sort(
            key=lambda item: (item.get("created_at") or 0, item.get("id") or 0),
            reverse=True,
        )
        remove_ids: set[int] = set()
        kept = 0
        for run in finished:
            created_at = float(run.get("created_at") or 0)
            too_old = bool(cutoff is not None and created_at and created_at < cutoff)
            over_limit = keep > 0 and kept >= keep
            if over_limit or too_old:
                run_id = run.get("id")
                if isinstance(run_id, int):
                    remove_ids.add(run_id)
            else:
                kept += 1
        if remove_ids:
            state["runs"] = [
                run for run in state["runs"] if run.get("id") not in remove_ids
            ]
            for task in state["tasks"]:
                if task.get("last_run_id") not in remove_ids:
                    continue
                remaining = [
                    run
                    for run in state["runs"]
                    if run.get("task_id") == task.get("id")
                ]
                if remaining:
                    latest = max(
                        remaining,
                        key=lambda item: (
                            item.get("seq") or 0,
                            item.get("id") or 0,
                        ),
                    )
                    task["last_run_id"] = latest["id"]
                    for key in (
                        "status",
                        "command",
                        "exit_code",
                        "duration_ms",
                        "analyzer_count",
                        "finding_count",
                        "severity_counts",
                        "error_message",
                    ):
                        task[key] = latest.get(key)
                else:
                    task["last_run_id"] = None
            _save_state()
            removed_ids = sorted(set(removed_ids) | remove_ids)
        valid_ids = {
            run.get("id")
            for run in state["runs"]
            if isinstance(run.get("id"), int)
        }

    for run_id in removed_ids:
        _delete_run_result(run_id)

    orphan_removed = 0
    results_dir = _results_dir()
    try:
        for path in results_dir.glob("run-*.json"):
            match = re.fullmatch(r"run-(\d+)\.json", path.name)
            if match and int(match.group(1)) in valid_ids:
                continue
            try:
                path.unlink()
                orphan_removed += 1
            except OSError:
                pass
    except OSError:
        pass
    _prune_uploads()
    return {
        "removed_runs": len(removed_ids),
        "removed_tasks": removed_task_count,
        "removed_orphan_files": orphan_removed,
    }


def _recover_interrupted_runs() -> int:
    """Mark runs left in ``running`` state by a previous process as interrupted."""
    now = time.time()
    recovered = 0
    with _core()._STATE_LOCK:
        state = _state()
        interrupted_ids: set[int] = set()
        for run in state["runs"]:
            if (run.get("status") or "") != "running":
                continue
            run["status"] = "error"
            run["error_message"] = "服务重启，运行已中断"
            if not isinstance(run.get("duration_ms"), (int, float)):
                run["duration_ms"] = 0
            run_id = run.get("id")
            if isinstance(run_id, int):
                interrupted_ids.add(run_id)
            recovered += 1
        if interrupted_ids:
            for task in state["tasks"]:
                if task.get("last_run_id") in interrupted_ids:
                    task["status"] = "error"
                    task["error_message"] = "服务重启，运行已中断"
                    task["updated_at"] = now
            _save_state()
    return recovered


def _empty_severity_counts() -> dict[str, int]:
    return {key: 0 for key in _core()._SEVERITY_ORDER}


def _severity_counts_from_findings(findings: object) -> dict[str, int]:
    counts = _empty_severity_counts()
    if not isinstance(findings, list):
        return counts
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        severity = finding.get("severity")
        if isinstance(severity, str) and severity.lower() in counts:
            counts[severity.lower()] += 1
    return counts


def _parse_severity_counts(raw) -> dict[str, int] | None:
    """接受字典（状态文件）或 JSON 字符串（迁移过来的旧数据）两种形态。"""
    if isinstance(raw, dict):
        parsed = raw
    else:
        try:
            parsed = json.loads(raw or "")
        except (TypeError, ValueError):
            return None
    if not isinstance(parsed, dict):
        return None
    counts = _empty_severity_counts()
    for key in _core()._SEVERITY_ORDER:
        value = parsed.get(key, 0)
        try:
            counts[key] = max(0, int(value))
        except (TypeError, ValueError):
            counts[key] = 0
    return counts


def _normalize_project_version(value: str | None) -> str:
    version = (value or "").strip()
    if not version:
        raise ValueError("项目版本不能为空")
    if len(version) > _core().MAX_PROJECT_VERSION_LEN:
        raise ValueError(f"项目版本最长 {_core().MAX_PROJECT_VERSION_LEN} 个字符")
    return version


def _find_project(state: dict, project_id: int | None) -> dict | None:
    return next((item for item in state["projects"] if item.get("id") == project_id), None)


def _find_task(state: dict, task_id: int | None) -> dict | None:
    return next((item for item in state["tasks"] if item.get("id") == task_id), None)


def _find_run(state: dict, run_id: int | None) -> dict | None:
    return next((item for item in state["runs"] if item.get("id") == run_id), None)


def _next_run_seq(state: dict, task_id: int) -> int:
    seqs = [int(run.get("seq") or 0) for run in state["runs"] if run.get("task_id") == task_id]
    return max(seqs, default=0) + 1


def _project_view(state: dict, project: dict) -> dict:
    """Project as the API shows it: the stored row plus its live task count."""
    return {
        "id": project["id"],
        "name": project["name"],
        "description": project.get("description", ""),
        "version": project.get("version", ""),
        "created_at": project["created_at"],
        "updated_at": project.get("updated_at", project["created_at"]),
        "task_count": sum(
            1 for task in state["tasks"] if task.get("project_id") == project["id"]
        ),
    }


def _task_view(state: dict, task: dict, extra: dict | None = None) -> dict:
    """Task as the API shows it (summary fields only, never the full result)."""
    project = _find_project(state, task.get("project_id"))
    view = {
        "id": task["id"],
        "project_id": task.get("project_id"),
        "project_name": project["name"] if project else None,
        "name": task.get("name", ""),
        "description": task.get("description", ""),
        "status": task.get("status", "success"),
        "target_name": task.get("target_name", ""),
        "target_path": task.get("target_path", ""),
        "target_sha256": task.get("target_sha256"),
        "target_size": task.get("target_size"),
        "mode": task.get("mode", "multi"),
        "capabilities": list(task.get("capabilities") or []),
        "modules": task.get("modules", ""),
        "command": list(task.get("command") or []),
        "exit_code": task.get("exit_code"),
        "duration_ms": task.get("duration_ms"),
        "analyzer_count": task.get("analyzer_count", 0),
        "finding_count": task.get("finding_count", 0),
        "created_at": task.get("created_at"),
        "updated_at": task.get("updated_at", task.get("created_at")),
    }
    if extra:
        view.update(extra)
    return view


def _run_view(run: dict) -> dict:
    """One run of a task, as the API shows it (without the full result)."""
    view = {
        "id": run["id"],
        "task_id": run.get("task_id"),
        "seq": run.get("seq"),
        "status": run.get("status", "success"),
        "target_name": run.get("target_name", ""),
        "target_path": run.get("target_path", ""),
        "mode": run.get("mode", "multi"),
        "capabilities": list(run.get("capabilities") or []),
        "modules": run.get("modules", ""),
        "command": list(run.get("command") or []),
        "exit_code": run.get("exit_code"),
        "duration_ms": run.get("duration_ms"),
        "analyzer_count": run.get("analyzer_count", 0),
        "finding_count": run.get("finding_count", 0),
        "created_at": run.get("created_at"),
    }
    if run.get("status") == "running":
        with _core()._TASK_RUN_STATES_LOCK:
            entry = _core()._TASK_RUN_STATES.get(run.get("id"))
        if entry is not None:
            view["queue_state"] = entry.get("state") or "queued"
    return view


def _run_summary(data: dict, findings: list, results: dict) -> dict:
    """The summary columns a run / its task carries from one analysis."""
    status = "success" if data.get("ok") else "error"
    error_message = data.get("error")
    if not isinstance(error_message, str):
        error_message = ""
    return {
        "status": status,
        "command": list(data.get("command") or []),
        "exit_code": data.get("exit_code"),
        "duration_ms": data.get("duration_ms"),
        "analyzer_count": len(results),
        "finding_count": len(findings),
        "severity_counts": _severity_counts_from_findings(findings),
        "error_message": error_message,
    }


def _create_project(
    name: str, description: str = "", version: str = ""
) -> dict | None:
    """创建项目。名称是唯一标识，重名直接拒绝（DUP_PROJECT_NAME）。"""
    normalized_version = _normalize_project_version(version)
    now = time.time()
    with _core()._STATE_LOCK:
        state = _state()
        if any(project.get("name") == name for project in state["projects"]):
            return None
        project = {
            "id": state["next"]["project"],
            "name": name,
            "description": description,
            "version": normalized_version,
            "created_at": now,
            "updated_at": now,
        }
        state["next"]["project"] += 1
        state["projects"].append(project)
        _save_state()
        return _project_view(state, project)


def _list_projects() -> list[dict]:
    with _core()._STATE_LOCK:
        state = _state()
        projects = sorted(
            state["projects"],
            key=lambda item: (item.get("created_at") or 0, item.get("id") or 0),
            reverse=True,
        )
        return [_project_view(state, project) for project in projects]


def _get_project(project_id: int) -> dict | None:
    with _core()._STATE_LOCK:
        state = _state()
        project = _find_project(state, project_id)
        return _project_view(state, project) if project else None


def _delete_project(project_id: int) -> bool:
    with _core()._STATE_LOCK:
        state = _state()
        if _find_project(state, project_id) is None:
            return False
        task_ids = {
            task.get("id")
            for task in state["tasks"]
            if task.get("project_id") == project_id
        }
        run_ids = [
            run.get("id") for run in state["runs"] if run.get("task_id") in task_ids
        ]
        state["projects"] = [
            project for project in state["projects"] if project.get("id") != project_id
        ]
        state["tasks"] = [task for task in state["tasks"] if task.get("id") not in task_ids]
        state["runs"] = [run for run in state["runs"] if run.get("task_id") not in task_ids]
        _save_state()
    for run_id in run_ids:
        _delete_run_result(run_id)
    _prune_uploads()
    return True


def _update_project(
    project_id: int,
    name: str | None,
    description: str | None,
    version: str | None = None,
) -> dict | None:
    """Update a project's name/description/version. ``None`` means "leave as is"."""
    with _core()._STATE_LOCK:
        state = _state()
        project = _find_project(state, project_id)
        if project is None:
            return None
        new_name = project.get("name", "") if name is None else (name.strip() or project.get("name", ""))
        if (
            name is not None
            and new_name != project.get("name")
            and any(
                other.get("name") == new_name and other.get("id") != project_id
                for other in state["projects"]
            )
        ):
            return None
        project["name"] = new_name
        if description is not None:
            project["description"] = description.strip()
        if version is not None:
            project["version"] = _normalize_project_version(version)
        project["updated_at"] = time.time()
        _save_state()
        return _project_view(state, project)


def _update_task(
    task_id: int,
    name: str | None,
    description: str | None,
    mode: str | None = None,
    capabilities: tuple[str, ...] | None = None,
    modules: str | None = None,
) -> dict | None:
    """编辑任务：名称 / 描述 / 分析项（mode + capabilities + modules）。

    分析项改动只影响任务配置，下一次运行会按新配置执行并产生新实例；
    已有实例的历史结果不会被改写。
    """
    with _core()._STATE_LOCK:
        state = _state()
        task = _find_task(state, task_id)
        if task is None:
            return None
        if name is not None:
            task["name"] = name.strip() or task.get("name", "")
        if description is not None:
            task["description"] = description.strip()
        if mode in ("single", "multi", "scan"):
            task["mode"] = mode
        if capabilities is not None:
            task["capabilities"] = [item for item in capabilities if item]
        if modules is not None:
            task["modules"] = modules.strip()
        task["updated_at"] = time.time()
        _save_state()
        return _task_view(state, task)


def _list_task_runs(task_id: int) -> list[dict]:
    """任务下的全部实例，按序号倒序（最新的在前）。"""
    with _core()._STATE_LOCK:
        state = _state()
        runs = [run for run in state["runs"] if run.get("task_id") == task_id]
        runs.sort(key=lambda item: (item.get("seq") or 0, item.get("id") or 0), reverse=True)
        return [_run_view(run) for run in runs]


def _list_all_runs(
    project_id: int | None = None,
    status: str = "all",
    query: str = "",
    page: int = 1,
    page_size: int = 20,
) -> dict:
    """跨项目的实例列表，服务端完成筛选 / 排序 / 分页（结果列表页用）。"""
    needle = (query or "").strip().lower()
    with _core()._STATE_LOCK:
        state = _state()
        projects = {item.get("id"): item for item in state["projects"]}
        tasks = {item.get("id"): item for item in state["tasks"]}
        rows: list[dict] = []
        for run in state["runs"]:
            task = tasks.get(run.get("task_id"))
            if task is None:
                continue
            if project_id is not None and task.get("project_id") != project_id:
                continue
            run_status = run.get("status") or "success"
            if status == "finished":
                if run_status == "running":
                    continue
            elif status == "success":
                if run_status != "success":
                    continue
            elif status == "running":
                if run_status != "running":
                    continue
            elif status in ("failed", "error"):
                if run_status in ("success", "running"):
                    continue
            if needle:
                project = projects.get(task.get("project_id")) or {}
                haystack = " ".join(
                    str(value or "")
                    for value in (
                        project.get("name"),
                        task.get("name"),
                        run.get("target_name"),
                        run.get("target_path"),
                        "实例 " + str(run.get("seq") or ""),
                    )
                ).lower()
                if needle not in haystack:
                    continue
            view = _run_view(run)
            project = projects.get(task.get("project_id"))
            view["project_id"] = task.get("project_id")
            view["project_name"] = project.get("name") if project else None
            view["task_name"] = task.get("name", "")
            rows.append(view)
    rows.sort(
        key=lambda item: (item.get("created_at") or 0, item.get("id") or 0),
        reverse=True,
    )
    total = len(rows)
    page_size = max(1, min(int(page_size), 200))
    total_pages = max(1, (total + page_size - 1) // page_size)
    page = max(1, min(int(page), total_pages))
    start = (page - 1) * page_size
    return {
        "runs": rows[start : start + page_size],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


def _summarize_scan_result(result: dict) -> dict:
    copied = dict(result)
    results = result.get("results")
    if isinstance(results, dict):
        summarized = {}
        for analyzer_id, item in results.items():
            if isinstance(item, dict):
                summarized[analyzer_id] = {
                    key: item[key]
                    for key in ("status", "duration_ms", "cache_hit")
                    if key in item
                }
            else:
                summarized[analyzer_id] = {}
        copied["results"] = summarized
    return copied


def _summarize_run_result(data):
    """Return a light copy of a stored result with only analyzer metadata."""
    if not isinstance(data, dict):
        return data
    copied = dict(data)
    payload = data.get("payload")
    if isinstance(payload, dict):
        copied_payload = dict(payload)
        result = payload.get("result")
        if isinstance(result, dict):
            copied_payload["result"] = _summarize_scan_result(result)
        batch_results = payload.get("results")
        if isinstance(batch_results, dict):
            copied_payload["results"] = {
                path: _summarize_scan_result(scan) if isinstance(scan, dict) else scan
                for path, scan in batch_results.items()
            }
        copied["payload"] = copied_payload
    return copied


def _get_task_run(run_id: int, summary: bool = False) -> dict | None:
    """实例详情；summary=True 时仅返回分析器元数据，正文按需拉取。"""
    with _core()._STATE_LOCK:
        state = _state()
        run = _find_run(state, run_id)
        task = _find_task(state, run.get("task_id")) if run else None
        if run is None or task is None:
            return None
        view = _run_view(run)
        view["task_name"] = task.get("name")
        view["project_id"] = task.get("project_id")
        project = _find_project(state, task.get("project_id"))
        view["project_name"] = project["name"] if project else None
        result = _read_run_result(run.get("id"))
        if summary and isinstance(result, dict):
            result = _summarize_run_result(result)
            view["result_lazy"] = True
        view["result"] = result
        return view


def _get_run_analyzer_result(run_id: int, analyzer_id: str) -> dict | None:
    with _core()._STATE_LOCK:
        state = _state()
        if _find_run(state, run_id) is None:
            return None
    data = _read_run_result(run_id)
    if not isinstance(data, dict):
        return None
    payload = data.get("payload")
    result = payload.get("result") if isinstance(payload, dict) else None
    results = result.get("results") if isinstance(result, dict) else None
    if not isinstance(results, dict):
        return None
    item = results.get(analyzer_id)
    return item if isinstance(item, dict) else None


def _get_run_target_result(run_id: int, path: str) -> dict | None:
    with _core()._STATE_LOCK:
        state = _state()
        if _find_run(state, run_id) is None:
            return None
    data = _read_run_result(run_id)
    if not isinstance(data, dict):
        return None
    payload = data.get("payload")
    results = payload.get("results") if isinstance(payload, dict) else None
    if not isinstance(results, dict):
        return None
    item = results.get(path)
    return item if isinstance(item, dict) else None


def _delete_task_run(run_id: int) -> bool:
    with _core()._STATE_LOCK:
        state = _state()
        run = _find_run(state, run_id)
        if run is None:
            return False
        task = _find_task(state, run.get("task_id"))
        state["runs"] = [item for item in state["runs"] if item.get("id") != run_id]
        if task is not None:
            # 删除的恰好是任务的最近实例时，把汇总字段回退到剩下最新的那一个
            remaining = [
                item for item in state["runs"] if item.get("task_id") == task["id"]
            ]
            if remaining:
                latest = max(
                    remaining,
                    key=lambda item: (item.get("seq") or 0, item.get("id") or 0),
                )
                task["last_run_id"] = latest["id"]
                for key in (
                    "status",
                    "command",
                    "exit_code",
                    "duration_ms",
                    "analyzer_count",
                    "finding_count",
                    "severity_counts",
                    "error_message",
                ):
                    task[key] = latest.get(key)
            else:
                task["last_run_id"] = None
        _save_state()
    _delete_run_result(run_id)
    return True


def _without_report(data: dict) -> dict:
    """Return a copy of an analysis envelope without the ephemeral report link."""
    copied = dict(data)
    copied["report"] = None
    return copied


def _create_task(
    project_id: int,
    task_name: str,
    data: dict,
    target_name: str = "",
    target_path: str = "",
    mode: str = "multi",
    capabilities: tuple[str, ...] = (),
    modules: str = "",
    description: str = "",
) -> dict | None:
    """把一次分析结果落到「任务 + 实例」两层。

    任务是配置容器（同项目下同名任务会被复用），实例（运行记录）保存
    这次运行的完整结果。返回的任务 dict 额外带 ``run``（本次实例）、
    ``run_seq``（实例序号）与 ``run_count``（实例总数）。
    """
    payload = data.get("payload") if isinstance(data, dict) else None
    result = (payload or {}).get("result") if isinstance(payload, dict) else None
    target = result.get("target") if isinstance(result, dict) and isinstance(result.get("target"), dict) else {}
    results = result.get("results") if isinstance(result, dict) and isinstance(result.get("results"), dict) else {}
    findings = result.get("findings") if isinstance(result, dict) else []
    if not isinstance(findings, list):
        findings = []
    name = task_name.strip() or f"{target_name or '任务'}·{time.strftime('%Y-%m-%d %H:%M:%S')}"
    now = time.time()
    summary = _run_summary(data, findings, results)
    with _core()._STATE_LOCK:
        state = _state()
        if _find_project(state, project_id) is None:
            return None
        # 同项目下同名任务复用为配置容器：更新目标/配置摘要，结果写到新实例
        task = next(
            (
                item
                for item in state["tasks"]
                if item.get("project_id") == project_id and item.get("name") == name
            ),
            None,
        )
        if task is None:
            task = {
                "id": state["next"]["task"],
                "project_id": project_id,
                "name": name,
                "description": description,
                "created_at": now,
            }
            state["next"]["task"] += 1
            state["tasks"].append(task)
        task.update(
            {
                "target_name": target_name or target.get("name") or "",
                "target_path": target_path or target.get("path") or "",
                "target_sha256": target.get("sha256"),
                "target_size": target.get("size"),
                "mode": mode,
                "capabilities": [item for item in capabilities if item],
                "modules": modules,
                "updated_at": now,
                **summary,
            }
        )
        run = {
            "id": state["next"]["run"],
            "task_id": task["id"],
            "seq": _next_run_seq(state, task["id"]),
            "target_name": task["target_name"],
            "target_path": task["target_path"],
            "mode": task["mode"],
            "capabilities": list(task["capabilities"]),
            "modules": task["modules"],
            "created_at": now,
            **summary,
        }
        state["next"]["run"] += 1
        state["runs"].append(run)
        # 任务的汇总字段与 result 跟随最近一次实例
        task["last_run_id"] = run["id"]
        _write_run_result(run["id"], _without_report(data))
        _save_state()
        view = _task_view(state, task)
        view["run"] = _run_view(run)
        view["run_seq"] = run["seq"]
        view["run_count"] = sum(
            1 for item in state["runs"] if item.get("task_id") == task["id"]
        )
    _prune_results()
    return view


def _create_running_run(task_id: int) -> dict | None:
    """异步运行入口：立即追加一条 status=running 的实例并返回。

    后台线程执行完毕后由 _finish_task_run 回填状态与结果。
    """
    now = time.time()
    with _core()._STATE_LOCK:
        state = _state()
        task = _find_task(state, task_id)
        if task is None:
            return None
        run = {
            "id": state["next"]["run"],
            "task_id": task_id,
            "seq": _next_run_seq(state, task_id),
            "status": "running",
            "target_name": task.get("target_name", ""),
            "target_path": task.get("target_path", ""),
            "mode": task.get("mode", "multi"),
            "capabilities": list(task.get("capabilities") or []),
            "modules": task.get("modules", ""),
            "command": [],
            "exit_code": None,
            "duration_ms": None,
            "analyzer_count": 0,
            "finding_count": 0,
            "severity_counts": _empty_severity_counts(),
            "error_message": "",
            "created_at": now,
        }
        state["next"]["run"] += 1
        state["runs"].append(run)
        task["status"] = "running"
        task["updated_at"] = now
        _save_state()
        return _run_view(run)


def _cancel_task_run(run_id: int) -> bool:
    """Cancel a queued or running task-run instance. Returns True if found."""
    queued_cancelled = False
    with _core()._TASK_RUN_STATES_LOCK:
        entry = _core()._TASK_RUN_STATES.get(run_id)
        if entry is None:
            return False
        entry["cancelled"] = True
        state_name = entry.get("state") or "queued"
        cancel_event = entry.get("cancel_event")
        if isinstance(cancel_event, threading.Event):
            cancel_event.set()
        run_state = entry.get("run_state")
        if state_name == "queued":
            _core()._TASK_RUN_STATES.pop(run_id, None)
            queued_cancelled = True
    if queued_cancelled:
        with _core()._SLOT_COND:
            _core()._SLOT_COND.notify_all()
        _finish_task_run(
            run_id,
            {
                "ok": False,
                "error": "分析已取消",
                "command": [],
                "exit_code": None,
                "duration_ms": 0,
                "payload": None,
            },
        )
        return True
    if isinstance(run_state, dict):
        with _core()._RUN_LOCK:
            process = run_state.get("proc")
            run_state["cancelled"] = True
            progress = run_state.get("progress")
            if isinstance(progress, dict):
                progress["stage"] = "正在停止…"
        if process is not None:
            _core()._kill(process)
    return True


def _finish_task_run(run_id: int, data: dict) -> None:
    """异步运行完成：把结果回填到 running 实例，并刷新任务汇总字段。"""
    payload = data.get("payload") if isinstance(data, dict) else None
    result = (payload or {}).get("result") if isinstance(payload, dict) else None
    results = result.get("results") if isinstance(result, dict) and isinstance(result.get("results"), dict) else {}
    findings = result.get("findings") if isinstance(result, dict) else []
    if not isinstance(findings, list):
        findings = []
    summary = _run_summary(data, findings, results)
    now = time.time()
    with _core()._STATE_LOCK:
        state = _state()
        run = _find_run(state, run_id)
        if run is None:
            return
        run.update(summary)
        task = _find_task(state, run.get("task_id"))
        if task is not None:
            task.update(summary)
            task["updated_at"] = now
            task["last_run_id"] = run_id
        _write_run_result(run_id, _without_report(data))
        _save_state()
    _prune_results()


def _list_tasks(project_id: int | None = None) -> list[dict]:
    with _core()._STATE_LOCK:
        state = _state()
        run_counts: dict[int, int] = {}
        for run in state["runs"]:
            task_id = run.get("task_id")
            run_counts[task_id] = run_counts.get(task_id, 0) + 1
        tasks = [
            task
            for task in state["tasks"]
            if project_id is None or task.get("project_id") == project_id
        ]
        tasks.sort(
            key=lambda item: (item.get("created_at") or 0, item.get("id") or 0),
            reverse=True,
        )
        return [
            _task_view(state, task, extra={"run_count": run_counts.get(task.get("id"), 0)})
            for task in tasks
        ]


def _get_task(task_id: int) -> dict | None:
    with _core()._STATE_LOCK:
        state = _state()
        task = _find_task(state, task_id)
        if task is None:
            return None
        view = _task_view(state, task)
        view["result"] = _read_run_result(task.get("last_run_id"))
        return view


def _delete_task(task_id: int) -> bool:
    with _core()._STATE_LOCK:
        state = _state()
        if _find_task(state, task_id) is None:
            return False
        run_ids = [run.get("id") for run in state["runs"] if run.get("task_id") == task_id]
        state["tasks"] = [task for task in state["tasks"] if task.get("id") != task_id]
        state["runs"] = [run for run in state["runs"] if run.get("task_id") != task_id]
        _save_state()
    for run_id in run_ids:
        _delete_run_result(run_id)
    _prune_uploads()
    return True
