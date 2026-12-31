#!/usr/bin/env python3
"""SOInsight Web 控制台 —— 本地分析服务器（仅标准库，无第三方依赖）。

浏览器页面本身无法直接执行本机的 Python 分析，所以本服务在 127.0.0.1 上启动一个
本地 HTTP 服务：页面通过它上传或指定 .so 目标文件，服务以子进程方式调用
``python -m soinsight <capability> <target> --format json``，再把结构化结果回传
给页面渲染。服务只绑定回环地址，不会把本机文件暴露到局域网。

用法::

    python backend/server.py              # 启动并自动打开浏览器
    python backend/server.py --no-open    # 只启动服务，不打开浏览器
    python backend/server.py --port 9000  # 指定端口（默认 8765，占用则顺延）

Windows 上推荐 ``py -3 backend\\server.py``：若默认的 ``python`` 指向未安装
PyYAML 的解释器，产品目录会加载失败。Windows 用户也可直接双击
``scripts\\start-web.bat``（或 ``scripts/start-web.sh``）。

API::

    GET  /api/openapi.json  OpenAPI 3.0 接口描述（机器可读）
    GET  /api/docs          交互式 API 文档页（读取 /api/openapi.json 渲染）
    GET  /api/health        服务与运行环境状态（版本、Python、已注册 Analyzer）
    GET  /api/modules       产品能力目录（46 项能力及各自实现状态）
    GET  /api/samples       in/ 目录下的验证样本列表（只读）
    GET  /api/presets       预置分析脚本列表（presets/*.json，读取时同步进本地数据库）
    POST /api/presets       保存一个预置分析脚本：?name=xxx&mode=multi|scan
                             &capabilities=basic.elf,basic.symbols
    PATCH /api/presets/<id> 编辑一个预置分析脚本（改名/改模式/改能力）
    DELETE /api/presets/<id>  删除一个预置分析脚本
    GET  /api/projects      项目列表（含每个项目的任务数）
    POST /api/projects      创建项目：?name=xxx&description=xxx&version=xxx（版本必填，最长 10 字符）
    PATCH /api/projects/<id>  编辑项目名称/描述/版本（版本提供时不能为空）
    DELETE /api/projects/<id>  删除项目及其全部任务
    GET  /api/overview      总览聚合：项目/任务/成功率、严重级别分布、
                            近 14 天趋势、最近失败与每项目最近扫描时间
    GET  /api/tasks         全量任务列表（跨项目）
    GET  /api/projects/<id>/tasks  某项目下的任务列表
    GET  /api/tasks/<id>    任务详情（含完整分析结果 result）
    PATCH /api/tasks/<id>   编辑任务名称/描述/分析项配置
    DELETE /api/tasks/<id>  删除单个任务
    GET  /api/tasks/<id>/runs  某任务的运行实例列表
    POST /api/tasks/<id>/run   按任务已有配置异步重跑，返回新建的运行实例
    GET  /api/task-runs/<id>   运行实例详情（含完整分析结果）
    DELETE /api/task-runs/<id> 删除单个运行实例
    POST /api/analyze      执行一次分析，查询参数：
                             mode=single&capability=basic.elf   单能力
                             mode=multi&capabilities=basic.elf,basic.symbols   多选能力
                             mode=scan&modules=basic,advanced,security   组合扫描
                             project_id=<id>&task_name=任务名   可选，指定后结果写入本地任务状态
                             目标二选一：查询参数 path=<绝对路径>，
                             或请求体直接传文件字节并带 X-Filename 头。
                           返回 {ok, exit_code, command, duration_ms, payload,
                           task?}（task 为本地状态中的任务记录）
    POST /api/jobs         创建一个后台深度扫描任务（目标同 /api/analyze）。
                           以 ``python -m soinsight scan <target> --format json``
                           默认全量能力运行，stderr 进度实时写日志。返回
                           {ok, job}。
    GET  /api/jobs/<id>/log?offset=N
                           增量日志：{ok, lines:[{t,text}], offset, done,
                           exit_code, duration_ms}。done=True 后可拉结果。
    GET  /api/jobs/<id>/result
                           任务完成后取完整 CLI JSON：{ok, exit_code,
                           duration_ms, command, payload}。
    POST /api/cancel       终止正在运行的 /api/analyze 子进程，返回
                           {ok, cancelled}；没有在跑的任务时 cancelled=false。
    GET  /api/report?name=xxx  按文件名下载服务端保存的分析报告 JSON。
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import platform
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
import webbrowser
from datetime import date, datetime, timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path

SITE_DIR = Path(__file__).resolve().parent
# The console ships inside the package (``src/soinsight/web``), so the
# repository root is three levels up. When the same file is run from a
# checkout (``backend/server.py``) the root is one level up. Both are supported,
# so the script and the package never drift apart.
def _repository_root(site_dir: Path) -> Path:
    """The project root, whichever layout the console is loaded from."""
    for candidate in (site_dir.parent.parent.parent, site_dir.parent, site_dir):
        if (candidate / "src" / "soinsight").is_dir():
            return candidate
    return site_dir.parent.parent.parent


REPO_ROOT = _repository_root(SITE_DIR)
SRC_DIR = REPO_ROOT / "src"
SAMPLES_DIR = REPO_ROOT / "in"

DEFAULT_PORT = 8765
MAX_UPLOAD_BYTES = 128 * 1024 * 1024
# Streaming body read: never block a thread longer than this waiting for bytes
# a client advertised but is not sending (keeps one worker free per request).
_BODY_READ_TIMEOUT = 60.0
_BODY_READ_CHUNK = 1 << 20
SAMPLE_SUFFIXES = {".so", ".elf", ".o", ".dylib", ".dll", ".exe", ".sys"}

ANALYSIS_TIMEOUT = 180
# 设置后所有请求都必须携带令牌（Header / Cookie / 首次 ?token= 换取 Cookie）。
_ACCESS_TOKEN: str | None = None
# 分析执行槽位：后台任务 / 定时任务 / 同步分析共用，按设置中的最大并发数排队。
_SLOT_COND = threading.Condition()
_RUNNING_ANALYSES = 0
_QUEUED_ANALYSES = 0
_TASK_RUN_STATES: dict[int, dict] = {}
_TASK_RUN_STATES_LOCK = threading.Lock()

# 分析结果的落盘目录。full-scan 的 JSON 可达数 MB，整块回传给浏览器再由
# 前端渲染既慢又卡，所以服务端写盘、只把路径回给页面。
REPORTS_DIR = REPO_ROOT / "reports"
MAX_REPORTS_KEPT = 20
# 可在「设置 → 运行环境」中修改的服务参数及其允许范围。
SETTING_BOUNDS = {
    "analysis_timeout_seconds": (10, 3600),
    "max_upload_mb": (1, 1024),
    "max_reports_kept": (1, 200),
    "max_concurrent_analyses": (1, 8),
    "max_results_kept": (0, 5000),
    "result_retention_days": (0, 3650),
    "max_tasks_kept": (0, 10000),
}
SETTING_LABELS = {
    "analysis_timeout_seconds": "单次分析超时上限",
    "max_upload_mb": "上传文件大小上限",
    "max_reports_kept": "报告保留数量",
    "max_concurrent_analyses": "最大并发分析数",
    "max_results_kept": "运行结果保留数量",
    "result_retention_days": "结果按天保留",
    "max_tasks_kept": "任务保留数量",
}
DEFAULT_MAX_CONCURRENT_ANALYSES = 2
DEFAULT_MAX_RESULTS_KEPT = 200
# 同一秒内并发落盘时最多尝试的序号数，超过即放弃（防御性上限，正常远达不到）
MAX_REPORT_SERIAL_TRIES = 1000
_REPORTS_LOCK = threading.Lock()

# 预置分析脚本的镜像数据库：SQLite 单文件 web.db，只有 presets 一张表。
# 它由 presets/*.json 在读取时同步而来，是派生缓存，不进 git
# （.soinsight/ 已在 .gitignore 中）。可由 SOINSIGHT_WEB_DB 覆盖（测试用）。
DB_PATH = Path(os.environ.get("SOINSIGHT_WEB_DB") or (REPO_ROOT / ".soinsight" / "web.db"))

# 预置分析脚本：把一组勾选的分析项（外加组合扫描开关）存成一个 JSON 文件，
# 下次在「分析能力」里选中该文件即可一次性套用。目录受 git 管理
# （backend/presets/），随仓库分发；读取时同步进本地数据库。测试可用环境变量覆盖。
PRESETS_DIR = Path(
    os.environ.get("SOINSIGHT_WEB_PRESETS") or (REPO_ROOT / "presets")
)

# 项目 / 任务 / 运行实例不进数据库：存在本地 JSON 状态文件（与 DB_PATH 同目录，
# 即 backend/.soinsight/state.json，不随仓库分发），结果载荷另存 .soinsight/results/。
STATE_FILENAME = "state.json"
RESULTS_DIRNAME = "results"
UPLOADS_DIRNAME = "uploads"
MAX_PRESETS_KEPT = 200
MAX_PROJECT_VERSION_LEN = 10
_PRESET_NAME_RE = re.compile(r"^[\w][\w .\-]{0,59}$")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS presets (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'multi',
    capabilities TEXT NOT NULL DEFAULT '[]',
    updated_at REAL NOT NULL
);
"""

# 旧版本用过的表：项目/任务改存本地 JSON 后，库里不再保留这三张表。
_LEGACY_TABLES = ("task_runs", "tasks", "projects")


@contextlib.contextmanager
def _db_conn():
    """Open a short-lived SQLite connection and initialise the schema."""
    path = Path(DB_PATH)
    if str(path).startswith("~"):
        path = path.expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        conn.executescript(_SCHEMA)
        _drop_legacy_tables(conn)
        yield conn
        conn.commit()
    finally:
        conn.close()


def _drop_legacy_tables(conn) -> None:
    """Drop the tables of the retired SQLite storage (projects/tasks/task_runs)."""
    existing = {
        row["name"]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    }
    for table in _LEGACY_TABLES:
        if table in existing:
            conn.execute(f"DROP TABLE {table}")


# 与 core.models.status.Severity 的取值保持一致；总览页按这个顺序展示。
_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


# -- 本地状态存储（项目 / 任务 / 运行实例） --------------------------------
#
# 项目、任务和运行实例不进数据库，而是存在本地 JSON 文件里：
#   .soinsight/state.json                项目 / 任务 / 运行实例的元数据与汇总字段
#   .soinsight/results/run-<id>.json     每次运行的完整分析结果（可能数 MB）
# 整个 .soinsight/ 已被 .gitignore 忽略，不随仓库分发；换一台机器 clone 下来
# 只有 presets/*.json 里的分析脚本，没有项目与任务数据。
# 状态文件与 DB_PATH 同目录：测试 patch 了 DB_PATH 就同时隔离了这两者。

_STATE_LOCK = threading.RLock()
_STATE_CACHE: dict | None = None
_STATE_CACHE_PATH: str | None = None


from .storage import (
    _state_path,
    _results_dir,
    _uploads_dir,
    _normalize_path_key,
    _register_pending_upload,
    _clear_pending_upload,
    _remove_upload_file,
    _prune_uploads,
    _coerce_setting,
    _clean_stored_settings,
    _settings_snapshot,
    _update_settings,
    _upload_limit_bytes,
    _empty_state,
    _normalize_state,
    _state,
    _save_state,
    _write_run_result,
    _read_run_result,
    _delete_run_result,
    _dir_stats,
    _storage_stats,
    _prune_results,
    _recover_interrupted_runs,
    _empty_severity_counts,
    _severity_counts_from_findings,
    _parse_severity_counts,
    _normalize_project_version,
    _find_project,
    _find_task,
    _find_run,
    _next_run_seq,
    _project_view,
    _task_view,
    _run_view,
    _run_summary,
    _create_project,
    _list_projects,
    _get_project,
    _delete_project,
    _update_project,
    _update_task,
    _list_task_runs,
    _list_all_runs,
    _summarize_scan_result,
    _summarize_run_result,
    _get_task_run,
    _get_run_analyzer_result,
    _get_run_target_result,
    _delete_task_run,
    _without_report,
    _create_task,
    _create_running_run,
    _cancel_task_run,
    _finish_task_run,
    _list_tasks,
    _get_task,
    _delete_task,
)
def _analysis_in_flight() -> dict | None:
    """The synchronous /api/analyze child, when one is still alive."""
    with _RUN_LOCK:
        process = _RUN_STATE.get("proc")
    try:
        alive = process is not None and process.poll() is None
    except (AttributeError, OSError):
        alive = False
    if not alive:
        return None
    return {"id": "analyze", "filename": "单次分析", "started": None, "state": "running"}


def _job_summary() -> dict:
    """Running/queued analyses across jobs, sync analysis and task reruns."""
    with _JOBS_LOCK:
        active = [job for job in _JOBS.values() if not job.get("done")]
        running = [job for job in active if job.get("state") == "running"]
        queued = [job for job in active if job.get("state") != "running"]
        active_jobs = [
            {
                "id": job.get("id"),
                "filename": job.get("filename"),
                "started": job.get("started"),
                "state": job.get("state") or "queued",
            }
            for job in active
        ]
    with _TASK_RUN_STATES_LOCK:
        task_entries = [dict(item) for item in _TASK_RUN_STATES.values()]
    for entry in task_entries:
        state = entry.get("state") or "queued"
        if state == "running":
            running.append(entry)
        else:
            queued.append(entry)
        active_jobs.append(
            {
                "id": f"run-{entry.get('id')}",
                "filename": entry.get("filename") or "",
                "started": entry.get("started"),
                "state": state,
            }
        )
    analysis = _analysis_in_flight()
    if analysis is not None:
        running.append(analysis)
        active_jobs.append(analysis)
    active_jobs.sort(key=lambda item: item.get("started") or 0)
    return {
        "running": len(running),
        "queued": len(queued),
        "active": active_jobs,
        "concurrency": _max_concurrent_analyses(),
    }


def _overview_payload() -> dict:
    """Aggregate everything the overview page needs in one round trip."""
    with _STATE_LOCK:
        state = _state()
        project_rows = [
            {
                "id": project["id"],
                "name": project.get("name", ""),
                "description": project.get("description", ""),
                "created_at": project.get("created_at"),
            }
            for project in state["projects"]
        ]
        project_names = {row["id"]: row["name"] for row in project_rows}
        task_rows = [
            {
                "id": task.get("id"),
                "project_id": task.get("project_id"),
                "name": task.get("name", ""),
                "status": task.get("status") or "",
                "target_name": task.get("target_name", ""),
                "duration_ms": task.get("duration_ms"),
                "finding_count": task.get("finding_count") or 0,
                "severity_counts": task.get("severity_counts"),
                "error_message": task.get("error_message") or "",
                "created_at": task.get("created_at"),
                "project_name": project_names.get(task.get("project_id")),
            }
            for task in state["tasks"]
        ]
    task_rows.sort(
        key=lambda item: (item.get("created_at") or 0, item.get("id") or 0),
        reverse=True,
    )

    projects: dict[int, dict] = {}
    for row in project_rows:
        projects[row["id"]] = {
            "id": row["id"],
            "name": row["name"],
            "description": row["description"],
            "created_at": row["created_at"],
            "task_count": 0,
            "success_count": 0,
            "error_count": 0,
            "finding_count": 0,
            "last_scan_at": None,
            "last_status": None,
        }

    severity_total = _empty_severity_counts()
    daily: dict[str, dict] = {}
    recent_failures: list[dict] = []
    failure_reasons: dict[str, int] = {}
    task_count = success_count = error_count = 0
    finding_total = 0
    duration_sum = 0
    duration_n = 0

    for row in task_rows:
        status = row["status"] or ""
        ok = status == "success"
        task_count += 1
        if ok:
            success_count += 1
        else:
            error_count += 1

        findings = row["finding_count"] or 0
        try:
            findings = max(0, int(findings))
        except (TypeError, ValueError):
            findings = 0
        finding_total += findings

        severity = _parse_severity_counts(row["severity_counts"]) or _empty_severity_counts()
        error_message = (row["error_message"] or "").strip()
        for key in _SEVERITY_ORDER:
            severity_total[key] += severity[key]

        duration = row["duration_ms"]
        if isinstance(duration, (int, float)) and not isinstance(duration, bool):
            duration_sum += int(duration)
            duration_n += 1

        created_at = row["created_at"]
        try:
            day_key = datetime.fromtimestamp(created_at).date().isoformat()
        except (TypeError, ValueError, OSError):
            day_key = None
        if day_key:
            bucket = daily.setdefault(
                day_key,
                {"tasks": 0, "success": 0, "errors": 0, "findings": 0,
                 "duration_sum": 0, "duration_n": 0},
            )
            bucket["tasks"] += 1
            bucket["success" if ok else "errors"] += 1
            bucket["findings"] += findings
            if isinstance(duration, (int, float)) and not isinstance(duration, bool):
                bucket["duration_sum"] += int(duration)
                bucket["duration_n"] += 1

        if not ok:
            reason = error_message or "未记录错误信息"
            failure_reasons[reason] = failure_reasons.get(reason, 0) + 1
            if len(recent_failures) < 5:
                recent_failures.append({
                    "id": row["id"],
                    "project_id": row["project_id"],
                    "project_name": row["project_name"],
                    "name": row["name"],
                    "target_name": row["target_name"],
                    "created_at": created_at,
                    "error_message": reason,
                })

        stat = projects.get(row["project_id"])
        if stat is not None:
            stat["task_count"] += 1
            stat["success_count" if ok else "error_count"] += 1
            stat["finding_count"] += findings
            if stat["last_scan_at"] is None:
                stat["last_scan_at"] = created_at
                stat["last_status"] = status

    today = date.today()
    trend = []
    for offset in range(13, -1, -1):
        day = today - timedelta(days=offset)
        key = day.isoformat()
        bucket = daily.get(key)
        trend.append({
            "date": key,
            "label": day.strftime("%m-%d"),
            "tasks": bucket["tasks"] if bucket else 0,
            "success": bucket["success"] if bucket else 0,
            "errors": bucket["errors"] if bucket else 0,
            "findings": bucket["findings"] if bucket else 0,
            "avg_duration_ms": (
                round(bucket["duration_sum"] / bucket["duration_n"])
                if bucket and bucket["duration_n"] else 0
            ),
        })

    project_list = sorted(
        projects.values(),
        key=lambda item: (item["last_scan_at"] is not None, item["last_scan_at"] or 0),
        reverse=True,
    )
    reasons = sorted(
        failure_reasons.items(), key=lambda item: item[1], reverse=True
    )[:5]

    return {
        "generated_at": time.time(),
        "metrics": {
            "project_count": len(project_rows),
            "task_count": task_count,
            "success_count": success_count,
            "error_count": error_count,
            "success_rate": round(success_count / task_count * 100, 1) if task_count else 0.0,
            "finding_total": finding_total,
            "severity_total": sum(severity_total.values()),
            "avg_duration_ms": round(duration_sum / duration_n) if duration_n else 0,
        },
        "severity": severity_total,
        "trend": trend,
        "projects": project_list,
        "recent_failures": recent_failures,
        "failure_reasons": [
            {"message": message, "count": count} for message, count in reasons
        ],
        "jobs": _job_summary(),
    }


def _parse_id(value: str | None) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None

# The single in-flight /api/analyze child process. /api/cancel flips
# ``cancelled`` and kills the process so the waiting request can return early
# instead of burning the rest of the timeout.
_RUN_LOCK = threading.Lock()
_RUN_STATE: dict[str, object] = {
    "proc": None,
    "cancelled": False,
    "progress": None,
}
_SYNC_ANALYSIS_LOCK = threading.Lock()


def _max_concurrent_analyses() -> int:
    return max(1, int(_settings_snapshot()["max_concurrent_analyses"]))


def _acquire_analysis_slot(
    timeout: float | None = None, cancel_event: threading.Event | None = None
) -> bool:
    """Wait for a run slot under the configured max concurrency."""
    global _RUNNING_ANALYSES, _QUEUED_ANALYSES
    if cancel_event is not None and cancel_event.is_set():
        return False
    deadline = None if timeout is None else time.monotonic() + timeout
    with _SLOT_COND:
        if cancel_event is not None and cancel_event.is_set():
            return False
        if _RUNNING_ANALYSES < _max_concurrent_analyses():
            _RUNNING_ANALYSES += 1
            return True
        _QUEUED_ANALYSES += 1
        try:
            while _RUNNING_ANALYSES >= _max_concurrent_analyses():
                if cancel_event is not None and cancel_event.is_set():
                    return False
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return False
                    _SLOT_COND.wait(min(remaining, 0.5))
                else:
                    _SLOT_COND.wait(0.5)
            if cancel_event is not None and cancel_event.is_set():
                return False
            _RUNNING_ANALYSES += 1
            return True
        finally:
            _QUEUED_ANALYSES = max(0, _QUEUED_ANALYSES - 1)


def _release_analysis_slot() -> None:
    global _RUNNING_ANALYSES
    with _SLOT_COND:
        _RUNNING_ANALYSES = max(0, _RUNNING_ANALYSES - 1)
        _SLOT_COND.notify_all()

MAX_JOBS_KEPT = 8
_JOBS: dict[str, dict] = {}
_JOBS_LOCK = threading.Lock()

# The catalog import needs the package on sys.path; the heavy imports happen
# lazily inside _load_catalog() so a broken environment fails one endpoint
# instead of the whole server.
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from soinsight.version import __version__  # noqa: E402

_STATE: dict[str, object] = {"catalog": None, "error": None, "analyzer_ids": []}

# Whether the console is reachable beyond this machine. Loopback-only (the
# default) keeps every feature open: the only client is the local user. When
# the server binds a non-loopback interface (cloud deploy via ``PORT``), the
# ``path`` parameter becomes an unauthenticated read primitive -- any absolute
# path on the host could be analyzed and its facts returned to a stranger --
# so remote callers are restricted to the project's own samples/reports tree.
_REMOTE_BIND = False


def _path_allowed(candidate: Path) -> bool:
    """Whether ``candidate`` may be analyzed, given how the server is bound.

    On loopback the local user already has full file access, so nothing is
    restricted. On a remote bind the target must live under the project root
    (the samples in ``in/`` or a user-provided directory inside it); the temp
    upload path is exempt because the caller supplied those bytes, not a host
    path.
    """
    if not _REMOTE_BIND:
        return True
    try:
        resolved = candidate.resolve()
    except OSError:
        return False
    # Uploaded bytes go to a system temp path, but those never travel through
    # the ``path`` parameter, so only host-supplied paths reach this check.
    roots = (REPO_ROOT.resolve(), SAMPLES_DIR.resolve())
    return any(resolved == root or root in resolved.parents for root in roots)


def _load_catalog() -> None:
    """Import the module catalog and analyzer registry once, in-process."""
    if _STATE["catalog"] is not None or _STATE["error"] is not None:
        return
    try:
        from soinsight.analyzers import register_builtin_analyzers
        from soinsight.core.analyzer import AnalyzerRegistry
        from soinsight.modules import create_builtin_module_catalog

        registry = AnalyzerRegistry()
        register_builtin_analyzers(registry)
        try:
            from soinsight.infrastructure.plugins import PluginLoader

            PluginLoader().load(registry)
        except Exception:
            pass

        modules = []
        for module in create_builtin_module_catalog().list():
            modules.append(
                {
                    "id": module.id,
                    "name": module.name,
                    "description": module.description,
                    "capabilities": [
                        {
                            "id": capability.id,
                            "command": capability.command,
                            "name": capability.name,
                            "description": capability.description,
                            "implemented": registry.contains(capability.id),
                        }
                        for capability in module.capabilities
                    ],
                }
            )
        _STATE["catalog"] = modules
        _STATE["analyzer_ids"] = sorted(item.id for item in registry.list())
    except Exception as exc:  # pragma: no cover - environment dependent
        _STATE["error"] = f"{type(exc).__name__}: {exc}"


def _known_capability_ids() -> set[str]:
    catalog = _STATE["catalog"] or []
    return {
        capability["id"]
        for module in catalog
        for capability in module["capabilities"]
    }


def _list_samples() -> list[dict]:
    if not SAMPLES_DIR.is_dir():
        return []
    samples = []
    for path in sorted(SAMPLES_DIR.iterdir()):
        if path.is_file() and path.suffix.lower() in SAMPLE_SUFFIXES:
            samples.append(
                {
                    "name": path.name,
                    "path": str(path.resolve()),
                    "size": path.stat().st_size,
                }
            )
    return samples


# -- 预置分析脚本 ---------------------------------------------------------


def _preset_id(name: str) -> str:
    """Derive a stable, filesystem- and URL-safe id from a preset display name.

    中文名无法直接作为文件名（URL 里也要转义），所以只保留 ASCII 字符；
    当名字里没有可用 ASCII 时回退到内容哈希，保证同一个名字映射到同一个 id。
    """
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", name.strip()).strip("._-")
    if not slug:
        digest = hashlib.sha1(name.strip().encode("utf-8")).hexdigest()[:12]
        return f"preset-{digest}"
    return slug[:60]


def _preset_path(preset_id: str) -> Path | None:
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", preset_id or ""):
        return None
    return Path(PRESETS_DIR) / f"{preset_id}.json"


def _list_presets() -> list[dict]:
    """列出 presets/*.json 里的分析脚本，并把全量快照同步进本地数据库。

    JSON 文件是唯一真相源（它受 git 管理、随仓库分发）；web.db 里的
    presets 表只是读取时重新对齐的镜像，两者不一致时以文件为准。
    """
    directory = Path(PRESETS_DIR)
    presets = []
    if directory.is_dir():
        for path in directory.glob("*.json"):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            presets.append(
                {
                    "id": path.stem,
                    "name": str(data.get("name") or path.stem),
                    "mode": "scan" if data.get("mode") == "scan" else "multi",
                    "capabilities": [
                        str(item) for item in data.get("capabilities") or [] if item
                    ],
                    "updated_at": path.stat().st_mtime,
                }
            )
    presets.sort(key=lambda item: item["name"].lower())
    _sync_presets_to_db(presets)
    return presets


def _sync_presets_to_db(presets: list[dict]) -> None:
    """全量对账：文件里有而库里没有的补上，库里多出来的删掉。"""
    with _db_conn() as conn:
        stored = {
            row["id"] for row in conn.execute("SELECT id FROM presets")
        }
        current = {preset["id"] for preset in presets}
        for stale in stored - current:
            conn.execute("DELETE FROM presets WHERE id = ?", (stale,))
        for preset in presets:
            conn.execute(
                "INSERT INTO presets(id, name, mode, capabilities, updated_at) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET name = excluded.name, "
                "mode = excluded.mode, capabilities = excluded.capabilities, "
                "updated_at = excluded.updated_at",
                (
                    preset["id"],
                    preset["name"],
                    preset["mode"],
                    json.dumps(preset["capabilities"], ensure_ascii=False),
                    preset["updated_at"],
                ),
            )


def _save_preset(name: str, mode: str, capabilities: list[str]) -> dict:
    """Write one preset file. Raises ValueError with a user-facing message."""
    display = name.strip()
    if not display:
        raise ValueError("预置名称不能为空")
    if not _PRESET_NAME_RE.match(display):
        raise ValueError("预置名称只能包含中英文、数字、空格和 . _ -，最长 60 字")
    mode = "scan" if mode == "scan" else "multi"
    caps = sorted({item for item in capabilities if item})
    if mode == "multi":
        if not caps:
            raise ValueError("至少勾选一项分析能力后才能保存")
        # Load the catalog first so an unknown id is caught on the very first
        # save too; only when the catalog itself is unavailable (broken
        # environment) do we skip the check, matching /api/health's tolerance.
        _load_catalog()
        known = _known_capability_ids()
        unknown = [item for item in caps if known and item not in known]
        if unknown:
            raise ValueError("未知分析能力: " + ", ".join(unknown))
    else:
        caps = []
    directory = Path(PRESETS_DIR)
    directory.mkdir(parents=True, exist_ok=True)
    preset_id = _preset_id(display)
    target = _preset_path(preset_id)
    if target is None:  # pragma: no cover - _preset_id already sanitises
        raise ValueError("预置名称不合法")
    existing = len([path for path in directory.glob("*.json")])
    if not target.exists() and existing >= MAX_PRESETS_KEPT:
        raise ValueError(f"预置数量已达上限 {MAX_PRESETS_KEPT}，请先删除不用的预置")
    payload = {"name": display, "mode": mode, "capabilities": caps}
    target.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return {
        "id": preset_id,
        "name": display,
        "mode": mode,
        "capabilities": caps,
        "updated_at": target.stat().st_mtime,
    }


def _delete_preset(preset_id: str) -> bool:
    path = _preset_path(preset_id)
    if path is None or not path.is_file():
        return False
    try:
        path.unlink()
    except OSError:
        return False
    return True


def _update_preset(
    preset_id: str,
    name: str | None,
    mode: str | None,
    capabilities: list[str] | None,
) -> dict | None:
    """编辑一个预置分析脚本（改名 / 改模式 / 改分析项），None 表示保持原样。

    改名会同时重命名文件（id 由名字派生），旧文件删除、新文件写入；
    内容校验复用 _save_preset 的规则。
    """
    path = _preset_path(preset_id)
    if path is None or not path.is_file():
        return None
    try:
        current = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        current = {}
    current_name = str(current.get("name") or preset_id)
    current_mode = "scan" if current.get("mode") == "scan" else "multi"
    current_caps = [str(item) for item in current.get("capabilities") or []]
    new_name = current_name if name is None else name
    new_mode = current_mode if mode is None else mode
    new_caps = current_caps if capabilities is None else list(capabilities)
    try:
        saved = _save_preset(new_name, new_mode, new_caps)
    except ValueError as exc:
        return {"error": str(exc)}
    if preset_id != saved["id"] and path.exists():
        try:
            path.unlink()
        except OSError:
            pass
    return saved


from .runtime import (
    _kill,
    request_cancel,
    _save_report,
    _prune_reports,
    _report_path,
    _directory_has_files,
    _progress_update,
    _handle_progress_line,
    _run_analysis,
    _now_stamp,
    _job_log,
    _prune_jobs,
    _finish_job,
    _set_job_state,
    _write_upload,
    _transform_env,
    _start_job,
    _persist_job_task,
    _finalize_job,
    _job_worker,
    CONTENT_TYPES,
    _GZIP_SUFFIXES,
    _GZIP_MIN_BYTES,
    _JOB_LOG_ROUTE,
    _JOB_RESULT_ROUTE,
    _PROJECT_TASKS_ROUTE,
    _PROJECT_ITEM_ROUTE,
    _TASK_ROUTE,
    _TASK_RUNS_ROUTE,
    _TASK_RUN_ACTION_ROUTE,
    _TASK_RUN_ROUTE,
    _TASK_RUN_ANALYZER_ROUTE,
    _TASK_RUN_TARGET_ROUTE,
    _TASK_RUN_CANCEL_ROUTE,
    _PRESET_ROUTE,
    _API_DOCS_FILE,
)
__all__ = [
    "subprocess",
    "_state_path",
    "_results_dir",
    "_uploads_dir",
    "_normalize_path_key",
    "_register_pending_upload",
    "_clear_pending_upload",
    "_remove_upload_file",
    "_prune_uploads",
    "_coerce_setting",
    "_clean_stored_settings",
    "_settings_snapshot",
    "_update_settings",
    "_upload_limit_bytes",
    "_empty_state",
    "_normalize_state",
    "_state",
    "_save_state",
    "_write_run_result",
    "_read_run_result",
    "_delete_run_result",
    "_dir_stats",
    "_storage_stats",
    "_prune_results",
    "_recover_interrupted_runs",
    "_empty_severity_counts",
    "_severity_counts_from_findings",
    "_parse_severity_counts",
    "_normalize_project_version",
    "_find_project",
    "_find_task",
    "_find_run",
    "_next_run_seq",
    "_project_view",
    "_task_view",
    "_run_view",
    "_run_summary",
    "_create_project",
    "_list_projects",
    "_get_project",
    "_delete_project",
    "_update_project",
    "_update_task",
    "_list_task_runs",
    "_list_all_runs",
    "_summarize_scan_result",
    "_summarize_run_result",
    "_get_task_run",
    "_get_run_analyzer_result",
    "_get_run_target_result",
    "_delete_task_run",
    "_without_report",
    "_create_task",
    "_create_running_run",
    "_cancel_task_run",
    "_finish_task_run",
    "_list_tasks",
    "_get_task",
    "_delete_task",
    "_kill",
    "request_cancel",
    "_save_report",
    "_prune_reports",
    "_report_path",
    "_directory_has_files",
    "_progress_update",
    "_handle_progress_line",
    "_run_analysis",
    "_now_stamp",
    "_job_log",
    "_prune_jobs",
    "_finish_job",
    "_set_job_state",
    "_write_upload",
    "_transform_env",
    "_start_job",
    "_persist_job_task",
    "_finalize_job",
    "_job_worker",
    "CONTENT_TYPES",
    "_GZIP_SUFFIXES",
    "_GZIP_MIN_BYTES",
    "_JOB_LOG_ROUTE",
    "_JOB_RESULT_ROUTE",
    "_PROJECT_TASKS_ROUTE",
    "_PROJECT_ITEM_ROUTE",
    "_TASK_ROUTE",
    "_TASK_RUNS_ROUTE",
    "_TASK_RUN_ACTION_ROUTE",
    "_TASK_RUN_ROUTE",
    "_TASK_RUN_ANALYZER_ROUTE",
    "_TASK_RUN_TARGET_ROUTE",
    "_TASK_RUN_CANCEL_ROUTE",
    "_PRESET_ROUTE",
    "_API_DOCS_FILE",
]

def _openapi_spec() -> dict:
    from .openapi import build_openapi_spec

    return build_openapi_spec()


def _safe_int(value: str | None) -> tuple[int, bool]:
    try:
        parsed = int(value or 0)
    except (TypeError, ValueError):
        return 0, True
    return max(0, parsed), False


def _job_log_payload(job_id: str, offset: int) -> dict | None:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is None:
            return None
        lines = [dict(item) for item in job["lines"][offset:]]
        return {
            "ok": True,
            "job": job_id,
            "filename": job["filename"],
            "started": job["started"],
            "lines": lines,
            "offset": offset + len(lines),
            "done": job["done"],
            "exit_code": job["exit_code"],
            "duration_ms": job["duration_ms"],
            "error": job["error"],
        }


def _job_result_record(job_id: str) -> dict | None:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is None:
            return None
        return {
            "ok": True,
            "job": job_id,
            "filename": job["filename"],
            "target": job["target"],
            "started": job["started"],
            "done": job["done"],
            "exit_code": job["exit_code"],
            "duration_ms": job["duration_ms"],
            "command": job["command"],
            "error": job["error"],
            "payload": job["payload"],
            "task": job.get("task"),
        }


from .handler import Handler


class _ConsoleHTTPServer(ThreadingHTTPServer):
    """HTTPServer 默认在 Windows 上也会设 SO_REUSEADDR，导致多个实例能同时
    绑定同一端口并抢占请求；这里只在非 Windows 平台启用地址复用，让端口
    冲突按预期失败并在 run_console 的候选端口循环里换下一个端口。"""

    allow_reuse_address = os.name != "nt"
    daemon_threads = True


def run_console(
    host: str = "127.0.0.1",
    port: int = DEFAULT_PORT,
    *,
    timeout: int = 180,
    open_browser: bool = True,
) -> int:
    """Start the console and serve until it is interrupted.

    The command line (``soinsight web``) and the script (``backend/server.py``)
    both come through here, so there is one server and one set of rules.
    """
    global ANALYSIS_TIMEOUT, _REMOTE_BIND, _ACCESS_TOKEN

    ANALYSIS_TIMEOUT = max(10, timeout)

    # Cloud deploy injects PORT and expects a public bind on 0.0.0.0; locally we
    # keep the loopback-only default so the server never exposes the host.
    env_port = os.environ.get("PORT")
    if env_port:
        port = int(env_port)
        if host == "127.0.0.1":
            host = "0.0.0.0"
    # Anything other than a loopback bind is reachable off-machine, which
    # switches the path allowlist on (see _path_allowed).
    _REMOTE_BIND = host not in ("127.0.0.1", "localhost", "::1")
    env_token = os.environ.get("SOINSIGHT_WEB_TOKEN", "").strip()
    if env_token:
        _ACCESS_TOKEN = env_token
    elif _REMOTE_BIND:
        _ACCESS_TOKEN = secrets.token_urlsafe(24)
    else:
        _ACCESS_TOKEN = None

    _load_catalog()
    if _STATE["error"]:
        print(f"警告: 产品目录加载失败（{_STATE['error']}）")
        print("请确认当前 Python 能 import soinsight（需要 PyYAML，且 src/ 存在）。")
    try:
        recovered = _recover_interrupted_runs()
        if recovered:
            print(f"已将 {recovered} 个上次中断的运行实例标记为失败")
        _prune_results()
    except Exception as exc:  # 清理失败不应阻止服务启动
        print(f"警告: 启动恢复/清理失败: {exc}")

    server = None
    for candidate in range(port, port + 20):
        try:
            server = _ConsoleHTTPServer((host, candidate), Handler)
            break
        except OSError:
            continue
    if server is None:
        print(f"错误: 端口 {port}-{port + 19} 均被占用，请用 --port 换一个。")
        return 1
    server.daemon_threads = True

    url = f"http://{host}:{server.server_address[1]}"
    analyzer_count = len(_STATE["analyzer_ids"])
    print("SOInsight Web 控制台")
    print(f"  版本        {__version__}")
    print(f"  项目目录    {REPO_ROOT}")
    print(f"  Python      {platform.python_version()} ({sys.executable})")
    print(f"  已注册能力  {analyzer_count} 个 Analyzer")
    print(f"  地址        {url}")
    browser_url = url
    if _ACCESS_TOKEN:
        source = "来自 SOINSIGHT_WEB_TOKEN" if env_token else "已自动生成"
        print(f"  访问令牌    {_ACCESS_TOKEN}（{source}）")
        browser_url = f"{url}/?token={_ACCESS_TOKEN}"
        print(f"  首次访问    {browser_url}")
    bind_note = f"绑定 0.0.0.0（云端 PORT={env_port}）" if env_port else "仅绑定 127.0.0.1"
    print(f"  说明        {bind_note}；停止服务请按 Ctrl+C")
    print()

    if open_browser:
        threading.Thread(
            target=lambda: (time.sleep(0.6), webbrowser.open(browser_url)),
            daemon=True,
        ).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止。")
    finally:
        server.server_close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="SOInsight Web 控制台本地服务器（默认只绑定 127.0.0.1）"
    )
    parser.add_argument("--host", default="127.0.0.1", help="绑定地址（默认 127.0.0.1；检测到 PORT 环境变量时自动改为 0.0.0.0）")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="起始端口（默认 8765；被 PORT 环境变量覆盖）")
    parser.add_argument("--timeout", type=int, default=180, help="单次分析超时秒数（默认 180）")
    parser.add_argument("--no-open", action="store_true", help="不自动打开浏览器")
    args = parser.parse_args(argv)

    return run_console(
        args.host,
        args.port,
        timeout=args.timeout,
        open_browser=not args.no_open,
    )


if __name__ == "__main__":
    raise SystemExit(main())
