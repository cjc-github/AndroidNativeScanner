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
    GET  /api/presets       预置分析脚本列表（.soinsight/presets/*.json）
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
                             project_id=<id>&task_name=任务名   可选，指定后结果写入 SQLite
                             目标二选一：查询参数 path=<绝对路径>，
                             或请求体直接传文件字节并带 X-Filename 头。
                           返回 {ok, exit_code, command, duration_ms, payload,
                           task?}（task 为数据库中的任务记录）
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
import gzip
import hashlib
import json
import os
import platform
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import webbrowser
from datetime import date, datetime, timedelta
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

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
SAMPLE_SUFFIXES = {".so", ".elf", ".o", ".dylib"}

ANALYSIS_TIMEOUT = 180
_ANALYSIS_LOCK = threading.Lock()

# 分析结果的落盘目录。full-scan 的 JSON 可达数 MB，整块回传给浏览器再由
# 前端渲染既慢又卡，所以服务端写盘、只把路径回给页面。
REPORTS_DIR = REPO_ROOT / "reports"
MAX_REPORTS_KEPT = 20
# 同一秒内并发落盘时最多尝试的序号数，超过即放弃（防御性上限，正常远达不到）
MAX_REPORT_SERIAL_TRIES = 1000
_REPORTS_LOCK = threading.Lock()

# 项目和任务的持久化：SQLite 单文件数据库。可由 SOINSIGHT_WEB_DB 环境变量覆盖
# （测试用临时库），默认为 .soinsight/web.db（.soinsight/ 已在 .gitignore 中）。
DB_PATH = Path(os.environ.get("SOINSIGHT_WEB_DB") or (REPO_ROOT / ".soinsight" / "web.db"))

# 预置分析脚本：把一组勾选的分析项（外加组合扫描开关）存成一个 JSON 文件，
# 下次在「分析能力」里选中该文件即可一次性套用。同样支持环境变量覆盖（测试用）。
PRESETS_DIR = Path(
    os.environ.get("SOINSIGHT_WEB_PRESETS") or (REPO_ROOT / ".soinsight" / "presets")
)
MAX_PRESETS_KEPT = 200
MAX_PROJECT_VERSION_LEN = 10
_PRESET_NAME_RE = re.compile(r"^[\w][\w .\-]{0,59}$")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
-- 项目名唯一索引不放在这里：旧库可能带着重名数据，要先迁移去重再建索引
--（见 _migrate_projects_unique_name）。
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'success',
    target_name TEXT NOT NULL DEFAULT '',
    target_path TEXT NOT NULL DEFAULT '',
    target_sha256 TEXT,
    target_size INTEGER,
    mode TEXT NOT NULL DEFAULT 'multi',
    capabilities TEXT NOT NULL DEFAULT '[]',
    modules TEXT NOT NULL DEFAULT '',
    command TEXT,
    exit_code INTEGER,
    duration_ms INTEGER,
    analyzer_count INTEGER NOT NULL DEFAULT 0,
    finding_count INTEGER NOT NULL DEFAULT 0,
    severity_counts TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    result_json TEXT NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
-- 实例 = 任务的一次实际运行：任务保存「分析什么」，实例保存「这次跑出来的结果」。
-- 每次运行都会在任务下追加一条实例，序号从 1 开始按任务内递增。
CREATE TABLE IF NOT EXISTS task_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'success',
    target_name TEXT NOT NULL DEFAULT '',
    target_path TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT 'multi',
    capabilities TEXT NOT NULL DEFAULT '[]',
    modules TEXT NOT NULL DEFAULT '',
    command TEXT,
    exit_code INTEGER,
    duration_ms INTEGER,
    analyzer_count INTEGER NOT NULL DEFAULT 0,
    finding_count INTEGER NOT NULL DEFAULT 0,
    severity_counts TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    result_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_task_runs_task ON task_runs(task_id);
CREATE INDEX IF NOT EXISTS idx_tasks_project ON tasks(project_id);
CREATE INDEX IF NOT EXISTS idx_tasks_created ON tasks(created_at);
"""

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
        _migrate_schema(conn)
        yield conn
        conn.commit()
    finally:
        conn.close()


# 早期版本建库时 tasks 表还没有 description 列（任务描述）。
# CREATE TABLE IF NOT EXISTS 不会给已存在的表补列，所以单独做一次轻量迁移。
_MIGRATIONS = (
    ("projects", "version", "TEXT NOT NULL DEFAULT ''"),
    ("tasks", "description", "TEXT NOT NULL DEFAULT ''"),
    ("tasks", "severity_counts", "TEXT NOT NULL DEFAULT ''"),
    ("tasks", "error_message", "TEXT NOT NULL DEFAULT ''"),
)

# 与 core.models.status.Severity 的取值保持一致；总览页按这个顺序展示。
_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _migrate_schema(conn) -> None:
    for table, column, spec in _MIGRATIONS:
        columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in columns:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {spec}")
    _migrate_projects_unique_name(conn)


def _migrate_projects_unique_name(conn) -> None:
    """项目名唯一约束：SQLite 不能直接给已存在的列加 UNIQUE，重建表。

    旧库里可能已经有重名项目（此前不限制），重建时给重复的名字追加
    「 #2」「 #3」后缀，保证迁移本身一定能成功。
    """
    index_sql = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='index' AND name='idx_projects_name'"
    ).fetchone()
    if index_sql is not None:
        return
    rows = conn.execute("SELECT id, name FROM projects ORDER BY id").fetchall()
    seen: dict[str, int] = {}
    renames: list[tuple[str, int]] = []
    for row in rows:
        name = row["name"]
        if name in seen:
            seen[name] += 1
            renames.append((f"{name} #{seen[name]}", row["id"]))
        else:
            seen[name] = 1
    conn.execute("PRAGMA foreign_keys=OFF")
    try:
        conn.execute("BEGIN")
        conn.execute(
            """
            CREATE TABLE projects_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                version TEXT NOT NULL DEFAULT '',
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        if rows:
            # 先按新名字写满临时表，再原表换名，避免中途出现无约束状态
            conn.execute(
                "INSERT INTO projects_new(id, name, description, version, created_at, updated_at) "
                "SELECT id, name, description, version, created_at, updated_at FROM projects"
            )
        for new_name, pid in renames:
            conn.execute("UPDATE projects_new SET name = ? WHERE id = ?", (new_name, pid))
        conn.execute("DROP TABLE projects")
        conn.execute("ALTER TABLE projects_new RENAME TO projects")
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_projects_name ON projects(name)"
        )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.execute("PRAGMA foreign_keys=ON")


def _json_list(value: str | None) -> list:
    """解析 JSON 数组；解析失败（如空串）返回空列表。"""
    try:
        parsed = json.loads(value or "[]")
        return parsed if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


def _caps_list(value: str | None) -> list:
    """解析任务/实例的 capabilities 列。

    tasks.capabilities 存的是逗号分隔的 CSV（历史格式，保持兼容），
    task_runs.capabilities 同样存 CSV；JSON 数组格式也兼容。
    """
    if not value:
        return []
    stripped = value.strip()
    if stripped.startswith("["):
        parsed = _json_list(stripped)
        return [str(item) for item in parsed if item]
    return [item.strip() for item in stripped.split(",") if item.strip()]


def _empty_severity_counts() -> dict[str, int]:
    return {key: 0 for key in _SEVERITY_ORDER}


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


def _parse_severity_counts(raw: str | None) -> dict[str, int] | None:
    try:
        parsed = json.loads(raw or "")
    except (TypeError, ValueError):
        return None
    if not isinstance(parsed, dict):
        return None
    counts = _empty_severity_counts()
    for key in _SEVERITY_ORDER:
        value = parsed.get(key, 0)
        try:
            counts[key] = max(0, int(value))
        except (TypeError, ValueError):
            counts[key] = 0
    return counts


def _legacy_result_parts(row) -> tuple[dict[str, int], str]:
    """Severity counts and error message for tasks created before the
    aggregation columns existed. Parsing the full result is the fallback."""
    raw = row["legacy_json"] if "legacy_json" in row.keys() else None
    if not raw:
        return _empty_severity_counts(), ""
    try:
        envelope = json.loads(raw)
    except (TypeError, ValueError):
        return _empty_severity_counts(), ""
    if not isinstance(envelope, dict):
        return _empty_severity_counts(), ""
    payload = envelope.get("payload")
    result = payload.get("result") if isinstance(payload, dict) else None
    findings = result.get("findings") if isinstance(result, dict) else None
    error = envelope.get("error")
    return (
        _severity_counts_from_findings(findings),
        error if isinstance(error, str) else "",
    )


def _normalize_project_version(value: str | None) -> str:
    version = (value or "").strip()
    if not version:
        raise ValueError("项目版本不能为空")
    if len(version) > MAX_PROJECT_VERSION_LEN:
        raise ValueError(f"项目版本最长 {MAX_PROJECT_VERSION_LEN} 个字符")
    return version


def _project_dict(conn, row) -> dict:
    task_count = row["task_count"] if "task_count" in row.keys() else conn.execute(
        "SELECT COUNT(*) FROM tasks WHERE project_id = ?", (row["id"],)
    ).fetchone()[0]
    return {
        "id": row["id"],
        "name": row["name"],
        "description": row["description"],
        "version": row["version"] if "version" in row.keys() else "",
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "task_count": task_count,
    }


def _create_project(
    name: str, description: str = "", version: str = ""
) -> dict | None:
    """创建项目。名称是唯一标识，重名直接拒绝（DUP_PROJECT_NAME）。"""
    normalized_version = _normalize_project_version(version)
    now = time.time()
    with _db_conn() as conn:
        clash = conn.execute(
            "SELECT id FROM projects WHERE name = ?", (name,)
        ).fetchone()
        if clash is not None:
            return None
        cursor = conn.execute(
            "INSERT INTO projects(name, description, version, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (name, description, normalized_version, now, now),
        )
        row = conn.execute(
            "SELECT * FROM projects WHERE id = ?", (cursor.lastrowid,)
        ).fetchone()
        return _project_dict(conn, row)


def _list_projects() -> list[dict]:
    with _db_conn() as conn:
        rows = conn.execute(
            """
            SELECT p.*, (SELECT COUNT(*) FROM tasks t WHERE t.project_id = p.id) AS task_count
            FROM projects p ORDER BY p.created_at DESC, p.id DESC
            """
        ).fetchall()
        return [_project_dict(conn, row) for row in rows]


def _get_project(project_id: int) -> dict | None:
    with _db_conn() as conn:
        row = conn.execute(
            """
            SELECT p.*, (SELECT COUNT(*) FROM tasks t WHERE t.project_id = p.id) AS task_count
            FROM projects p WHERE p.id = ?
            """, (project_id,)
        ).fetchone()
        return _project_dict(conn, row) if row else None


def _delete_project(project_id: int) -> bool:
    with _db_conn() as conn:
        cursor = conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
        return cursor.rowcount > 0


def _update_project(
    project_id: int,
    name: str | None,
    description: str | None,
    version: str | None = None,
) -> dict | None:
    """Update a project's name/description/version. ``None`` means "leave as is"."""
    with _db_conn() as conn:
        row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        if row is None:
            return None
        new_name = row["name"] if name is None else name.strip() or row["name"]
        if (
            name is not None
            and new_name != row["name"]
            and conn.execute(
                "SELECT id FROM projects WHERE name = ? AND id != ?",
                (new_name, project_id),
            ).fetchone()
        ):
            return None
        new_desc = row["description"] if description is None else description.strip()
        new_version = (
            row["version"]
            if version is None
            else _normalize_project_version(version)
        )
        conn.execute(
            "UPDATE projects SET name = ?, description = ?, version = ?, updated_at = ? "
            "WHERE id = ?",
            (new_name, new_desc, new_version, time.time(), project_id),
        )
        row = conn.execute(
            """
            SELECT p.*, (SELECT COUNT(*) FROM tasks t WHERE t.project_id = p.id) AS task_count
            FROM projects p WHERE p.id = ?
            """,
            (project_id,),
        ).fetchone()
        return _project_dict(conn, row)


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
    with _db_conn() as conn:
        row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if row is None:
            return None
        new_name = row["name"] if name is None else name.strip() or row["name"]
        new_desc = row["description"] if description is None else description.strip()
        new_mode = row["mode"] if mode is None else (mode if mode in ("single", "multi", "scan") else row["mode"])
        new_caps = (
            row["capabilities"]
            if capabilities is None
            else ",".join(item for item in capabilities if item)
        )
        new_modules = row["modules"] if modules is None else modules.strip()
        conn.execute(
            """
            UPDATE tasks SET name = ?, description = ?, mode = ?, capabilities = ?,
                modules = ?, updated_at = ? WHERE id = ?
            """,
            (new_name, new_desc, new_mode, new_caps, new_modules, time.time(), task_id),
        )
        row = conn.execute(
            """
            SELECT t.*, p.name AS project_name FROM tasks t
            LEFT JOIN projects p ON p.id = t.project_id WHERE t.id = ?
            """,
            (task_id,),
        ).fetchone()
        return _task_dict(row)


def _list_task_runs(task_id: int) -> list[dict]:
    """任务下的全部实例，按序号倒序（最新的在前）。"""
    with _db_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM task_runs WHERE task_id = ? ORDER BY seq DESC, id DESC",
            (task_id,),
        ).fetchall()
        return [_run_dict(row) for row in rows]


def _get_task_run(run_id: int) -> dict | None:
    """实例详情（含完整分析结果），用于回放某一次运行。"""
    with _db_conn() as conn:
        row = conn.execute(
            """
            SELECT r.*, t.name AS task_name, t.project_id, p.name AS project_name
            FROM task_runs r
            JOIN tasks t ON t.id = r.task_id
            LEFT JOIN projects p ON p.id = t.project_id
            WHERE r.id = ?
            """,
            (run_id,),
        ).fetchone()
        if row is None:
            return None
        run = _run_dict(row)
        run["task_name"] = row["task_name"]
        run["project_id"] = row["project_id"]
        run["project_name"] = row["project_name"]
        try:
            run["result"] = json.loads(row["result_json"] or "null")
        except (TypeError, ValueError):
            run["result"] = None
        return run


def _delete_task_run(run_id: int) -> bool:
    with _db_conn() as conn:
        cursor = conn.execute("DELETE FROM task_runs WHERE id = ?", (run_id,))
        return cursor.rowcount > 0


def _task_dict(row, extra: dict | None = None) -> dict:
    task = {
        "id": row["id"],
        "project_id": row["project_id"],
        "project_name": row["project_name"] if "project_name" in row.keys() else None,
        "name": row["name"],
        "description": row["description"] if "description" in row.keys() else "",
        "status": row["status"],
        "target_name": row["target_name"],
        "target_path": row["target_path"],
        "target_sha256": row["target_sha256"],
        "target_size": row["target_size"],
        "mode": row["mode"],
        "capabilities": _caps_list(row["capabilities"]),
        "modules": row["modules"],
        "command": _json_list(row["command"]),
        "exit_code": row["exit_code"],
        "duration_ms": row["duration_ms"],
        "analyzer_count": row["analyzer_count"],
        "finding_count": row["finding_count"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }
    if extra:
        task.update(extra)
    return task


def _run_dict(row) -> dict:
    return {
        "id": row["id"],
        "task_id": row["task_id"],
        "seq": row["seq"],
        "status": row["status"],
        "target_name": row["target_name"],
        "target_path": row["target_path"],
        "mode": row["mode"],
        "capabilities": _caps_list(row["capabilities"]),
        "modules": row["modules"],
        "command": _json_list(row["command"]),
        "exit_code": row["exit_code"],
        "duration_ms": row["duration_ms"],
        "analyzer_count": row["analyzer_count"],
        "finding_count": row["finding_count"],
        "created_at": row["created_at"],
    }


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

    任务是配置容器（同项目下同名任务会被复用），实例（task_runs）记录
    这次运行的完整结果。返回的任务 dict 额外带 ``run``（本次实例）、
    ``run_seq``（实例序号）与 ``run_count``（实例总数）。
    """
    if _get_project(project_id) is None:
        return None
    payload = data.get("payload") if isinstance(data, dict) else None
    result = (payload or {}).get("result") if isinstance(payload, dict) else None
    target = result.get("target") if isinstance(result, dict) and isinstance(result.get("target"), dict) else {}
    results = result.get("results") if isinstance(result, dict) and isinstance(result.get("results"), dict) else {}
    findings = result.get("findings") if isinstance(result, dict) else []
    if not isinstance(findings, list):
        findings = []
    name = task_name.strip() or f"{target_name or '任务'}·{time.strftime('%Y-%m-%d %H:%M:%S')}"
    now = time.time()
    joined_caps = ",".join(capabilities)
    result_json = json.dumps(_without_report(data), ensure_ascii=False)
    status = "success" if data.get("ok") else "error"
    error_message = data.get("error")
    if not isinstance(error_message, str):
        error_message = ""
    with _db_conn() as conn:
        # 同项目下同名任务复用为配置容器：更新目标/配置摘要，结果写到新实例
        existing = conn.execute(
            "SELECT id FROM tasks WHERE project_id = ? AND name = ? ORDER BY id LIMIT 1",
            (project_id, name),
        ).fetchone()
        if existing is not None:
            task_id = existing["id"]
            conn.execute(
                """
                UPDATE tasks SET status = ?, target_name = ?, target_path = ?, target_sha256 = ?,
                    target_size = ?, mode = ?, capabilities = ?, modules = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    status,
                    target_name or target.get("name") or "",
                    target_path or target.get("path") or "",
                    target.get("sha256"),
                    target.get("size"),
                    mode,
                    joined_caps,
                    modules,
                    now,
                    task_id,
                ),
            )
        else:
            cursor = conn.execute(
                """
                INSERT INTO tasks (
                    project_id, name, description, status, target_name, target_path,
                    target_sha256, target_size, mode, capabilities, modules,
                    result_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project_id,
                    name,
                    description,
                    status,
                    target_name or target.get("name") or "",
                    target_path or target.get("path") or "",
                    target.get("sha256"),
                    target.get("size"),
                    mode,
                    joined_caps,
                    modules,
                    "{}",
                    now,
                    now,
                ),
            )
            task_id = cursor.lastrowid
        seq_row = conn.execute(
            "SELECT COALESCE(MAX(seq), 0) + 1 AS next FROM task_runs WHERE task_id = ?",
            (task_id,),
        ).fetchone()
        seq = int(seq_row["next"])
        run_cursor = conn.execute(
            """
            INSERT INTO task_runs (
                task_id, seq, status, target_name, target_path, mode, capabilities, modules,
                command, exit_code, duration_ms, analyzer_count, finding_count,
                severity_counts, error_message, result_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                task_id,
                seq,
                status,
                target_name or target.get("name") or "",
                target_path or target.get("path") or "",
                mode,
                joined_caps,
                modules,
                json.dumps(data.get("command") or [], ensure_ascii=False),
                data.get("exit_code"),
                data.get("duration_ms"),
                len(results),
                len(findings),
                json.dumps(_severity_counts_from_findings(findings), ensure_ascii=False),
                error_message,
                result_json,
                now,
            ),
        )
        run_row = conn.execute(
            "SELECT * FROM task_runs WHERE id = ?", (run_cursor.lastrowid,)
        ).fetchone()
        # 任务上的聚合列保留最近一次实例的摘要：旧视图（总览/任务管理）直接读它们
        conn.execute(
            """
            UPDATE tasks SET command = ?, exit_code = ?, duration_ms = ?, analyzer_count = ?,
                finding_count = ?, severity_counts = ?, error_message = ?, result_json = ?
            WHERE id = ?
            """,
            (
                json.dumps(data.get("command") or [], ensure_ascii=False),
                data.get("exit_code"),
                data.get("duration_ms"),
                len(results),
                len(findings),
                json.dumps(_severity_counts_from_findings(findings), ensure_ascii=False),
                error_message,
                result_json,
                task_id,
            ),
        )
        row = conn.execute(
            """
            SELECT t.*, p.name AS project_name FROM tasks t
            LEFT JOIN projects p ON p.id = t.project_id WHERE t.id = ?
            """, (task_id,)
        ).fetchone()
        task = _task_dict(row)
        task["run"] = _run_dict(run_row)
        task["run_seq"] = seq
        task["run_count"] = conn.execute(
            "SELECT COUNT(*) FROM task_runs WHERE task_id = ?", (task_id,)
        ).fetchone()[0]
        return task


def _create_running_run(task_id: int) -> dict | None:
    """异步运行入口：立即插入一条 status=running 的实例并返回。

    后台线程执行完毕后由 _finish_task_run 回填状态与结果。
    """
    now = time.time()
    with _db_conn() as conn:
        task = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task is None:
            return None
        seq_row = conn.execute(
            "SELECT COALESCE(MAX(seq), 0) + 1 AS next FROM task_runs WHERE task_id = ?",
            (task_id,),
        ).fetchone()
        seq = int(seq_row["next"])
        cursor = conn.execute(
            """
            INSERT INTO task_runs (
                task_id, seq, status, target_name, target_path, mode, capabilities, modules,
                result_json, created_at
            ) VALUES (?, ?, 'running', ?, ?, ?, ?, ?, '{}', ?)
            """,
            (
                task_id,
                seq,
                task["target_name"],
                task["target_path"],
                task["mode"],
                task["capabilities"],
                task["modules"],
                now,
            ),
        )
        row = conn.execute("SELECT * FROM task_runs WHERE id = ?", (cursor.lastrowid,)).fetchone()
        conn.execute(
            "UPDATE tasks SET status = 'running', updated_at = ? WHERE id = ?",
            (now, task_id),
        )
        return _run_dict(row)


def _finish_task_run(run_id: int, data: dict) -> None:
    """异步运行完成：把结果回填到 running 实例，并刷新任务聚合列。"""
    payload = data.get("payload") if isinstance(data, dict) else None
    result = (payload or {}).get("result") if isinstance(payload, dict) else None
    results = result.get("results") if isinstance(result, dict) and isinstance(result.get("results"), dict) else {}
    findings = result.get("findings") if isinstance(result, dict) else []
    if not isinstance(findings, list):
        findings = []
    status = "success" if data.get("ok") else "error"
    error_message = data.get("error")
    if not isinstance(error_message, str):
        error_message = ""
    now = time.time()
    with _db_conn() as conn:
        run = conn.execute("SELECT * FROM task_runs WHERE id = ?", (run_id,)).fetchone()
        if run is None:
            return
        conn.execute(
            """
            UPDATE task_runs SET status = ?, command = ?, exit_code = ?, duration_ms = ?,
                analyzer_count = ?, finding_count = ?, severity_counts = ?,
                error_message = ?, result_json = ?
            WHERE id = ?
            """,
            (
                status,
                json.dumps(data.get("command") or [], ensure_ascii=False),
                data.get("exit_code"),
                data.get("duration_ms"),
                len(results),
                len(findings),
                json.dumps(_severity_counts_from_findings(findings), ensure_ascii=False),
                error_message,
                json.dumps(_without_report(data), ensure_ascii=False),
                run_id,
            ),
        )
        # 任务聚合列跟随最近一次实例；running 实例结束时任务也回到终态
        conn.execute(
            """
            UPDATE tasks SET status = ?, command = ?, exit_code = ?, duration_ms = ?,
                analyzer_count = ?, finding_count = ?, severity_counts = ?,
                error_message = ?, result_json = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                status,
                json.dumps(data.get("command") or [], ensure_ascii=False),
                data.get("exit_code"),
                data.get("duration_ms"),
                len(results),
                len(findings),
                json.dumps(_severity_counts_from_findings(findings), ensure_ascii=False),
                error_message,
                json.dumps(_without_report(data), ensure_ascii=False),
                now,
                run["task_id"],
            ),
        )


def _list_tasks(project_id: int | None = None) -> list[dict]:
    sql = """
        SELECT t.*, p.name AS project_name,
            (SELECT COUNT(*) FROM task_runs r WHERE r.task_id = t.id) AS run_count
        FROM tasks t
        LEFT JOIN projects p ON p.id = t.project_id
    """
    params: tuple = ()
    if project_id is not None:
        sql += " WHERE t.project_id = ?"
        params = (project_id,)
    sql += " ORDER BY t.created_at DESC, t.id DESC"
    with _db_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
        return [_task_dict(row, extra={"run_count": row["run_count"]}) for row in rows]


def _get_task(task_id: int) -> dict | None:
    with _db_conn() as conn:
        row = conn.execute(
            """
            SELECT t.*, p.name AS project_name FROM tasks t
            LEFT JOIN projects p ON p.id = t.project_id WHERE t.id = ?
            """, (task_id,)
        ).fetchone()
        if row is None:
            return None
        task = _task_dict(row)
        try:
            task["result"] = json.loads(row["result_json"] or "null")
        except (TypeError, ValueError):
            task["result"] = None
        return task


def _delete_task(task_id: int) -> bool:
    with _db_conn() as conn:
        cursor = conn.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
        return cursor.rowcount > 0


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
    """Running/queued analyses. Only one analysis can hold the execution
    slot, so every other unfinished job is waiting for it."""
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
    analysis = _analysis_in_flight()
    if analysis is not None:
        running.append(analysis)
        active_jobs.append(analysis)
    active_jobs.sort(key=lambda item: item.get("started") or 0)
    return {"running": len(running), "queued": len(queued), "active": active_jobs}


def _overview_payload() -> dict:
    """Aggregate everything the overview page needs in one round trip."""
    with _db_conn() as conn:
        project_rows = conn.execute(
            "SELECT id, name, description, created_at FROM projects"
        ).fetchall()
        task_rows = conn.execute(
            """
            SELECT t.id, t.project_id, t.name, t.status, t.target_name,
                   t.duration_ms, t.finding_count, t.severity_counts,
                   t.error_message, t.created_at,
                   p.name AS project_name,
                   CASE WHEN t.severity_counts = ''
                             OR (t.status != 'success' AND t.error_message = '')
                        THEN t.result_json ELSE '' END AS legacy_json
            FROM tasks t
            LEFT JOIN projects p ON p.id = t.project_id
            ORDER BY t.created_at DESC, t.id DESC
            """
        ).fetchall()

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

        severity = _parse_severity_counts(row["severity_counts"])
        error_message = (row["error_message"] or "").strip()
        if severity is None or (not ok and not error_message):
            legacy_severity, legacy_error = _legacy_result_parts(row)
            if severity is None:
                severity = legacy_severity
            if not error_message:
                error_message = legacy_error.strip()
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
_RUN_STATE: dict[str, object] = {"proc": None, "cancelled": False}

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
    directory = Path(PRESETS_DIR)
    if not directory.is_dir():
        return []
    presets = []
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
    return presets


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


def _kill(process: subprocess.Popen) -> None:
    """Terminate a child process, tolerating one that already exited.

    Deliberately does *not* call ``communicate()``: the analysis thread owns
    the pipes, and two threads reaping the same process would race. Killing is
    enough — the waiting ``communicate(timeout=...)`` returns right after.
    """
    try:
        process.kill()
    except OSError:
        pass


def request_cancel() -> bool:
    """Ask the in-flight analysis to stop. Returns True if something was running."""
    with _RUN_LOCK:
        process = _RUN_STATE["proc"]
        if process is None:
            return False
        _RUN_STATE["cancelled"] = True
    _kill(process)  # type: ignore[arg-type]
    return True


def _save_report(payload: object, target_name: str) -> dict:
    """Persist one analysis payload to ``reports/`` and describe it.

    Returns ``{"path", "name", "size", "url"}`` on success, or
    ``{"error": ...}`` when the write fails. A failed write must never fail
    the analysis itself: the caller still returns the payload.
    """
    try:
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return {"error": f"无法创建 reports 目录: {exc}"}

    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(target_name).stem or "target")
    stamp = time.strftime("%Y%m%d-%H%M%S")
    # 同秒内多次运行靠序号区分。检查与写入必须是原子的：并发请求若都用
    # exists() 判断再 write，会同时判定"不存在"而互相覆盖，所以这里用
    # O_CREAT|O_EXCL 原子创建——文件已存在时 open 直接失败，再递增序号重试。
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False, indent=2)
    data = text.encode("utf-8")
    name = None
    path = None
    for serial in range(MAX_REPORT_SERIAL_TRIES):
        suffix = f"-{serial}" if serial else ""
        name = f"{stem}-{stamp}{suffix}.json"
        path = REPORTS_DIR / name
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        except FileExistsError:
            continue
        except OSError as exc:
            return {"error": f"写入报告失败: {exc}"}
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
        except OSError as exc:
            return {"error": f"写入报告失败: {exc}"}
        break
    else:
        return {"error": f"写入报告失败: 无法为 {stem}-{stamp} 生成唯一文件名"}


    _prune_reports()
    return {
        "path": str(path),
        "name": name,
        "size": path.stat().st_size,
        "url": f"/api/report?name={name}",
    }


def _prune_reports() -> None:
    """Keep only the newest MAX_REPORTS_KEPT reports."""
    with _REPORTS_LOCK:
        try:
            files = sorted(
                (p for p in REPORTS_DIR.glob("*.json") if p.is_file()),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
        except OSError:
            return
        for stale in files[MAX_REPORTS_KEPT:]:
            try:
                stale.unlink()
            except OSError:
                pass


def _report_path(name: str) -> Path | None:
    """Resolve a report filename inside REPORTS_DIR, or None if unsafe."""
    # 只接受纯文件名：任何路径分隔符或父目录引用都拒绝，防止越权读取
    if not re.fullmatch(r"[A-Za-z0-9._-]+\.json", name or ""):
        return None
    candidate = (REPORTS_DIR / name).resolve()
    try:
        candidate.relative_to(REPORTS_DIR.resolve())
    except ValueError:
        return None
    return candidate if candidate.is_file() else None


def _directory_has_files(
    root: Path,
    include: tuple[str, ...] = (),
    exclude: tuple[str, ...] = (),
) -> bool:
    """Whether the directory holds a file that survives the filters.

    The expansion itself is the CLI's job; this only answers the question
    early, so an empty selection gets a clear message instead of a
    confusing subprocess error.
    """
    from soinsight.application.target_resolver import TargetResolver

    try:
        targets = TargetResolver().resolve_many(
            [root], include=include, exclude=exclude
        )
    except Exception:
        return False
    return bool(targets)


def _run_analysis(
    mode: str,
    capability: str,
    modules: str,
    target: Path,
    capabilities: tuple[str, ...] = (),
    extra_targets: tuple[Path, ...] = (),
    include: tuple[str, ...] = (),
    exclude: tuple[str, ...] = (),
) -> dict:
    """Run one analysis in a subprocess and return the parsed JSON payload.

    ``extra_targets`` turns the run into a batch: the CLI receives several
    targets and scans each of them, so a directory can be analyzed in one
    request.
    """
    argv = [sys.executable, "-m", "soinsight"]
    targets = [str(target), *(str(item) for item in extra_targets)]
    if mode == "scan":
        argv += ["scan", *targets, "--module-available", modules]
    elif mode == "multi":
        argv += ["scan", *targets, "--enable", ",".join(capabilities)]
    else:
        # A single capability command takes exactly one target, so a batch
        # is only meaningful for the composed scans.
        argv += capability.split(".") + [str(target)]
    for pattern in include:
        argv += ["--include", pattern]
    for pattern in exclude:
        argv += ["--exclude", pattern]
    argv += ["--format", "json", "--no-cache", "--quiet"]

    env = _transform_env()

    started = time.perf_counter()
    with _RUN_LOCK:
        _RUN_STATE["cancelled"] = False
    try:
        process = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            cwd=str(REPO_ROOT),
        )
    except OSError as exc:  # pragma: no cover - 环境相关
        return {
            "ok": False,
            "error": f"无法启动分析子进程: {exc}",
            "command": argv,
            "exit_code": None,
            "duration_ms": int((time.perf_counter() - started) * 1000),
            "payload": None,
            "stderr_tail": "",
        }

    with _RUN_LOCK:
        _RUN_STATE["proc"] = process
    try:
        while True:
            try:
                stdout, stderr = process.communicate(timeout=0.2)
                break
            except subprocess.TimeoutExpired:
                if time.perf_counter() - started <= ANALYSIS_TIMEOUT:
                    continue
                _kill(process)
                process.communicate()      # 只在本线程收尾，避免与取消请求抢管道
                return {
                    "ok": False,
                    "error": f"分析超时（超过 {ANALYSIS_TIMEOUT} 秒）",
                    "command": argv,
                    "exit_code": None,
                    "duration_ms": int((time.perf_counter() - started) * 1000),
                    "payload": None,
                    "stderr_tail": "",
                }
    finally:
        with _RUN_LOCK:
            _RUN_STATE["proc"] = None
            cancelled = bool(_RUN_STATE["cancelled"])
            _RUN_STATE["cancelled"] = False

    duration_ms = int((time.perf_counter() - started) * 1000)
    stdout = stdout or ""
    payload = None
    parse_error = None
    try:
        payload = json.loads(stdout) if stdout.strip() else None
    except json.JSONDecodeError as exc:
        parse_error = f"CLI 输出不是有效 JSON: {exc}"
    # 取消后如果子进程其实已经把完整结果写完，就照常返回结果，别丢掉已完成的分析
    if cancelled and payload is None:
        return {
            "ok": False,
            "error": "分析已取消",
            "command": argv,
            "exit_code": process.returncode,
            "duration_ms": duration_ms,
            "payload": None,
            "stderr_tail": "",
        }
    if payload is None and parse_error is None:
        stderr_text = stderr or ""
        if "ModuleNotFoundError" in stderr_text:
            parse_error = (
                "分析子进程缺少依赖（子进程使用 "
                f"{sys.executable}）。请用安装了项目依赖的 Python 运行本服务，"
                "例如项目虚拟环境：backend\\.venv\\Scripts\\python backend\\server.py"
            )
        else:
            parse_error = f"CLI 未产生 JSON 输出（退出码 {process.returncode}）"
    # 结果落盘，页面只拿路径；写入失败不影响分析本身
    report = _save_report(stdout if payload is not None else None, target.name)
    return {
        # A non-zero exit code with a valid payload is still a real analysis
        # result (e.g. an analyzer reporting FAILED); the page renders it.
        "ok": payload is not None,
        "error": parse_error,
        "command": argv,
        "exit_code": process.returncode,
        "duration_ms": duration_ms,
        "payload": payload,
        "report": report,
        "stdout_tail": stdout[-4000:] if parse_error else "",
        "stderr_tail": (stderr or "")[-2000:],
    }


def _now_stamp() -> str:
    return time.strftime("%H:%M:%S")


def _job_log(job: dict, text: str) -> None:
    with _JOBS_LOCK:
        job["lines"].append({"t": _now_stamp(), "text": text})


def _prune_jobs() -> None:
    """Keep at most MAX_JOBS_KEPT jobs, evicting only finished ones.

    A job that is still running must never be evicted: its worker thread
    holds ``_ANALYSIS_LOCK`` and owns the upload temp file, so dropping its
    record would leave an orphaned thread and a temp file nobody unlinks.
    When every job is still running the dict is allowed to exceed the cap
    temporarily; they get pruned as they finish.
    """
    with _JOBS_LOCK:
        overflow = len(_JOBS) - MAX_JOBS_KEPT
        if overflow <= 0:
            return
        finished = sorted(
            (key for key in _JOBS if _JOBS[key].get("done")),
            key=lambda key: _JOBS[key]["started"],
        )
        for key in finished[:overflow]:
            _JOBS.pop(key, None)


def _finish_job(job: dict, **fields: object) -> None:
    with _JOBS_LOCK:
        job.update(fields)
        job["done"] = True
        job["state"] = "done"


def _set_job_state(job: dict, state: str) -> None:
    with _JOBS_LOCK:
        job["state"] = state


def _write_upload(body: bytes, filename: str) -> Path:
    """Persist one uploaded target to a private temp file and return it."""
    suffix = Path(os.path.basename(filename)).suffix
    if not re.fullmatch(r"\.[A-Za-z0-9]{1,8}", suffix):
        suffix = ".so"
    handle, temp_path = tempfile.mkstemp(prefix="soinsight-upload-", suffix=suffix)
    with os.fdopen(handle, "wb") as stream:
        stream.write(body)
    return Path(temp_path)


def _transform_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        part for part in (str(SRC_DIR), env.get("PYTHONPATH")) if part
    )
    env["PYTHONIOENCODING"] = "utf-8"
    # Ensure HOME is set for Path.home() to work in subprocess
    if "HOME" not in env and "USERPROFILE" in env:
        env["HOME"] = env["USERPROFILE"]
    return env


def _start_job(
    target: Path,
    display_name: str,
    cleanup: bool = False,
    project_id: int | None = None,
    task_name: str = "",
) -> dict:
    """Create a background full scan job and return its tracking record."""
    job_id = uuid.uuid4().hex[:12]
    argv = [sys.executable, "-m", "soinsight", "scan", str(target)]
    argv += ["--format", "json", "--no-cache"]
    job = {
        "id": job_id,
        "filename": display_name,
        "target": str(target),
        "cleanup_target": cleanup,
        "project_id": project_id,
        "task_name": task_name,
        "lines": [],
        "started": time.time(),
        "done": False,
        "state": "queued",
        "exit_code": None,
        "duration_ms": None,
        "payload": None,
        "error": None,
        "command": argv,
    }
    with _JOBS_LOCK:
        _JOBS[job_id] = job
    _prune_jobs()
    threading.Thread(
        target=_job_worker, args=(job, target), daemon=True, name=f"soinsight-job-{job_id}"
    ).start()
    return job


def _persist_job_task(job: dict) -> None:
    """Persist a finished background job as a task when it belongs to a project."""
    if not job.get("project_id"):
        return
    payload = job.get("payload")
    envelope = {
        "ok": job.get("error") is None and payload is not None,
        "error": job.get("error"),
        "command": job.get("command"),
        "exit_code": job.get("exit_code"),
        "duration_ms": job.get("duration_ms"),
        "payload": payload,
        "report": None,
    }
    task = _create_task(
        job["project_id"],
        job.get("task_name") or "",
        envelope,
        target_name=job.get("filename") or job.get("target") or "",
        target_path=job.get("target") or "",
        mode="scan",
        capabilities=(),
        modules="basic,advanced,security",
    )
    if task:
        job["task"] = task


def _job_worker(job: dict, target: Path) -> None:
    """Run the CLI scan in the background, streaming stderr into the job log.

    stdout stays on its own pump thread so a hung child process hits the
    overall deadline instead of blocking the worker on ``stdout.read()``.
    """
    started = time.perf_counter()
    try:
        _job_log(job, f"目标: {target.name}（{target.stat().st_size} 字节）")
    except OSError as exc:
        _finish_job(job, error=f"目标文件不可读: {exc}")
        return
    if not _ANALYSIS_LOCK.acquire(timeout=10):
        _finish_job(job, error="已有分析在占用执行槽位，且等待超时")
        return
    _set_job_state(job, "running")
    process = None
    try:
        process = subprocess.Popen(
            job["command"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_transform_env(),
            cwd=str(REPO_ROOT),
        )
        _job_log(job, "子进程已启动，实时进度如下")

        stdout_chunks: list[str] = []

        def _pump_streams(stream, sink) -> None:
            for line in stream:
                text = line.rstrip()
                if text:
                    sink(text)

        pump_out = threading.Thread(
            target=_pump_streams, args=(process.stdout, stdout_chunks.append),
            daemon=True,
        )
        pump_out.start()
        pump_err = threading.Thread(
            target=_pump_streams, args=(process.stderr, lambda text: _job_log(job, text)),
            daemon=True,
        )
        pump_err.start()

        deadline = started + max(5.0, ANALYSIS_TIMEOUT)
        while True:
            if process.poll() is not None:
                break
            if time.perf_counter() > deadline:
                process.kill()
                process.wait(timeout=30)
                _job_log(job, f"分析超时（> {ANALYSIS_TIMEOUT}s），子进程已终止")
                _finish_job(
                    job,
                    error=f"分析超时（超过 {ANALYSIS_TIMEOUT} 秒）",
                    duration_ms=int((time.perf_counter() - started) * 1000),
                )
                return
            pump_out.join(timeout=0.5)
            pump_err.join(timeout=0.0)

        pump_out.join(timeout=30)
        pump_err.join(timeout=30)
        wait_seconds = ANALYSIS_TIMEOUT - (time.perf_counter() - started)
        process.wait(timeout=max(1.0, wait_seconds))
        exit_code = process.returncode
        duration_ms = int((time.perf_counter() - started) * 1000)
        stdout_text = "".join(stdout_chunks)
        _job_log(job, f"分析结束（exit_code={exit_code}，用时 {duration_ms} ms）")

        parse_error = None
        try:
            payload = json.loads(stdout_text) if stdout_text.strip() else None
        except json.JSONDecodeError as exc:
            payload, parse_error = None, f"CLI 输出不是有效 JSON: {exc}"

        if payload is None:
            _job_log(job, f"错误: {parse_error or 'CLI 未产生 JSON 输出'}")
            _finish_job(
                job,
                exit_code=exit_code,
                duration_ms=duration_ms,
                error=parse_error or f"CLI 未产生 JSON 输出（退出码 {exit_code}）",
            )
            return

        _job_log(
            job,
            f"结果 JSON 已生成（{len(json.dumps(payload, ensure_ascii=False)) // 1024} KB），在结果面板中查看",
        )
        envelope_diagnostics = payload.get("diagnostics") if isinstance(payload, dict) else None
        for diagnostic in (envelope_diagnostics or [])[:3]:
            _job_log(
                job,
                f"CLI 诊断: [{diagnostic.get('code')}] {diagnostic.get('message')}",
            )
        _finish_job(job, exit_code=exit_code, duration_ms=duration_ms, payload=payload)
    except Exception as exc:  # pragma: no cover - 环境相关的兜底
        _job_log(job, f"内部错误: {type(exc).__name__}: {exc}")
        _finish_job(job, error=f"任务执行失败: {type(exc).__name__}: {exc}")
    finally:
        if process is not None:
            for stream_obj in (process.stdout, process.stderr):
                try:
                    stream_obj.close()
                except OSError:
                    pass
        _ANALYSIS_LOCK.release()
        _persist_job_task(job)
        if job.get("cleanup_target"):
            try:
                target.unlink()
            except OSError:
                pass


CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".md": "text/plain; charset=utf-8",
}

# 只有文本类资源值得压缩；图片（png/ico）本身已是压缩格式。
_GZIP_SUFFIXES = frozenset({".html", ".css", ".js", ".json", ".svg", ".md"})
# 小于这个体积压缩收益不抵开销，直接原样发送。
_GZIP_MIN_BYTES = 1024

_JOB_LOG_ROUTE = re.compile(r"/api/jobs/([0-9a-f]{12})/log")
_JOB_RESULT_ROUTE = re.compile(r"/api/jobs/([0-9a-f]{12})/result")
_PROJECT_TASKS_ROUTE = re.compile(r"/api/projects/(\d+)/tasks")
_PROJECT_ITEM_ROUTE = re.compile(r"/api/projects/(\d+)")
_TASK_ROUTE = re.compile(r"/api/tasks/(\d+)")
_TASK_RUNS_ROUTE = re.compile(r"/api/tasks/(\d+)/runs")
_TASK_RUN_ACTION_ROUTE = re.compile(r"/api/tasks/(\d+)/run")
_TASK_RUN_ROUTE = re.compile(r"/api/task-runs/(\d+)")
_PRESET_ROUTE = re.compile(r"/api/presets/([A-Za-z0-9._-]{1,80})")

_API_DOCS_FILE = "api-docs.html"


def _openapi_spec() -> dict:
    """OpenAPI 3.0 description of every console HTTP endpoint."""

    def body_response(description: str) -> dict:
        return {
            "description": description,
            "content": {
                "application/json": {
                    "schema": {"type": "object", "additionalProperties": True}
                }
            },
        }

    error_response = {
        "description": "请求错误",
        "content": {
            "application/json": {
                "schema": {"$ref": "#/components/schemas/Error"}
            }
        },
    }

    def query(name: str, description: str, schema: dict | None = None, required: bool = False) -> dict:
        return {
            "name": name,
            "in": "query",
            "required": required,
            "description": description,
            "schema": schema or {"type": "string"},
        }

    def path_param(name: str, description: str, schema: dict | None = None) -> dict:
        return {
            "name": name,
            "in": "path",
            "required": True,
            "description": description,
            "schema": schema or {"type": "string"},
        }

    def operation(
        tag: str,
        summary: str,
        operation_id: str,
        *,
        description: str | None = None,
        parameters: list[dict] | None = None,
        request_body: dict | None = None,
        responses: dict | None = None,
    ) -> dict:
        item: dict = {
            "tags": [tag],
            "summary": summary,
            "operationId": operation_id,
            "responses": responses or {"200": body_response("成功")},
        }
        if description:
            item["description"] = description
        if parameters:
            item["parameters"] = parameters
        if request_body:
            item["requestBody"] = request_body
        return item

    id_param = lambda name, label: path_param(name, label, {"type": "integer", "minimum": 1})

    analyze_params = [
        query("mode", "分析模式", {"type": "string", "enum": ["single", "multi", "scan"], "default": "single"}),
        query("capability", "单能力模式下的能力 ID（mode=single）"),
        query("capabilities", "多能力模式下的能力 ID 列表，逗号分隔（mode=multi）"),
        query("modules", "组合扫描的模块列表，逗号分隔（mode=scan，默认 basic,advanced,security）"),
        query("project_id", "写入数据库时所属项目 ID", {"type": "integer", "minimum": 1}),
        query("task_name", "任务名称（指定 project_id 时落库）"),
        query("task_description", "任务描述（指定 project_id 时落库）"),
        query("path", "服务器上的绝对路径目标（文件或目录）"),
        query("include", "目录批量展开时的包含通配符，逗号分隔"),
        query("exclude", "目录批量展开时的排除通配符，逗号分隔"),
        {
            "name": "X-Filename",
            "in": "header",
            "required": False,
            "description": "上传目标文件名；与原始请求体字节配合使用（path 与上传二选一）",
            "schema": {"type": "string"},
        },
    ]
    upload_body = {
        "required": False,
        "description": "直接上传目标文件字节（最大 128 MiB），文件名放在 X-Filename 头",
        "content": {
            "application/octet-stream": {"schema": {"type": "string", "format": "binary"}}
        },
    }
    patch_query = [
        query("name", "新名称；省略表示保持原样"),
        query("description", "新描述；空字符串表示清空"),
    ]

    paths: dict[str, dict] = {
        "/api/openapi.json": {
            "get": operation(
                "System",
                "获取 OpenAPI 3.0 接口描述",
                "getOpenApiSpec",
                responses={"200": body_response("OpenAPI 文档")},
            )
        },
        "/api/docs": {
            "get": operation(
                "System",
                "打开交互式 API 文档页",
                "getApiDocs",
                responses={
                    "200": {
                        "description": "HTML 文档页",
                        "content": {"text/html": {"schema": {"type": "string"}}},
                    }
                },
            )
        },
        "/api/health": {
            "get": operation(
                "System",
                "服务与运行环境状态",
                "getHealth",
                description="返回版本、Python、平台、仓库根目录、已注册 Analyzer 与超时上限。",
            )
        },
        "/api/modules": {
            "get": operation("System", "产品能力目录", "getModules")
        },
        "/api/samples": {
            "get": operation("System", "验证样本列表", "getSamples")
        },
        "/api/presets": {
            "get": operation("Presets", "预置分析脚本列表", "listPresets"),
            "post": operation(
                "Presets",
                "保存一个预置分析脚本",
                "createPreset",
                parameters=[
                    query("name", "预置名称", required=True),
                    query("mode", "保存模式", {"type": "string", "enum": ["multi", "scan"], "default": "multi"}),
                    query("capabilities", "能力 ID 列表，逗号分隔（mode=multi 时必填）"),
                ],
                responses={"200": body_response("预置已保存"), "400": error_response},
            ),
        },
        "/api/presets/{preset_id}": {
            "patch": operation(
                "Presets",
                "编辑一个预置分析脚本",
                "updatePreset",
                parameters=[
                    path_param("preset_id", "预置脚本 ID"),
                    query("name", "新名称；省略表示保持原样"),
                    query("mode", "新模式", {"type": "string", "enum": ["multi", "scan"]}),
                    query("capabilities", "能力 ID 列表，逗号分隔"),
                ],
                responses={"200": body_response("预置已更新"), "400": error_response, "404": error_response},
            ),
            "delete": operation(
                "Presets",
                "删除一个预置分析脚本",
                "deletePreset",
                parameters=[path_param("preset_id", "预置脚本 ID")],
                responses={"200": body_response("已删除"), "404": error_response},
            ),
        },
        "/api/projects": {
            "get": operation("Projects", "项目列表", "listProjects"),
            "post": operation(
                "Projects",
                "创建项目",
                "createProject",
                parameters=[
                    query("name", "项目名称（唯一）", required=True),
                    query("description", "项目描述"),
                    query("version", "项目版本（必填，最长 10 个字符）", required=True),
                ],
                responses={"200": body_response("项目已创建"), "400": error_response, "409": error_response},
            ),
        },
        "/api/projects/{project_id}": {
            "patch": operation(
                "Projects",
                "编辑项目",
                "updateProject",
                parameters=[
                    id_param("project_id", "项目 ID"),
                    *patch_query,
                    query("version", "项目版本（提供时不能为空，最长 10 个字符）；省略保持原样"),
                ],
                responses={"200": body_response("项目已更新"), "400": error_response, "404": error_response},
            ),
            "delete": operation(
                "Projects",
                "删除项目及其全部任务",
                "deleteProject",
                parameters=[id_param("project_id", "项目 ID")],
                responses={"200": body_response("已删除"), "404": error_response},
            ),
        },
        "/api/projects/{project_id}/tasks": {
            "get": operation(
                "Projects",
                "某项目下的任务列表",
                "listProjectTasks",
                parameters=[id_param("project_id", "项目 ID")],
            )
        },
        "/api/overview": {
            "get": operation("System", "总览聚合数据", "getOverview")
        },
        "/api/tasks": {
            "get": operation("Tasks", "全量任务列表", "listTasks")
        },
        "/api/tasks/{task_id}": {
            "get": operation(
                "Tasks",
                "任务详情",
                "getTask",
                parameters=[id_param("task_id", "任务 ID")],
                responses={"200": body_response("任务详情"), "404": error_response},
            ),
            "patch": operation(
                "Tasks",
                "编辑任务名称、描述或分析项配置",
                "updateTask",
                parameters=[
                    id_param("task_id", "任务 ID"),
                    *patch_query,
                    query("mode", "分析模式", {"type": "string", "enum": ["single", "multi", "scan"]}),
                    query("capabilities", "能力 ID 列表，逗号分隔"),
                    query("modules", "组合扫描的模块列表，逗号分隔"),
                ],
                responses={"200": body_response("任务已更新"), "404": error_response},
            ),
            "delete": operation(
                "Tasks",
                "删除单个任务",
                "deleteTask",
                parameters=[id_param("task_id", "任务 ID")],
                responses={"200": body_response("已删除"), "404": error_response},
            ),
        },
        "/api/tasks/{task_id}/runs": {
            "get": operation(
                "Tasks",
                "某任务的运行实例列表",
                "listTaskRuns",
                parameters=[id_param("task_id", "任务 ID")],
            )
        },
        "/api/tasks/{task_id}/run": {
            "post": operation(
                "Tasks",
                "按任务已有配置异步重跑",
                "rerunTask",
                parameters=[id_param("task_id", "任务 ID")],
                responses={
                    "200": body_response("已创建运行实例"),
                    "404": error_response,
                    "409": error_response,
                    "429": error_response,
                },
            )
        },
        "/api/task-runs/{run_id}": {
            "get": operation(
                "Tasks",
                "运行实例详情（含完整分析结果）",
                "getTaskRun",
                parameters=[id_param("run_id", "运行实例 ID")],
                responses={"200": body_response("实例详情"), "404": error_response},
            ),
            "delete": operation(
                "Tasks",
                "删除单个运行实例",
                "deleteTaskRun",
                parameters=[id_param("run_id", "运行实例 ID")],
                responses={"200": body_response("已删除"), "404": error_response},
            ),
        },
        "/api/analyze": {
            "post": operation(
                "Analysis",
                "同步执行一次分析",
                "analyze",
                description="单能力 / 多选能力 / 组合扫描三种模式；目标通过 path 指定或直接上传文件字节。",
                parameters=analyze_params,
                request_body=upload_body,
                responses={
                    "200": body_response("分析结果 {ok, exit_code, command, duration_ms, payload, task?}"),
                    "400": error_response,
                },
            )
        },
        "/api/jobs": {
            "post": operation(
                "Analysis",
                "创建后台深度扫描任务",
                "createJob",
                description="默认全量能力扫描，进度通过 /api/jobs/{job_id}/log 轮询。",
                parameters=analyze_params,
                request_body=upload_body,
                responses={"200": body_response("后台任务已创建 {ok, job}"), "400": error_response},
            )
        },
        "/api/jobs/{job_id}/log": {
            "get": operation(
                "Analysis",
                "增量获取后台任务日志",
                "getJobLog",
                parameters=[
                    path_param("job_id", "后台任务 ID（12 位十六进制）", {"type": "string", "pattern": "^[0-9a-f]{12}$"}),
                    query("offset", "已读取的日志行偏移", {"type": "integer", "minimum": 0, "default": 0}),
                ],
                responses={"200": body_response("增量日志"), "404": error_response},
            )
        },
        "/api/jobs/{job_id}/result": {
            "get": operation(
                "Analysis",
                "获取后台任务完整结果",
                "getJobResult",
                parameters=[
                    path_param("job_id", "后台任务 ID（12 位十六进制）", {"type": "string", "pattern": "^[0-9a-f]{12}$"})
                ],
                responses={"200": body_response("完整 CLI JSON"), "404": error_response, "409": error_response},
            )
        },
        "/api/cancel": {
            "post": operation(
                "Analysis",
                "终止正在运行的同步分析子进程",
                "cancelAnalysis",
                responses={"200": body_response("{ok, cancelled}")},
            )
        },
        "/api/report": {
            "get": operation(
                "Reports",
                "下载服务端保存的分析报告 JSON",
                "downloadReport",
                parameters=[query("name", "报告文件名", required=True)],
                responses={
                    "200": {
                        "description": "报告文件内容",
                        "content": {"application/json": {"schema": {"type": "object", "additionalProperties": True}}},
                    },
                    "404": error_response,
                },
            )
        },
    }

    return {
        "openapi": "3.0.3",
        "info": {
            "title": "SOInsight Web Console API",
            "version": __version__,
            "description": "SOInsight 本地 Web 控制台 HTTP 接口（仅绑定回环地址，默认端口 8791）。",
        },
        "servers": [{"url": "/", "description": "当前控制台服务"}],
        "tags": [
            {"name": "System", "description": "服务状态、能力目录与总览"},
            {"name": "Projects", "description": "项目与项目任务"},
            {"name": "Tasks", "description": "任务与运行实例"},
            {"name": "Presets", "description": "预置分析脚本"},
            {"name": "Analysis", "description": "同步分析与后台深度扫描"},
            {"name": "Reports", "description": "分析报告下载"},
        ],
        "paths": paths,
        "components": {
            "schemas": {
                "Error": {
                    "type": "object",
                    "required": ["ok", "error"],
                    "properties": {
                        "ok": {"type": "boolean", "enum": [False]},
                        "error": {"type": "string", "description": "错误说明"},
                    },
                }
            }
        },
    }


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


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"SOInsightWeb/{__version__}"

    def log_message(self, fmt, *args):  # noqa: N802 - stdlib name
        # A timestamp per line: ThreadingHTTPServer interleaves concurrent
        # requests on stderr, and without a clock the lines cannot be ordered
        # against a job's own timestamps.
        stamp = time.strftime("%H:%M:%S")
        sys.stderr.write("  %s %s - %s\n" % (stamp, self.address_string(), fmt % args))

    # -- helpers ---------------------------------------------------------
    def _send_json(self, obj: object, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self, length: int) -> bytes:
        """Read exactly ``length`` body bytes, or fewer if the client stalls.

        A single ``rfile.read(length)`` blocks until the declared number of
        bytes arrive or the connection closes, so a client that advertises a
        large ``Content-Length`` and then trickles nothing can pin one of the
        server's threads indefinitely. Reading in chunks against a wall-clock
        deadline returns early instead, and the partial read is treated as a
        malformed request by the caller (the upload branch rejects an empty or
        short body through its own checks).
        """
        if length <= 0:
            return b""
        deadline = time.monotonic() + _BODY_READ_TIMEOUT
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            if time.monotonic() >= deadline:
                break
            chunk = self.rfile.read(min(remaining, _BODY_READ_CHUNK))
            if not chunk:
                break  # peer closed early
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _discard_body(self) -> None:
        """Drain an unused request body so keep-alive connections stay in sync."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if 0 < length <= MAX_UPLOAD_BYTES:
            self.rfile.read(length)

    def _serve_static(self, route: str) -> None:
        relative = route.lstrip("/") or "index.html"
        target = (SITE_DIR / relative).resolve()
        if SITE_DIR != target and SITE_DIR not in target.parents:
            self._send_json({"ok": False, "error": "禁止访问"}, HTTPStatus.FORBIDDEN)
            return
        # Only known web assets may be served. This directory also contains
        # console.py; without this allowlist it (and any __pycache__ artifact)
        # would be downloadable as source code.
        content_type = CONTENT_TYPES.get(target.suffix.lower())
        if content_type is None or not target.is_file():
            self._send_json(
                {"ok": False, "error": f"文件不存在: {route}"}, HTTPStatus.NOT_FOUND
            )
            return
        body = target.read_bytes()
        stat = target.stat()
        # 用「大小-修改时间」生成弱 ETag：控制台资源是开发中的静态文件，每次改动都会变。
        etag = f'W/"{stat.st_size:x}-{int(stat.st_mtime):x}"'
        # 页面资源没有缓存头时浏览器按启发式规则缓存，改了代码刷新后仍跑旧逻辑，
        # 表现为"页面行为和代码对不上"。no-cache + must-revalidate 让每次刷新
        # 都回源校验，同时允许 304 省流量。
        cache_control = "no-cache, must-revalidate"

        # 命中缓存：回 304，连响应体都不用发。
        if etag in (self.headers.get("If-None-Match") or ""):
            self.send_response(HTTPStatus.NOT_MODIFIED)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", cache_control)
            self.end_headers()
            return

        # 文本资源按客户端支持的编码压缩后再发，控制台体积较大，收益明显。
        encoded = body
        gzip_ok = (
            target.suffix.lower() in _GZIP_SUFFIXES
            and len(body) >= _GZIP_MIN_BYTES
            and "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
        )
        if gzip_ok:
            encoded = gzip.compress(body, 6)

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", cache_control)
        if gzip_ok:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.end_headers()
        self.wfile.write(encoded)

    # -- routes ----------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802 - stdlib name
        parsed = urlparse(self.path)
        route = parsed.path
        if route in ("/", "/index.html"):
            self._serve_static("/index.html")
        elif route == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif route == "/api/openapi.json":
            self._send_json(_openapi_spec())
        elif route in ("/api/docs", "/api/docs/"):
            self._serve_static("/" + _API_DOCS_FILE)
        elif route == "/api/health":
            self._send_json(self._health_payload())
        elif route == "/api/modules":
            _load_catalog()
            if _STATE["error"]:
                self._send_json(
                    {"ok": False, "error": _STATE["error"]},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
                return
            self._send_json({"ok": True, "modules": _STATE["catalog"]})
        elif route == "/api/samples":
            self._send_json({"ok": True, "samples": _list_samples()})
        elif route == "/api/presets":
            self._send_json({"ok": True, "presets": _list_presets()})
        elif route == "/api/overview":
            self._send_json({"ok": True, "overview": _overview_payload()})
        elif route == "/api/projects":
            self._send_json({"ok": True, "projects": _list_projects()})
        elif route == "/api/tasks":
            self._send_json({"ok": True, "tasks": _list_tasks()})
        elif _PROJECT_TASKS_ROUTE.fullmatch(route):
            project_id = int(_PROJECT_TASKS_ROUTE.fullmatch(route).group(1))
            self._send_json(
                {"ok": True, "project_id": project_id, "tasks": _list_tasks(project_id)}
            )
        elif _TASK_ROUTE.fullmatch(route):
            task = _get_task(int(_TASK_ROUTE.fullmatch(route).group(1)))
            if task is None:
                self._send_json(
                    {"ok": False, "error": "任务不存在"}, HTTPStatus.NOT_FOUND
                )
                return
            self._send_json({"ok": True, "task": task})
        elif _TASK_RUNS_ROUTE.fullmatch(route):
            task_id = int(_TASK_RUNS_ROUTE.fullmatch(route).group(1))
            self._send_json(
                {"ok": True, "task_id": task_id, "runs": _list_task_runs(task_id)}
            )
        elif _TASK_RUN_ROUTE.fullmatch(route):
            run = _get_task_run(int(_TASK_RUN_ROUTE.fullmatch(route).group(1)))
            if run is None:
                self._send_json(
                    {"ok": False, "error": "实例不存在"}, HTTPStatus.NOT_FOUND
                )
                return
            self._send_json({"ok": True, "run": run})
        elif _JOB_LOG_ROUTE.fullmatch(route):
            params = {key: values[0] for key, values in parse_qs(parsed.query).items()}
            offset, parse_failed = _safe_int(params.get("offset"))
            if parse_failed:
                self._send_json(
                    {"ok": False, "error": "offset 必须是非负整数"},
                    HTTPStatus.BAD_REQUEST,
                )
                return
            payload = _job_log_payload(_JOB_LOG_ROUTE.fullmatch(route).group(1), offset)
            if payload is None:
                self._send_json(
                    {"ok": False, "error": "任务不存在或已被清理"},
                    HTTPStatus.NOT_FOUND,
                )
                return
            self._send_json(payload)
        elif _JOB_RESULT_ROUTE.fullmatch(route):
            record = _job_result_record(_JOB_RESULT_ROUTE.fullmatch(route).group(1))
            if record is None:
                self._send_json(
                    {"ok": False, "error": "任务不存在或已被清理"},
                    HTTPStatus.NOT_FOUND,
                )
                return
            if not record["done"]:
                self._send_json(
                    {"ok": False, "error": "任务尚未结束，继续轮询 /log"},
                    HTTPStatus.CONFLICT,
                )
                return
            self._send_json(record)
        elif route == "/api/report":
            self._serve_report(parsed.query)
        else:
            last_segment = route.rsplit("/", 1)[-1]
            if route == "/api" or route.startswith("/api/") or "." in last_segment:
                self._serve_static(route)
            else:
                # SPA 路由（/project、/project/1、/task/1、/run/1/result 等）
                # 统一回退到前端入口，由 React 根据 pathname 渲染对应视图。
                self._serve_static("/index.html")

    def _serve_report(self, query: str) -> None:
        """Download a saved analysis report by filename."""
        params = {key: values[0] for key, values in parse_qs(query).items()}
        path = _report_path(params.get("name", ""))
        if path is None:
            self._send_json(
                {"ok": False, "error": "报告不存在或文件名不合法"},
                HTTPStatus.NOT_FOUND,
            )
            return
        try:
            body = path.read_bytes()
        except OSError as exc:
            self._send_json(
                {"ok": False, "error": f"读取报告失败: {exc}"},
                HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header(
            "Content-Disposition", f'attachment; filename="{path.name}"'
        )
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802 - stdlib name
        parsed = urlparse(self.path)
        if parsed.path == "/api/cancel":
            self._discard_body()
            self._send_json({"ok": True, "cancelled": request_cancel()})
            return

        params = {key: values[0] for key, values in parse_qs(parsed.query).items()}
        if parsed.path == "/api/projects":
            self._discard_body()
            name = params.get("name", "").strip()
            if not name:
                self._send_json(
                    {"ok": False, "error": "项目名称不能为空"},
                    HTTPStatus.BAD_REQUEST,
                )
                return
            try:
                project = _create_project(
                    name,
                    params.get("description", "").strip(),
                    params.get("version", ""),
                )
            except ValueError as exc:
                self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return
            if project is None:
                self._send_json(
                    {"ok": False, "error": f"项目名称「{name}」已存在，请换一个名字"},
                    HTTPStatus.CONFLICT,
                )
                return
            self._send_json({"ok": True, "project": project})
            return

        if parsed.path == "/api/presets":
            self._discard_body()
            capabilities = [
                item.strip()
                for item in params.get("capabilities", "").split(",")
                if item.strip()
            ]
            try:
                preset = _save_preset(
                    params.get("name", ""), params.get("mode", "multi"), capabilities
                )
            except ValueError as exc:
                self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return
            except OSError as exc:
                self._send_json(
                    {"ok": False, "error": f"保存预置失败: {exc}"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
                return
            self._send_json({"ok": True, "preset": preset})
            return

        rerun_match = _TASK_RUN_ACTION_ROUTE.fullmatch(parsed.path)
        if rerun_match:
            """按任务已有配置异步重跑：立即落库 running 实例并返回，
            后台线程执行子进程，完成后由 _finish_task_run 回填结果。"""
            self._discard_body()
            task = _get_task(int(rerun_match.group(1)))
            if task is None:
                self._send_json(
                    {"ok": False, "error": "任务不存在"}, HTTPStatus.NOT_FOUND
                )
                return
            target = Path(task["target_path"] or "")
            if not target.is_absolute() or not target.exists():
                self._send_json(
                    {"ok": False, "error": f"目标文件不存在或不可访问: {task['target_path'] or '(空)'}"},
                    HTTPStatus.CONFLICT,
                )
                return
            mode = task["mode"] if task["mode"] in ("single", "multi", "scan") else "multi"
            # _get_task 返回的 capabilities 已是 list（_task_dict 解析过），无需再解析
            capabilities = tuple(task["capabilities"] or [])
            modules = task["modules"] or "basic,advanced,security"
            if not _ANALYSIS_LOCK.acquire(timeout=5):
                self._send_json(
                    {"ok": False, "error": "已有分析在进行中，请稍候重试"},
                    HTTPStatus.TOO_MANY_REQUESTS,
                )
                return
            _ANALYSIS_LOCK.release()
            run = _create_running_run(task["id"])
            if not run:
                self._send_json(
                    {"ok": False, "error": "实例创建失败（项目可能已被删除）"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
                return

            def _worker() -> None:
                try:
                    result = _run_analysis(
                        mode,
                        capabilities[0] if capabilities else "",
                        modules,
                        target,
                        capabilities if mode == "multi" else (),
                    )
                except Exception as exc:  # pragma: no cover - 防御：后台线程不允许静默死亡
                    result = {"ok": False, "error": f"运行异常: {exc}", "payload": None}
                _finish_task_run(run["id"], result)

            threading.Thread(target=_worker, daemon=True, name=f"task-run-{run['id']}").start()
            self._send_json({"ok": True, "run": run})
            return

        if parsed.path not in ("/api/analyze", "/api/jobs"):
            self._send_json(
                {"ok": False, "error": f"未知路径: {parsed.path}"},
                HTTPStatus.NOT_FOUND,
            )
            return

        is_job = parsed.path == "/api/jobs"
        mode = params.get("mode", "scan" if is_job else "single")
        capability = params.get("capability", "").strip()
        capabilities = tuple(
            item.strip()
            for item in params.get("capabilities", "").split(",")
            if item.strip()
        )
        modules = params.get(
            "modules", ""
        ).strip() or "basic,advanced,security"
        project_id = _parse_id(params.get("project_id"))
        task_name = params.get("task_name", "").strip()
        if project_id is not None and _get_project(project_id) is None:
            self._send_json(
                {"ok": False, "error": "项目不存在或已被删除"},
                HTTPStatus.BAD_REQUEST,
            )
            return
        path_param = params.get("path", "").strip()
        include = tuple(
            item.strip()
            for item in params.get("include", "").split(",")
            if item.strip()
        )
        exclude = tuple(
            item.strip()
            for item in params.get("exclude", "").split(",")
            if item.strip()
        )

        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._send_json(
                {"ok": False, "error": "Content-Length 不是合法整数"},
                HTTPStatus.BAD_REQUEST,
            )
            return
        if length < 0:
            self._send_json(
                {"ok": False, "error": "Content-Length 不能为负数"},
                HTTPStatus.BAD_REQUEST,
            )
            return
        if length > MAX_UPLOAD_BYTES:
            self._send_json(
                {"ok": False, "error": f"文件超过 {MAX_UPLOAD_BYTES // 1048576} MiB 上限"},
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            )
            return
        body = self._read_body(length)

        temp_path: str | None = None
        display_name = ""
        try:
            target: Path
            extra_targets: tuple[Path, ...] = ()
            if path_param:
                candidate = Path(path_param)
                if not candidate.is_absolute() or not candidate.exists():
                    self._send_json(
                        {"ok": False, "error": f"服务器路径无效: {path_param}"},
                        HTTPStatus.BAD_REQUEST,
                    )
                    return
                if not _path_allowed(candidate):
                    # Remote bind: an arbitrary host path would be an
                    # unauthenticated local-file read, so confine targets to
                    # the project tree. Loopback keeps full access.
                    self._send_json(
                        {
                            "ok": False,
                            "error": "远程访问只允许分析项目目录内的文件，"
                            "请改用文件上传，或在服务器本机访问",
                        },
                        HTTPStatus.FORBIDDEN,
                    )
                    return
                display_name = candidate.name
                if candidate.is_dir():
                    # The directory is handed to the CLI, which expands it
                    # with the same rules as a command line run. Doing it
                    # there keeps one implementation of the expansion and
                    # gives the answer the same shape.
                    if not _directory_has_files(candidate, include, exclude):
                        self._send_json(
                            {
                                "ok": False,
                                "error": f"目录中没有可分析的文件: {path_param}",
                            },
                            HTTPStatus.BAD_REQUEST,
                        )
                        return
                    target = candidate
                else:
                    target = candidate
            else:
                if not body:
                    self._send_json(
                        {"ok": False, "error": "请求体为空：既没有 path 参数，也没有上传文件"},
                        HTTPStatus.BAD_REQUEST,
                    )
                    return
                filename = os.path.basename(
                    self.headers.get("X-Filename") or "upload.so"
                )
                suffix = Path(filename).suffix
                if not re.fullmatch(r"\.[A-Za-z0-9]{1,8}", suffix):
                    suffix = ".so"
                handle, temp_path = tempfile.mkstemp(
                    prefix="soinsight-upload-", suffix=suffix
                )
                with os.fdopen(handle, "wb") as stream:
                    stream.write(body)
                target = Path(temp_path)
                display_name = filename

            if not is_job and mode not in ("single", "scan", "multi"):
                self._send_json(
                    {"ok": False, "error": f"未知 mode: {mode}"},
                    HTTPStatus.BAD_REQUEST,
                )
                return
            if not is_job and mode == "single":
                _load_catalog()
                known = _known_capability_ids()
                if capability not in known:
                    self._send_json(
                        {
                            "ok": False,
                            "error": f"未知能力: {capability or '(空)'}，可用: "
                            + ", ".join(sorted(known)),
                        },
                        HTTPStatus.BAD_REQUEST,
                    )
                    return
            if not is_job and mode == "multi":
                _load_catalog()
                known = _known_capability_ids()
                if not capabilities:
                    self._send_json(
                        {"ok": False, "error": "mode=multi 需要至少一个 capabilities"},
                        HTTPStatus.BAD_REQUEST,
                    )
                    return
                unknown = [item for item in capabilities if item not in known]
                if unknown:
                    self._send_json(
                        {
                            "ok": False,
                            "error": "未知能力: " + ", ".join(unknown)
                            + "，可用: " + ", ".join(sorted(known)),
                        },
                        HTTPStatus.BAD_REQUEST,
                    )
                    return

            if is_job:
                _load_catalog()
                if _STATE["error"]:
                    self._send_json(
                        {"ok": False, "error": _STATE["error"]},
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                    )
                    return
                record = _start_job(
                    target,
                    display_name or target.name,
                    cleanup=not path_param,
                    project_id=project_id,
                    task_name=task_name,
                )
                self._send_json(
                    {
                        "ok": True,
                        "job": record["id"],
                        "filename": record["filename"],
                        "note": "轮询 /api/jobs/<id>/log 直到 done=True，再取 /api/jobs/<id>/result",
                    }
                )
                return

            if not _ANALYSIS_LOCK.acquire(timeout=5):
                self._send_json(
                    {"ok": False, "error": "已有分析在进行中，请稍候重试"},
                    HTTPStatus.TOO_MANY_REQUESTS,
                )
                return
            try:
                result = _run_analysis(
                    mode,
                    capability,
                    modules,
                    target,
                    capabilities,
                    extra_targets=extra_targets,
                    include=include,
                    exclude=exclude,
                )
            finally:
                _ANALYSIS_LOCK.release()
            if project_id is not None:
                task = _create_task(
                    project_id,
                    task_name,
                    result,
                    target_name=display_name or target.name,
                    target_path=str(target),
                    mode=mode,
                    capabilities=capabilities,
                    modules="" if mode != "scan" else modules,
                    description=params.get("task_description", "").strip(),
                )
                if task:
                    result = dict(result)
                    result["task"] = task
            self._send_json(result)
        finally:
            # Job uploads are owned by the background worker: it unlinks the
            # temp target after the child process has finished with it.
            if temp_path and not is_job:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass

    def do_DELETE(self) -> None:  # noqa: N802 - stdlib name
        parsed = urlparse(self.path)
        project_match = _PROJECT_ITEM_ROUTE.fullmatch(parsed.path)
        task_match = _TASK_ROUTE.fullmatch(parsed.path)
        task_run_match = _TASK_RUN_ROUTE.fullmatch(parsed.path)
        if task_run_match:
            self._discard_body()
            deleted = _delete_task_run(int(task_run_match.group(1)))
            if not deleted:
                self._send_json(
                    {"ok": False, "error": "实例不存在"}, HTTPStatus.NOT_FOUND
                )
                return
            self._send_json({"ok": True, "deleted": "task_run"})
            return
        if project_match:
            self._discard_body()
            deleted = _delete_project(int(project_match.group(1)))
            if not deleted:
                self._send_json(
                    {"ok": False, "error": "项目不存在"}, HTTPStatus.NOT_FOUND
                )
                return
            self._send_json({"ok": True, "deleted": "project"})
            return
        if task_match:
            self._discard_body()
            deleted = _delete_task(int(task_match.group(1)))
            if not deleted:
                self._send_json(
                    {"ok": False, "error": "任务不存在"}, HTTPStatus.NOT_FOUND
                )
                return
            self._send_json({"ok": True, "deleted": "task"})
            return
        preset_match = _PRESET_ROUTE.fullmatch(parsed.path)
        if preset_match:
            self._discard_body()
            if not _delete_preset(preset_match.group(1)):
                self._send_json(
                    {"ok": False, "error": "预置不存在"}, HTTPStatus.NOT_FOUND
                )
                return
            self._send_json({"ok": True, "deleted": "preset"})
            return
        self._send_json(
            {"ok": False, "error": f"未知路径: {parsed.path}"},
            HTTPStatus.NOT_FOUND,
        )

    def do_PATCH(self) -> None:  # noqa: N802 - stdlib name
        """改名/改描述（项目、任务）或编辑预置脚本的内容。"""
        parsed = urlparse(self.path)
        params = {
            key: values[0]
            for key, values in parse_qs(parsed.query, keep_blank_values=True).items()
        }
        project_match = _PROJECT_ITEM_ROUTE.fullmatch(parsed.path)
        task_match = _TASK_ROUTE.fullmatch(parsed.path)
        preset_match = _PRESET_ROUTE.fullmatch(parsed.path)
        if not project_match and not task_match and not preset_match:
            self._discard_body()
            self._send_json(
                {"ok": False, "error": f"未知路径: {parsed.path}"},
                HTTPStatus.NOT_FOUND,
            )
            return
        # PATCH 只读 query string；先排空可能存在的请求体，保持 keep-alive 同步。
        self._discard_body()
        # name / description / version 缺省表示"保持原样"；描述可传空串清空，版本提供时不能为空
        name = params["name"] if "name" in params else None
        description = params["description"] if "description" in params else None
        project_version = params["version"] if "version" in params else None
        mode = params["mode"] if "mode" in params else None
        capabilities = (
            tuple(
                item.strip()
                for item in params.get("capabilities", "").split(",")
                if item.strip()
            )
            if "capabilities" in params
            else None
        )
        modules = params.get("modules") if "modules" in params else None
        if project_match:
            try:
                updated = _update_project(
                    int(project_match.group(1)), name, description, project_version
                )
            except ValueError as exc:
                self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return
            if updated is None:
                self._send_json(
                    {"ok": False, "error": "项目不存在或名称已被占用"},
                    HTTPStatus.NOT_FOUND,
                )
                return
            self._send_json({"ok": True, "project": updated})
            return
        if preset_match:
            capabilities = (
                [item.strip() for item in params.get("capabilities", "").split(",") if item.strip()]
                if "capabilities" in params
                else None
            )
            updated = _update_preset(
                preset_match.group(1),
                params.get("name") if "name" in params else None,
                params.get("mode") if "mode" in params else None,
                capabilities,
            )
            if updated is None:
                self._send_json(
                    {"ok": False, "error": "预置不存在"}, HTTPStatus.NOT_FOUND
                )
                return
            if "error" in updated:  # _save_preset 的校验失败信息
                self._send_json({"ok": False, "error": updated["error"]}, HTTPStatus.BAD_REQUEST)
                return
            self._send_json({"ok": True, "preset": updated})
            return
        updated = _update_task(
            int(task_match.group(1)), name, description, mode, capabilities, modules
        )
        if updated is None:
            self._send_json(
                {"ok": False, "error": "任务不存在"}, HTTPStatus.NOT_FOUND
            )
            return
        self._send_json({"ok": True, "task": updated})

    def _health_payload(self) -> dict:
        _load_catalog()
        catalog = _STATE["catalog"] or []
        return {
            "ok": _STATE["error"] is None,
            "version": __version__,
            "python": platform.python_version(),
            "python_executable": sys.executable,
            "platform": platform.platform(),
            "repo_root": str(REPO_ROOT),
            "product_modules": len(catalog),
            "registered_analyzers": _STATE["analyzer_ids"],
            "catalog_error": _STATE["error"],
            "analysis_timeout_seconds": ANALYSIS_TIMEOUT,
        }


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
    global ANALYSIS_TIMEOUT, _REMOTE_BIND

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

    _load_catalog()
    if _STATE["error"]:
        print(f"警告: 产品目录加载失败（{_STATE['error']}）")
        print("请确认当前 Python 能 import soinsight（需要 PyYAML，且 src/ 存在）。")

    server = None
    for candidate in range(port, port + 20):
        try:
            server = ThreadingHTTPServer((host, candidate), Handler)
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
    bind_note = f"绑定 0.0.0.0（云端 PORT={env_port}）" if env_port else "仅绑定 127.0.0.1"
    print(f"  说明        {bind_note}；停止服务请按 Ctrl+C")
    print()

    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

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
