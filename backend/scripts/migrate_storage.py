#!/usr/bin/env python3
"""把旧版 SQLite 存储迁移到新的「文件为源」存储。

旧版本把项目 / 任务 / 运行实例存在 ``backend/.soinsight/web.db`` 的
``projects`` / ``tasks`` / ``task_runs`` 三张表里，预置分析脚本存在
``backend/.soinsight/presets/``。新版改为：

* 项目 / 任务 / 运行实例 → ``backend/.soinsight/state.json``（元数据）+
  ``backend/.soinsight/results/run-<id>.json``（每次运行的完整结果）；
* 预置分析脚本 → ``backend/presets/*.json``（受 git 管理，读取时同步进 web.db）。

用法::

    python backend/scripts/migrate_storage.py            # 迁移
    python backend/scripts/migrate_storage.py --dry-run  # 只预览，不写文件
    python backend/scripts/migrate_storage.py --force    # 覆盖已存在的 state.json

脚本可重复运行：旧表已经迁走时会直接跳过。请在启动新版控制台**之前**运行，
因为新版第一次连数据库时会把旧的三张表删掉（它们已不再使用）。
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]


def _env_path(name: str, default: Path) -> Path:
    value = os.environ.get(name)
    return Path(value) if value else default


DB_PATH = _env_path("SOINSIGHT_WEB_DB", BACKEND_DIR / ".soinsight" / "web.db")
STATE_PATH = DB_PATH.with_name("state.json")
RESULTS_DIR = DB_PATH.parent / "results"
OLD_PRESETS_DIR = BACKEND_DIR / ".soinsight" / "presets"
NEW_PRESETS_DIR = _env_path("SOINSIGHT_WEB_PRESETS", BACKEND_DIR / "presets")

_LEGACY_TABLES = ("task_runs", "tasks", "projects")


def _table_names(conn) -> set[str]:
    return {
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    }


def _columns(conn, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def _json_list(raw) -> list:
    try:
        parsed = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    return parsed if isinstance(parsed, list) else []


def _caps_list(raw) -> list[str]:
    if not raw:
        return []
    text = str(raw).strip()
    if text.startswith("["):
        return [str(item) for item in _json_list(text) if item]
    return [item.strip() for item in text.split(",") if item.strip()]


def _severity_dict(raw) -> dict:
    try:
        parsed = json.loads(raw or "{}")
    except (TypeError, ValueError):
        parsed = None
    if not isinstance(parsed, dict):
        parsed = {}
    return {
        key: max(0, int(parsed.get(key, 0) or 0))
        for key in ("critical", "high", "medium", "low", "info")
    }


def _read_state(conn, tables: set[str], results: dict[int, object]) -> dict:
    next_ids = {"project": 1, "task": 1, "run": 1}
    projects: list[dict] = []
    tasks: list[dict] = []
    runs: list[dict] = []

    if "projects" in tables:
        columns = _columns(conn, "projects")
        for row in conn.execute("SELECT * FROM projects ORDER BY id"):
            projects.append(
                {
                    "id": row["id"],
                    "name": row["name"],
                    "description": row["description"],
                    "version": row["version"] if "version" in columns else "",
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"],
                }
            )
            next_ids["project"] = max(next_ids["project"], int(row["id"]) + 1)

    if "tasks" in tables:
        columns = _columns(conn, "tasks")
        for row in conn.execute("SELECT * FROM tasks ORDER BY id"):
            tasks.append(
                {
                    "id": row["id"],
                    "project_id": row["project_id"],
                    "name": row["name"],
                    "description": row["description"] if "description" in columns else "",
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
                    "severity_counts": _severity_dict(
                        row["severity_counts"] if "severity_counts" in columns else "{}"
                    ),
                    "error_message": row["error_message"] if "error_message" in columns else "",
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"],
                    "last_run_id": None,
                }
            )
            next_ids["task"] = max(next_ids["task"], int(row["id"]) + 1)

    if "task_runs" in tables:
        for row in conn.execute("SELECT * FROM task_runs ORDER BY id"):
            run_id = row["id"]
            runs.append(
                {
                    "id": run_id,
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
                    "severity_counts": _severity_dict(row["severity_counts"]),
                    "error_message": row["error_message"],
                    "created_at": row["created_at"],
                }
            )
            next_ids["run"] = max(next_ids["run"], int(run_id) + 1)
            try:
                results[run_id] = json.loads(row["result_json"] or "null")
            except (TypeError, ValueError):
                results[run_id] = None

    # 任务的汇总字段跟随最近一次实例（旧库就是这么写的，只是没有指针）
    for task in tasks:
        own = [run for run in runs if run["task_id"] == task["id"]]
        if own:
            latest = max(own, key=lambda item: (item["seq"], item["id"]))
            task["last_run_id"] = latest["id"]

    return {
        "version": 1,
        "next": next_ids,
        "projects": projects,
        "tasks": tasks,
        "runs": runs,
    }


def migrate_state(*, force: bool = False, dry_run: bool = False) -> int:
    if not DB_PATH.is_file():
        print(f"未找到旧数据库: {DB_PATH}（无需迁移）")
        return 0
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        tables = _table_names(conn)
        if not any(table in tables for table in _LEGACY_TABLES):
            print("旧数据库里没有 projects / tasks / task_runs（已迁移过或本来就是新库），跳过。")
            return 0
        if STATE_PATH.exists() and STATE_PATH.stat().st_size > 0 and not force:
            print(f"{STATE_PATH} 已存在，拒绝覆盖；确认要覆盖请加 --force。")
            return 1
        results: dict[int, object] = {}
        state = _read_state(conn, tables, results)
        projects, tasks, runs = state["projects"], state["tasks"], state["runs"]
        print(
            f"读取旧库: 项目 {len(projects)}、任务 {len(tasks)}、运行实例 {len(runs)}"
        )
        if dry_run:
            print(f"[dry-run] 将写入 {STATE_PATH} 与 {len(results)} 个结果文件到 {RESULTS_DIR}")
            return 0
        STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        for run_id, payload in results.items():
            (RESULTS_DIR / f"run-{run_id}.json").write_text(
                json.dumps(payload, ensure_ascii=False), encoding="utf-8"
            )
        tmp = STATE_PATH.with_name(STATE_PATH.name + ".tmp")
        tmp.write_text(
            json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        os.replace(tmp, STATE_PATH)
        for table in _LEGACY_TABLES:
            if table in tables:
                conn.execute(f"DROP TABLE {table}")
        conn.commit()
        print(f"已写入 {STATE_PATH}，并删除旧表 {', '.join(t for t in _LEGACY_TABLES if t in tables)}")
        return 0
    finally:
        conn.close()


def migrate_presets(*, dry_run: bool = False) -> int:
    if not OLD_PRESETS_DIR.is_dir():
        print(f"未找到旧的预置目录: {OLD_PRESETS_DIR}（无需迁移）")
        return 0
    moved = 0
    for path in sorted(OLD_PRESETS_DIR.glob("*.json")):
        target = NEW_PRESETS_DIR / path.name
        if target.exists():
            print(f"跳过（新目录已有同名文件）: {target}")
            continue
        if dry_run:
            print(f"[dry-run] 将复制 {path.name} → {target}")
        else:
            NEW_PRESETS_DIR.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
        moved += 1
    if not dry_run and moved:
        print(f"已复制 {moved} 个预置脚本到 {NEW_PRESETS_DIR}（旧的 .soinsight/presets 可自行删除）")
    elif not moved:
        print("没有需要迁移的预置脚本。")
    return moved


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SOInsight 存储迁移（SQLite → 本地 JSON 文件）")
    parser.add_argument("--dry-run", action="store_true", help="只预览，不写任何文件")
    parser.add_argument("--force", action="store_true", help="覆盖已存在的 state.json")
    args = parser.parse_args(argv)

    code = migrate_state(force=args.force, dry_run=args.dry_run)
    if code:
        return code
    migrate_presets(dry_run=args.dry_run)
    print("迁移完成。" if not args.dry_run else "预览完成（未写入任何文件）。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())