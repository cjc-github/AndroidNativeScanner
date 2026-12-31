"""HTTP request handler for the SOInsight web console."""

from __future__ import annotations

import gzip
import json
import os
import platform
import re
import secrets
import sys
import tempfile
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from soinsight.version import __version__


def _core():
    from . import console

    return console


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
    def _request_token(self) -> str:
        token = self.headers.get("X-SOINSIGHT-Token", "").strip()
        if token:
            return token
        cookie = self.headers.get("Cookie", "")
        if cookie:
            try:
                jar = SimpleCookie()
                jar.load(cookie)
                morsel = jar.get("soinsight_token")
                if morsel is not None:
                    return morsel.value
            except Exception:
                pass
        params = parse_qs(urlparse(self.path).query)
        return (params.get("token") or [""])[0].strip()

    def _access_allowed(self) -> bool:
        if not _core()._ACCESS_TOKEN:
            return True
        return secrets.compare_digest(self._request_token(), _core()._ACCESS_TOKEN)

    def _require_access(self) -> bool:
        if self._access_allowed():
            return True
        self._send_json(
            {"ok": False, "error": "未授权：需要访问令牌"},
            HTTPStatus.UNAUTHORIZED,
        )
        return False

    def _same_origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            site = (self.headers.get("Sec-Fetch-Site") or "").lower()
            if site == "cross-site":
                return False
            return True
        try:
            origin_host = urlparse(origin).netloc.lower()
        except Exception:
            return False
        host = (self.headers.get("Host") or "").lower()
        return bool(origin_host) and origin_host == host

    def _require_same_origin(self) -> bool:
        if self._same_origin_ok():
            return True
        self._send_json(
            {"ok": False, "error": "拒绝跨源请求"},
            HTTPStatus.FORBIDDEN,
        )
        return False

    def _send_json(self, obj: object, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        encoding = None
        if len(body) > 1024 and "gzip" in self.headers.get("Accept-Encoding", "").lower():
            body = gzip.compress(body, compresslevel=6)
            encoding = "gzip"
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if encoding:
            self.send_header("Content-Encoding", encoding)
        self.send_header("Vary", "Accept-Encoding")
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
        deadline = time.monotonic() + _core()._BODY_READ_TIMEOUT
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            if time.monotonic() >= deadline:
                break
            chunk = self.rfile.read(min(remaining, _core()._BODY_READ_CHUNK))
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
        if 0 < length <= _core()._upload_limit_bytes():
            self.rfile.read(length)

    def _serve_static(self, route: str) -> None:
        relative = route.lstrip("/") or "index.html"
        target = (_core().SITE_DIR / relative).resolve()
        if _core().SITE_DIR != target and _core().SITE_DIR not in target.parents:
            self._send_json({"ok": False, "error": "禁止访问"}, HTTPStatus.FORBIDDEN)
            return
        # Only known web assets may be served. This directory also contains
        # console.py; without this allowlist it (and any __pycache__ artifact)
        # would be downloadable as source code.
        content_type = _core().CONTENT_TYPES.get(target.suffix.lower())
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
            target.suffix.lower() in _core()._GZIP_SUFFIXES
            and len(body) >= _core()._GZIP_MIN_BYTES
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
        if not self._require_access():
            return
        if _core()._ACCESS_TOKEN and route in ("/", "/index.html"):
            params = parse_qs(parsed.query)
            if (params.get("token") or [""])[0].strip() == _core()._ACCESS_TOKEN:
                self.send_response(HTTPStatus.FOUND)
                self.send_header(
                    "Set-Cookie",
                    f"soinsight_token={_core()._ACCESS_TOKEN}; Path=/; HttpOnly; SameSite=Strict",
                )
                self.send_header("Location", route)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
        if route in ("/", "/index.html"):
            self._serve_static("/index.html")
        elif route == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif route == "/api/openapi.json":
            self._send_json(_core()._openapi_spec())
        elif route in ("/api/docs", "/api/docs/"):
            self._serve_static("/" + _core()._API_DOCS_FILE)
        elif route == "/api/health":
            self._send_json(self._health_payload())
        elif route == "/api/progress":
            with _core()._RUN_LOCK:
                running = _core()._RUN_STATE.get("proc") is not None
                progress = _core()._RUN_STATE.get("progress")
                snapshot = dict(progress) if isinstance(progress, dict) else None
                if snapshot is not None:
                    snapshot["running"] = list(snapshot.get("running") or [])
                    snapshot["finished"] = list(snapshot.get("finished") or [])
                    snapshot["lines"] = list(snapshot.get("lines") or [])
                started_at = snapshot.get("started_at") if snapshot else None
            if snapshot is not None and running:
                snapshot["elapsed_ms"] = int(
                    max(0.0, time.time() - float(started_at or time.time())) * 1000
                )
            self._send_json(
                {
                    "ok": True,
                    "running": bool(running),
                    "progress": snapshot if running else None,
                }
            )
        elif route == "/api/modules":
            _core()._load_catalog()
            if _core()._STATE["error"]:
                self._send_json(
                    {"ok": False, "error": _core()._STATE["error"]},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
                return
            self._send_json({"ok": True, "modules": _core()._STATE["catalog"]})
        elif route == "/api/samples":
            self._send_json({"ok": True, "samples": _core()._list_samples()})
        elif route == "/api/presets":
            self._send_json({"ok": True, "presets": _core()._list_presets()})
        elif route == "/api/settings":
            self._send_json(
                {
                    "ok": True,
                    "settings": _core()._settings_snapshot(),
                    "storage": _core()._storage_stats(),
                }
            )
        elif route == "/api/overview":
            self._send_json({"ok": True, "overview": _core()._overview_payload()})
        elif route == "/api/projects":
            self._send_json({"ok": True, "projects": _core()._list_projects()})
        elif route == "/api/tasks":
            self._send_json({"ok": True, "tasks": _core()._list_tasks()})
        elif route == "/api/task-runs":
            params = {key: values[0] for key, values in parse_qs(parsed.query).items()}
            project_id = None
            raw_project = params.get("project_id", "").strip()
            if raw_project and raw_project != "all":
                project_id = _core()._parse_id(raw_project)
                if project_id is None:
                    self._send_json(
                        {"ok": False, "error": "project_id 必须是正整数"},
                        HTTPStatus.BAD_REQUEST,
                    )
                    return
            page_value, page_bad = _core()._safe_int(params.get("page"))
            size_value, size_bad = _core()._safe_int(params.get("page_size"))
            if page_bad or size_bad:
                self._send_json(
                    {"ok": False, "error": "page / page_size 必须是非负整数"},
                    HTTPStatus.BAD_REQUEST,
                )
                return
            page = max(1, page_value or 1)
            page_size = size_value or 20
            result = _core()._list_all_runs(
                project_id=project_id,
                status=params.get("status", "all"),
                query=params.get("q", ""),
                page=page,
                page_size=page_size,
            )
            self._send_json({"ok": True, **result})
        elif _core()._PROJECT_TASKS_ROUTE.fullmatch(route):
            project_id = int(_core()._PROJECT_TASKS_ROUTE.fullmatch(route).group(1))
            self._send_json(
                {"ok": True, "project_id": project_id, "tasks": _core()._list_tasks(project_id)}
            )
        elif _core()._TASK_ROUTE.fullmatch(route):
            task = _core()._get_task(int(_core()._TASK_ROUTE.fullmatch(route).group(1)))
            if task is None:
                self._send_json(
                    {"ok": False, "error": "任务不存在"}, HTTPStatus.NOT_FOUND
                )
                return
            self._send_json({"ok": True, "task": task})
        elif _core()._TASK_RUNS_ROUTE.fullmatch(route):
            task_id = int(_core()._TASK_RUNS_ROUTE.fullmatch(route).group(1))
            self._send_json(
                {"ok": True, "task_id": task_id, "runs": _core()._list_task_runs(task_id)}
            )
        elif _core()._TASK_RUN_ANALYZER_ROUTE.fullmatch(route):
            match = _core()._TASK_RUN_ANALYZER_ROUTE.fullmatch(route)
            run_id = int(match.group(1))
            analyzer_id = match.group(2)
            result = _core()._get_run_analyzer_result(run_id, analyzer_id)
            if result is None:
                self._send_json(
                    {"ok": False, "error": "实例或分析器结果不存在"},
                    HTTPStatus.NOT_FOUND,
                )
                return
            self._send_json(
                {"ok": True, "analyzer_id": analyzer_id, "result": result}
            )
        elif _core()._TASK_RUN_TARGET_ROUTE.fullmatch(route):
            match = _core()._TASK_RUN_TARGET_ROUTE.fullmatch(route)
            params = {key: values[0] for key, values in parse_qs(parsed.query).items()}
            path_value = params.get("path", "")
            result = _core()._get_run_target_result(int(match.group(1)), path_value)
            if result is None:
                self._send_json(
                    {"ok": False, "error": "实例或目标结果不存在"},
                    HTTPStatus.NOT_FOUND,
                )
                return
            self._send_json({"ok": True, "path": path_value, "result": result})
        elif _core()._TASK_RUN_ROUTE.fullmatch(route):
            params = {key: values[0] for key, values in parse_qs(parsed.query).items()}
            summary = params.get("summary", "").lower() in ("1", "true", "yes")
            run = _core()._get_task_run(
                int(_core()._TASK_RUN_ROUTE.fullmatch(route).group(1)), summary=summary
            )
            if run is None:
                self._send_json(
                    {"ok": False, "error": "实例不存在"}, HTTPStatus.NOT_FOUND
                )
                return
            self._send_json({"ok": True, "run": run})
        elif _core()._JOB_LOG_ROUTE.fullmatch(route):
            params = {key: values[0] for key, values in parse_qs(parsed.query).items()}
            offset, parse_failed = _core()._safe_int(params.get("offset"))
            if parse_failed:
                self._send_json(
                    {"ok": False, "error": "offset 必须是非负整数"},
                    HTTPStatus.BAD_REQUEST,
                )
                return
            payload = _core()._job_log_payload(_core()._JOB_LOG_ROUTE.fullmatch(route).group(1), offset)
            if payload is None:
                self._send_json(
                    {"ok": False, "error": "任务不存在或已被清理"},
                    HTTPStatus.NOT_FOUND,
                )
                return
            self._send_json(payload)
        elif _core()._JOB_RESULT_ROUTE.fullmatch(route):
            record = _core()._job_result_record(_core()._JOB_RESULT_ROUTE.fullmatch(route).group(1))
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
        path = _core()._report_path(params.get("name", ""))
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
        if not self._require_same_origin() or not self._require_access():
            return
        parsed = urlparse(self.path)
        if parsed.path == "/api/cancel":
            self._discard_body()
            self._send_json({"ok": True, "cancelled": _core().request_cancel()})
            return

        cancel_match = _core()._TASK_RUN_CANCEL_ROUTE.fullmatch(parsed.path)
        if cancel_match:
            self._discard_body()
            cancelled = _core()._cancel_task_run(int(cancel_match.group(1)))
            self._send_json({"ok": cancelled, "cancelled": cancelled})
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
                project = _core()._create_project(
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
                preset = _core()._save_preset(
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

        rerun_match = _core()._TASK_RUN_ACTION_ROUTE.fullmatch(parsed.path)
        if rerun_match:
            """按任务已有配置异步重跑：立即落库 running 实例并返回，
            后台线程执行子进程，完成后由 _core()._finish_task_run 回填结果。"""
            self._discard_body()
            task = _core()._get_task(int(rerun_match.group(1)))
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
            # _core()._get_task 返回的 capabilities 已是 list（_task_view 转换过），无需再解析
            capabilities = tuple(task["capabilities"] or [])
            modules = task["modules"] or "basic,advanced,security"
            run = _core()._create_running_run(task["id"])
            if not run:
                self._send_json(
                    {"ok": False, "error": "实例创建失败（项目可能已被删除）"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
                return
            run_state = {"proc": None, "cancelled": False, "progress": None}
            cancel_event = threading.Event()
            with _core()._TASK_RUN_STATES_LOCK:
                _core()._TASK_RUN_STATES[run["id"]] = {
                    "id": run["id"],
                    "filename": run.get("target_name") or "",
                    "started": run.get("created_at"),
                    "state": "queued",
                    "cancelled": False,
                    "cancel_event": cancel_event,
                    "run_state": run_state,
                }

            def _worker() -> None:
                result = None
                skipped = False
                acquired = False
                try:
                    acquired = _core()._acquire_analysis_slot(cancel_event=cancel_event)
                    if not acquired:
                        skipped = True
                    else:
                        with _core()._TASK_RUN_STATES_LOCK:
                            entry = _core()._TASK_RUN_STATES.get(run["id"])
                            if entry is None:
                                skipped = True
                                cancelled = False
                            else:
                                cancelled = bool(entry.get("cancelled"))
                                entry["state"] = "running"
                        if skipped:
                            pass
                        elif cancelled:
                            result = {
                                "ok": False,
                                "error": "分析已取消",
                                "command": [],
                                "exit_code": None,
                                "duration_ms": 0,
                                "payload": None,
                            }
                        else:
                            with _core()._STATE_LOCK:
                                current_state = _core()._state()
                                skipped = (
                                    _core()._find_run(current_state, run["id"]) is None
                                    or _core()._find_task(current_state, task["id"]) is None
                                )
                            if not skipped:
                                result = _core()._run_analysis(
                                    mode,
                                    capabilities[0] if capabilities else "",
                                    modules,
                                    target,
                                    capabilities if mode == "multi" else (),
                                    run_state=run_state,
                                )
                except Exception as exc:  # pragma: no cover - 防御：后台线程不允许静默死亡
                    result = {"ok": False, "error": f"运行异常: {exc}", "payload": None}
                finally:
                    if acquired:
                        _core()._release_analysis_slot()
                    with _core()._TASK_RUN_STATES_LOCK:
                        _core()._TASK_RUN_STATES.pop(run["id"], None)
                if not skipped and result is not None:
                    _core()._finish_task_run(run["id"], result)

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
        project_id = _core()._parse_id(params.get("project_id"))
        task_name = params.get("task_name", "").strip()
        if project_id is not None and _core()._get_project(project_id) is None:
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
        upload_limit = _core()._upload_limit_bytes()
        if length > upload_limit:
            self._send_json(
                {"ok": False, "error": f"文件超过 {upload_limit // 1048576} MiB 上限"},
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            )
            return
        body = self._read_body(length)

        temp_path: str | None = None
        display_name = ""
        persisted_upload = False
        keep_upload = False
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
                if not _core()._path_allowed(candidate):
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
                    if not _core()._directory_has_files(candidate, include, exclude):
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
                if project_id is not None:
                    upload_dir = _core()._uploads_dir()
                    upload_dir.mkdir(parents=True, exist_ok=True)
                    handle, temp_path = tempfile.mkstemp(
                        prefix="upload-", suffix=suffix, dir=str(upload_dir)
                    )
                    persisted_upload = True
                else:
                    handle, temp_path = tempfile.mkstemp(
                        prefix="soinsight-upload-", suffix=suffix
                    )
                with os.fdopen(handle, "wb") as stream:
                    stream.write(body)
                target = Path(temp_path).resolve() if persisted_upload else Path(temp_path)
                if persisted_upload:
                    _core()._register_pending_upload(target)
                display_name = filename

            if not is_job and mode not in ("single", "scan", "multi"):
                self._send_json(
                    {"ok": False, "error": f"未知 mode: {mode}"},
                    HTTPStatus.BAD_REQUEST,
                )
                return
            if not is_job and mode == "single":
                _core()._load_catalog()
                known = _core()._known_capability_ids()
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
                _core()._load_catalog()
                known = _core()._known_capability_ids()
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
                _core()._load_catalog()
                if _core()._STATE["error"]:
                    self._send_json(
                        {"ok": False, "error": _core()._STATE["error"]},
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                    )
                    return
                record = _core()._start_job(
                    target,
                    display_name or target.name,
                    cleanup=not path_param and not persisted_upload,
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

            with _core()._SYNC_ANALYSIS_LOCK:
                _core()._acquire_analysis_slot()
                try:
                    result = _core()._run_analysis(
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
                    _core()._release_analysis_slot()
            if project_id is not None:
                task = _core()._create_task(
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
                    keep_upload = True
            self._send_json(result)
        finally:
            # Job uploads are owned by the background worker: it unlinks the
            # temp target after the child process has finished with it.
            # Durable project uploads are kept for re-runs, and pruned later
            # when no task references them.
            if temp_path and not is_job:
                try:
                    if not (persisted_upload and keep_upload):
                        os.unlink(temp_path)
                except OSError:
                    pass
                if persisted_upload:
                    _core()._clear_pending_upload(Path(temp_path))

    def do_DELETE(self) -> None:  # noqa: N802 - stdlib name
        if not self._require_same_origin() or not self._require_access():
            return
        parsed = urlparse(self.path)
        project_match = _core()._PROJECT_ITEM_ROUTE.fullmatch(parsed.path)
        task_match = _core()._TASK_ROUTE.fullmatch(parsed.path)
        task_run_match = _core()._TASK_RUN_ROUTE.fullmatch(parsed.path)
        if task_run_match:
            self._discard_body()
            deleted = _core()._delete_task_run(int(task_run_match.group(1)))
            if not deleted:
                self._send_json(
                    {"ok": False, "error": "实例不存在"}, HTTPStatus.NOT_FOUND
                )
                return
            self._send_json({"ok": True, "deleted": "task_run"})
            return
        if project_match:
            self._discard_body()
            deleted = _core()._delete_project(int(project_match.group(1)))
            if not deleted:
                self._send_json(
                    {"ok": False, "error": "项目不存在"}, HTTPStatus.NOT_FOUND
                )
                return
            self._send_json({"ok": True, "deleted": "project"})
            return
        if task_match:
            self._discard_body()
            deleted = _core()._delete_task(int(task_match.group(1)))
            if not deleted:
                self._send_json(
                    {"ok": False, "error": "任务不存在"}, HTTPStatus.NOT_FOUND
                )
                return
            self._send_json({"ok": True, "deleted": "task"})
            return
        preset_match = _core()._PRESET_ROUTE.fullmatch(parsed.path)
        if preset_match:
            self._discard_body()
            if not _core()._delete_preset(preset_match.group(1)):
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
        if not self._require_same_origin() or not self._require_access():
            return
        parsed = urlparse(self.path)
        params = {
            key: values[0]
            for key, values in parse_qs(parsed.query, keep_blank_values=True).items()
        }
        if parsed.path == "/api/settings":
            self._discard_body()
            updates = {
                key: params[key] for key in _core().SETTING_BOUNDS if key in params
            }
            if not updates:
                self._send_json(
                    {"ok": False, "error": "请至少提供一个要修改的设置项"},
                    HTTPStatus.BAD_REQUEST,
                )
                return
            try:
                settings = _core()._update_settings(updates)
            except ValueError as exc:
                self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return
            self._send_json(
                {"ok": True, "settings": settings, "storage": _core()._storage_stats()}
            )
            return
        project_match = _core()._PROJECT_ITEM_ROUTE.fullmatch(parsed.path)
        task_match = _core()._TASK_ROUTE.fullmatch(parsed.path)
        preset_match = _core()._PRESET_ROUTE.fullmatch(parsed.path)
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
                updated = _core()._update_project(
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
            updated = _core()._update_preset(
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
            if "error" in updated:  # _core()._save_preset 的校验失败信息
                self._send_json({"ok": False, "error": updated["error"]}, HTTPStatus.BAD_REQUEST)
                return
            self._send_json({"ok": True, "preset": updated})
            return
        updated = _core()._update_task(
            int(task_match.group(1)), name, description, mode, capabilities, modules
        )
        if updated is None:
            self._send_json(
                {"ok": False, "error": "任务不存在"}, HTTPStatus.NOT_FOUND
            )
            return
        self._send_json({"ok": True, "task": updated})

    def _health_payload(self) -> dict:
        _core()._load_catalog()
        catalog = _core()._STATE["catalog"] or []
        settings = _core()._settings_snapshot()
        return {
            "ok": _core()._STATE["error"] is None,
            "version": __version__,
            "python": platform.python_version(),
            "python_executable": sys.executable,
            "platform": platform.platform(),
            "repo_root": str(_core().REPO_ROOT),
            "product_modules": len(catalog),
            "registered_analyzers": _core()._STATE["analyzer_ids"],
            "catalog_error": _core()._STATE["error"],
            "analysis_timeout_seconds": settings["analysis_timeout_seconds"],
            "settings": settings,
        }
