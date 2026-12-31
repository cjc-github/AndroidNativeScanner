"""Analysis runner, progress tracking and background job execution."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path


def _core():
    """Resolve the console module lazily so monkeypatched globals stay visible."""
    from . import console

    return console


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
    with _core()._RUN_LOCK:
        process = _core()._RUN_STATE["proc"]
        if process is None:
            return False
        _core()._RUN_STATE["cancelled"] = True
        progress = _core()._RUN_STATE.get("progress")
        if isinstance(progress, dict):
            progress["stage"] = "正在停止…"
    _kill(process)  # type: ignore[arg-type]
    return True


def _save_report(payload: object, target_name: str) -> dict:
    """Persist one analysis payload to ``reports/`` and describe it.

    Returns ``{"path", "name", "size", "url"}`` on success, or
    ``{"error": ...}`` when the write fails. A failed write must never fail
    the analysis itself: the caller still returns the payload.
    """
    try:
        _core().REPORTS_DIR.mkdir(parents=True, exist_ok=True)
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
    for serial in range(_core().MAX_REPORT_SERIAL_TRIES):
        suffix = f"-{serial}" if serial else ""
        name = f"{stem}-{stamp}{suffix}.json"
        path = _core().REPORTS_DIR / name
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
    """Keep only the newest configured number of reports."""
    keep = _core()._settings_snapshot()["max_reports_kept"]
    with _core()._REPORTS_LOCK:
        try:
            files = sorted(
                (p for p in _core().REPORTS_DIR.glob("*.json") if p.is_file()),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
        except OSError:
            return
        for stale in files[keep:]:
            try:
                stale.unlink()
            except OSError:
                pass


def _report_path(name: str) -> Path | None:
    """Resolve a report filename inside _core().REPORTS_DIR, or None if unsafe."""
    # 只接受纯文件名：任何路径分隔符或父目录引用都拒绝，防止越权读取
    if not re.fullmatch(r"[A-Za-z0-9._-]+\.json", name or ""):
        return None
    candidate = (_core().REPORTS_DIR / name).resolve()
    try:
        candidate.relative_to(_core().REPORTS_DIR.resolve())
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


def _progress_update(mutator, run_state: dict | None = None) -> None:
    """Mutate the live progress record under the run lock."""
    state = run_state if run_state is not None else _core()._RUN_STATE
    with _core()._RUN_LOCK:
        progress = state.get("progress")
        if not isinstance(progress, dict):
            return
        mutator(progress)


def _handle_progress_line(raw: str, run_state: dict | None = None) -> None:
    """Translate one CLI stderr progress line into the live progress record."""
    line = (raw or "").rstrip()
    if not line.strip():
        return
    clean = line.strip()

    def apply(progress: dict) -> None:
        lines = progress.setdefault("lines", [])
        if isinstance(lines, list):
            lines.append(clean)
            if len(lines) > 80:
                del lines[:-80]
        if clean.startswith("progress total "):
            try:
                progress["total"] = max(0, int(clean.split()[-1]))
            except ValueError:
                pass
            progress["stage"] = "准备分析"
            return
        if clean.startswith("running "):
            analyzer_id = clean[len("running "):].strip()
            if analyzer_id:
                running = progress.setdefault("running", [])
                if analyzer_id not in running:
                    running.append(analyzer_id)
                progress["current"] = analyzer_id
                progress["stage"] = "正在运行 " + analyzer_id
            return
        match = re.match(
            r"^([A-Za-z0-9_.-]+)\s+(success|failed|partial|skipped|timeout|cached|error|cancelled)\b",
            clean,
        )
        if match:
            analyzer_id, status = match.group(1), match.group(2)
            running = progress.setdefault("running", [])
            if analyzer_id in running:
                running.remove(analyzer_id)
            progress["current"] = running[-1] if running else ""
            finished = progress.setdefault("finished", [])
            if isinstance(finished, list):
                finished.append(
                    {"analyzer_id": analyzer_id, "status": status, "line": clean}
                )
                if len(finished) > 80:
                    del finished[:-80]
            progress["completed"] = int(progress.get("completed", 0)) + 1
            progress["stage"] = f"{analyzer_id} {status}"

    _progress_update(apply, run_state)


def _run_analysis(
    mode: str,
    capability: str,
    modules: str,
    target: Path,
    capabilities: tuple[str, ...] = (),
    extra_targets: tuple[Path, ...] = (),
    include: tuple[str, ...] = (),
    exclude: tuple[str, ...] = (),
    run_state: dict | None = None,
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
    # Progress goes to stderr; stdout stays pure JSON for the result parser.
    argv += ["--format", "json", "--no-cache"]

    env = _transform_env()
    timeout_limit = _core()._settings_snapshot()["analysis_timeout_seconds"]
    state = run_state if run_state is not None else _core()._RUN_STATE

    started = time.perf_counter()
    with _core()._RUN_LOCK:
        state["cancelled"] = False
        state["progress"] = {
            "active": True,
            "started_at": time.time(),
            "total": 0,
            "completed": 0,
            "running": [],
            "current": "",
            "finished": [],
            "lines": [],
            "stage": "准备分析",
        }
    try:
        process = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            cwd=str(_core().REPO_ROOT),
        )
    except OSError as exc:  # pragma: no cover - 环境相关
        _progress_update(lambda progress: progress.update(active=False), state)
        return {
            "ok": False,
            "error": f"无法启动分析子进程: {exc}",
            "command": argv,
            "exit_code": None,
            "duration_ms": int((time.perf_counter() - started) * 1000),
            "payload": None,
            "stderr_tail": "",
        }

    with _core()._RUN_LOCK:
        state["proc"] = process

    stdout_chunks: list[str] = []
    stderr_chunks: list[str] = []
    timed_out = False

    def _pump_stdout() -> None:
        try:
            if process.stdout is not None:
                for line in process.stdout:
                    stdout_chunks.append(line)
        except (OSError, ValueError):
            pass

    def _pump_stderr() -> None:
        try:
            if process.stderr is not None:
                for line in process.stderr:
                    stderr_chunks.append(line)
                    _handle_progress_line(line, state)
        except (OSError, ValueError):
            pass

    out_thread = threading.Thread(
        target=_pump_stdout, daemon=True, name="soinsight-analyze-stdout"
    )
    err_thread = threading.Thread(
        target=_pump_stderr, daemon=True, name="soinsight-analyze-stderr"
    )
    out_thread.start()
    err_thread.start()
    try:
        while process.poll() is None:
            if time.perf_counter() - started > timeout_limit:
                timed_out = True
                _progress_update(
                    lambda progress: progress.update(
                        stage=f"超过 {timeout_limit} 秒，正在终止…"
                    ),
                    state,
                )
                _kill(process)
                break
            time.sleep(0.05)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _kill(process)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        out_thread.join(timeout=5)
        err_thread.join(timeout=5)
    finally:
        with _core()._RUN_LOCK:
            state["proc"] = None
            cancelled = bool(state["cancelled"])
            state["cancelled"] = False
            progress = state.get("progress")
            if isinstance(progress, dict):
                progress["active"] = False
                progress["running"] = []
                progress["current"] = ""
                if cancelled:
                    progress["stage"] = "已取消"
                elif timed_out:
                    progress["stage"] = "已达到超时上限"

    stdout = "".join(stdout_chunks)
    stderr = "".join(stderr_chunks)
    if timed_out:
        return {
            "ok": False,
            "error": f"分析超时（超过 {timeout_limit} 秒）",
            "command": argv,
            "exit_code": None,
            "duration_ms": int((time.perf_counter() - started) * 1000),
            "payload": None,
            "stderr_tail": stderr[-2000:],
        }

    duration_ms = int((time.perf_counter() - started) * 1000)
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
            "stderr_tail": stderr[-2000:],
        }
    if payload is None and parse_error is None:
        stderr_text = stderr or ""
        if "ModuleNotFoundError" in stderr_text:
            parse_error = (
                "分析子进程缺少依赖（子进程使用 "
                f"{sys.executable}）。请用安装了项目依赖的 Python 运行本服务，"
                "例如项目虚拟环境：backend\\.venv\\Scripts\\python backend/server.py"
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
    with _core()._JOBS_LOCK:
        job["lines"].append({"t": _now_stamp(), "text": text})


def _prune_jobs() -> None:
    """Keep at most _core().MAX_JOBS_KEPT jobs, evicting only finished ones.

    A job that is still running must never be evicted: its worker thread
    holds an execution slot and owns the upload temp file, so dropping its
    record would leave an orphaned thread and a temp file nobody unlinks.
    When every job is still running the dict is allowed to exceed the cap
    temporarily; they get pruned as they finish.
    """
    with _core()._JOBS_LOCK:
        overflow = len(_core()._JOBS) - _core().MAX_JOBS_KEPT
        if overflow <= 0:
            return
        finished = sorted(
            (key for key in _core()._JOBS if _core()._JOBS[key].get("done")),
            key=lambda key: _core()._JOBS[key]["started"],
        )
        for key in finished[:overflow]:
            _core()._JOBS.pop(key, None)


def _finish_job(job: dict, **fields: object) -> None:
    with _core()._JOBS_LOCK:
        job.update(fields)
        job["done"] = True
        job["state"] = "done"


def _set_job_state(job: dict, state: str) -> None:
    with _core()._JOBS_LOCK:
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
        part for part in (str(_core().SRC_DIR), env.get("PYTHONPATH")) if part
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
    with _core()._JOBS_LOCK:
        _core()._JOBS[job_id] = job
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
    task = _core()._create_task(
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
    else:
        _core()._remove_upload_file(job.get("target"))
    _core()._clear_pending_upload(job.get("target"))


def _finalize_job(job: dict, target: Path) -> None:
    """Persist the task, release the upload, and clear pending-upload state."""
    _persist_job_task(job)
    if job.get("cleanup_target"):
        try:
            target.unlink()
        except OSError:
            pass
    _core()._clear_pending_upload(job.get("target"))


def _job_worker(job: dict, target: Path) -> None:
    """Run the CLI scan in the background, streaming stderr into the job log.

    stdout stays on its own pump thread so a hung child process hits the
    overall deadline instead of blocking the worker on ``stdout.read()``.
    """
    try:
        _job_log(job, f"目标: {target.name}（{target.stat().st_size} 字节）")
    except OSError as exc:
        _finish_job(job, error=f"目标文件不可读: {exc}")
        _finalize_job(job, target)
        return
    _core()._acquire_analysis_slot()
    started = time.perf_counter()
    timeout_limit = _core()._settings_snapshot()["analysis_timeout_seconds"]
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
            cwd=str(_core().REPO_ROOT),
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

        deadline = started + max(5.0, timeout_limit)
        while True:
            if process.poll() is not None:
                break
            if time.perf_counter() > deadline:
                process.kill()
                process.wait(timeout=30)
                _job_log(job, f"分析超时（> {timeout_limit}s），子进程已终止")
                _finish_job(
                    job,
                    error=f"分析超时（超过 {timeout_limit} 秒）",
                    duration_ms=int((time.perf_counter() - started) * 1000),
                )
                return
            pump_out.join(timeout=0.5)
            pump_err.join(timeout=0.0)

        pump_out.join(timeout=30)
        pump_err.join(timeout=30)
        wait_seconds = timeout_limit - (time.perf_counter() - started)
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
        _core()._release_analysis_slot()
        _finalize_job(job, target)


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
_TASK_RUN_ANALYZER_ROUTE = re.compile(
    r"/api/task-runs/(\d+)/analyzer/([A-Za-z0-9_.-]+)"
)
_TASK_RUN_TARGET_ROUTE = re.compile(r"/api/task-runs/(\d+)/target")
_TASK_RUN_CANCEL_ROUTE = re.compile(r"/api/task-runs/(\d+)/cancel")
_PRESET_ROUTE = re.compile(r"/api/presets/([A-Za-z0-9._-]{1,80})")

_API_DOCS_FILE = "api-docs.html"
