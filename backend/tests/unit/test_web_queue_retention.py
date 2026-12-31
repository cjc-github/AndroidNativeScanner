"""Web console analysis queue concurrency and result retention policy."""

import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from soinsight.web import console


class QueueAndRetentionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._db = mock.patch.object(
            console, "DB_PATH", Path(self._tmp.name) / "web.db"
        )
        self._db.start()
        console._STATE_CACHE = None
        console._STATE_CACHE_PATH = None
        console._RUNNING_ANALYSES = 0
        console._QUEUED_ANALYSES = 0

    def tearDown(self):
        self._db.stop()
        self._tmp.cleanup()

    def test_slot_queue_honours_configured_concurrency(self):
        console._update_settings({"max_concurrent_analyses": "2"})
        active = 0
        peak = 0
        lock = threading.Lock()

        def worker():
            nonlocal active, peak
            console._acquire_analysis_slot()
            try:
                with lock:
                    active += 1
                    peak = max(peak, active)
                time.sleep(0.08)
                with lock:
                    active -= 1
            finally:
                console._release_analysis_slot()

        threads = [threading.Thread(target=worker) for _ in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(peak, 2)
        self.assertEqual(console._RUNNING_ANALYSES, 0)

    def test_result_retention_prunes_old_runs_and_orphan_files(self):
        root = Path(self._tmp.name)
        target = root / "sample.so"
        target.write_bytes(b"ELF")
        with console._STATE_LOCK:
            state = console._state()
            state["projects"] = [
                {"id": 1, "name": "P", "created_at": 1, "description": "", "version": "v1"}
            ]
            state["tasks"] = [
                {
                    "id": 1,
                    "project_id": 1,
                    "name": "T",
                    "target_name": "sample.so",
                    "target_path": str(target),
                    "created_at": 1,
                    "last_run_id": 5,
                }
            ]
            state["runs"] = [
                {
                    "id": run_id,
                    "task_id": 1,
                    "seq": run_id,
                    "status": "success",
                    "created_at": 1000 + run_id,
                    "target_name": "sample.so",
                    "target_path": str(target),
                    "mode": "scan",
                    "capabilities": [],
                }
                for run_id in range(1, 6)
            ]
            state["next"] = {"project": 2, "task": 2, "run": 6}
            console._save_state()
        results_dir = console._results_dir()
        for run_id in range(1, 6):
            console._write_run_result(run_id, {"ok": True, "n": run_id})
        (results_dir / "run-999.json").write_text("{}", encoding="utf-8")

        console._update_settings({"max_results_kept": "3"})

        with console._STATE_LOCK:
            state = console._state()
            remaining = sorted(run["id"] for run in state["runs"])
            last_run_id = state["tasks"][0]["last_run_id"]
        files = sorted(path.name for path in results_dir.glob("run-*.json"))
        self.assertEqual(remaining, [3, 4, 5])
        self.assertEqual(last_run_id, 5)
        self.assertEqual(files, ["run-3.json", "run-4.json", "run-5.json"])

        console._update_settings({"max_results_kept": "0"})
        with console._STATE_LOCK:
            self.assertEqual(len(console._state()["runs"]), 3)

    def test_recover_interrupted_runs_marks_running_as_error(self):
        with console._STATE_LOCK:
            state = console._state()
            state["projects"] = [
                {"id": 1, "name": "P", "created_at": 1, "description": "", "version": "v1"}
            ]
            state["tasks"] = [
                {
                    "id": 1,
                    "project_id": 1,
                    "name": "T",
                    "created_at": 1,
                    "status": "running",
                    "last_run_id": 1,
                }
            ]
            state["runs"] = [
                {"id": 1, "task_id": 1, "seq": 1, "status": "running", "created_at": 1}
            ]
            console._save_state()
        recovered = console._recover_interrupted_runs()
        self.assertEqual(recovered, 1)
        with console._STATE_LOCK:
            state = console._state()
        self.assertEqual(state["runs"][0]["status"], "error")
        self.assertIn("中断", state["runs"][0]["error_message"])
        self.assertEqual(state["tasks"][0]["status"], "error")

    def test_cancel_queued_task_run_finishes_immediately(self):
        with console._STATE_LOCK:
            state = console._state()
            state["projects"] = [
                {"id": 1, "name": "P", "created_at": 1, "description": "", "version": "v1"}
            ]
            state["tasks"] = [
                {
                    "id": 1,
                    "project_id": 1,
                    "name": "T",
                    "created_at": 1,
                    "status": "running",
                    "last_run_id": 42,
                }
            ]
            state["runs"] = [
                {
                    "id": 42,
                    "task_id": 1,
                    "seq": 1,
                    "status": "running",
                    "created_at": 1,
                    "target_name": "a.so",
                }
            ]
            console._save_state()
        event = threading.Event()
        console._TASK_RUN_STATES[42] = {
            "id": 42,
            "state": "queued",
            "cancelled": False,
            "cancel_event": event,
        }
        try:
            self.assertTrue(console._cancel_task_run(42))
            self.assertTrue(event.is_set())
            self.assertNotIn(42, console._TASK_RUN_STATES)
            with console._STATE_LOCK:
                run = console._state()["runs"][0]
                task = console._state()["tasks"][0]
            self.assertEqual(run["status"], "error")
            self.assertEqual(run["error_message"], "分析已取消")
            self.assertEqual(task["status"], "error")
            self.assertFalse(console._acquire_analysis_slot(cancel_event=event))
            self.assertFalse(console._cancel_task_run(999))
        finally:
            console._TASK_RUN_STATES.pop(42, None)

    def test_max_tasks_kept_prunes_old_tasks_and_results(self):
        root = Path(self._tmp.name)
        target = root / "sample.so"
        target.write_bytes(b"ELF")
        with console._STATE_LOCK:
            state = console._state()
            state["projects"] = [
                {"id": 1, "name": "P", "created_at": 1, "description": "", "version": "v1"}
            ]
            state["tasks"] = [
                {
                    "id": task_id,
                    "project_id": 1,
                    "name": f"T{task_id}",
                    "target_name": "sample.so",
                    "target_path": str(target),
                    "created_at": task_id,
                    "updated_at": task_id,
                    "last_run_id": task_id,
                }
                for task_id in range(1, 4)
            ]
            state["runs"] = [
                {
                    "id": task_id,
                    "task_id": task_id,
                    "seq": 1,
                    "status": "success",
                    "created_at": task_id,
                    "target_name": "sample.so",
                    "target_path": str(target),
                }
                for task_id in range(1, 4)
            ]
            state["next"] = {"project": 2, "task": 4, "run": 4}
            console._save_state()
        results_dir = console._results_dir()
        for run_id in range(1, 4):
            console._write_run_result(run_id, {"ok": True})
        console._update_settings({"max_tasks_kept": "1"})
        with console._STATE_LOCK:
            state = console._state()
        self.assertEqual([task["id"] for task in state["tasks"]], [3])
        self.assertEqual([run["id"] for run in state["runs"]], [3])
        self.assertEqual(
            sorted(path.name for path in results_dir.glob("run-*.json")),
            ["run-3.json"],
        )

    def test_lazy_summary_and_analyzer_target_lookup(self):
        with console._STATE_LOCK:
            state = console._state()
            state["projects"] = [
                {"id": 1, "name": "P", "created_at": 1, "description": "", "version": "v1"}
            ]
            state["tasks"] = [
                {"id": 1, "project_id": 1, "name": "T", "created_at": 1}
            ]
            state["runs"] = [
                {"id": 1, "task_id": 1, "seq": 1, "status": "success", "created_at": 1}
            ]
            state["next"] = {"project": 2, "task": 2, "run": 2}
            console._save_state()
        console._write_run_result(
            1,
            {
                "ok": True,
                "payload": {
                    "result": {
                        "results": {
                            "basic.file": {
                                "status": "success",
                                "duration_ms": 3,
                                "data": {"x": 1},
                                "text": "hello",
                            }
                        }
                    },
                    "summary": {"target_count": 2},
                    "results": {
                        "/a.so": {"results": {"basic.file": {"status": "success", "data": {"y": 2}}}}
                    },
                },
            },
        )
        summary = console._get_task_run(1, summary=True)
        self.assertTrue(summary["result_lazy"])
        meta = summary["result"]["payload"]["result"]["results"]["basic.file"]
        self.assertEqual(meta, {"status": "success", "duration_ms": 3})
        batch_meta = summary["result"]["payload"]["results"]["/a.so"]["results"]["basic.file"]
        self.assertEqual(batch_meta, {"status": "success"})
        analyzer = console._get_run_analyzer_result(1, "basic.file")
        self.assertEqual(analyzer["data"], {"x": 1})
        target = console._get_run_target_result(1, "/a.so")
        self.assertEqual(target["results"]["basic.file"]["data"], {"y": 2})


if __name__ == "__main__":
    unittest.main()
