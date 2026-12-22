"""三级模型 + 脚本 CRUD 的端到端回归（隔离状态目录 + 假分析结果注入）。"""
import json
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from soinsight.web import console


def fake_envelope(ok=True, caps=("basic.file",), target="libsample.so"):
    """一个最小但结构完整的 /api/analyze 响应，避免测试真的跑子进程。"""
    findings = [{"severity": "low", "id": "F1", "message": "demo"}] if ok else []
    return {
        "ok": ok,
        "error": None if ok else "boom",
        "command": ["python", "-m", "soinsight"],
        "exit_code": 0 if ok else 1,
        "duration_ms": 12,
        "payload": {
            "result": {
                "status": "success" if ok else "error",
                "target": {"name": target, "path": "/tmp/" + target, "sha256": "ab" * 32, "size": 128},
                "results": {c: {"data": {}} for c in caps},
                "findings": findings,
            }
        },
    }


class ThreeLevelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls._db = mock.patch.object(console, "DB_PATH", Path(cls._tmp.name) / "t.db")
        cls._presets = mock.patch.object(console, "PRESETS_DIR", Path(cls._tmp.name) / "presets")
        cls._db.start(); cls._presets.start()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), console.Handler)
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        import threading
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown(); cls.httpd.server_close()
        cls._db.stop(); cls._presets.stop()
        cls._tmp.cleanup()

    def _req(self, path, method="GET", data=b""):
        request = urllib.request.Request(self.base + path, data=data, method=method)
        return urllib.request.urlopen(request, timeout=30)

    def _json(self, path, method="GET", data=b""):
        with self._req(path, method, data) as r:
            return json.load(r)

    def _post(self, path):
        return self._json(path, "POST")

    def _patch(self, path):
        return self._json(path, "PATCH")

    def _delete(self, path):
        return self._json(path, "DELETE")

    def _mk_project(self, name, version="v1"):
        return self._post(
            "/api/projects?name=" + urllib.parse.quote(name)
            + "&version=" + urllib.parse.quote(version)
        )["project"]

    # ---------- 项目名唯一 ----------
    def test_duplicate_project_name_is_rejected(self):
        self._mk_project("唯一项目")
        request = urllib.request.Request(
            self.base + "/api/projects?name=" + urllib.parse.quote("唯一项目")
            + "&version=v1",
            data=b"", method="POST")
        with self.assertRaises(urllib.error.HTTPError) as raised:
            urllib.request.urlopen(request, timeout=10)
        self.assertEqual(raised.exception.code, 409)
        payload = json.loads(raised.exception.read().decode("utf-8"))
        self.assertIn("已存在", payload["error"])

    def test_rename_to_existing_name_is_rejected(self):
        self._mk_project("甲项目")
        other = self._mk_project("乙项目")
        request = urllib.request.Request(
            self.base + f"/api/projects/{other['id']}?name=" + urllib.parse.quote("甲项目"),
            data=b"", method="PATCH")
        with self.assertRaises(urllib.error.HTTPError) as raised:
            urllib.request.urlopen(request, timeout=10)
        self.assertEqual(raised.exception.code, 404)

    def test_rename_to_own_name_ok(self):
        p = self._mk_project("自名项目")
        payload = self._patch(f"/api/projects/{p['id']}?name=" + urllib.parse.quote("自名项目"))
        self.assertTrue(payload["ok"])

    # ---------- 项目版本 ----------
    def test_project_version_is_created_edited_and_limited(self):
        created = self._post(
            "/api/projects?name=" + urllib.parse.quote("版本项目")
            + "&version=" + urllib.parse.quote("1234567890")
        )["project"]
        self.assertEqual(created["version"], "1234567890")

        updated = self._patch(
            f"/api/projects/{created['id']}?version=" + urllib.parse.quote("v2.0")
        )["project"]
        self.assertEqual(updated["version"], "v2.0")

        # 缺省 version 保持原样
        renamed = self._patch(
            f"/api/projects/{created['id']}?name=" + urllib.parse.quote("版本项目2")
        )["project"]
        self.assertEqual(renamed["version"], "v2.0")

        for method, path in (
            ("POST", "/api/projects?name=" + urllib.parse.quote("超长版本") + "&version=" + urllib.parse.quote("12345678901")),
            ("PATCH", f"/api/projects/{created['id']}?version=" + urllib.parse.quote("12345678901")),
        ):
            request = urllib.request.Request(self.base + path, data=b"", method=method)
            with self.assertRaises(urllib.error.HTTPError) as raised:
                urllib.request.urlopen(request, timeout=10)
            self.assertEqual(raised.exception.code, 400)
            payload = json.loads(raised.exception.read().decode("utf-8"))
            self.assertIn("10", payload["error"])

    def test_project_version_is_required(self):
        project = self._mk_project("必填版本校验")
        for method, path in (
            ("POST", "/api/projects?name=" + urllib.parse.quote("缺版本项目")),
            ("PATCH", f"/api/projects/{project['id']}?version="),
        ):
            request = urllib.request.Request(self.base + path, data=b"", method=method)
            with self.assertRaises(urllib.error.HTTPError) as raised:
                urllib.request.urlopen(request, timeout=10)
            self.assertEqual(raised.exception.code, 400)
            payload = json.loads(raised.exception.read().decode("utf-8"))
            self.assertIn("不能为空", payload["error"])

    # ---------- 预置脚本：JSON 为准，读取时同步进本地数据库 ----------
    def test_presets_are_mirrored_into_db_on_read(self):
        created = self._post(
            "/api/presets?name=" + urllib.parse.quote("镜像脚本")
            + "&mode=multi&capabilities=basic.file"
        )
        pid = created["preset"]["id"]
        preset_file = Path(console.PRESETS_DIR) / f"{pid}.json"
        # 保存只写 JSON 文件（presets/ 目录受 git 管理）
        self.assertTrue(preset_file.is_file())
        with console._db_conn() as conn:
            ids = {row["id"] for row in conn.execute("SELECT id FROM presets")}
        self.assertNotIn(pid, ids, "保存不应该直接写数据库")
        # 读取时把 JSON 同步进数据库的 presets 表
        listed = self._json("/api/presets")["presets"]
        self.assertTrue(any(item["id"] == pid for item in listed))
        with console._db_conn() as conn:
            row = conn.execute("SELECT * FROM presets WHERE id = ?", (pid,)).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["name"], "镜像脚本")
        self.assertEqual(json.loads(row["capabilities"]), ["basic.file"])
        # 直接从 git 目录删掉文件（模拟 git 上的变更）→ 下次读取库里的也清掉
        preset_file.unlink()
        self._json("/api/presets")
        with console._db_conn() as conn:
            ids = {row["id"] for row in conn.execute("SELECT id FROM presets")}
        self.assertNotIn(pid, ids)

    # ---------- 项目 / 任务：本地状态文件，不进数据库 ----------
    def test_projects_and_tasks_live_in_the_state_file_not_the_db(self):
        project = self._mk_project("文件项目")
        task = console._create_task(
            project["id"], "文件任务", fake_envelope(), target_name="a.so"
        )
        state_file = console._state_path()
        self.assertTrue(state_file.is_file())
        saved = json.loads(state_file.read_text(encoding="utf-8"))
        self.assertIn(project["id"], [p["id"] for p in saved["projects"]])
        self.assertTrue(any(t["id"] == task["id"] for t in saved["tasks"]))
        # 完整结果载荷另存成文件，不塞进状态文件
        self.assertNotIn("result", saved["tasks"][0])
        self.assertTrue(
            (console._results_dir() / f"run-{task['run']['id']}.json").is_file()
        )
        # 数据库里不再有旧的项目 / 任务表
        with console._db_conn() as conn:
            tables = {
                row["name"]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
        self.assertNotIn("projects", tables)
        self.assertNotIn("tasks", tables)
        self.assertNotIn("task_runs", tables)

    def test_state_survives_a_restart(self):
        project = self._mk_project("重启项目")
        # 模拟服务重启：丢掉内存缓存，重新从磁盘读取
        console._STATE_CACHE = None
        console._STATE_CACHE_PATH = None
        projects = self._json("/api/projects")["projects"]
        self.assertTrue(any(p["id"] == project["id"] for p in projects))

    # ---------- 任务 + 实例 ----------
    def test_same_name_task_appends_runs(self):
        project = self._mk_project("实例项目")
        # 第一次运行
        with mock.patch.object(console, "_run_analysis", return_value=fake_envelope()):
            with console._db_conn():
                pass
            # 直接调用 _create_task 模拟 /api/analyze 落库路径
            first = console._create_task(project["id"], "回归任务", fake_envelope(), target_name="a.so")
        self.assertEqual(first["run_seq"], 1)
        self.assertEqual(first["run_count"], 1)
        # 同名任务第二次运行 → 复用任务、追加实例
        second = console._create_task(project["id"], "回归任务", fake_envelope(), target_name="a.so")
        self.assertEqual(second["id"], first["id"], "同名任务应复用同一行")
        self.assertEqual(second["run_seq"], 2)
        self.assertEqual(second["run_count"], 2)
        # 实例列表
        runs = self._json(f"/api/tasks/{first['id']}/runs")["runs"]
        self.assertEqual([r["seq"] for r in runs], [2, 1])
        # 实例详情含完整结果
        detail = self._json(f"/api/task-runs/{runs[0]['id']}")["run"]
        self.assertTrue(detail["result"]["ok"])
        self.assertEqual(detail["task_name"], "回归任务")
        # 删除实例
        deleted = self._delete(f"/api/task-runs/{runs[0]['id']}")
        self.assertTrue(deleted["ok"])
        runs_after = self._json(f"/api/tasks/{first['id']}/runs")["runs"]
        self.assertEqual(len(runs_after), 1)
        with self.assertRaises(urllib.error.HTTPError) as raised:
            self._delete(f"/api/task-runs/{runs[0]['id']}")
        self.assertEqual(raised.exception.code, 404)

    # ---------- 任务改分析项 ----------
    def test_task_capabilities_editable(self):
        project = self._mk_project("改项项目")
        task = console._create_task(project["id"], "改项任务", fake_envelope(), capabilities=("basic.file",))
        params = urllib.parse.urlencode({"mode": "multi", "capabilities": "basic.file,basic.elf"})
        payload = self._patch(f"/api/tasks/{task['id']}?{params}")
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["task"]["capabilities"], ["basic.file", "basic.elf"])
        self.assertEqual(payload["task"]["mode"], "multi")
        # 改成组合扫描
        payload = self._patch(f"/api/tasks/{task['id']}?mode=scan")
        self.assertEqual(payload["task"]["mode"], "scan")
        # 已有实例的历史不受影响
        runs = self._json(f"/api/tasks/{task['id']}/runs")["runs"]
        self.assertEqual(runs[0]["capabilities"], ["basic.file"])

    # ---------- 预置脚本 CRUD ----------
    def test_preset_full_crud(self):
        created = self._post("/api/presets?name=" + urllib.parse.quote("脚本甲") + "&mode=multi&capabilities=basic.file,basic.elf")
        self.assertTrue(created["ok"])
        pid = created["preset"]["id"]
        old_file = Path(console.PRESETS_DIR) / f"{pid}.json"
        self.assertTrue(old_file.is_file())
        # 编辑：改名字 + 改分析项
        params = urllib.parse.urlencode({"name": "脚本乙", "capabilities": "basic.file"})
        updated = self._patch(f"/api/presets/{pid}?{params}")
        self.assertTrue(updated["ok"])
        self.assertEqual(updated["preset"]["name"], "脚本乙")
        self.assertEqual(updated["preset"]["capabilities"], ["basic.file"])
        self.assertFalse(old_file.exists(), "改名后旧文件应删除")
        new_file = Path(console.PRESETS_DIR) / f"{updated['preset']['id']}.json"
        self.assertTrue(new_file.is_file())
        # 非法分析项被拒绝
        with self.assertRaises(urllib.error.HTTPError) as raised:
            self._patch(f"/api/presets/{updated['preset']['id']}?capabilities=bad.cap")
        self.assertEqual(raised.exception.code, 400)
        # 编辑不存在的脚本 → 404
        with self.assertRaises(urllib.error.HTTPError) as raised:
            self._patch("/api/presets/not-there?name=x")
        self.assertEqual(raised.exception.code, 404)
        # 删除
        self.assertTrue(self._delete(f"/api/presets/{updated['preset']['id']}")["ok"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
