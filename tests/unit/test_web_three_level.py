"""三级模型 + 脚本 CRUD 的端到端回归（隔离库 + 假分析结果注入）。"""
import json
import sqlite3
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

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

    # ---------- 迁移：旧库重名自动加后缀 ----------
    def test_migration_renames_legacy_duplicates(self):
        legacy = Path(self._tmp.name) / "legacy.db"
        conn = sqlite3.connect(legacy)
        conn.execute(
            "CREATE TABLE projects (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,"
            " description TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, updated_at REAL NOT NULL)"
        )
        conn.execute(
            "INSERT INTO projects(name, created_at, updated_at) VALUES ('重名项目', 1.0, 1.0)"
        )
        conn.execute(
            "INSERT INTO projects(name, created_at, updated_at) VALUES ('重名项目', 2.0, 2.0)"
        )
        conn.commit(); conn.close()
        with mock.patch.object(console, "DB_PATH", legacy):
            with console._db_conn() as conn2:
                rows = conn2.execute("SELECT name, version FROM projects ORDER BY id").fetchall()
        self.assertEqual([r["name"] for r in rows], ["重名项目", "重名项目 #2"])
        self.assertEqual([r["version"] for r in rows], ["", ""])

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
