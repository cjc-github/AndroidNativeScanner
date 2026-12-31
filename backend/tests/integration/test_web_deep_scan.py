"""Integration tests for the web console background job endpoints.

The job endpoints stream a subprocess's stderr into a pollable log, then
expose the CLI JSON payload, so the tests drive a real analysis of a small
text target (valid non-ELF) and a synthetic ELF from tests.conftest.
"""

import contextlib
import json
import re
import subprocess
import tempfile
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from tests.conftest import build_elf64_with_symbols

from soinsight.web import console as server_module


def _request(handler, base, method, data=None):
    return urllib.request.Request(base + handler, data=data, method=method)


def _isolate_db(cls):
    cls._db_tmp = tempfile.TemporaryDirectory()
    cls._db_patcher = mock.patch.object(
        server_module, "DB_PATH", Path(cls._db_tmp.name) / "test_web.db"
    )
    cls._db_patcher.start()


def _restore_db(cls):
    cls._db_patcher.stop()
    cls._db_tmp.cleanup()


class WebJobConsoleTests(unittest.TestCase):
    httpd: ThreadingHTTPServer
    base: str

    @classmethod
    def setUpClass(cls) -> None:
        _isolate_db(cls)
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server_module.Handler)
        thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        thread.start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        _restore_db(cls)

    def _start_job(self, body: bytes, filename: str) -> str:
        response = urllib.request.urlopen(
            urllib.request.Request(
                f"{self.base}/api/jobs",
                data=body,
                headers={"X-Filename": filename},
                method="POST",
            )
        )
        payload = json.load(response)
        self.assertEqual(response.status, 200)
        self.assertTrue(payload["ok"])
        return payload["job"]

    def _wait_done(self, job_id: str) -> dict:
        offset = 0
        collected: list[dict] = []
        for _ in range(240):
            response = urllib.request.urlopen(
                f"{self.base}/api/jobs/{job_id}/log?offset={offset}"
            )
            log = json.load(response)
            offset = log["offset"]
            collected.extend(log["lines"])
            if log["done"]:
                return {"lines": collected, "exit_code": log["exit_code"]}
            # The job spawns a real subprocess, which needs a few hundred ms to
            # start and import; polling without a pause burns through the
            # iteration budget before the job ever gets going.
            time.sleep(0.05)
        raise AssertionError("job did not finish within the harness timeout")

    def test_health_reports_registered_analyzers(self):
        response = urllib.request.urlopen(f"{self.base}/api/health")
        payload = json.load(response)
        self.assertTrue(payload["ok"])
        # The list comes from the registry, so it holds every registered
        # analyzer; the count itself grows with the product.
        self.assertGreater(len(payload["registered_analyzers"]), 0)
        self.assertIn("basic.file", payload["registered_analyzers"])

    def _job_log_text(self, log: dict) -> str:
        return "\n".join(
            f"{line['t']} {line['text']}" for line in log["lines"]
        )

    def test_job_runs_full_scan_and_streams_log(self):
        body = b"password=hunter2-secret\x00https://api.example.com/login\x00A" * 32
        job_id = self._start_job(body, "sample.so")

        with self.assertRaises(urllib.error.HTTPError) as early:
            urllib.request.urlopen(f"{self.base}/api/jobs/{job_id}/result")
        self.assertEqual(early.exception.code, 409)

        log = self._wait_done(job_id)
        # A text target fails the ELF chain (exit 5) but is still a valid
        # result payload; only transport-level errors must stay absent.
        self.assertIn(
            log["exit_code"], (0, 5),
            msg="job log:\n" + self._job_log_text(log),
        )
        joined = self._job_log_text(log)
        self.assertIn("子进程已启动", joined)
        self.assertIn("running advanced.strings", joined)
        self.assertIn("结果 JSON 已生成", joined)

        result = json.load(urllib.request.urlopen(
            f"{self.base}/api/jobs/{job_id}/result"
        ))
        self.assertIsNone(result["error"])
        resolved = result["payload"]["result"]["resolved_analyzers"]
        self.assertIn("advanced.strings", resolved)
        self.assertIn("security.risk", resolved)
        rule_ids = [
            finding["rule_id"] for finding in result["payload"]["result"]["findings"]
        ]
        self.assertIn("security.sensitive-string.password-token", rule_ids)

    def test_job_from_elf_target_scores_risk(self):
        # A hardened, benign shared object: stack canary and CFI runtime support
        # are present in the dynamic symbol table, so hardening flags nothing.
        blob = build_elf64_with_symbols(
            [
                ("", 0, 3, 0xFFF1, 0, 0),
                ("__stack_chk_fail", 1, 2, 0, 0, 0),
                ("__cfi_slowpath", 1, 2, 0, 0, 0),
            ],
            with_symtab=False,
        )
        job_id = self._start_job(blob, "libsample.so")

        log = self._wait_done(job_id)
        self.assertEqual(
            log["exit_code"], 0,
            msg="job log:\n" + self._job_log_text(log),
        )

        result = json.load(urllib.request.urlopen(
            f"{self.base}/api/jobs/{job_id}/result"
        ))
        risk = result["payload"]["result"]["results"]["security.risk"]["data"]
        self.assertEqual(risk["risk_level"], "low")
        self.assertEqual(risk["risk_score"], 0)

    def test_result_of_unknown_job_is_404(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(f"{self.base}/api/jobs/" + "0" * 12 + "/result")
        self.assertEqual(ctx.exception.code, 404)



class WebAnalyzeMultiModeTests(unittest.TestCase):
    """``POST /api/analyze?mode=multi`` runs exactly the capabilities picked."""

    httpd: ThreadingHTTPServer
    base: str

    @classmethod
    def setUpClass(cls) -> None:
        _isolate_db(cls)
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server_module.Handler)
        thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        thread.start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        _restore_db(cls)

    def _analyze(self, query: str, body: bytes | None = None):
        request = urllib.request.Request(
            f"{self.base}/api/analyze?{query}", data=body, method="POST"
        )
        request.add_header("X-Filename", "libsample.so")
        return urllib.request.urlopen(request)

    def test_multi_runs_only_selected_capabilities(self):
        blob = build_elf64_with_symbols([("", 0, 3, 0xFFF1, 0, 0)], with_symtab=False)
        response = self._analyze("mode=multi&capabilities=basic.file,basic.elf", blob)
        self.assertEqual(response.status, 200)

        payload = json.load(response)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["exit_code"], 0)

        result = payload["payload"]["result"]
        self.assertEqual(sorted(result["resolved_analyzers"]), ["basic.elf", "basic.file"])
        self.assertEqual(sorted(result["results"]), ["basic.elf", "basic.file"])

    def test_multi_results_carry_text_output(self):
        blob = build_elf64_with_symbols([("", 0, 3, 0xFFF1, 0, 0)], with_symtab=False)
        payload = json.load(self._analyze("mode=multi&capabilities=basic.file,basic.elf", blob))

        for analyzer_id, entry in payload["payload"]["result"]["results"].items():
            self.assertTrue(entry["text"], f"{analyzer_id} 的 text 为空")
            self.assertTrue(
                entry["text"].startswith("==="),
                f"{analyzer_id} 的 text 不是预期的标题格式: {entry['text'][:40]!r}",
            )

    def test_multi_rejects_empty_capability_list(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._analyze("mode=multi&capabilities=", b"placeholder")
        self.assertEqual(ctx.exception.code, 400)
        body = json.load(ctx.exception)
        self.assertFalse(body["ok"])
        self.assertIn("capabilities", body["error"])

    def test_multi_rejects_unknown_capability(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._analyze("mode=multi&capabilities=basic.elf,bogus.thing", b"placeholder")
        self.assertEqual(ctx.exception.code, 400)
        body = json.load(ctx.exception)
        self.assertFalse(body["ok"])
        self.assertIn("bogus.thing", body["error"])


class WebStaticRouteTests(unittest.TestCase):
    """Only real web assets may be served, never the server's own source."""

    httpd: ThreadingHTTPServer
    base: str

    @classmethod
    def setUpClass(cls) -> None:
        _isolate_db(cls)
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server_module.Handler)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        _restore_db(cls)

    def test_serves_console_pages(self):
        for route in ("/", "/index.html", "/so-scan.html"):
            with urllib.request.urlopen(self.base + route) as response:
                self.assertEqual(response.status, 200)
                self.assertIn("SOInsight", response.read().decode("utf-8"))

    def _built_asset_routes(self):
        """Extract the hashed Vite assets referenced by the built index.html."""
        with urllib.request.urlopen(self.base + "/index.html") as response:
            page = response.read().decode("utf-8")
        css = re.findall(r'href="(/assets/[^"]+\.css)"', page)
        js = re.findall(r'src="(/assets/[^"]+\.js)"', page)
        self.assertEqual(len(css), 1, f"expected one built stylesheet, got {css}")
        self.assertEqual(len(js), 1, f"expected one built script, got {js}")
        return page, css[0], js[0]

    def test_static_assets_are_not_cached_heuristically(self):
        """index.html must revalidate on every reload.

        The console is under active development. Without an explicit
        Cache-Control the browser applies heuristic caching, so after an edit
        a plain reload can still execute the previous version and the page
        then behaves differently from the source on disk.
        """
        _, css_route, js_route = self._built_asset_routes()
        for route in ("/", "/index.html", "/so-scan.html", css_route, js_route):
            with self.subTest(route=route):
                with urllib.request.urlopen(self.base + route) as response:
                    cache = (response.headers.get("Cache-Control") or "").lower()
                self.assertIn("no-cache", cache)
                self.assertIn("must-revalidate", cache)

    def test_serves_built_react_assets(self):
        """index.html is the Vite build of the React console.

        The page must reference the hashed bundle under /assets/ instead of
        the retired hand-written console.js/console.css pair, the server must
        hand those files out with the right content type, and the only inline
        script left is the pre-CSS theme restore in <head>.
        """
        page, css_route, js_route = self._built_asset_routes()
        self.assertNotIn('src="console.js"', page)
        self.assertNotIn('href="console.css"', page)
        self.assertIn('id="root"', page)
        self.assertNotIn("<style>", page)

        # External module scripts do not match "<script>", so this only
        # captures real inline blocks.
        inline_blocks = re.findall(r"<script>(.*?)</script>", page, flags=re.S)
        self.assertEqual(len(inline_blocks), 1, "expected one theme-restore inline script")
        self.assertIn("soinsight-console-style", inline_blocks[0])

        for route, content_type in (
            (css_route, "text/css"),
            (js_route, "text/javascript"),
        ):
            with self.subTest(route=route):
                with urllib.request.urlopen(self.base + route) as response:
                    self.assertEqual(response.status, 200)
                    self.assertIn(content_type, response.headers.get("Content-Type", ""))
                    self.assertGreater(len(response.read()), 0)

    def test_never_serves_server_source_or_launcher(self):
        for route in ("/server.py", "/start-web.bat", "/__pycache__/server.cpython-310.pyc"):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(self.base + route)
            self.assertEqual(ctx.exception.code, 404, f"{route} 不应可下载")

    def test_rejects_path_traversal_outside_web_dir(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(self.base + "/../README.md")
        self.assertIn(ctx.exception.code, (403, 404))


class WebCancelTests(unittest.TestCase):
    """``/api/cancel`` stops the in-flight analysis instead of waiting it out."""

    httpd: ThreadingHTTPServer
    base: str

    @classmethod
    def setUpClass(cls) -> None:
        _isolate_db(cls)
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server_module.Handler)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        _restore_db(cls)

    def test_cancel_endpoint_reports_nothing_running(self):
        request = urllib.request.Request(self.base + "/api/cancel", data=b"", method="POST")
        with urllib.request.urlopen(request) as response:
            self.assertEqual(response.status, 200)
            payload = json.load(response)
        self.assertEqual(payload, {"ok": True, "cancelled": False})

    @contextlib.contextmanager
    def _analysis_with_fake_child(self, timeout: float | None = None):
        """Run ``_run_analysis`` against a long-sleeping child instead of the CLI.

        Yields ``(thread, holder)``; the holder collects the returned envelope.
        The patch is always torn down, so a failing assertion cannot leak a
        patched ``Popen`` into the rest of the suite.
        """
        sleep_argv = [sys.executable, "-c", "import time; time.sleep(60)"]
        real_popen = subprocess.Popen
        holder: dict[str, dict] = {}

        def fake_popen(_argv, **kwargs):
            return real_popen(sleep_argv, **kwargs)

        def worker():
            holder["result"] = server_module._run_analysis(
                "single", "basic.elf", "", Path("unused-target")
            )

        patches = [mock.patch.object(server_module.subprocess, "Popen", fake_popen)]
        if timeout is not None:
            patches.append(mock.patch.object(server_module, "ANALYSIS_TIMEOUT", timeout))
        for patch in patches:
            patch.start()
        thread = threading.Thread(target=worker, daemon=True)
        try:
            thread.start()
            deadline = time.time() + 10
            while time.time() < deadline:
                with server_module._RUN_LOCK:
                    if server_module._RUN_STATE["proc"] is not None:
                        break
                time.sleep(0.02)
            else:
                self.fail("分析子进程始终没有启动")
            yield thread, holder
        finally:
            for patch in patches:
                patch.stop()
            thread.join(timeout=20)

    def test_progress_endpoint_reports_idle_and_running_state(self):
        with urllib.request.urlopen(self.base + "/api/progress", timeout=10) as response:
            idle = json.load(response)
        self.assertTrue(idle["ok"])
        self.assertFalse(idle["running"])
        self.assertIsNone(idle["progress"])

        with self._analysis_with_fake_child() as (_thread, _holder):
            with urllib.request.urlopen(
                self.base + "/api/progress", timeout=10
            ) as response:
                active = json.load(response)
        self.assertTrue(active["ok"])
        self.assertTrue(active["running"])
        self.assertIsInstance(active["progress"], dict)
        self.assertTrue(active["progress"]["active"])
        self.assertIn("stage", active["progress"])

    def test_cancel_kills_the_running_child(self):
        with self._analysis_with_fake_child() as (thread, holder):
            started = time.time()
            self.assertTrue(server_module.request_cancel())
            thread.join(timeout=20)
            elapsed = time.time() - started
        self.assertFalse(thread.is_alive(), "取消后分析线程仍在阻塞")
        self.assertFalse(holder["result"]["ok"])
        self.assertEqual(holder["result"]["error"], "分析已取消")
        self.assertLess(elapsed, 15, "取消应立刻返回，而不是等子进程自己结束")

    def test_timeout_kills_the_running_child(self):
        with self._analysis_with_fake_child(timeout=1) as (thread, holder):
            thread.join(timeout=20)
        self.assertFalse(thread.is_alive(), "超时后分析线程仍在阻塞")
        self.assertFalse(holder["result"]["ok"])
        self.assertIn("超时", holder["result"]["error"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
