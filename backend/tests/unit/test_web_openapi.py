"""OpenAPI description and API docs page for the web console."""

import json
import sys
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from soinsight.web import console


def _serve():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), console.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


def test_openapi_spec_covers_every_console_endpoint():
    httpd, base = _serve()
    try:
        with urllib.request.urlopen(base + "/api/openapi.json", timeout=10) as response:
            assert response.status == 200
            assert response.headers["Content-Type"].startswith("application/json")
            spec = json.loads(response.read().decode("utf-8"))
    finally:
        httpd.shutdown()
        httpd.server_close()

    assert spec["openapi"].startswith("3.0")
    assert spec["info"]["title"]
    assert spec["info"]["version"]
    paths = spec["paths"]
    expected = {
        "/api/health": {"get"},
        "/api/modules": {"get"},
        "/api/samples": {"get"},
        "/api/presets": {"get", "post"},
        "/api/presets/{preset_id}": {"patch", "delete"},
        "/api/projects": {"get", "post"},
        "/api/projects/{project_id}": {"patch", "delete"},
        "/api/projects/{project_id}/tasks": {"get"},
        "/api/overview": {"get"},
        "/api/settings": {"get", "patch"},
        "/api/tasks": {"get"},
        "/api/task-runs": {"get"},
        "/api/tasks/{task_id}": {"get", "patch", "delete"},
        "/api/tasks/{task_id}/runs": {"get"},
        "/api/tasks/{task_id}/run": {"post"},
        "/api/task-runs/{run_id}": {"get", "delete"},
        "/api/task-runs/{run_id}/analyzer/{analyzer_id}": {"get"},
        "/api/task-runs/{run_id}/target": {"get"},
        "/api/task-runs/{run_id}/cancel": {"post"},
        "/api/analyze": {"post"},
        "/api/jobs": {"post"},
        "/api/jobs/{job_id}/log": {"get"},
        "/api/jobs/{job_id}/result": {"get"},
        "/api/cancel": {"post"},
        "/api/report": {"get"},
        "/api/openapi.json": {"get"},
        "/api/docs": {"get"},
    }
    for path, methods in expected.items():
        assert path in paths, f"missing path {path}"
        assert methods <= set(paths[path]), f"missing methods for {path}"

    for path, methods in paths.items():
        for method, operation in methods.items():
            assert operation.get("operationId"), f"{method} {path} has no operationId"
            assert operation.get("responses"), f"{method} {path} has no responses"
            for parameter in operation.get("parameters", []):
                if parameter["in"] != "path":
                    continue
                assert parameter["required"] is True
                assert "{" + parameter["name"] + "}" in path


def test_api_docs_page_is_served():
    httpd, base = _serve()
    try:
        with urllib.request.urlopen(base + "/api/docs", timeout=10) as response:
            assert response.status == 200
            assert response.headers["Content-Type"].startswith("text/html")
            html = response.read().decode("utf-8")
    finally:
        httpd.shutdown()
        httpd.server_close()

    assert "/api/openapi.json" in html
    assert "SOInsight API" in html
