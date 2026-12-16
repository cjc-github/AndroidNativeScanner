"""SPA route fallback for the web console."""

import json
import sys
import threading
import urllib.error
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


def test_spa_paths_serve_the_console_entry():
    httpd, base = _serve()
    try:
        for path in (
            "/",
            "/project",
            "/projects",
            "/project/12",
            "/task/34",
            "/run/56",
            "/run/56/result",
            "/history",
            "/presets",
            "/settings",
            "/results",
        ):
            with urllib.request.urlopen(base + path, timeout=10) as response:
                assert response.status == 200, path
                assert response.headers["Content-Type"].startswith("text/html"), path
                body = response.read().decode("utf-8")
            assert 'id="root"' in body, path
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_api_and_missing_assets_still_return_json_404():
    httpd, base = _serve()
    try:
        for path in ("/api/not-there", "/assets/not-there.js"):
            try:
                urllib.request.urlopen(base + path, timeout=10)
            except urllib.error.HTTPError as exc:
                assert exc.code == 404, path
                payload = json.loads(exc.read().decode("utf-8"))
                assert payload["ok"] is False
                assert payload["error"]
            else:  # pragma: no cover - the request must fail
                raise AssertionError(f"{path} should return 404")
    finally:
        httpd.shutdown()
        httpd.server_close()
