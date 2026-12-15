"""Keep the codebase free of pyflakes diagnostics."""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(
    importlib.util.find_spec("pyflakes") is None,
    reason="pyflakes dev dependency is not installed",
)
def test_pyflakes_reports_no_diagnostics():
    result = subprocess.run(
        [sys.executable, "-m", "pyflakes", "src/soinsight", "tests"],
        cwd=REPO,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    diagnostics = (result.stdout + result.stderr).strip()
    assert result.returncode == 0, diagnostics
    assert diagnostics == "", diagnostics
