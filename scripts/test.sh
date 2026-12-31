#!/usr/bin/env bash
# SOInsight 前后端测试脚本（Linux / macOS / Git Bash）
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [ -x "$ROOT_DIR/backend/.venv/bin/python" ]; then
  PYTHON="$ROOT_DIR/backend/.venv/bin/python"
else
  PYTHON="python3"
fi

if ! "$PYTHON" -c "import pytest" >/dev/null 2>&1; then
  echo "[test] 未找到 pytest，正在安装 backend[dev] 依赖…"
  "$PYTHON" -m pip install -e './backend[dev]' --disable-pip-version-check || {
    echo "安装 backend[dev] 依赖失败，请手动执行：$PYTHON -m pip install -e './backend[dev]'" >&2
    exit 1
  }
fi

export PYTHONPATH="$ROOT_DIR/backend/src"
"$PYTHON" -m pytest backend/tests -q

cd "$ROOT_DIR/frontend"
npm test
npm run build
