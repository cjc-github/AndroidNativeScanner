#!/usr/bin/env bash
# SOInsight Web console launcher - the Linux/macOS twin of start-web.bat.
set -euo pipefail
cd "$(dirname "$0")/.."

VENV_DIR="$PWD/backend/.venv"
VENV_PY="$VENV_DIR/bin/python"
PY=""

# 优先固定使用项目本地 backend/.venv：不依赖外部已激活环境，也不向系统 Python 安装依赖。
if [ -x "$VENV_PY" ]; then
  PY="$VENV_PY"
  export VIRTUAL_ENV="$VENV_DIR"
  export PATH="$VENV_DIR/bin:$PATH"
  export PYTHONPATH="$PWD/backend/src"
  export PYTHONNOUSERSITE=1
  export PIP_REQUIRE_VIRTUALENV=1
  unset PYTHONHOME
elif command -v python3 >/dev/null 2>&1; then
  PY="python3"
  echo "[start-web] 警告：未找到本地 backend/.venv，将使用系统 Python（$PY）。建议先运行 ./scripts/start.sh 创建项目虚拟环境。" >&2
elif command -v python >/dev/null 2>&1; then
  PY="python"
  echo "[start-web] 警告：未找到本地 backend/.venv，将使用系统 Python（$PY）。建议先运行 ./scripts/start.sh 创建项目虚拟环境。" >&2
else
  echo "Python 3 was not found and local backend/.venv is missing. Run ./scripts/start.sh first." >&2
  exit 1
fi

exec "$PY" backend/server.py "$@"
