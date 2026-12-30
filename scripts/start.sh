#!/usr/bin/env bash
# SOInsight 一键启动：自动找 Python、建虚拟环境、装依赖、启动 Web 控制台。
#
# 设计要点：
# - 只依赖 bash + python3，不需要预装任何第三方工具；
# - 已存在 backend/.venv 就复用，避免每次重装；
# - 依赖装过一次就跳过（用 backend/.venv/.deps-installed 标记，改 backend/requirements.txt 会自动失效）；
# - pip 镜像从 backend/pip-mirrors.toml 读，改配置不用改脚本；
# - 所有输出同时落到 backend/logs/start.log，出问题时可以直接贴这个文件。
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VENV_DIR="$ROOT_DIR/backend/.venv"
VENV_PY="$VENV_DIR/bin/python"
LOG_DIR="$ROOT_DIR/backend/logs"
LOG_FILE="$LOG_DIR/start.log"
MIRROR_FILE="$ROOT_DIR/backend/pip-mirrors.toml"
REQ_FILE="$ROOT_DIR/backend/requirements.txt"
MARKER="$VENV_DIR/.deps-installed"

# log 走 stderr：mirror_args 的 stdout 要交给 mapfile 当 pip 参数用，
# 日志若走 stdout 会被一起捕获，拼成 "[start] pip 源：…" 这种非法 requirement。
log()  { printf '[start] %s\n' "$*" >&2; }
warn() { printf '[start] 警告：%s\n' "$*" >&2; }
die()  { printf '[start] 错误：%s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'USAGE'
SOInsight 一键启动脚本

用法:
  ./scripts/start.sh [选项] [透传给 backend/server.py 的参数]

选项:
  --backend PORT    后端服务端口（默认 8791，也可用 SOINSIGHT_PORT；兼容 --port PORT）
  --frontend PORT   前端开发服务端口（显式指定时同时启动 Vite 开发服务；默认由后端托管构建产物）
  -h, --help        显示本帮助

其他参数（透传给 backend/server.py）:
  --host HOST / --timeout SEC / --no-open 等
USAGE
}

validate_port() {
  local label="$1" value="$2" number
  case "$value" in
    ''|*[!0-9]*) die "${label}端口必须是数字：$value" ;;
  esac
  number=$((10#$value))
  if [ "$number" -lt 1 ] || [ "$number" -gt 65535 ]; then
    die "${label}端口必须在 1-65535 之间：$value"
  fi
}

BACKEND_PORT="${SOINSIGHT_PORT:-8791}"
FRONTEND_PORT=""
SERVER_ARGS=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --frontend)
      [ "$#" -ge 2 ] || die "--frontend 缺少端口值"
      FRONTEND_PORT="$2"
      shift 2
      ;;
    --frontend=*)
      FRONTEND_PORT="${1#*=}"
      shift
      ;;
    --backend)
      [ "$#" -ge 2 ] || die "--backend 缺少端口值"
      BACKEND_PORT="$2"
      shift 2
      ;;
    --backend=*)
      BACKEND_PORT="${1#*=}"
      shift
      ;;
    --port)
      [ "$#" -ge 2 ] || die "--port 缺少端口值"
      BACKEND_PORT="$2"
      shift 2
      ;;
    --port=*)
      BACKEND_PORT="${1#*=}"
      shift
      ;;
    *)
      SERVER_ARGS+=("$1")
      shift
      ;;
  esac
done

validate_port "后端" "$BACKEND_PORT"
if [ -n "$FRONTEND_PORT" ]; then
  validate_port "前端" "$FRONTEND_PORT"
  if [ "$FRONTEND_PORT" = "$BACKEND_PORT" ]; then
    die "前端端口与后端端口不能相同：$BACKEND_PORT。示例：./scripts/start.sh --frontend 5174 --backend 8792"
  fi
fi

next_port() {
  local value=$((10#$1))
  if [ "$value" -lt 65535 ]; then
    printf '%s' "$((value + 1))"
  else
    printf '1'
  fi
}

next_free_port() {
  local value=$((10#$1)) candidate attempts=20
  while [ "$attempts" -gt 0 ]; do
    candidate="$(next_port "$value")"
    if ! port_in_use "$candidate"; then
      printf '%s' "$candidate"
      return 0
    fi
    value="$candidate"
    attempts=$((attempts - 1))
  done
  next_port "$1"
}

port_in_use() {
  local port="$1" probe=""
  if [ -x "$VENV_PY" ]; then
    probe="$VENV_PY"
  elif command -v python3 >/dev/null 2>&1; then
    probe="python3"
  elif command -v python >/dev/null 2>&1; then
    probe="python"
  fi
  if [ -n "$probe" ]; then
    "$probe" - "$port" <<'PY'
import socket
import sys

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    sock.bind(("127.0.0.1", int(sys.argv[1])))
except OSError:
    raise SystemExit(0)
finally:
    sock.close()
raise SystemExit(1)
PY
    return $?
  fi
  (exec 3<>"/dev/tcp/127.0.0.1/${port}") 2>/dev/null
}

port_occupied_hint() {
  local label="$1" port="$2"
  local suggest_frontend suggest_backend
  if [ -n "$FRONTEND_PORT" ]; then
    suggest_frontend="$FRONTEND_PORT"
  else
    suggest_frontend="$(next_free_port 5173)"
  fi
  suggest_backend="$BACKEND_PORT"
  if [ "$label" = "后端" ]; then
    suggest_backend="$(next_free_port "$port")"
  else
    suggest_frontend="$(next_free_port "$port")"
  fi
  local hint="./scripts/start.sh --backend ${suggest_backend}"
  if [ -n "$FRONTEND_PORT" ]; then
    hint="./scripts/start.sh --frontend ${suggest_frontend} --backend ${suggest_backend}"
  fi
  cat >&2 <<EOF

[错误] ${label}端口 ${port} 已被占用，无法启动。
请更换端口后重试，例如：
  ${hint}
查看端口占用：
  ss -ltnp | grep :${port}
  lsof -iTCP:${port} -sTCP:LISTEN
EOF
  exit 1
}

mkdir -p "$LOG_DIR"

# 所有输出镜像到日志文件，方便回溯
exec > >(tee -a "$LOG_FILE") 2>&1

log "项目目录：$ROOT_DIR"

# ---------------------------------------------------------------- 端口与参数预检
if port_in_use "$BACKEND_PORT"; then
  port_occupied_hint "后端" "$BACKEND_PORT"
fi
if [ -n "$FRONTEND_PORT" ] && port_in_use "$FRONTEND_PORT"; then
  port_occupied_hint "前端" "$FRONTEND_PORT"
fi
if [ -n "$FRONTEND_PORT" ]; then
  command -v npm >/dev/null 2>&1 || die "指定了 --frontend，但未找到 npm。请先安装 Node.js 20+，或不传 --frontend 直接使用后端托管的构建产物。"
  [ -d "$ROOT_DIR/frontend/node_modules" ] || die "前端依赖未安装：请先执行 cd frontend && npm install，或省略 --frontend 使用后端托管的构建产物。"
fi

# ---------------------------------------------------------------- 找 Python
# 依次尝试 python3 / python，并要求 >= 3.10（setup.cfg 的 python_requires）。
# 系统 Python 只作为引导解释器用于创建本地 backend/.venv，不向系统环境安装任何依赖。
find_python() {
  local candidate
  for candidate in python3 python; do
    command -v "$candidate" >/dev/null 2>&1 || continue
    if "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
      command -v "$candidate"
      return 0
    fi
    warn "$candidate 版本低于 3.10，已跳过"
  done
  return 1
}

PYTHON=""
if [ -x "$VENV_PY" ]; then
  PYTHON="$VENV_PY"
  log "复用已有虚拟环境：$VENV_DIR"
else
  PYTHON="$(find_python)" || die "未找到 Python 3.10+。请先安装 Python 3.10 或更高版本。"
  log "引导 Python（仅用于创建本地 backend/.venv）：$PYTHON ($("$PYTHON" -V 2>&1))"

  log "创建虚拟环境 backend/.venv …"
  "$PYTHON" -m venv "$VENV_DIR" || die "创建虚拟环境失败。Debian/Ubuntu 可能需要：sudo apt install python3-venv"
  PYTHON="$VENV_PY"
  [ -x "$PYTHON" ] || die "虚拟环境创建后未找到 Python：$PYTHON"
fi

# 后续所有 Python / pip 与子进程都固定走项目本地 backend/.venv，不依赖外部已激活环境，
# 也不向系统 Python 环境写入依赖。环境变量只作用于本启动脚本及其子进程。
export VIRTUAL_ENV="$VENV_DIR"
export PATH="$VENV_DIR/bin:$PATH"
export PYTHONPATH="$ROOT_DIR/backend/src"
export PYTHONNOUSERSITE=1
export PIP_REQUIRE_VIRTUALENV=1
unset PYTHONHOME
log "使用本地虚拟环境 Python：$PYTHON ($("$PYTHON" -V 2>&1))"

# ---------------------------------------------------------------- 读镜像配置
# 只解析 active 与对应 url，避免为读一个配置引入 TOML 依赖。
mirror_args() {
  local active url
  active="$(sed -n 's/^[[:space:]]*active[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$MIRROR_FILE" 2>/dev/null | head -1)"
  [ -n "${active:-}" ] || active="default"

  if [ "$active" = "default" ]; then
    log "pip 源：PyPI 官方"
    return 0
  fi

  url="$(awk -v key="[sources.$active]" '
    $0 ~ /^[[:space:]]*\[sources\./ { in_section = ($0 == key) }
    in_section && /^[[:space:]]*url[[:space:]]*=/ {
      gsub(/^[^"]*"/, ""); gsub(/"[[:space:]]*$/, ""); print; exit
    }' "$MIRROR_FILE" 2>/dev/null)"

  if [ -z "$url" ]; then
    warn "pip-mirrors.toml 里找不到 sources.$active 的 url，回落到 PyPI 官方源"
    log "pip 源：PyPI 官方（回落）"
    return 0
  fi

  log "pip 源：$active -> $url"
  printf '%s\n' "-i" "$url"
}

# PIP_INDEX_URL 由 pip 原生支持，设了就以它为准，本文件的 active 被忽略
PIP_EXTRA=()
if [ -n "${PIP_INDEX_URL:-}" ]; then
  log "检测到环境变量 PIP_INDEX_URL，优先使用它"
else
  if [ -f "$MIRROR_FILE" ]; then
    mapfile -t PIP_EXTRA < <(mirror_args)
  else
    warn "未找到 pip-mirrors.toml，使用 PyPI 官方源"
  fi
fi

# ---------------------------------------------------------------- 装依赖
# 标记文件记录 requirements.txt 的校验和：改了依赖清单才重装。
req_hash() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$REQ_FILE" | cut -d' ' -f1
  else md5sum "$REQ_FILE" | cut -d' ' -f1; fi
}

install_deps() {
  log "升级 pip / setuptools / wheel …"
  "$PYTHON" -m pip install --disable-pip-version-check -U pip setuptools wheel "${PIP_EXTRA[@]}" \
    || warn "升级 pip 失败，继续使用当前版本"

  log "安装项目依赖（requirements.txt）…"
  "$PYTHON" -m pip install --disable-pip-version-check -r "$REQ_FILE" "${PIP_EXTRA[@]}" \
    || die "依赖安装失败。可检查网络/镜像，或查看 $LOG_FILE"

  log "以可编辑模式安装项目本身（这样 soinsight 命令可直接用）…"
  "$PYTHON" -m pip install --disable-pip-version-check -e "$ROOT_DIR/backend" "${PIP_EXTRA[@]}" \
    || warn "可编辑安装失败；Web 控制台仍可用，但 soinsight 命令可能未加入 PATH"

  printf '%s\n' "$(req_hash)" > "$MARKER"
  log "依赖安装完成"
}

if [ ! -f "$REQ_FILE" ]; then
  die "未找到 requirements.txt"
fi

if [ -f "$MARKER" ] && [ "$(cat "$MARKER" 2>/dev/null)" = "$(req_hash)" ]; then
  log "依赖已是最新（标记文件匹配），跳过安装"
else
  install_deps
fi

# ---------------------------------------------------------------- 启动
if [ -z "$FRONTEND_PORT" ]; then
  log "启动 Web 控制台 http://127.0.0.1:$BACKEND_PORT"
  if [ "${#SERVER_ARGS[@]}" -gt 0 ]; then
    exec "$PYTHON" "$ROOT_DIR/backend/server.py" --port "$BACKEND_PORT" "${SERVER_ARGS[@]}"
  fi
  exec "$PYTHON" "$ROOT_DIR/backend/server.py" --port "$BACKEND_PORT"
fi

# 开发模式：后端 API + 前端 Vite 开发服务，两个端口分别可配
NO_OPEN=0
for arg in ${SERVER_ARGS[@]+"${SERVER_ARGS[@]}"}; do
  if [ "$arg" = "--no-open" ]; then
    NO_OPEN=1
  fi
done

mkdir -p "$ROOT_DIR/frontend/logs"
BACKEND_LOG="$LOG_DIR/backend.log"
FRONTEND_LOG="$ROOT_DIR/frontend/logs/frontend.log"
BACKEND_ARGS=(--port "$BACKEND_PORT")
if [ "$NO_OPEN" -eq 0 ]; then
  BACKEND_ARGS+=(--no-open)
fi
if [ "${#SERVER_ARGS[@]}" -gt 0 ]; then
  BACKEND_ARGS+=("${SERVER_ARGS[@]}")
fi

log "启动后端服务 http://127.0.0.1:$BACKEND_PORT（日志：$BACKEND_LOG）"
"$PYTHON" "$ROOT_DIR/backend/server.py" "${BACKEND_ARGS[@]}" > "$BACKEND_LOG" 2>&1 &
BACKEND_PID=$!
FRONTEND_PID=""

cleanup_services() {
  trap - EXIT INT TERM
  if [ -n "$FRONTEND_PID" ]; then
    kill "$FRONTEND_PID" 2>/dev/null || true
    pkill -TERM -P "$FRONTEND_PID" 2>/dev/null || true
    pkill -TERM -f "vite --port ${FRONTEND_PORT}" 2>/dev/null || true
    wait "$FRONTEND_PID" 2>/dev/null || true
  fi
  if [ -n "$BACKEND_PID" ]; then
    kill "$BACKEND_PID" 2>/dev/null || true
    wait "$BACKEND_PID" 2>/dev/null || true
  fi
}
trap cleanup_services EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [ "$NO_OPEN" -eq 0 ]; then
  (
    sleep 1
    "$PYTHON" - "$FRONTEND_PORT" <<'PY' >/dev/null 2>&1 || true
import sys
import webbrowser
webbrowser.open(f"http://127.0.0.1:{sys.argv[1]}")
PY
  ) &
fi

log "启动前端开发服务 http://127.0.0.1:$FRONTEND_PORT（日志：$FRONTEND_LOG）"
cd "$ROOT_DIR/frontend"
SOINSIGHT_BACKEND_PORT="$BACKEND_PORT" SOINSIGHT_FRONTEND_PORT="$FRONTEND_PORT" \
  npm run dev -- --port "$FRONTEND_PORT" --host 127.0.0.1 > >(tee -a "$FRONTEND_LOG") 2>&1 &
FRONTEND_PID=$!
wait "$FRONTEND_PID"
