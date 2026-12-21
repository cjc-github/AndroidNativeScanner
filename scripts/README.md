# scripts 索引

所有项目级启动与运维脚本统一放在 `scripts/` 下；后端专用脚本位于
`backend/scripts/`。脚本固定优先使用后端目录下的本地 `backend/.venv` Python，
不修改系统 Python 环境，也不向系统或用户级 site-packages 安装依赖。日志与运行时
数据按模块归档：后端启动日志写入 `backend/logs/start.log`，本地数据库/预置脚本/
缓存写入 `backend/.soinsight/`，分析报告写入 `backend/reports/`；前端日志（如后续
产生）写入 `frontend/logs/`。以上目录均已被 `.gitignore` 忽略。

## 启动

| 脚本 | 用途 |
| --- | --- |
| `start.sh` / `start.ps1` | 一键启动：自动创建/复用 `backend/.venv`、按 `backend/requirements.txt` 安装依赖并启动 Web 控制台；参数透传给 `backend/server.py`（`--port` / `--host` / `--timeout` / `--no-open`） |
| `start-web.sh` / `start-web.bat` | 复用已就绪的 `backend/.venv` 直接启动 Web 控制台；缺少 `backend/.venv` 时回退系统 Python 并给出警告 |

## 后端脚本

| 脚本 | 用途 |
| --- | --- |
| `backend/scripts/build_cli.sh` | 从 `backend/` 构建 `soinsight` CLI wheel；默认优先使用 `backend/.venv/bin/python`，可用 `PYTHON_BIN` 覆盖 |
| `backend/scripts/fetch_samples.py` | 下载并校验 `backend/in/` 验证样本 |

启动命令示例：

```bash
./scripts/start.sh                         # Linux / macOS
./scripts/start.sh --port 9000
./scripts/start.sh --no-open --timeout 600
powershell -ExecutionPolicy Bypass -File scripts/start.ps1   # Windows
./scripts/start-web.sh                     # 已安装依赖时直接起服务
```
