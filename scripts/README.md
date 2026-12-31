# scripts 索引

所有项目级启动与运维脚本统一放在 `scripts/` 下；后端专用脚本位于
`backend/scripts/`。脚本固定优先使用后端目录下的本地 `backend/.venv` Python，
不修改系统 Python 环境，也不向系统或用户级 site-packages 安装依赖。日志与运行时
数据按模块归档：后端启动日志写入 `backend/logs/start.log`，本地状态/镜像数据库/
结果载荷（`.soinsight/`）与分析报告（`backend/reports/`）、分析脚本目录
（`backend/presets/`）各自分开放；`.soinsight/` 与 `reports/` 已被 `.gitignore`
忽略，`backend/presets/` 则受 git 管理、随仓库分发。前端日志（如后续
产生）写入 `frontend/logs/`。

## 启动

| 脚本 | 用途 |
| --- | --- |
| `start.sh` / `start.ps1` | 一键启动：自动创建/复用 `backend/.venv`、按 `backend/requirements.txt` 安装依赖并启动 Web 控制台；`start.sh` 默认以开发模式前台启动后端 + Vite（默认端口 8791 / 5173，支持 `--backend PORT`、`--frontend PORT`，兼容 `--port`），就绪后终端只打印页面地址和后端接口地址，日志写入 `backend/logs/` 与 `frontend/logs/` |
| `start-web.sh` / `start-web.bat` | 复用已就绪的 `backend/.venv` 直接启动 Web 控制台；缺少 `backend/.venv` 时回退系统 Python 并给出警告 |
| `test.sh` / `test.ps1` | 统一测试入口：运行后端 `pytest backend/tests`、前端 `npm test` 与 `npm run build`；需先安装 `backend[dev]` 依赖 |

## 后端脚本

| 脚本 | 用途 |
| --- | --- |
| `backend/scripts/build_cli.sh` | 从 `backend/` 构建 `soinsight` CLI wheel；默认优先使用 `backend/.venv/bin/python`，可用 `PYTHON_BIN` 覆盖 |
| `backend/scripts/fetch_samples.py` | 下载并校验 `backend/in/` 验证样本 |
| `backend/scripts/migrate_storage.py` | 一次性迁移：把旧版 `web.db` 的项目/任务/实例迁到 `.soinsight/state.json`，旧 `.soinsight/presets/` 迁到 `backend/presets/`（支持 `--dry-run` / `--force`） |

启动命令示例：

```bash
./scripts/start.sh                         # Linux / macOS，开发模式前台启动前后端
./scripts/start.sh --backend 9000
./scripts/start.sh --frontend 5174 --backend 9000
./scripts/start.sh --no-open --timeout 600
powershell -ExecutionPolicy Bypass -File scripts/start.ps1   # Windows
./scripts/start-web.sh                     # 已安装依赖时直接起服务
```

端口被占用时脚本会立即退出并给出可复制的换端口命令（如
`./scripts/start.sh --frontend 5174 --backend 8792`）；后端日志写入
`backend/logs/backend.log`，前端 Vite 日志写入 `frontend/logs/frontend.log`。
