# SOInsight 快速使用

SOInsight（命令 `soinsight`）对 Linux/Android ELF 动态库（`.so`）做本地静态分析。本页只覆盖最简用法；完整参数、YAML 字段与设计细节见 `docs/archive/` 与 `docs/design/`。

## 0. 一键启动（推荐）

不想手动建环境、装依赖，用 `scripts/` 下的启动脚本。它会自动判断 Python 版本（≥3.10）、创建/复用 `backend/.venv`、按 `backend/pip-mirrors.toml` 里的配置装依赖，然后启动本地 Web 控制台并在浏览器打开。

```bash
# Linux / macOS
./scripts/start.sh

# 指定端口（后端默认 8791，也可用环境变量 SOINSIGHT_PORT；前端默认 5173）
./scripts/start.sh --backend 9000

# 指定前端 Vite 与后端端口
./scripts/start.sh --frontend 5174 --backend 9000

# 兼容旧参数 --port，以及不自动打开浏览器、调整单次分析超时
./scripts/start.sh --port 9000 --no-open --timeout 600
```

```powershell
# Windows（PowerShell）
powershell -ExecutionPolicy Bypass -File scripts/start.ps1
powershell -ExecutionPolicy Bypass -File scripts/start.ps1 -Port 9000
```

脚本行为：

- 已存在 `backend/.venv` 就直接复用，不会每次重装；
- 启动脚本与 `scripts/start-web.sh` / `scripts/start-web.bat` 均优先使用 `backend/.venv` Python，`VIRTUAL_ENV` / `PATH` / `PYTHONPATH` 仅作用于本次启动的子进程，不修改系统 Python 环境；
- 依赖只安装进 `backend/.venv`（`PYTHONNOUSERSITE=1` 隔离用户级 site-packages），按 `backend/requirements.txt` 的哈希判断是否要重装，改过依赖清单才会重新安装；
- 完整过程写入 `backend/logs/start.log`，出问题直接贴这个文件；
- `start.sh` 默认开发模式前台运行后端 + Vite，启动就绪后终端只打印页面地址和后端接口地址；支持 `--backend PORT` / `--frontend PORT`（`--port` 仍兼容为后端端口别名）；端口被占用时脚本会直接退出并提示可复制的换端口命令，例如 `./scripts/start.sh --frontend 5174 --backend 8792`；前端日志 `frontend/logs/frontend.log`，后端日志 `backend/logs/backend.log`，其余参数透传给 `backend/server.py`（`--host` / `--timeout` / `--no-open`）。

换 pip 镜像源改 `backend/pip-mirrors.toml` 的 `active` 一行即可，不用动脚本，详见 [pip 镜像源配置](pip-mirrors.md)。

## 1. 安装

想直接用命令行而不是网页，有两种方式。

源码目录内免安装运行：

```bash
PYTHONPATH=backend/src python3 -m soinsight --help
```

可编辑安装（推荐，先建虚拟环境）：

```bash
python3 -m venv backend/.venv && source backend/.venv/bin/activate
python -m pip install -U pip setuptools wheel
python -m pip install -e './backend[dev]'
soinsight --version
```

国内网络装得慢时换镜像，例如阿里云：

```bash
python -m pip install -e './backend[dev]' -i https://mirrors.aliyun.com/pypi/simple/
```

其他镜像和切换方式见 [pip 镜像源配置](pip-mirrors.md)。

## 2. 环境自检

```bash
soinsight doctor
soinsight modules list
```

### 获取验证样本（`backend/in/`）

集成测试与下文示例都引用 `backend/in/libtest_demo.so` 这个真实 ELF 样本（32 位 ARM 动态库），它**随仓库提供**，新克隆即可直接跑端到端测试，无需下载。

如需额外的跨架构样本，可运行获取脚本（这些较大的二进制被 `.gitignore` 排除，不入库）：

```bash
# Linux / macOS
python3 backend/scripts/fetch_samples.py            # 下载缺失的样本
python3 backend/scripts/fetch_samples.py --verify   # 校验 backend/in/ 下的全部样本
python3 backend/scripts/fetch_samples.py --list     # 查看样本清单

# Windows（Python 3.10+，本机 py -3 指向 3.10）
py -3 backend/scripts/fetch_samples.py
```

脚本从 BusyBox 的公开多架构构建下载真实 ELF，逐个做 SHA-256 校验和 ELF 魔数检查后才写入 `backend/in/`，按架构命名为 `busybox-armv7l.elf`、`busybox-i686.elf`、`busybox-mips.elf`、`busybox-armv8l.elf`；已入库的主样本 `libtest_demo.so` 只校验、不下载覆盖。

想测自己的库时，把任意真实 `.so` 复制到 `backend/in/` 即可——测试和 Web 控制台的样本下拉都会识别它。样本就绪后运行：

```bash
cd backend && python3 -m pytest tests/integration/test_implemented_capabilities.py
```

## 3. 常用命令

```bash
# 文件与 ELF 基础信息
soinsight basic file libfoo.so
soinsight basic elf libfoo.so

# 导出符号与函数签名（C++ demangle、JNI 解码）
soinsight basic symbols libfoo.so

# DWARF 调试信息（参数名/参数类型、返回类型、声明位置）
soinsight basic dwarf libfoo.so

# 安全加固与危险 API
soinsight security hardening libfoo.so
soinsight security dangerous-api libfoo.so

# 组合扫描：跨模块，只运行已实现的能力
soinsight scan libfoo.so --module-available basic,security
```

## 4. 输出

```bash
--format text|json|markdown|html|sarif   # 默认 text
-o result.json                           # 结果写入文件
--quiet                                  # 成功时完全静默（关闭进度行与文本结果）
```

## 5. 可复用 YAML 配置

```bash
soinsight config create quick-security
soinsight config set quick-security analysis.modules.basic '[file, elf]'
soinsight config use quick-security
soinsight scan libfoo.so
```

## 6. Web 控制台（可选）

不想敲命令时，可启动一个本地网页控制台，在浏览器里选择 .so 文件、勾选能力后一键分析，结果以卡片形式展示（ELF 头、符号表、发现项、DWARF 等）。

```bash
# 一键启动（自动建环境、装依赖），推荐
./scripts/start.sh                        # Linux / macOS
powershell -ExecutionPolicy Bypass -File scripts/start.ps1   # Windows

# 环境已就绪时，直接起服务
python3 backend/server.py         # 默认 http://127.0.0.1:8765，占用则顺延
python3 backend/server.py --port 9000 # 指定端口
python3 backend/server.py --no-open   # 不自动打开浏览器
```

用浏览器打开提示的地址即可。支持三种目标来源：**拖拽 / 点击上传 .so 文件**、**填写服务器上已有的绝对路径**、**直接选 `backend/in/` 目录里的样本**。分析后端就是 `soinsight` CLI（`--format json`），所以 CLI 能跑的能力，网页里都能跑。

`backend/src/soinsight/web/so-scan.html` 是单独的「深度分析台」：一键全量扫描 + 实时滚动日志 + 结果摘要，适合不想勾选能力、直接看全量的场景（入口在「设置 → 运行环境」）。

控制台有六个视图：总览 / 项目管理 / 任务管理 / 分析脚本 / 分析结果 / 设置，其中「设置 → 运行环境」可修改单次分析超时上限、上传大小上限、报告保留数量、最大并发分析数、运行结果保留数量/保留天数以及任务保留数量（0 表示不限制）。提供 8 套界面风格（快捷键 1–8 可切换，也可在「设置 → 界面风格」选择）。数据存放：项目 / 任务 / 运行实例存本地文件 `backend/.soinsight/state.json`（不进 git）；分析脚本存 `backend/presets/*.json`（进 git，可随仓库共享），读取时同步进本地 `web.db` 仅作镜像。

主控制台前端是 React 应用，源码在 `frontend/`，构建产物已经提交，运行时不依赖 Node。需要改前端时：

```bash
cd frontend
npm install
npm run build    # 类型检查 + 构建到 backend/src/soinsight/web
npm run dev      # 本地开发，/api 代理到 127.0.0.1:8791
```

> 默认仅监听本机 `127.0.0.1`，不上传任何数据到外部网络；非 ELF 文件或非法路径会被直接拒绝。
> 监听非回环地址时会自动生成访问令牌并打印首次访问链接（也可通过 `SOINSIGHT_WEB_TOKEN` 指定）；写操作会校验同源 `Origin`，拒绝跨站请求。
> 分析结果 JSON 会存到 `backend/reports/` 目录，「结果 JSON」Tab 里给出路径与下载入口，页面不内联渲染数 MB 的完整数据。

## 注意事项

- 六大模块共 47 项能力；架构上，ELF 解析覆盖 17 种 e_machine，PE/COFF 解析支持 PE32/PE32+，指令解码覆盖 x86/x86-64/ARM/AArch64/MIPS/PowerPC/RISC-V/S390/SPARC/SuperH/68K（32 位 ARM 支持 Thumb），交叉引用的引用解析覆盖 x86/ARM/AArch64。已实现 **39/47** 项：`basic.file`、`basic.pe`、`basic.elf`、`basic.symbols`、`basic.dwarf`、`basic.types`、`basic.cpp`、`basic.dynamic`、`basic.disasm`、`basic.cfg`、`basic.callgraph`、`basic.dataflow`、`basic.xref`、`basic.jni`、`advanced.strings`、`advanced.constants`、`advanced.algorithm`、`advanced.protocol`、`advanced.file-format`、`advanced.library`、`advanced.compiler`、`advanced.obfuscation`、`security.hardening`、`security.dangerous-api`、`security.vulnerability`、`security.risk`、`security.dynamic-loading`、`dynamic.trace`、`dynamic.arguments`、`dynamic.memory`、`dynamic.syscalls`、`dynamic.coverage`、`automation.binary-diff`、`automation.fuzz-target`、`automation.harness`、`automation.seed`、`automation.report`、`automation.crash-cluster`、`automation.workflow`；未实现的（AI 族 8 项）调用会返回 `ANALYSIS_PLAN_ERROR`（退出码 3）。
- `--module` 是严格展开（要求模块内能力全部已实现），日常请用 `--module-available`。
- V1 旧入口仍可用：`python3 backend/main.py libfoo.so`。

## 目录批量扫描

```bash
PYTHONPATH=backend/src python3 -m soinsight scan libs/ --include '*.so'
PYTHONPATH=backend/src python3 -m soinsight scan libfoo.so libbar.so --enable basic.file
```

`--include`/`--exclude` 按文件名或相对路径过滤，逐目标执行并聚合退出码。

Web 控制台同样支持：服务器路径填目录即可批量分析，页面会按目标列出结果并给出汇总。

`backend/server.py` 与 `soinsight web` 是同一控制台的两个入口（实现都在包内 `soinsight/web/console.py`）。

## 污点函数库

污点分析判断「数据从哪来、流到哪去」用的函数表是数据，可整份替换：

```bash
PYTHONPATH=backend/src python3 -m soinsight scan libfoo.so --taint-library my-taint.yaml
```

默认用 `backend/configs/taint-functions.yaml`（13 个 source、20 个 sink、6 个 propagator）。格式与自定义方式见 README 的「污点函数库」一节。

## CI 用法（Gate 与基线）

```bash
# 建立基线并确认当前状态（按 high 阈值判定，退出码 6 表示未通过）
soinsight scan libfoo.so --module-available basic,security \
  --fail-on high --update-baseline .soinsight/baseline.json

# CI 中只拦新问题
soinsight scan libfoo.so --module-available basic,security \
  --fail-on high --baseline .soinsight/baseline.json
```

基线内的问题仍会出现在报告里（标 `suppressed`/`[baselined]`），只是不再阻断构建。

## 动态分析（默认拒绝执行）

`dynamic.*` 会执行目标，因此默认拒绝。只有在配置中显式授权后才会继续判定：

```yaml
# 例如写在 ~/.config/soinsight/config.yaml 或项目配置里
dynamic_execution:
  authorized: true
  allow_targets: ["/opt/samples/libfoo.so"]   # 可选白名单
```

```bash
soinsight dynamic trace libfoo.so   # 未授权 → not-authorized；已授权但无沙箱 → no-sandbox
```

隔离靠探测（`bwrap` > `firejail` > `docker` > `unshare`），探测不到就拒绝，**不会**在宿主上裸跑。
当前 `dynamic.trace` 只产出沙箱执行计划（含超时/内存上限），不启动进程、不采集事件。

## 版本对比（Binary Diff）

```bash
soinsight diff old.so new.so            # 符号级：新增 / 移除 / 移动 / 大小变化
soinsight diff old.so new.so --format json
```

纯静态对比，秒级出结果；函数体级与 CFG 级差异不在范围内。

## 更多文档

- 原详细使用文档（快速开始/使用手册/命令参考/YAML 配置）：`docs/archive/`
- 模块体系与 47 项能力清单：`docs/module-system.md`
- 项目状态与路线图：`docs/project-status.md`
- 设计与扩展开发：`docs/design/design_v2.0.md`、`docs/extension-development.md`
