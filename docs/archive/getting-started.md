# SOInsight 快速开始

## 1. 选择版本

| 需求 | 推荐入口 |
|---|---|
| 立即使用已有 `.so` 扫描功能 | V1：`python3 backend/main.py` |
| 查看或开发六大模块 CLI 框架 | V2：`python3 -m soinsight` / `soinsight` |
| 新增长期维护能力 | V2 namespaced Analyzer SDK |

V2 目前不能替代 V1 的真实扫描能力。

## 2. 环境

- V2：Python 3.10+、pip；
- 构建 Wheel：setuptools、wheel；
- V1 及未来基础分析：`readelf`、`nm`、`strings`（通常来自 binutils）。

## 3. 无安装运行 V2

```bash
PYTHONPATH=backend/src python3 -m soinsight --version
PYTHONPATH=backend/src python3 -m soinsight --help
PYTHONPATH=backend/src python3 -m soinsight modules list
PYTHONPATH=backend/src python3 -m soinsight modules show basic
PYTHONPATH=backend/src python3 -m soinsight doctor
```

尝试一个领域命令：

```bash
PYTHONPATH=backend/src python3 -m soinsight basic elf README.md --format json
```

当前 `basic.elf` Analyzer 已实现：对 README.md 这类非 ELF 目标会返回 `INVALID_ELF` 诊断（整体状态 `partial`）；对真实 ELF（如 `backend/in/libtest_demo.so`）会输出头部解析结果。

## 4. 安装开发版本

推荐在项目内创建 Python 虚拟环境后安装，避免系统 Python 目录权限问题：

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -U pip setuptools wheel
python -m pip install -e ./backend
soinsight --help
soinsight modules list
```

开发依赖与测试：

```bash
# 若已激活 .venv，可直接复用该环境
python -m pip install -e './backend[dev]'
cd backend && python -m pytest -q
```

## 5. 构建 CLI Wheel

推荐命令：

```bash
./backend/scripts/build_cli.sh
```

脚本会构建 Wheel、校验 `soinsight` CLI、六大模块包和 console entry point，并执行源码树版本冒烟测试。默认产物：

```text
backend/dist/soinsight-2.0.0.dev0-py3-none-any.whl
```

安装产物：

```bash
python -m pip install --force-reinstall backend/dist/soinsight-*.whl
soinsight --version
```

构建后直接安装：

```bash
./backend/scripts/build_cli.sh --install
```

等价核心构建命令：

```bash
python3 -m pip wheel ./backend --no-deps --no-build-isolation --wheel-dir backend/dist
```

## 6. 验证框架

```bash
soinsight modules list
soinsight plugins list
soinsight doctor
soinsight scan README.md --format json
```

预期：

- `modules list` 显示六个产品模块及其实现状态；
- `plugins list` 当前显示 6 个内置 Analyzer（`basic.file`、`basic.elf`、`basic.symbols`、`basic.dwarf`、`security.hardening`、`security.dangerous-api`）；
- `doctor` 以健康检查格式显示 `Product modules        6`；
- 默认 `scan README.md --format json` 会执行默认启用的 `basic.file` Analyzer。

## 7. 创建首个 YAML 配置

```bash
export SOINSIGHT_CONFIG_DIR="$PWD/.soinsight-configs"
soinsight config create quick
soinsight config set quick analysis.modules.basic '[file, elf]'
soinsight config validate quick
soinsight config use quick
soinsight config current
soinsight scan README.md --format json
```

`basic.file` 已实现会正常执行；若 YAML 选择了尚未注册的 `basic.types` 等能力，会返回 `ANALYSIS_PLAN_ERROR`。诊断中列出的 Analyzer 应来自 YAML，这说明选择链路已生效。完整说明见 [YAML 配置指南](configuration.md)。

## 8. 运行 V1

```bash
python3 backend/main.py libexample.so
python3 backend/main.py ./lib/
python3 backend/main.py --help
```

V1 彩色输出可选依赖：

```bash
python3 -m pip install termcolor
```

## 9. 常见问题

### `No module named soinsight`

在仓库根目录使用：

```bash
PYTHONPATH=backend/src python3 -m soinsight --help
```

或先创建并激活虚拟环境，再执行 `python -m pip install -e ./backend`。

### `basic elf` 对非 ELF 目标报 `INVALID_ELF`

`basic.elf` Analyzer 已注册；对非 ELF 文件（如 README.md）会返回 `INVALID_ELF` 诊断和整体 `partial` 状态，这是预期行为。`basic.symbols`、`basic.dwarf` 依赖 `basic.elf`，此时会以 `DEPENDENCY_FAILED` 被跳过；对真正的 ELF 文件则输出导出函数、签名和调试信息。

### 为什么 `modules` 比 `plugins` 多？

`modules` 是产品能力目录，`plugins` 是技术实现注册表。前者已包含 42 项能力定义，后者当前注册了 `basic.file`、`basic.elf`、`basic.symbols`、`basic.dwarf`、`security.hardening`、`security.dangerous-api`，其余 Analyzer 待实现后注册。
