# 功能实现状态清单

**快照日期：2026-12-29**（基于代码与文档核实；已实现 39/47 项能力）

本文档把项目「已实现」与「可能未实现」的功能点整理为一页清单，便于交接与规划。详细路线图见 `project-status.md`，能力定义见 `module-system.md`。

---

## 一、已实现的功能点

### 1. V1 分析流水线（`python3 backend/main.py`， legacy 保留）

| 功能 | 位置 | 说明 |
|---|---|---|
| ELF 头/段分析 | `backend/src/analyzer/elf_analyzer.py` | 依赖外部 binutils（readelf） |
| 符号分析 | `backend/src/analyzer/symbol_analyzer.py` | 依赖 nm |
| 字符串提取 | `backend/src/analyzer/string_analyzer.py` + `backend/src/utils.py` | 依赖 strings |
| URL 提取 | `backend/src/analyzer/url_analyzer.py` | 批量扫描内置 |
| 敏感信息检测 | `backend/src/analyzer/sensitive_analyzer.py` | 密码/密钥等模式 |
| Base64 字符串检测 | `backend/src/analyzer/base64_analyzer.py` | 含可解码校验 |
| JNI 方法名解析 | `backend/src/analyzer/jni_analyzer.py` | Java_ 前缀拆解 |
| 单文件/目录批量扫描 | `backend/src/cli.py` | `-j` 并行、`-t` 超时、`-o reports` 输出、`-q` |
| 分项 + 汇总报告 | `analysis_coordinator.py`、`safe_write_report` | 各 analyzer 独立报告 |

### 2. V2 框架层（`soinsight`，六大共享机制）

- [x] 六大产品模块目录与命名空间：`basic`/`advanced`/`security`/`dynamic`/`ai`/`automation`，47 项能力 Catalog（`backend/src/soinsight/modules/*/__init__.py`）
- [x] 领域化 CLI 命令树、`modules list/show`、`scan --module`（严格模式）与 `scan --module-available`（跨域展开）、隐藏 V1 兼容别名
- [x] Target/Result/Finding/Diagnostic 统一模型（`core/models/`）
- [x] Analyzer/Rule/Profile/Renderer SDK + Registry（`core/analyzer/`、`core/rules/`、`core/profiles/`）
- [x] 依赖 DAG、循环检测、stage 并发调度器（`jobs > 1`，`core/runtime/scheduler.py`）
- [x] 异常隔离、依赖跳过、结果聚合（`aggregator.py`）
- [x] Analyzer 执行计划 Planner（`planner.py`）
- [x] 运行时控制：超时看门狗（daemon 线程）、SIGINT 取消令牌（二次信号立即中止）、进度观察者（stderr 进度行、`--quiet` 关闭）（`core/runtime/runtime.py`、`progress.py`）
- [x] 文件缓存：按“代码指纹 / 目标 sha256 / analyzer 版本”三层命中/写入，代码变更自动失效；`--no-cache`、`--cache-dir`、`cache info/clean/prune`（`core/runtime/cache.py`）
- [x] ToolRunner、FileArtifactStore、PluginLoader 边界（`infrastructure/tools/`、`infrastructure/storage/`、`infrastructure/plugins/`）
- [x] entry point 插件自动发现（组名 `soinsight.analyzers`，`plugins list`）
- [x] YAML 配置体系：Schema、`config create/list/show/validate/use/current/clear/set/unset`、托管目录 + 活动配置、模块/能力选择、排除、runtime/output/capability options 合并（`infrastructure/config/`）
- [x] 内置 Profile：`quick`（basic.file/basic.elf）与 `security`（security.hardening）
- [x] CLI 输出规范：状态列、分组 help、`doctor`、`--quiet`、TTY 颜色、窄终端自适应、`report` 二次渲染
- [x] 退出码与错误语义：能力未实现 → `ANALYSIS_PLAN_ERROR`（预期外壳行为）

### 2.1 架构支持

| 层次 | 覆盖 | 说明 |
| --- | --- | --- |
| ELF 解析 | 17 种 e_machine | 头/节/段/符号/重定位/DWARF/C++ demangle/JNI 解码，与架构无关 |
| PE/COFF 解析 | PE32 / PE32+（x86、x86-64、ARM64 等） | 头/节表/导入表/导出表/资源目录/调试目录/安全标志，纯 Python 实现 |
| 指令解码 | x86、x86-64、ARM、AArch64、MIPS、PowerPC、RISC-V、S390、SPARC、SuperH、68K | 按 e_machine + 位宽 + 字节序选 Capstone 模式；IA-64 因 Capstone 无对应架构而不支持 |
| 引用解析（交叉引用） | x86、ARM、AArch64 | 逐指令集实现；其余架构有解码器但无引用解析器，此时明确报 `XREF_UNSUPPORTED_ARCH` |

32 位 ARM 的 **Thumb** 单独处理：ARM ELF 用符号值的 bit 0 标记 Thumb 函数，模式按函数逐个决定（现代 Android ARM 代码几乎全是 Thumb）。没有这一步，ARM 镜像会被按 ARM 模式解码，整条指令流失步——实测一个真实 armeabi-v7a 库，修复前解出 370 条指令且全是噪声，修复后是 2234 条正确指令，调用边从 17 条（0 条直接调用）变成 76 条（40 条直接调用）。ARM 的函数入口发现同样交给解码器：字节级序言扫描在 Thumb 库上误报率超过 60%，解码器判定后准确率 99.5%。

### 3. V2 已实现的真正 Analyzer 与 Rule（39/47 能力）

| 能力 ID | 内容 | 位置 |
|---|---|---|
| `basic.file` | 文件属性、SHA-256、Magic/格式识别（ELF / PE） | `analyzers/basic.py` |
| `basic.pe` | PE/DLL 头、节表、导入导出表、资源、调试路径与安全标志 | `analyzers/pe.py` + `infrastructure/pe/` |
| `basic.elf` | ELF 类、字节序、类型、机器、入口、段表计数 | `analyzers/basic.py` |
| `basic.symbols` | `.dynsym`/`.symtab` 导出枚举 + C++ demangle + JNI 签名恢复；PE 导出/导入表映射到同一符号结构 | `analyzers/symbols.py` |
| `basic.dwarf` | DWARF 2-5 参数名/类型/返回类型/声明位置，渲染层与 symbols 联合 | `analyzers/dwarf.py` |
| `basic.types` | 合并 ELF+DWARF 恢复函数签名、全局变量和 class/struct/union/enum 复合类型（含成员/基类/枚举值） | `analyzers/types.py` |
| `basic.cpp` | RTTI/vtable/typeinfo 符号 + 构造/析构克隆码 + 虚方法/继承（DWARF 基类与 RTTI 互证）；仅定义符号产生类证据，纯 C 结构不入清单 | `analyzers/cpp.py` |
| `basic.disasm` | 可执行分节拆分、函数边界（符号优先 + x86-64/AArch64 序言扫描补齐）与 Capstone 指令解码；支持 ELF 与 PE 适配（PE 以 ImageBase + RVA 映射节表与导出符号）；解码器缺失/架构不支持时降级为边界事实 | `analyzers/disasm.py` + `infrastructure/disasm.py` |
| `basic.cfg` | 按函数构建控制流图：leader 切分基本块、`branch`/`cond`/`call`/`call_indirect`/`jump_indirect`/`fallthrough` 边分类、DFS 回边环检测；支持 ELF / PE；间接目标不猜测 | `analyzers/cfg.py` + `infrastructure/cfg.py` |
| `basic.callgraph` | 调用点解析为 local/import/indirect；PLT 桩经自身 GOT 槽匹配 `.rela.*` 恢复导入符号名，PE 经 IAT 槽（`call [rip+disp]` / `call [abs]`）解析导入调用；间接调用不带 callee；`callers_of` 反向索引与 `external_calls` 汇总 | `analyzers/callgraph.py` + `infrastructure/callgraph.py` |
| `basic.dataflow` | 函数内 use-def + 到达定义（支持 ELF / PE）：按基本块聚合 `defs`/`uses`，`uses` 带 `reaching`；寄存器从操作数文本读取，子寄存器折叠到架构寄存器；前向数据流跨块传播。**另含参数可控性（污点）**：以 ABI 传参寄存器为源，跨基本块传播，调用点消费 tainted 参数时记录 `call-argument`；并按**污点函数库**（`backend/configs/taint-functions.yaml`，可用 `--taint-library` 替换）识别 source/sink 调用，产出 source→caller→sink 的跨函数链路 | `analyzers/dataflow.py` + `infrastructure/dataflow.py` |
| `basic.dynamic` | 动态链接事实：依赖清单、`SONAME`、RPATH/RUNPATH、构造/析构入口、符号版本与需求、重定位与导入计数 | `analyzers/dynamic_link.py` + `infrastructure/elf/dynamic.py` |
| `basic.xref` | 指令操作数到字符串字面量的交叉引用（支持 ELF / PE）：逐函数重解码（x86 `rip-relative`/`absolute`、AArch64 `adr`/`adrp-add`/`register-load`、ARM 字面量池与 `movw`/`movt`），`exact`/`suffix` 匹配，控制流引用排除，寄存器追踪在写入与调用点失效；字符串表只收已加载的非代码分节，函数尺寸按分节裁剪 | `analyzers/xref.py` + `infrastructure/xref.py` |
| `security.hardening` | ELF 的 PIE/NX/RELRO + 栈保护(Canary)/CFI/AArch64 PAC；PE 的 ASLR/DEP/CFG/High Entropy VA/数字签名 | `analyzers/security.py` |
| `basic.jni` | JNI 注册表统一还原：静态 `Java_*` 导出（来自 basic.symbols）+ 动态 `RegisterNatives` 表（从 `.data.rel.ro` 的 RELATIVE 重定位还原 name/签名/函数地址，strip 后只给地址并告警） | `analyzers/jni.py` + `infrastructure/jni_dynamic.py` |
| `automation.binary-diff` | 双输入符号级 Diff：按已定义函数符号集报告新增/移除/移动/大小变化；`default_enabled=False`，仅经 `diff OLD NEW` 或显式 `--enable` 运行 | `analyzers/binary_diff.py` + `infrastructure/binary_diff.py` |
| `automation.harness` | 模板型 Harness 生成：libFuzzer 风格 C 骨架，缓冲区→data、长度→size、其余填零；回调/第二缓冲区/输出指针以警告列出，返回类型缺失时按 `int` 假设并明说；只产源码，不编译不执行 | `analyzers/harness.py` + `infrastructure/harness.py` |
| `automation.fuzz-target` | 静态 Fuzz 入口识别：导出/JNI 排序、参数按形状归类（buffer/size/out-pointer/struct/callback/scalar）、缓冲区+长度对判定与启发式评分（标 `heuristic`），不执行目标 | `analyzers/fuzz_target.py` + `infrastructure/fuzz_targets.py` |
| `dynamic.trace` | 受授权门控制的运行时 trace：默认拒绝执行，授权 + 沙箱就绪时产出沙箱化执行计划；显式配置 `dynamic_execution.execute: true` 时在沙箱中运行参考采集驱动（`infrastructure/dynamic/driver.py`，加载目标、入口解析、内存映射差异 JSONL 事件）；**与其余四项动态能力共用 `infrastructure/dynamic/collector.py` 底座** | `analyzers/dynamic_trace.py` + `infrastructure/dynamic/collector.py` |
| `security.dangerous-api` | 符号名精确匹配危险 API（FORTIFY 归一化 + 严重度阈值）；PE 导入表按 Windows API 大小写不敏感匹配；`basic.callgraph` 在计划内时附带调用点数量与地址，证据标 `call-site` | `analyzers/security.py` |
| `advanced.strings` | 纯 Python 可见串提取（任意文件）+ URL/敏感/Base64 分类 + ELF 分节归属 + 截断诊断 | `analyzers/advanced.py` + `infrastructure/strings/` |
| `advanced.constants` | 已知算法常量表扫描（AES S-box、MD5/SHA 初值、CRC32、zlib deflate、Base64、ChaCha20 等）；要求全部特征字命中，记录偏移与分节 | `analyzers/constants.py` + `infrastructure/constants.py` |
| `advanced.algorithm` | 交叉判定算法：常量表命中 + 导入/导出符号名（OpenSSL/BoringSSL/zlib/mbedtls）+ 工具链与算法名字符串；多源证据标 `corroborated`，输出家族归类 | `analyzers/algorithm.py` + `infrastructure/algorithm.py` |
| `advanced.file-format` | 外层与内嵌格式识别：ZIP/PNG/JPEG/GIF/PDF/DEX/ELF/Mach-O/gzip/xz/bzip2/7z/SQLite/RIFF/Ogg 魔数扫描，报告偏移、所属分节与 `verified` 结构校验 | `analyzers/file_format.py` + `infrastructure/formats.py` |
| `advanced.library` | 第三方库识别：`DT_NEEDED`/SONAME、符号命名空间前缀、版本串（OpenSSL/zlib/libpng/curl/protobuf/SQLite 等 23 个指纹），多源标 `corroborated` | `analyzers/library.py` + `infrastructure/library.py` |
| `advanced.compiler` | 编译工具链识别：`.comment`/note 段与符号证据（gcc/clang/rustc/swift/NDK/Emscripten/MSVC），提取版本号并区分证据强度 | `analyzers/compiler.py` + `infrastructure/compiler.py` |
| `advanced.protocol` | 协议特征识别：协议关键字/消息头常量与网络 import 交叉（HTTP/TLS/MQTT/DNS/gRPC/RTSP/RTMP/数据库/WebRTC 等 21 个指纹），多源标 `corroborated` | `analyzers/protocol.py` + `infrastructure/protocol.py` |
| `advanced.obfuscation` | 混淆/加壳证据：UPX/VMProtect/Themida/OLLVM 等签名、OLLVM 符号、分节熵值（默认阈值 7.0）；**控制流平坦化判定**基于 `basic.cfg` 的图形态：以间接跳转结束的基本块占比达到阈值（状态机经调度表转移的形态），阈值可配；普通代码的误报率为 0 | `analyzers/obfuscation.py` + `infrastructure/obfuscation.py` |
| `security.risk` | 四源聚合去重（`security.hardening`/`security.dangerous-api`/`security.dynamic-loading` 的 Finding 与 `advanced.strings` 的字符串指标）+ 严重度/置信度/类别计数 + 风险分档（权重可配）；四条上游均支持 PE，PE 目标可产出风险分档 | `analyzers/security.py` |
| `security.dynamic-loading` | 动态加载风险：ELF 的继承 RPATH、相对与全局可写搜索路径、`DT_TEXTREL`、`DF_SYMBOLIC`/`DF_1_INTERPOSE`、无版本依赖；PE 导入表的相对 DLL 路径与非系统目录绝对路径 | `analyzers/dynamic_loading.py` |
| `dynamic.arguments` | 参数采集（计划版）：候选入口与采样点（来自 `basic.symbols`）+ 沙箱化驱动计划 + `dlopen` harness 模板；默认拒绝执行，不采集事件 | `analyzers/dynamic_arguments.py` + `infrastructure/dynamic/collector.py` |
| `dynamic.memory` | 内存观测（计划版）：依赖库/搜索路径推导的观测白名单 + 映射/堆/栈观测点 + 沙箱化驱动计划 | `analyzers/dynamic_memory.py` |
| `dynamic.syscalls` | 系统调用拦截（计划版）：默认拒绝的 seccomp 过滤策略（allowlist/blocklist）+ 重点关注 API | `analyzers/dynamic_syscalls.py` |
| `dynamic.coverage` | 覆盖率采集（计划版）：与 `basic.cfg` 基本块对齐的覆盖点索引与边数 | `analyzers/dynamic_coverage.py` |
| `automation.seed` | 种子生成：由格式/协议/常量事实生成定向种子，缺失时用通用种子兜底，按内容哈希去重，可选归档到 corpus 目录 | `analyzers/automation_seed.py` + `infrastructure/seed_gen.py` |
| `automation.report` | 报告自动化：按分析器分节汇总本次运行结果（**含规则引擎与分析器两侧的发现项**），输出 Text/JSON/Markdown/HTML/SARIF 五格式，可选归档 | `analyzers/automation_report.py` + `infrastructure/report_building.py` |
| `security.vulnerability` | 把 `security.dangerous-api` 命中映射到 CWE（命令注入/缓冲区/格式串/权限等）并生成漏洞模式 Finding（ELF / PE），传递调用点证据；**可选消费 `basic.dataflow` 的污点事实**，命中时标记 `parameter_controllable`（证据级别升为 `call-site+taint`）；并为「污点到达的 sink」单独生成 Finding（规则 `security.vulnerability.taint.<sink>`，携带完整链路、CWE 与严重度）；置信度仍保持 MEDIUM（调用方可控 ≠ 攻击者可控） | `analyzers/security.py` |
| `automation.crash-cluster` | 读取 `corpus_dir` 指定的崩溃报告目录，按信号 + 栈顶帧确定性聚类，输出样本文件与聚类计数 | `analyzers/crash_cluster.py` + `infrastructure/crash_cluster.py` |
| `automation.workflow` | 读取 `workflow.stages` / `capability_options.automation.workflow` 声明的阶段，评估各阶段分析器状态并按 `fail_on` 阈值计算门禁结果 | `analyzers/workflow.py` + `infrastructure/workflow.py` |

内置 Rule（随规则引擎默认启用，依赖缺失时静默跳过）：`security.sensitive-string`、
`security.hardcoded-url`、`security.encoded-payload`（`rules/string_rules.py`，指纹格式
`sensitive:<label>:<value>` / `url:<value>` / `base64:<value>`）。

支撑基础设施（纯 Python、无外部工具依赖）：`infrastructure/elf`（Header/Section/PHDR/Symbol 表、Itanium C++ demangler、JNI 解码）、`infrastructure/taint_library`（污点 source/sink 函数表，YAML，可由用户替换）、`infrastructure/taint_paths`（source→sink 跨函数链路分析）、`infrastructure/dwarf`（`.debug_info/.debug_abbrev/.debug_str/.debug_line_str/.debug_line`）（`DwarfType`/`DwarfMember`/`DwarfBase`/`DwarfEnumValue`/`DwarfVariable` 与复合类型/变量索引）、`infrastructure/strings`（可见串提取与分类，迁移自 V1 口径）、`infrastructure/disasm`（Capstone 指令解码与函数边界恢复；Capstone 为可选依赖，缺失时仅保留边界事实）、`infrastructure/formats`（格式魔数与结构校验）、`infrastructure/library`（第三方库指纹）、`infrastructure/compiler`（工具链横幅与版本提取）、`infrastructure/protocol`（协议指纹）、`infrastructure/obfuscation`（加壳/混淆签名与分节熵）。

已验证事实（见 `project-status.md` §真实共享库验证）：5 个真实 C++ 共享库 2943 导出函数全覆盖，1895 个 C++ 符号 0 解码失败、0 类型差异。

### 4. 输出渲染

- [x] Text / JSON / Markdown / HTML / SARIF 2.1.0 五种格式（`renderers/`）
- [x] Markdown/HTML/Text 报告可导出函数签名清单（含 DWARF 参数名联合）
- [x] 从 JSON 中间报告 secondary 渲染（`soinsight report <file> --format …`）

### 5. Web 控制台（最新提交）

- [x] `backend/server.py`（薄包装）/ `soinsight/web/console.py`（实现）：stdlib HTTP 服务，`/api/health`、`/api/modules`、`/api/samples`、`/api/analyze`、`/api/progress`；单能力（`capability=`）、多选能力（`mode=multi` + `capabilities=a,b,c`，映射 CLI `scan --enable`）与组合（`modules=`）三种模式；服务器路径（traversal 校验）或二进制上传（`X-Filename`）；子进程调用 `python -m soinsight --format json` 并回传 ScanResult；`POST /api/cancel` 可终止正在运行的子进程（返回 `分析已取消` 而非等满超时），超时上限由 `--timeout` 控制并在 `/api/health` 的 `analysis_timeout_seconds` 暴露；另提供异步任务接口 `POST /api/jobs` + `GET /api/jobs/<id>/log?offset=`（实时轮询日志）+ `GET /api/jobs/<id>/result`（完整 JSON），供深度分析台页面使用
- [x] 静态资源白名单：`_serve_static` 只放行 `CONTENT_TYPES` 里的扩展名，`server.py` / `scripts/start-web.bat` / `__pycache__/*.pyc` 等文件返回 404（此前可被直接下载源码）
- [x] `backend/src/soinsight/web/index.html`：拖拽上传/样本下拉/服务器路径三种目标来源（**服务器路径可为目录，按 `--include`/`--exclude` 批量展开**，结果区按目标分列并给出汇总）；能力清单由 `/api/health` 的 `registered_analyzers` 动态生成（中文名映射见 `CAP_META`，未知 id 回退显示原名），支持任意多选 + 全选/清空，另带一个组合 scan 开关；结果区为横向 Tab（概览 / 每个 Analyzer 一页 / 原始 JSON），Tab 标签用中文名 + Analyzer ID，两端 `‹ ›` 箭头与 ←/→ 键切换，`aria-selected` 与 roving tabindex 同步；重跑前自动清空上一次结果；运行中可点「停止分析」取消；计时显示「已用 X s / 上限 Y s」，超时与取消分别给出明确提示；勾选的能力与服务器路径写入 `localStorage`，刷新后自动恢复；每个 Analyzer 面板内附「文本化结果」折叠块
- [x] 结果导出：符号表（按当前搜索/语言筛选）与发现项可一键导出 CSV（UTF-8 BOM，Excel 直接打开不乱码；以 `= + - @` 开头的单元格做公式注入转义）
- [x] 分析结果分页：概览发现项/诊断、符号列表、DWARF 函数表、字符串分类命中、JNI 动态注册、危险 API 命中、分析器诊断与批处理逐目标/失败目标均使用统一 `Pager` 分页组件，搜索/筛选或数据变化自动回到第 1 页
- [x] 左侧导航为竖排图标菜单（图标在上、文字在下，选中项整块高亮）：总览 / 项目管理 / 任务管理 / 分析脚本 / 分析结果 / 设置；窄屏（≤860px）自动降级为顶部横向条；「设置」页分为界面风格 / 运行环境 / 分析能力，同时列出 `/api/health` 给出的运行环境事实（版本 / Python / 平台 / 仓库根目录 / 已注册 Analyzer 数 / 超时上限）
- [x] 总览页（`data-view="overview"`，默认落地视图）：头部简介（未连接服务时提示条 + 「重新检测连接」）；「数据与能力」指标卡展示项目 / 任务 / 成功率 / 运行与排队中的分析 / 高危+严重 / 发现项 / 平均耗时 / 已注册 Analyzer（自适应网格，无任务时成功率显示 `—`）；近 14 天任务与发现项趋势；风险分布（全库严重级别）；最近失败（最近 5 条及原因汇总，可点回看）；「项目最近扫描」（按 1/3/7/30 天或全部筛选，超过 7 天未扫描标记陈旧，可分页）；「最近任务」（支持时间范围筛选与分页，可点「查看」回放结果）`GET /api/overview` 一次性提供上述聚合数据；未连接服务时回退到内存中的基础计数
- [x] 项目管理列表页（`data-view="config"`）：右上角搜索框（名称 / 描述 / 版本子串）与「＋ 新建项目」；项目表格（名称可点击进详情 / 版本 / 描述 / 创建时间 / 操作列：行尾 ⋮ 菜单 → 编辑项目…、删除项目… → 确认对话框）+ 列头排序 + 固定分页（每页 10 条）
- [x] 项目详情页（`data-view="project"`，独立视图、左侧导航保持高亮在项目管理）：头部为返回按钮 / 项目名 + 任务数徽章 / 版本与描述 / 创建时间；主区为任务列表面板（任务名称成功后可点开回放结果 / 目标与能力摘要 / 描述 / 状态 chip / 创建时间 / 编辑 / 删除；列头排序 + 固定分页（每页 10 条））+ 运行实例面板（实例名 + 时间 / 目标 / 分析内容 / 发现项 / 耗时 / 状态 / 查看结果 / 删除；排序 + 状态筛选 + 分页），右侧固定「增加任务」操作面板（新建任务 / 编辑项目）与项目概览（版本、任务、成功/失败、发现项、最近扫描时间），窄屏下右侧面板置顶堆叠（横幅操作按钮自动隐藏，避免重复）
- [x] 项目与任务编辑：通用编辑弹窗（名称必填 + 描述选填）走 `PATCH /api/projects/<id>` / `PATCH /api/tasks/<id>`（query 缺省的参数表示保持原样）；删除走统一确认对话框；任务记录带 `description` 字段，`/api/analyze` 接受 `task_description` 参数写入任务
- [x] 创建任务向导弹窗移至所有视图之外（避免随视图隐藏），两步流程：1 选择目标（拖拽/点击上传（支持多文件批量）或展开「已有数据」用样本 / 服务器路径；上传后自动读取魔数提示 ELF / PE 目标类型），2 分析能力（组合 scan 或卡片多选）；向导侧栏附任务名称与任务描述（描述运行后清空），显式填写的任务名称优先于自动带入的目标名称；弹窗宽高固定（`min(96vw, 960px)` × `min(88vh, 720px)`，底栏固定高度、主区独立滚动），切换步骤 / 勾选能力 / 展开分组 / 状态文案变长都不会改变尺寸
- [x] 预置分析脚本：把当前勾选的一组能力（外加组合扫描开关）保存成服务端文件 `backend/presets/<id>.json`（目录受 git 管理、随仓库分发，可由 `SOINSIGHT_WEB_PRESETS` 覆盖，上限 200 个）；读取（`GET /api/presets`）时把全量快照同步进本地 `web.db` 的 `presets` 表（镜像，不进 git），文件是唯一真相源；「分析能力」面板下拉选中后点「套用」即可一次性还原全部勾选，也可就地删除；对应 `GET/POST /api/presets` 与 `DELETE /api/presets/<id>`，预置 id 只保留 ASCII（纯中文名回退 `preset-<sha1 前 12 位>`）以保证 URL 与文件名安全
- [x] 全局反馈与交互细节：错误 / 成功 / 提示统一走屏幕顶部居中的 toast（旧 error-box 只在项目管理面板内可见，其他视图操作失败看不到，已废弃）；所有弹窗支持 Esc 关闭（分析运行中不关向导）与点击遮罩关闭；创建 / 保存 / 删除成功均有 toast 反馈；「清除本地偏好」从原生 confirm 改为统一确认对话框；项目列表头部带搜索框（名称 / 描述 / 版本子串过滤）；项目与任务列表空态为居中引导块（一键新建 / 去项目管理）；窄屏（≤860px）隐藏表格描述列
- [x] 项目/任务列表的健壮性细节：行尾三点菜单用 Portal 挂到 `document.body`、按视口坐标 `position: fixed` 定位（不受表格容器的 `overflow` 裁剪：视口下方放不下时向上弹、左右收起贴边，滚动 / 缩放时跟随按钮）；Esc 或点击外部可关闭三点菜单；超长项目名 / 任务名 / 描述最多显示两行并带 `title` 悬浮全文；分页页码超过 7 页时折叠为 `1 … 4 5 6 … 20`，避免几十个按钮铺满整行
- [x] 列表交互增强：项目 / 任务 / 实例 / 脚本列表支持搜索筛选（任务可按状态、实例可按状态、脚本按名称或能力 ID）、列头点击排序、固定分页（每页 10 条，不提供每页条数切换）；只有一页时分页条只显示「共 N 条」不再画上一页 / 下一页；首次加载显示「正在加载…」而不是先闪一下空态；操作列固定在右侧（宽表格横向滚动时按钮仍可见）；空值统一显示 `—`；时间统一为 `YYYY-MM-DD HH:MM`（悬停看带秒完整值）；窄屏下操作按钮 / 时间 / 目标名不再拆行
- [x] 顶栏与无障碍：B/F 风格（顶部横向导航条）下品牌与服务状态并入导航条右侧，与导航项同一行，不再单占一行顶栏（其他风格仍是左侧导航 + 顶栏）；顶栏只保留品牌与服务状态，版本徽标 / Python 版本 / 超时上限移入「设置 → 运行环境」，「深度分析台」入口也移到该页；B/F 风格顶部导航中窄宽度下可压缩省略，不再出现横向滚动条；搜索框补 `aria-label`、导航当前项补 `aria-current`、行尾菜单补 `aria-haspopup` / `aria-expanded` 与 `role=menu`；导航徽章加 `title` 说明含义；项目行尾菜单合并「编辑项目…」与「删除项目…」
- [x] 结果页：任务概览提供「重新运行」（按同一配置生成新实例）与「导出 Markdown / 导出 HTML」报告；目标路径与 SHA-256 提供一键复制；左侧分析器列表支持搜索与「全部展开 / 全部折叠」，分组展开状态与每个分析器的「文本化结果」展开状态持久化到 localStorage；全站搜索框支持一键清空（Esc），PE 节表/导入表/导出表/资源表支持分页与 CSV 导出
- [x] 细粒度分析进度：`/api/progress` 实时返回当前分析器、已完成/总数、阶段与最近完成列表；结果页进度卡显示进度条、当前分析器、批量文件进度（i/N）并支持停止
- [x] 批量上传 / 批量任务：创建任务支持一次拖入或选择多个文件，逐个生成任务并顺序分析，完成后汇总成功/失败数量；批量任务按每个文件名自动命名
- [x] 窄屏适配：≤640px 与 ≤420px 断点压缩导航、面板、表单、弹窗与表格内边距，操作区自动换行，结果分组宽度受视口约束，窄屏页面无横向溢出
- [x] 界面风格统一：`frontend/public/theme.css` 作为 8 套色板的单一来源，打包时内联进 console.css 并复制到 `web/theme.css`；`so-scan.html` 引入 `/theme.css` 并读取同一 `localStorage` 风格键，与主控制台换肤一致；风格下拉按「同款深浅成对」排列（暗黑/明亮指挥中心、清爽/暗黑 SaaS、极简/浅色开发者终端、霓虹薄荷/浅色霓虹薄荷），快捷键 1–8 与下拉顺序一致，默认「清爽 SaaS」（b）

- [x] 本地存储：项目 / 任务 / 运行实例不进数据库，存本地 `backend/.soinsight/state.json`（元数据 + 汇总字段），每次运行的完整结果拆到 `backend/.soinsight/results/run-<id>.json`，上传的目标文件保留在 `backend/.soinsight/uploads/` 以支持重新运行并在任务/项目删除后清理；预置脚本 `backend/presets/*.json` 是唯一真相源（受 git 管理），`web.db` 只保留 `presets` 镜像表（读取时全量对账，旧的三张表连库时移除）；`backend/scripts/migrate_storage.py` 把旧版 web.db / `.soinsight/presets/` 一次性迁到新结构（支持 `--dry-run` / `--force`）
- [x] `backend/src/soinsight/web/so-scan.html`：独立"深度分析台"页面——选择 .so / .elf / .dll / .exe 文件（点击/拖拽）→ 一键启动全量 scan → 实时滚动日志 → 结果摘要（退出码/耗时/风险分档/发现项计数/能力状态 chips（按结果动态生成）+ 文件/ELF/PE/符号/字符串/风险/发现项分区，PE 含节表/导入导出/资源与安全标志 + 每个 Analyzer 的「文本化结果」区块）→ 下载 JSON；入口位于「设置 → 运行环境」
- [x] `scripts/start-web.bat` / `scripts/start-web.sh` 启动脚本；云端适配（`PORT`/`0.0.0.0` + `backend/requirements.txt`）

完全支持 PE/DLL 目标：`basic.pe` 解析 PE 头/节表/导入导出表/资源/安全标志/延迟导入/TLS/Load Config/版本资源/CLR/Authenticode；`basic.symbols` 接入 PE 导入/导出；`basic.disasm`/`cfg`/`callgraph`/`dataflow`/`xref` 支持 PE；PE 安全链 `security.hardening` / `security.dangerous-api` / `security.dynamic-loading` / `security.vulnerability` / `security.risk` 可完整执行；PE 自动化 `fuzz-target`/`harness`/`binary-diff` 可用；运行时会按目标格式自动跳过不兼容的 ELF 专属分析器。

本地集成测试通过：上传、路径安全、静态资源白名单（源码不可下载）、非 ELF（exit 5 `INVALID_ELF`）、错误 400/403/404、取消与超时终止子进程等均覆盖。

- [x] 分析结果全局分页接口 `GET /api/task-runs`（项目/状态/关键词筛选 + 服务端分页），大 JSON 响应 gzip 压缩
- [x] 分析任务并发队列：可配置最大并发数（默认 2），任务重跑/后台任务/同步分析共享槽位排队，前端可连续提交并独立轮询多个实例
- [x] 结果文件保留策略：可按保留数量/天数自动清理旧实例、结果文件与孤立上传文件，设置页展示结果/上传/报告占用
- [x] 设置页可修改分析超时、上传大小、报告数量、最大并发数、结果保留数量/天数，支持前端范围校验与恢复默认值
- [x] 安全加固：非回环监听或配置 `SOINSIGHT_WEB_TOKEN` 时启用访问令牌，写请求校验同源 `Origin`
- [x] 结果详情懒加载：`/api/task-runs/<id>?summary=1` 只返回分析器元数据，选中分析器时按需请求 `/api/task-runs/<id>/analyzer/<analyzer_id>`，批量目标按需请求 `/api/task-runs/<id>/target?path=...`，原始 JSON 与报告导出按需拉取完整结果；结果列表拆分为独立组件 `ResultsListView.tsx`
- [x] 任务运行稳定性：启动时把上次中断的 `running` 实例恢复为失败；任务实例支持 `POST /api/task-runs/<id>/cancel` 取消排队/运行中实例；任务列表显示排队中状态；前端轮询遇到已删除实例自动停止
- [x] 保留策略扩展：结果与任务均可配置保留数量（0 表示不限制），超限自动清理旧任务/实例/结果文件与孤立上传，设置页显示存储占用

### 6. 构建、脚本与测试

- [x] 可编辑安装（`backend/setup.py`/`backend/setup.cfg`）与 console script；Wheel 构建脚本 `backend/scripts/build_cli.sh`（`--install` 一键）
- [x] 自动化测试套件（`backend/tests/unit` + `backend/tests/integration`）：完整 dev 环境（含 `cpp_demangle`/`pyelftools`）**900+ passed**（跳过均为参考 demangler 自身无法解析的 C/JNI 符号，预期）；缺 `cpp_demangle` 的普通环境会整模块跳过 `test_demangler_oracle.py`（`cd backend && pytest` 可直接跑）。
- [x] 前端自动化测试：`frontend` 使用 Vitest + jsdom + Testing Library（`npm test`），覆盖目标类型识别、搜索框清空交互、进度卡、批量上传向导弹窗与本地持久化辅助；CI 新增 `frontend` job 运行 `npm test` 与 `npm run build`。确切用例数由 `backend/tests/unit/test_document_consistency.py` 与代码实时比对，不在此处写死
- [x] 文档守卫测试 `test_documentation_status.py`（防止文档与实现漂移）

---

## 二、可能未实现的功能点（按域列出）

### 1. 能力外壳（Catalog + CLI 存在，返回 `ANALYSIS_PLAN_ERROR`）

以下 8/47 项能力**只有目录和命令外壳，没有真实 Analyzer**：

| 模块 | 未实现能力 |
|---|---|
| `basic`（0/14） | —（`basic` 十四项能力全部已实现） |
| `advanced`（0/8） | —（`advanced` 八项能力全部已实现） |
| `security`（0/5） | — |
| `dynamic`（0/5） | —（五项能力的采集器计划已按计划版落地，默认拒绝执行、不采集事件） |
| `ai`（8/8） | `ai.function-name`、`ai.parameter-semantics`、`ai.struct-recovery`、`ai.module-identification`、`ai.algorithm-explanation`、`ai.protocol-explanation`、`ai.vulnerability-explanation`、`ai.assembly-explanation`（全部） |
| `automation`（0/7） | —（`automation` 七项能力全部已实现） |

`advanced.strings`、`advanced.constants`、`advanced.algorithm`、`advanced.protocol`、`advanced.file-format`、`advanced.library`、`advanced.compiler`、`advanced.obfuscation`、`security.risk`、`security.vulnerability`、`security.dynamic-loading`、`basic.cpp`、`basic.disasm`、`basic.cfg`、`basic.callgraph`、`basic.dataflow`、`basic.dynamic`、`basic.xref`、`automation.seed`、`automation.report` 与 V1 的 URL/Secret/Base64 规则迁移已完成（见上表）。

完整清单与实现顺序见 [未完成分析能力与技术债](pending-capabilities.md)。

### 2. 框架层缺口（外壳已建，实现不完整）

- [ ] **Binary Diff**：符号级对比已完成；仍只有两个 `old new` 目标参数的命令形态，函数体/CFG 级 Diff 与批量对比未做
- [ ] **动态分析执行**：授权门、沙箱/隔离执行器、计划/执行分离、五项动态能力的采集器计划与 `dlopen` harness 模板已落地；仍缺真实采集器（ptrace/frida/eBPF）、事件流与静态结果关联
- [ ] **AI 分析**：无 Provider 抽象（本地优先策略）、隐私防护、证据引用、模型版本与成本治理
- [ ] **Automation**：无 Workflow、Fuzz 编排器、批处理流水线（CI Gate 与基线抑制已在 `scan` 落地，尚未编入 Workflow）
- [x] ~~软依赖（order-only dependency）~~：✅ 已解决——调度器支持 `optional_requires`，`security.vulnerability` 的污点链按需降级；`security.risk` 的四个上游仍是硬依赖，四条上游均支持 PE，PE 目标可正常产出风险分档
- [x] ~~缓存治理~~：✅ 已解决——缓存键加入代码指纹（源码变更自动失效），`cache info/clean/prune` 可清理旧版本条目
- [ ] **插件协议**：entry point 发现已实现，但与外部插件的兼容协议未定义
- [ ] **报告 Schema**：无机器可校验的 JSON Schema（`docs/cli-output-schema.md` 只是文档描述，未提供 `.schema.json` 与兼容测试）
- [ ] **并行资源预算**：stage 内并发有，跨阶段总资源/内存预算无
- [x] ~~目录扫描~~：✅ 已解决——`TargetResolver.resolve_many()` 展开目录并按 `--include`/`--exclude` 过滤，`scan` 接受多个路径，逐目标执行并聚合退出码（`BatchRequest`/`BatchResponse`/`AnalysisService.execute_batch`）
- [x] ~~doctor 误报~~：✅ 已解决——缺 binutils 报 info 而非 warning（binutils 仅 V1 legacy 管线需要，V2 已实现 Analyzer 均为纯 Python）

### 3. 工程化缺口

- [ ] **License 文件**：公开分发前必须补齐
- [x] **CI**：已建立 `.github/workflows/tests.yml`，自动运行 pyflakes 与完整测试套件
- [ ] **V1 测试**：`backend/main.py`/`backend/src/cli.py`/`backend/src/analyzer/*` 零测试覆盖
- [ ] **V1/V2 Golden 回归**：无跨版本结果对照机制
- [ ] **安装/升级/卸载与安全说明**：README 缺少三件套说明
- [ ] **`backend/in/` 25MB 验证样本**：被 `.gitignore` 忽略，真实库审计结论在新克隆无法复现
- [x] **`.workbuddy/`**：已纳入版本跟踪，作为内部记录保留

### 4. 能力边界（即便已实现，也存在声明的限制）

- `basic.symbols` 无法为 stripped 二进制恢复参数名/DWARF 类型（mangled name 之外的类型信息不存在）；
- `basic.dwarf` 只在有调试信息的二进制上有意义；
- `security.hardening` 已覆盖 ELF 的 PIE/NX/RELRO、Canary、CFI 与 AArch64 PAC，以及 PE 的 ASLR/DEP/CFG/High Entropy VA/数字签名；Canary/CFI 通过对符号表是否存在 `__stack_chk_fail`/`__cfi_*` 引用进行检测（未引用即视为缺失），PAC 通过 `.note.gnu.property` 的 `GNU_PROPERTY_AARCH64_FEATURE_1_AND` 位检测；
- `security.dangerous-api` 按符号名精确匹配（剥 `__` 前缀与 `_chk` 后缀的 FORTIFY 归一化；PE 导入名大小写不敏感）；有 `basic.callgraph` 时为导入型命中附带调用点证据（`evidence_level=call-site`），否则仅有 linkage 级证据；
- 未实现能力在 `scan` 严格模式（`--module`）下整域报错，属框架阶段预期行为。

---

## 三、使用建议

- 验证已实现能力：`PYTHONPATH=backend/src python3 -m soinsight scan libfoo.so --module-available basic,security`
- 查询能力目录：`soinsight modules list`（已实现/外壳一目了然）
- 详细状态与验收标准：`docs/project-status.md`
- 迁移映射：`docs/migration-v1-to-v2.md`
