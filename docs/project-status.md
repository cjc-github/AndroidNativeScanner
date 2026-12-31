# SOInsight V2 项目状态与路线图

**状态日期：2026-12-29**

## 1. 当前里程碑

> Phase 1B — 六大产品模块、共享技术框架、CLI 输出规范、39 项真实 Analyzer（basic 14 / advanced 8 / security 5 / dynamic 5 / automation 5，逐项见 `feature-status.md`）、跨域链路（`basic.file → basic.elf → security.hardening`、`basic.file → basic.elf → basic.symbols`、`basic.file → basic.elf → basic.dwarf`、`basic.file → basic.elf → basic.symbols/basic.dwarf → basic.types`）和内置 Profile 已完成；新增 `basic.pe` 支持 Windows DLL/PE 分析与格式路由；PE 目标已接入 `basic.symbols` 与完整安全链（hardening/dangerous-api/dynamic-loading/vulnerability/risk）；demangler 已在 5 个真实 C++ 共享库上与参考实现全量比对（1895 个 C++ 符号，0 无法解码、0 类型差异）；运行时控制（看门狗、取消令牌、进度观察者）已提前落地。

这里的“模块完成”指模块目录、能力 ID、CLI 路由和测试完成。截至 2026-12-29，`basic` 14 项、`advanced` 8 项、`security` 5 项、`dynamic` 5 项（计划版，默认拒绝执行）、`automation` 7 项已接入真实 Analyzer 或规则，共 39/47 项；AI 族 8 项仍只有外壳。

## 2. 已完成

### 产品外部框架

- [x] 六个一级产品模块：基础、高级、安全、动态、AI、自动化；
- [x] 原始设计 40 项能力进入模块目录；
- [x] 补充报告自动化和工作流自动化；
- [x] `<module>.<capability>` 命名空间；
- [x] 领域 CLI 命令树；
- [x] `modules list/show`；
- [x] `scan --module` 跨域展开；
- [x] 隐藏开发期兼容别名。

### 技术框架

- [x] 独立 `backend/src/soinsight/` 包和 console script；
- [x] Target/Result/Finding/Diagnostic；
- [x] Analyzer/Rule/Profile/Renderer SDK 和 Registry；
- [x] 依赖 DAG、循环检测和 DAG stage Scheduler；
- [x] 异常隔离、依赖跳过和结果聚合；
- [x] Text/JSON Renderer；
- [x] ToolRunner、ArtifactStore 和 PluginLoader 边界；
- [x] Wheel 构建脚本和入口校验；
- [x] 内置 `basic.file` Analyzer（文件属性、SHA-256、Magic 与格式识别）；
- [x] 内置 `basic.pe` Analyzer（PE/DLL 头、节表、导入导出表、资源、调试路径与安全标志）与纯 Python PE 解析基础设施 `infrastructure/pe`；
- [x] 按目标格式（ELF / PE）过滤不兼容分析器，避免跨格式级联错误；
- [x] 内置 `basic.elf` Analyzer（ELF 类、字节序、类型、机器、入口与段表计数）；
- [x] 内置 `basic.symbols` Analyzer（导出符号枚举 + 函数签名恢复；PE 导出/导入表映射到同一符号结构）；
- [x] 纯 Python ELF 解析基础设施 `infrastructure/elf`（Header/Section/Symbol 表，无外部工具依赖）；
- [x] Itanium C++ ABI 符号 demangler（嵌套名、模板与替换、操作符、构造析构、local name、vtable/typeinfo/thunk）；
- [x] JNI  native 方法名解码器（包名/类名/方法名 + 重载参数类型）；
- [x] 内置 `security.hardening` Analyzer（ELF 基于 PHDR/符号表/GNU 属性生成 PIE/NX/RELRO、Canary、CFI、AArch64 PAC Finding；PE 基于 DLL 安全标志生成 ASLR/DEP/CFG/High Entropy VA/签名 Finding）；
- [x] 内置 `basic.dwarf` Analyzer（DWARF 2-5 参数名/参数类型/返回类型/声明位置 + 限定名还原）；
- [x] 内置 `basic.types` Analyzer（ELF+DWARF 函数签名/全局变量/复合类型恢复 + DWARF 类型、成员、基类、枚举值、变量索引）；
- [x] 内置 `basic.cpp` Analyzer（RTTI/vtable/typeinfo/VTT/构造 vtable/thunk + 构造析构克隆码 + DWARF 继承/虚方法，仅定义符号产生类证据）；
- [x] 内置 `basic.disasm` Analyzer（Capstone 指令解码 + 函数边界恢复：符号表优先，x86-64/AArch64 序言扫描补齐；`infrastructure/disasm`，Capstone 为可选依赖）；
- [x] 内置 `basic.cfg` Analyzer（leader 切分基本块、`branch`/`cond`/`call`/`call_indirect`/`jump_indirect`/`fallthrough` 边分类、DFS 回边环检测；`infrastructure/cfg`，间接目标不猜测）；
- [x] 内置 `basic.callgraph` Analyzer（调用点解析为 local/import/indirect，PLT 桩经自身 GOT 槽匹配 `.rela.*` 恢复导入符号名；`infrastructure/callgraph`，含 `.rela`/`.rel` 解析）；
- [x] 内置 `basic.dataflow` Analyzer（函数内 use-def + 到达定义：按基本块聚合 `defs`/`uses`，前向数据流跨块传播；`infrastructure/dataflow`，寄存器从操作数文本读取）；
- [x] 纯 Python DWARF 解析基础设施 `infrastructure/dwarf`（`.debug_info`/`.debug_abbrev`/`.debug_str`/`.debug_line_str`/`.debug_line`，无外部工具依赖）；
- [x] 内置 `security.dangerous-api` Analyzer（符号名精确匹配 + FORTIFY 归一化 + 严重度阈值；支持 PE Windows API 导入名大小写不敏感匹配）；
- [x] 第一条真实跨域链路：`basic.file → basic.elf → security.hardening`（PE 上为 `basic.file → basic.pe → security.hardening`）；
- [x] 第二条真实跨域链路：`basic.file → basic.elf / basic.pe → basic.symbols`；
- [x] 第三条真实跨域链路：`basic.file → basic.elf → basic.dwarf`（渲染层与 `basic.symbols` 联合）；
- [x] 内置 `quick`（`basic.file`/`basic.elf`）和 `security`（`security.hardening`）Profile；
- [x] Runtime 文件缓存（按“代码指纹 / 目标 sha256 / analyzer 版本”命中/写入，代码变更自动失效）；
- [x] DAG stage 并发执行（`jobs > 1` 时同 stage Analyzer 并行）；
- [x] Analyzer 超时看门狗、外部取消令牌和进度观察者；
- [x] Python entry point 插件发现（组 `soinsight.analyzers`）；
- [x] Markdown、HTML 报告渲染器；
- [x] SARIF 2.1.0 报告渲染器；
- [x] Text/Markdown/HTML 报告展示导出函数签名清单（含 DWARF 参数名联合）；
- [x] CLI 输出规范 P0/P1/P2：状态列、分组 help、doctor、quiet、TTY 颜色、窄终端布局和 JSON schema 文档。

### Web 控制台与本地存储

- [x] 本地 Web 控制台：`backend/server.py`（薄包装）/ `soinsight/web/console.py`（stdlib HTTP，仅监听回环）——`/api/health`、`/api/modules`、`/api/samples`、`/api/analyze`、`/api/cancel`、`/api/overview`、`/api/projects`、`/api/tasks`、`/api/task-runs`、`/api/presets` 等接口，配套 React 控制台（总览 / 项目管理 / 任务管理 / 分析脚本 / 分析结果 / 设置）与独立深度分析台 `so-scan.html`，8 套界面风格共用 `frontend/public/theme.css`；
- [x] 三级模型（项目 → 任务 → 运行实例）与异步运行：任务每次运行生成一个实例，支持重跑、取消与汇总（`GET /api/overview`）；
- [x] 本地存储：项目 / 任务 / 运行实例存 `backend/.soinsight/state.json` + `.soinsight/results/run-<id>.json`（不进 git）；分析脚本 `backend/presets/*.json`（进 git）为真相源，读取时同步进本地 `web.db` 的 `presets` 镜像表；`backend/scripts/migrate_storage.py` 一次性迁移旧数据。
- [x] 服务参数可在设置页修改：单次分析超时、上传大小上限、报告保留数量、最大并发分析数、结果保留数量/天数；配置持久化到 `state.json` 并实时生效；
- [x] 分析队列与结果保留：任务重跑/异步任务/同步分析共享并发槽位排队，结果文件按数量或天数自动清理并清理孤立文件，设置页展示存储占用；
- [x] 安全为远程访问自动生成或通过 `SOINSIGHT_WEB_TOKEN` 指定访问令牌，写请求校验同源 `Origin`。

### 测试

- [x] DAG 排序与循环检测；
- [x] Runtime 顺序、失败隔离和依赖跳过；
- [x] RuleEngine；
- [x] CLI JSON、缺失 Analyzer 和 Profile；
- [x] 六大模块顺序、能力查找和命名空间校验；
- [x] `modules list --format json`；
- [x] `scan --module` 展开；
- [x] YAML Schema、托管/外部配置、活动配置；
- [x] `config create/list/show/validate/use/current/clear/set/unset`；
- [x] YAML 模块/功能点选择、排除、Runtime/输出/能力参数合并；
- [x] ELF 解析：Header/PHDR/Section/Symbol、ELF32 与 ELF64、截断与越界降级；
- [x] demangler：ABI 示例向量、真实 libstdc++/libc++/NDK 符号、畸形输入不回退；
- [x] demangler 与 `cpp_demangle` 参考实现交叉校验（dev 依赖，缺失时跳过）；
- [x] JNI 解码：普通/重载/转义/默认包；
- [x] `basic.symbols`：导出函数、去重、stripped、选项、截断、非 ELF、JSON 可序列化；
- [x] `security.dangerous-api`：精确匹配、FORTIFY 归一化、无类型导出单独归类、选项与严重度阈值；
- [x] 运行时控制：Analyzer 超时看门狗、外部取消令牌、进度观察者（含缓存命中）、异常观察者不影响运行；
- [x] `basic.dwarf`：参数名/参数类型/返回类型/声明位置、限定名还原、行号表头文件名、截断与畸形降级。
- [x] `advanced.strings`：URL/敏感/Base64 分类、ELF 分节归属、截断诊断、非 ELF 目标可用；
- [x] `advanced.constants`：已知算法常量表扫描（AES/MD5/SHA/CRC32/zlib/Base64/ChaCha20），全字命中、偏移与分节归属、非 ELF 目标可用；
- [x] `security.risk`：指纹去重、严重度/置信度/类别计数、V1 权重口径字符串指标、分档；PE 目标可由完整 PE 安全链产出风险分档；
- [x] `basic.disasm`：指令解码、符号/序言函数边界、代码区域、选项截断、非 ELF、不支持的机器与缺失解码器降级；
- [x] `basic.cfg`：leader 切分、边分类（branch/cond/call/call_indirect/jump_indirect/fallthrough）、回边环检测、间接目标不猜测、选项截断、非 ELF、缺失解码器与无代码区域降级；
- [x] `basic.callgraph`：local/import/indirect 调用分类、PLT 桩 GOT 槽与 `.rela.*` 匹配、`callers_of` 反向索引、外部调用汇总、选项截断、非 ELF、缺失解码器与无代码区域降级；
- [x] `basic.dataflow`：块内 use-def、跨块到达定义传播、子寄存器折叠、`scope: intra-procedural` 声明、选项截断、非 ELF、缺失解码器与无代码区域降级；
- [x] `advanced.algorithm`：常量表 + 符号名 + 字符串线索交叉判定算法，多源证据标 `corroborated`、单源标 `single`，家族归类与非 ELF 目标可用；
- [x] `basic.xref`：指令操作数到字符串字面量的引用还原（x86-64/x86-32/AArch64/ARM 形态）、`exact`/`suffix` 匹配、控制流引用排除、代码段字符串排除、寄存器追踪在写入与调用点失效、函数尺寸按分节裁剪、选项截断、非 ELF、缺失解码器/不支持架构/无代码区域降级；
- [x] `advanced.file-format`：外层与内嵌格式魔数扫描、结构校验 `verified`、ELF 分节归属、`CAFEBABE` 双解释、选项截断与非 ELF 目标可用；
- [x] `advanced.library`：`DT_NEEDED`/SONAME + 符号前缀 + 版本串交叉识别 23 个库指纹，多源标 `corroborated`；
- [x] `advanced.compiler`：`.comment`/note 横幅与符号佐证、版本号提取、build-id 与 Android note 存在性；
- [x] `advanced.protocol`：协议关键字与网络符号交叉识别 21 个协议指纹，单源/多源分级；
- [x] `advanced.obfuscation`：壳/保护器/混淆器签名、OLLVM 符号、分节熵阈值（可配），控制流平坦化基于 `basic.cfg` 的图形态（间接跳转块占比）判定、阈值可配；
- [x] 软依赖（`optional_requires`）：Planner 仅排序不拉入、缺席时 `context.optional()` 降级、未注册软依赖忽略、缓存按参与的可选依赖分键；
- [x] `basic.jni`（JNI 注册表）：静态 `Java_*` 导出 + 动态 `RegisterNatives` 表还原（`.data.rel.ro` + RELATIVE 重定位驱动，strip 后仍可还原并降级为地址）；
- [x] `automation.binary-diff`（符号级）：`diff OLD NEW` 双输入、按 mangled name 匹配、增删/移动/大小变化分类、`default_enabled=False` 不进默认扫描集；
- [x] `automation.harness`（模板版）：libFuzzer 骨架生成、参数映射、返回类型三级来源（签名/元数据/int 假设）、不可满足参数警告；
- [x] `automation.fuzz-target`（静态版）：导出/JNI 入口排序、参数形状归类、缓冲区+长度对判定、`heuristic` 标记与选项截断；
- [x] 动态执行底座：`dynamic_execution` 授权块（默认拒绝 + `allow_targets` 白名单）、`detect_sandbox()`（bwrap/firejail/docker/unshare，无裸执行兜底）、`DryRunExecutor` 与仅双重 opt-in 才运行的 `SubprocessSandboxExecutor`；
- [x] `dynamic.trace`：`not-authorized`/`no-sandbox`/`planned` 三态、计划含超时与内存上限、不启动进程；
- [x] CI Gate 与基线抑制：`--fail-on`（退出码 6）、`--baseline` 按指纹抑制并标 `suppressed`、`--update-baseline` 写基线、不可读/版本不符基线报 `BASELINE_UNREADABLE`；
- [x] 调用点证据：`basic.callgraph` 作为 `security.dangerous-api` 软依赖接入，导入型命中带 `call_site_count`/`call_sites` 与 `evidence_level`，并随 `security.vulnerability` 传递；
- [x] `security.*` 规则：sensitive-string / hardcoded-url / encoded-payload；缺失依赖时静默跳过。

当前自动化测试（`cd backend && pytest`，capstone/pyelftools 可用）：装齐 dev 依赖
（`pip install -e './backend[dev]'`，含 `cpp_demangle`）为 `900+ passed`；`cpp_demangle` 未装时
`test_demangler_oracle.py` 整模块不收集。
Capstone 缺失时 `test_disasm_analyzer.py`/`test_cfg_analyzer.py`/`test_callgraph_analyzer.py`/`test_dataflow_analyzer.py`/`test_xref_analyzer.py` 的解码用例自动跳过，边界与降级用例仍然执行。

### 真实共享库验证

曾用临时脚本从 manylinux wheel 中取出真实 C++ 共享库（libproj、libtiff、libcurl、libsqlite3、libnghttp2，共 5 个）逐符号比对（脚本已随开发期结束移除，结论仍有效）：

| 指标 | 数量 |
|---|---|
| 导出函数总数 | 2943 |
| C 符号（正确保持原样） | 1048 |
| C++ 符号成功 demangle | 1895 |
| 无法解码 | 0 |
| 与参考实现逐字节一致 | 1458 |
| 仅 special-name 显示格式不同（thunk/vtable 包装） | 437 |
| 类型/结构差异 | 0 |

该比对发现并修复了三类问题：重复的模板前缀候选导致后续替换索引整体偏移、`GTt`（TM clone）与构造函数模板（显式模板参数、抑制返回类型、前缀用类名）缺失、以及名字里含 `::` 的模板参数被错误切分。Python 扩展模块不适用此验证——它们以 hidden visibility 编译，只导出 `PyInit_*`。

### 导出枚举完备性审计

曾用临时脚本以 pyelftools 独立读取 `.dynsym` 作为基准，逐库核对枚举结果（脚本已移除，结论仍有效）：

| 指标 | 数量 |
|---|---|
| 基准导出函数（pyelftools） | 2943 |
| `basic.symbols` 报告 | 2943 |
| 遗漏 | 0 |
| 多报 | 0 |

边界情况单独用合成 ELF 覆盖（`test_analyzer_covers_every_export_table_entry`）：`STT_GNU_IFUNC`、`STB_WEAK`、`SHN_ABS`、`SHN_COMMON`、导入符号均已正确归类；**无类型（`STT_NOTYPE`）的全局导出**会被单独计入 `exported_unclassified` 并始终出现在 `unclassified_symbols` 中——它属于导出表且可被调用，但没有证据表明它是函数，因此不猜类型也不静默丢弃。`.dynsym` 中 `HIDDEN` 可见性符号按导出处理（记录中带 `visibility` 字段，用户可自行过滤）。

## 3. 剩余缺口与待办

| 范围 | 已有部分 | 缺少部分 |
|---|---|---|
| 六大模块 | Catalog、CLI、ID 与 39 项真实 Analyzer/规则 | AI 8 项仍是能力外壳 |
| `scan` | 目标解析、CLI/YAML 选择、Runtime、输出、目录批量、CI Gate、基线抑制与内置 Profile | 无 |
| Binary Diff | 符号级 `diff OLD NEW` | 函数体/CFG 级对比与统一批量 Diff 引擎 |
| Dynamic | 授权门、沙箱探测、计划/执行分离、harness 模板与五项计划版能力 | 真实采集器（ptrace/frida/eBPF）、事件流与静态结果关联 |
| AI | 命令、能力定义与证据消费侧设计 | Provider 抽象、隐私防护、证据引用、成本治理与 8 项 Analyzer |
| Automation | 符号级 diff、静态 fuzz-target、harness 模板、seed、report、crash-cluster 与 workflow 评估 | 真实并行 pipeline 调度等后续增强 |
| Cache | FileArtifactStore、三层缓存键、`cache info/clean/prune` | 无 |
| Plugins | Registry/Loader 边界、entry point 自动发现 | 外部插件兼容协议 |
| Reports | Text/JSON、Markdown、HTML、SARIF | 机器可校验的 JSON Schema 与兼容测试 |
| Parallel | DAG stage、`jobs>1` stage 内并发 | 跨阶段资源/内存预算 |

## 4. 里程碑：第一条真实跨域链路（✅ 已完成）

目标：

```text
basic.file → basic.elf → security.hardening → Finding → JSON
```

任务：

1. 实现并注册 `basic.file`（✅ 已完成）；
2. 实现并注册 `basic.elf`（✅ 已完成）；
3. 实现 `security.hardening` 和基础规则（✅ hardening 与三条内置安全规则均已完成）；
4. 固化数据字段与依赖（✅ 已完成：Target/Result/Finding/Diagnostic 模型与依赖 DAG）；
5. 增加 `quick`/`security` Profile（✅ 已完成）；
6. 增加非 ELF、损坏 ELF、工具缺失测试（✅ 非 ELF、截断 ELF、未知字段降级与 doctor 缺工具降级已覆盖）；
7. 与 V1 样本结果对照（待做）。

验收：

```bash
soinsight basic file libfoo.so
soinsight basic elf libfoo.so
soinsight security hardening libfoo.so
soinsight scan libfoo.so --module-available basic,security --format json
```

相关命令已输出真实结果，不再依赖测试注入。

## 5. 后续 Roadmap

### Phase 1B：V1 能力迁移

- `basic.symbols`（✅ 已完成：导出符号 + C++ demangle + JNI 解码）；
- `basic.dwarf`（✅ 已完成：参数名、参数类型、返回类型、声明位置；与 `basic.symbols` 在渲染层联合）；
- `security.dangerous-api`（✅ 已完成：依赖 `basic.symbols`，按符号名精确匹配）；
- `advanced.strings`（✅ 已完成：纯 Python 提取，任意文件可用；URL/敏感/Base64 分类 + ELF 分节归属 + 截断诊断；实现于 `analyzers/advanced.py` 与 `infrastructure/strings/`）；
- `advanced.constants`（✅ 已完成：已知算法常量表扫描，全特征字命中才报告，记录偏移与分节；实现于 `analyzers/constants.py` 与 `infrastructure/constants.py`）；
- `advanced.algorithm`（✅ 已完成：常量表 + 导入/导出符号名 + 字符串线索交叉判定，多源证据标 `corroborated`，输出家族归类；实现于 `analyzers/algorithm.py` 与 `infrastructure/algorithm.py`）；
- `basic.xref`（✅ 已完成：逐函数重解码还原操作数指向的数据地址，与已加载分节的可见串匹配（`exact`/`suffix`），控制流引用与代码段字符串排除，寄存器追踪在写入与调用点失效；实现于 `analyzers/xref.py` 与 `infrastructure/xref.py`）；
- `security.risk`（✅ 已完成：依赖 `security.hardening` + `security.dangerous-api` + `advanced.strings`，按指纹去重、严重度/置信度/类别计数、V1 权重口径的字符串指标、可配置权重的风险分档；实现于 `analyzers/security.py`）；
- V1 URL/Secret/Base64 规则迁移（✅ 已完成：`rules/string_rules.py` 提供 `security.sensitive-string`、`security.hardcoded-url`、`security.encoded-payload` 三条内置规则，指纹格式 `sensitive:<label>:<value>` / `url:<value>` / `base64:<value>`）；
- V1 JNI 规则迁移（未做：JNI 导出统计已由 `basic.symbols` 以计数形式提供，命名建议类规则形态仍在设计）。

### 运行时控制（Phase 2 提前落地）

- [x] Analyzer 超时看门狗：`timeout_seconds` 此前只在 CLI/YAML 中透传，Runtime 从未读取；现在每个 Analyzer 在守护线程中执行，超时记 `ANALYZER_TIMEOUT` 并放弃该线程（Python 无法杀线程，因此用 daemon 线程，保证 Ctrl+C 仍能退出）；
- [x] 取消令牌：`CancellationToken` 已存在但无人设置；现在 `AnalysisRuntime.execute`/`AnalysisService.execute` 接受外部令牌，CLI 的 SIGINT 会取消后续 Analyzer，二次信号恢复默认行为以便立即中止；
- [x] 进度观察者：`ProgressObserver` 在 run/stage/analyzer 边界发事件，缓存命中也会报进度，观察者抛异常不会影响分析（这正是 Web UI 日志流需要的地基）。
- [x] CLI 接入：进度写在 stderr（`running basic.elf` / `basic.elf success 3 ms`），stdout 只保留可管道结果，`--quiet` 同时关闭进度行。

### Phase 2：共享基础设施

- JSON Schema 和兼容测试；
- 内置 Profile（✅ 已完成）；
- Runtime 缓存（✅ 已完成）；
- Markdown/HTML/SARIF（✅ 已完成）；
- 插件发现（✅ 已完成）；
- 并发（✅ 已完成）与资源预算。

### Phase 3：基础与高级分析深化

- DWARF、类型、C++；
- 反汇编、CFG、Call Graph、Data Flow、交叉引用（✅ 已完成：`basic.disasm`/`basic.cfg`/`basic.callgraph`/`basic.dataflow`/`basic.xref`）；
- 调用点证据（✅ 已完成：`security.dangerous-api` 软依赖 `basic.callgraph`）；
- 参数可控性（✅ 已完成：`basic.dataflow` 的污点传播 + 可外部配置的污点函数库 `backend/configs/taint-functions.yaml`，`security.vulnerability` 消费 source→sink 链路并单独生成 Finding）；
- 算法、协议、格式、库、编译器和混淆识别（✅ 全部已完成：`advanced.algorithm`/`advanced.protocol`/`advanced.file-format`/`advanced.library`/`advanced.compiler`/`advanced.obfuscation`）。

### Phase 4：安全分析闭环

- 漏洞模式；
- 证据链、去重、置信度和风险评分；
- 软依赖（仅排序的可选依赖）（✅ 已完成：`optional_requires`，`security.risk` 的非 ELF 降级仍保持整体跳过，见 `pending-capabilities.md` §3）；
- CI Gate 和基线抑制（✅ 已完成：`scan --fail-on`、`--baseline`/`--update-baseline`，退出码 6）。
- 污点函数库（✅ 已完成：内置表在 `backend/configs/taint-functions.yaml`，`--taint-library` 可整份替换；source→sink 跨函数链路已接通）。

### Phase 5：动态分析

- 明确授权和隔离执行器（✅ 已完成：默认拒绝的授权门、沙箱探测、计划/执行分离与双重 opt-in）；
- 采集器与 harness（harness 模板 ✅ 已落地：`dlopen` 驱动模板只产源码不编译不运行；**真实采集器仍未做**：`dynamic.trace` 已完成判定链，但不采集事件）；
- Trace、参数、内存、系统调用和覆盖率（✅ 五项计划版已接入：授权 → 沙箱探测 → 计划三态，`executed: false`，不启动进程）；
- 静态/动态结果关联（未做）。

### Phase 6：AI 分析

- Provider 抽象和本地优先策略；
- 命名、类型/结构恢复辅助；
- 算法/协议/漏洞/汇编解释；
- 证据引用、模型版本和可复现性。

### Phase 7：自动化

- Binary Diff（✅ 符号级已完成：`diff OLD NEW` 报告函数集增删移与大小变化；函数体/CFG 级对比未做）；
- Fuzz Target（✅ 静态版已完成：导出/JNI 排序与参数形状归类）/Harness（✅ 模板版已完成：参数映射 + 不可满足参数警告，只产源码不执行）/Seed（✅ 已完成：按格式/协议/常量事实生成定向种子）；
- 报告流水线（✅ 已完成：`automation.report` 汇总本次运行结果，输出 Text/JSON/Markdown/HTML/SARIF 五格式）；
- 批处理与 CI Gate（✅ 已完成：`scan` 多路径 / 目录展开、`--fail-on`、`--baseline`/`--update-baseline`）；
- Crash 聚类与 Workflow 编排（✅ 已完成确定性聚类与声明式 workflow 评估；嵌套工作流调度与真实 fuzz 语料联动仍可扩展）。

## 6. 当前不可宣称

在实现和验收前，不应宣称：

- V2 已具备 47 项真实分析能力；
- V2 已替代 V1；
- `basic.symbols` 能恢复 stripped 二进制的参数名或 DWARF 类型（ mangled name 与 JNI 名之外的类型信息不存在）；
- 动态分析会安全执行目标；
- AI 输出具备事实保证；
- 报告已支持完整 Schema。

## 7. 发布门槛

公开测试版本至少需要：

- 第一条跨域真实链路（✅ 已完成）；
- File/ELF/Symbols/Dwarf/Hardening/Dangerous API（✅ 已实现）+ Strings/Risk 规则链（✅ 已实现）；
- 内置 Profile（✅ 已完成）；
- CLI 与文档一致；
- JSON Schema；
- V1/V2 Golden 回归；
- License；
- 安装、升级、卸载和安全说明。
