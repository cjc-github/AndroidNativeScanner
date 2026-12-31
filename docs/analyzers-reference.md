# SOInsight 分析器参考手册

本文档逐项描述 SOInsight 运行时实际注册的 36 个 Analyzer：依赖关系、输出 `data`
字段、能力选项与诊断码，全部以 `backend/src/soinsight/analyzers/` 与
`backend/src/soinsight/core/` 的当前实现为准。能力目录（46 项定义、六大模块视图）见
[模块体系](module-system.md)；逐项实现状态见 [功能实现状态清单](feature-status.md)；
CLI 输出结构见 [CLI 输出 Schema](cli-output-schema.md)。

未注册的 `dynamic.collector` 是动态族五个采集器共享的基类
（`backend/src/soinsight/analyzers/dynamic_collectors.py`），不是可请求的分析器，不在
本文档清单中。

---

## 1. 统一外壳：AnalyzerMetadata 语义

所有分析器通过 `AnalyzerMetadata`（`backend/src/soinsight/core/analyzer/metadata.py`）
声明自身。36 个已注册分析器的公共取值：

| 字段 | 默认值 | 说明 |
|---|---|---|
| `kind` | `collector` | 分析器类型，四值枚举：`collector`（采集事实数据）、`detector`（检测并产出 Finding）、`transformer`（聚合已有结果产出新事实）、`assistant`（保留给 AI 族，当前无实现） |
| `requires` | `()` | 硬依赖（分析器 ID 元组） |
| `optional_requires` | `()` | 软依赖（分析器 ID 元组） |
| `default_enabled` | `True` | 默认扫描是否纳入（`registry.py` 在展开默认分析集时过滤 `default_enabled=False` 的分析器） |
| `cacheable` | `True` | 结果是否参与运行时缓存（读与写） |
| `timeout_seconds` | `60` | 分析器自身的执行预算 |
| `api_version` | `1` | 元数据协议版本 |
| `version` | `"1.0.0"` | 36 个分析器当前全部为 `1.0.0`；结果缓存按分析器 ID+版本分键，版本变更即失效 |

### 1.1 硬依赖（requires）

- Planner 把硬依赖递归拉进执行计划并检测循环；依赖的分析器未注册时整个计划失败。
- Scheduler 在运行前逐一检查硬依赖结果：状态不是 `SUCCESS`/`CACHED` 时，本分析器
  以 `SKIPPED` 结束并携带 `DEPENDENCY_FAILED`（error 级）诊断，自身不执行。
- 因此「ELF 族失败 → 下游整链跳过」是调度语义而非异常，例如非 ELF 目标会让
  `security.risk` 因 `advanced.strings` 缺席而整体跳过。

### 1.2 软依赖（optional_requires）

- Planner **不会**把软依赖拉进计划：只有它因别的原因（被直接请求或被某条硬依赖
  拉入）出现在计划里时，才作为排序约束先跑；未注册的软依赖被静默忽略。
- 分析器内部用 `context.optional()` 读取软依赖，缺席时按空集/降级路径工作。
- 缓存键包含「实际参与的可选依赖集合」：同一目标上有无调用图会产出不同事实，
  不互相复用（`runtime.py::_dependency_signature`）。

### 1.3 缓存与超时

- 缓存键 =（代码指纹、目标 sha256、分析器 ID+版本、参与的可选依赖签名）；
  `cacheable=False` 的分析器既不读也不写缓存——当前五个 `dynamic.*` 采集器都是
  `cacheable=False`，因为其结果取决于授权配置与宿主沙箱安装状态，这些不在键内。
- 超时取「运行级配置 `runtime.timeout_seconds`」与「分析器自身
  `timeout_seconds`」中的较小者（两者均为正整数才参与比较），都没有时为 60 秒；
  超时结果是 `TIMEOUT` 状态。

---

## 2. 配置入口

分析器选项只能通过以下三个入口进入 `RuntimeConfig.extra`：

1. **YAML `capability_options`**：键为完整分析器 ID，值为选项字典。YAML 根键
   白名单为 `schema_version`/`name`/`description`/`analysis`/`runtime`/`output`/
   `capability_options`/`dynamic_execution`（`analysis_config.py`），未知根键报错。
2. **CLI `--taint-library <path>`**：覆盖 `capability_options["basic.dataflow"]["taint_library"]`，
   便于把污点库指向项目自己的源汇表而不改 YAML。
3. **程序化 `RuntimeConfig(extra=...)`**：`automation.binary-diff` 的
   `binary_diff.old_path`/`new_path` **只能**走这个入口（无 YAML/CLI 形式）；
   `dynamic_execution`（授权、allow_targets、超时、内存上限）同样由配置装载器
   汇入 `extra`。

所有选项解析遵循同一模式：`_DEFAULT_OPTIONS` 提供默认值，声明的选项做类型/范围
校验，非法值回退默认。下文每个分析器给出其默认值表。

---

## 3. 基础分析族（basic，13 个）

### 3.1 basic.file — 文件分析

收集目标文件的路径、大小、摘要与格式识别结果，是所有下游分析的起点。

- kind：`collector`；requires：无；软依赖：无；default_enabled：是；cacheable：是
- 选项：无
- data 字段：`path`、`real_path`、`name`、`size`、`sha256`、`magic`、`format`
- 诊断码：无

### 3.2 basic.elf — ELF 解析

解析 ELF 头、程序头与节表，并给出加固相关的基本事实（RELRO/栈可执行/Canary/
CFI/PAC 探测位）。

- kind：`collector`；requires：`[basic.file]`；软依赖：无；default_enabled：是；cacheable：是
- 选项：`include_sections=True`、`include_segments=True`
- data 字段：`elf_class`、`endianness`、`type`、`machine`、`entry_point`、
  `program_header_count`、`section_header_count`、`has_gnu_relro`、
  `executable_stack`、`has_stack_canary`、`has_cfi`、`has_pac`、`relro_mode`、
  `segments[]`、`sections[]`（元素含 `name`/`type`/`flags`/`address`/`offset`/`size`；
  两个 include 选项为 false 时对应数组为空）
- 诊断码：`INVALID_ELF`

### 3.3 basic.symbols — Symbol 解析

解析 `.symtab`/`.dynsym` 符号表，做 C++ demangle 与 JNI 签名解码，统计导出/
导入/本地符号；PE 目标解析导出表/导入表并映射到同一结构（`format=pe`，
`symbol_tables=pe.export / pe.import`，导入项带 `dll`/`ordinal`/`hint`/`thunk_rva`）。

- kind：`collector`；requires：`[basic.file]`；软依赖：`[basic.elf, basic.pe]`；default_enabled：是；cacheable：是
- 支持格式：`elf`、`pe`
- 选项：`demangle=True`、`jni_decode=True`、`include_data_symbols=False`、
  `max_functions=10000`
- data 字段：`symbol_tables[]`、`stripped`、`counts{exported_functions,
  exported_data, exported_unclassified, imports, local}`、`demangled_count`、
  `jni_count`、`functions[]`（元素含 `name`/`signature`/`language`/`kind`/
  `namespace`/`short_name`/`parameters`/`return_type`/`bind`/`visibility`/
  `address`/`size`/`source`/`demangled`/`jni`）、`imports[]`（`name`/`kind`/
  `source`）、`unclassified_symbols[]`
- 诊断码：`INVALID_ELF`、`INVALID_PE`、`NO_SYMBOL_TABLE`、`SYMBOLS_TRUNCATED`

### 3.4 basic.dwarf — DWARF 解析

解析调试信息中的编译单元、函数（含参数与位置）、类型与变量。

- kind：`collector`；requires：`[basic.elf]`；软依赖：无；default_enabled：是；cacheable：是
- 选项：`max_functions=10000`
- data 字段：`has_debug_info`、`version`、`units[]`、`functions[]`、`types[]`、
  `variables[]`、`truncated`、`note`
- 诊断码：`INVALID_ELF`、`DWARF_UNREADABLE`

### 3.5 basic.types — 类型恢复

汇总 DWARF 函数签名、变量与类型信息，形成按类别统计的恢复结果。

- kind：`collector`；requires：`[basic.elf, basic.dwarf]`；软依赖：无；
  default_enabled：是；cacheable：是
- 选项：无
- data 字段：`has_debug_info`、`function_count`、`variable_count`、`type_count`、
  `by_kind{}`、`signatures[]`（`name`/`linkage_name`/`signature`/`return_type`/
  `parameters`/`source`/`language`）、`variables[]`（`name`/`type_name`/
  `decl_file`/`decl_line`/`external`/`address`/`size`/`source`）、`types[]`
- 诊断码：`INVALID_ELF`

### 3.6 basic.cpp — C++ 恢复

从 DWARF 与 demangle 符号恢复 C++ 类、继承、vtable、构造/析构与虚方法；
纯 C 的 dwarf-only 记录会被丢弃。

- kind：`collector`；requires：`[basic.elf, basic.dwarf, basic.types]`；软依赖：无；
  default_enabled：是；cacheable：是
- 选项：`max_classes=10000`
- data 字段：`has_debug_info`、`class_count`、`vtable_count`、`typeinfo_count`、
  `constructor_count`、`destructor_count`、`virtual_method_count`、
  `thunk_count`、`construction_vtable_count`、`truncated`、`classes[]`、
  `thunks[]`、`construction_vtables[]`；各 `*_count` 覆盖截断前全集
- 诊断码：`INVALID_ELF`、`CPP_TRUNCATED`（warning）

### 3.7 basic.dynamic — 动态链接契约

解析 `.dynamic` 段：依赖库、搜索路径、初始化/终结函数、符号版本与重定位。

- kind：`collector`；requires：无；软依赖：无；default_enabled：是；cacheable：是
- 选项：`max_relocations=500`、`max_symbol_versions=500`
- data 字段：`has_dynamic`、`needed[]`、`needed_count`、`soname`、`rpath`、
  `runpath`、`search_path[]`、`init`、`fini`、`init_array[]`、`fini_array[]`、
  `preinit_array[]`、`constructor_count`、`flags{bind_now, textrel, origin,
  symbolic, static_tls, pie, now, initfirst, interpose, nodefaultlib}`、
  `symbol_versions{definitions[], requirements[], versioned_symbol_count,
  versioned_symbols[], truncated}`、`relocations{total, by_section{},
  import_count, relative_count, entries[], truncated}`
- 诊断码：`INVALID_ELF`、`NO_DYNAMIC_SECTION`（warning）、
  `RELOCATIONS_TRUNCATED`、`SYMBOL_VERSIONS_TRUNCATED`

### 3.8 basic.disasm — 反汇编

解码可执行节，恢复函数边界与指令列表（Capstone 驱动，按架构选择解码器）。

- kind：`collector`；requires：无；软依赖：无；default_enabled：是；cacheable：是
- 选项：`max_functions=10000`、`max_instructions=20000`
- data 字段：`machine`、`arch`、`decoder`、`code_region_count`、`code_regions[]`
  （`name`/`address`/`offset`/`size`）、`function_count`、
  `symbol_function_count`、`functions[]`（`name`/`address`/`size`/`source`/
  `instruction_count`/`undecoded_bytes`）、`instruction_count`、
  `instructions[]`（`address`/`size`/`mnemonic`/`operands`/`bytes`）、
  `truncated`
- 诊断码：`INVALID_ELF`、`DISASM_UNSUPPORTED_ARCH`、`DISASM_NO_CODE_REGIONS`、
  `DISASM_DECODER_UNAVAILABLE`、`DISASM_TRUNCATED`

### 3.9 basic.cfg — 控制流图

把反汇编函数切分基本块并恢复控制流边与循环。

- kind：`collector`；requires：无；软依赖：无；default_enabled：是；cacheable：是
- 选项：`max_functions=2000`、`max_instructions=50000`
- data 字段：`machine`、`decoder`、`function_count`、`block_count`、`edge_count`、
  `loop_count`、`functions[]`、`truncated`；function 元素含 `name`/`address`/
  `size`/`source`/`instruction_count`/`block_count`/`edge_count`/`loop_count`/
  `blocks[]`（`start`/`end`/`terminator`/`successors[]`/`indirect_jump`）/
  `edges[]`（`source`/`target`/`kind`）/`loops[]`（地址数组）
- 诊断码：`INVALID_ELF`、`CFG_NO_DECODER`、`CFG_NO_CODE_REGIONS`、
  `CFG_TRUNCATED`

### 3.10 basic.callgraph — 调用图

解析直接调用、PLT 导入与间接调用点，并按导入符号聚合外部调用。

- kind：`collector`；requires：无；软依赖：无；default_enabled：是；cacheable：是
- 选项：`max_functions=2000`、`max_instructions=50000`、`max_edges=20000`
- data 字段：`machine`、`decoder`、`edge_count`、`local_count`、`import_count`、
  `indirect_count`、`callee_count`、`call_edges[]`（`caller`/`callee`/
  `callee_name`/`kind`）、`external_calls[]`（`name`/`plt_address`/
  `call_site_count`/`call_sites[]`）、`truncated`
- 诊断码：`CALLGRAPH_NO_DECODER`、`CALLGRAPH_NO_CODE_REGIONS`、
  `CALLGRAPH_TRUNCATED`

### 3.11 basic.dataflow — 数据流与污点

过程内 use-def 与到达定值分析；启用污点时沿调用内路径传播，支持外置源汇库。

- kind：`collector`；requires：无；软依赖：无；default_enabled：是；cacheable：是
- 选项：`max_functions=500`、`max_instructions=20000`、`max_pairs=20000`、
  `taint=True`、`taint_max_depth=64`、`taint_library=<内置源汇库路径>`
  （可被 CLI `--taint-library` 或 YAML 覆盖；库不可加载时降级并报
  `DATAFLOW_TAINT_LIBRARY_INVALID`）
- data 字段：`machine`、`decoder`、`scope`、`taint`、`taint_scope`、
  `taint_function_count`、`taint_flow_count`、`function_count`、`block_count`、
  `def_count`、`use_count`、`reaching_pair_count`、`functions[]`、`truncated`；
  function 元素含 `name`/`address`/`size`/`source`/`instruction_count`/
  `block_count`/`def_count`/`use_count`/`reaching_pair_count`/`taint_count`/
  `taint_flows[]`（`source`/`target`/`address`/`depth`/`kind`/`origin`）/
  `blocks[]`（`start`、`defs[]{location, address}`、
  `uses[]{location, address, reaching[]{location, address}}`）
- 诊断码：`INVALID_ELF`、`DATAFLOW_NO_DECODER`、`DATAFLOW_NO_CODE_REGIONS`、
  `DATAFLOW_TRUNCATED`、`DATAFLOW_TAINT_LIBRARY_INVALID`

### 3.12 basic.xref — 代码-数据交叉引用

把可执行节中对字符串字面量的引用解析出来，形成「代码地址 → 字符串」对照。

- kind：`collector`；requires：`[basic.disasm]`；软依赖：无；default_enabled：是；
  cacheable：是
- 选项：`min_length=4`、`max_strings=20000`、`max_xrefs=5000`
- data 字段：`arch`、`decoder`、`code_region_count`、`string_count`、
  `strings_truncated`、`referenced_string_count`、`xref_count`、`truncated`、
  `xrefs[]`（`string`/`string_address`/`string_offset`/`section`/
  `instruction_address`/`function`/`kind`/`match`）
- 诊断码：`INVALID_ELF`、`XREF_UNSUPPORTED_ARCH`、`XREF_DECODER_UNAVAILABLE`、
  `XREF_NO_CODE_REGIONS`、`XREF_STRINGS_TRUNCATED`、`XREF_TRUNCATED`

### 3.13 basic.jni — JNI 注册分析

同时统计静态 JNI 导出（`Java_*` 符号）与 `RegisterNatives` 动态注册
（经重定位与符号解码还原注册目标）。

- kind：`collector`；requires：`[basic.symbols]`；软依赖：无；default_enabled：是；
  cacheable：是
- 选项：`max_registrations=200`
- data 字段：`static_count`、`dynamic_count`、`dynamic_array_count`、
  `on_load_present`、`register_natives_imported`、`dynamic_registrations[]`
  （元素含 `method_name`/`qualified`/`signature`/`function_address`/
  `function_symbol`/`function_named`/`array_slot`/`relocation_offsets[]`）
- 诊断码：`JNI_INVALID_ELF`、`JNI_NO_DYNAMIC_REGISTRATION`、
  `JNI_STRIPPED_FUNCTIONS`（本族唯一非 `INVALID_ELF` 前缀的独立 `JNI_*` 前缀）

---

## 4. 高级分析族（advanced，8 个）

八个分析器共享「字节扫描 + 命中截断」外壳：data 都含 `scanned_bytes`、
`file_size`、`scan_truncated`；扫描超过 `max_scan_bytes` 时置
`scan_truncated=True` 并发各自族的 `*_INPUT_TRUNCATED` 诊断。

### 4.1 advanced.strings — 字符串提取与分类

提取可打印字符串（含偏移与所在节），并按 URL/敏感信息/Base64 分类。

- kind：`collector`；requires：无；软依赖：无；default_enabled：是；cacheable：是
- 选项：`min_length=4`、`max_strings=1000`、`max_hits_per_category=100`、
  `max_scan_bytes=33554432`、`classify=True`
- data 字段：`min_length`、`classify`、`scan_truncated`、`scanned_bytes`、
  `file_size`、`counts{unique_strings, total_strings, strings_reported}`、
  `strings[]`（`value`/`offset`/`occurrences`/`section`）、`classified{url,
  sensitive, base64}`（每类 `{count, truncated, hits[]}`）
- 诊断码：`STRINGS_INPUT_TRUNCATED`、`STRINGS_TRUNCATED`

### 4.2 advanced.constants — 常量签名

按内置签名族（加密/哈希/压缩/编码/校验等）识别二进制中的知名常量。

- kind：`collector`；requires：无；软依赖：无；default_enabled：是；cacheable：是
- 选项：`max_scan_bytes=33554432`、`max_hits_per_algorithm=8`
- data 字段：`scanned_bytes`、`file_size`、`scan_truncated`、`signature_count`、
  `hit_count`、`hits[]`、`families{}`
- 诊断码：`CONSTANTS_INPUT_TRUNCATED`

### 4.3 advanced.algorithm — 算法识别

综合常量、符号与字符串证据识别算法实现，输出按族聚合与相互印证的计数。

- kind：`collector`；requires：无；软依赖：无；default_enabled：是；cacheable：是
- 选项：`max_scan_bytes=33554432`、`max_symbols=5000`、`max_strings=2000`、
  `min_length=4`
- data 字段：`scanned_bytes`、`file_size`、`scan_truncated`、`constant_count`、
  `symbol_count`、`string_count`、`algorithm_count`、`corroborated_count`、
  `algorithms[]`、`families{}`
- 诊断码：`ALGORITHM_INPUT_TRUNCATED`

### 4.4 advanced.protocol — 协议识别

从符号与字符串证据识别网络/私有协议特征。

- kind：`collector`；requires：无；软依赖：无；default_enabled：是；cacheable：是
- 选项：`max_scan_bytes=33554432`、`max_symbols=5000`、`max_strings=2000`、
  `min_length=4`
- data 字段：`scanned_bytes`、`file_size`、`scan_truncated`、`symbol_count`、
  `string_count`、`protocol_count`、`corroborated_count`、`protocols[]`、
  `families{}`
- 诊断码：`PROTOCOL_INPUT_TRUNCATED`

### 4.5 advanced.file-format — 嵌入文件格式

按 magic 识别嵌入的压缩包/图像/音频/文档/移动端等文件格式，标注外层格式与
验证状态。

- kind：`collector`；requires：无；软依赖：无；default_enabled：是；cacheable：是
- 选项：`max_scan_bytes=33554432`、`max_hits=200`
- data 字段：`scanned_bytes`、`file_size`、`scan_truncated`、`format_count`、
  `verified_count`、`outer_format`、`formats[]`（`format`/`category`/`magic`/
  `offset`/`verified`/`section`/`outer`）、`category_counts{}`
- 诊断码：`FORMAT_INPUT_TRUNCATED`

### 4.6 advanced.library — 第三方库识别

综合 NEEDED 依赖、符号与字符串识别链接的第三方运行时/加密/压缩库。

- kind：`collector`；requires：无；软依赖：无；default_enabled：是；cacheable：是
- 选项：`max_scan_bytes=33554432`、`max_symbols=5000`、`max_strings=2000`、
  `min_length=4`
- data 字段：`scanned_bytes`、`file_size`、`scan_truncated`、`needed_count`、
  `symbol_count`、`string_count`、`library_count`、`corroborated_count`、
  `libraries[]`、`families{}`
- 诊断码：`LIBRARY_INPUT_TRUNCATED`

### 4.7 advanced.compiler — 工具链指纹

从注释节、build-id、Android ident 与字符串指纹识别 C/C++/Rust 工具链。

- kind：`collector`；requires：无；软依赖：无；default_enabled：是；cacheable：是
- 选项：`max_scan_bytes=33554432`、`max_symbols=5000`、`max_strings=2000`、
  `min_length=4`
- data 字段：`scanned_bytes`、`file_size`、`scan_truncated`、`symbol_count`、
  `comment_sections`、`has_build_id`、`has_android_ident`、`toolchain_count`、
  `corroborated_count`、`toolchains[]`、`families{}`
- 诊断码：`COMPILER_INPUT_TRUNCATED`

### 4.8 advanced.obfuscation — 混淆/加壳检测

识别加壳器/保护器/混淆器特征；有 CFG 时额外检查控制流扁平化
（`flattening` 启用且函数块数 ≥ `flattening_min_blocks`）。

- kind：`collector`；requires：无；软依赖：`[basic.cfg]`（被拉进计划时才参与
  扁平化检查；缺席时 `flattening_available=False` 并发
  `OBFUSCATION_FLATTENING_UNAVAILABLE`）；default_enabled：是；cacheable：是
- 选项：`max_scan_bytes=33554432`、`max_symbols=5000`、`entropy_threshold=7.0`、
  `max_section_bytes=8388608`、`flattening=True`、`flattening_min_blocks=8`
- data 字段：`scanned_bytes`、`file_size`、`scan_truncated`、`symbol_count`、
  `section_count`、`signal_count`、`corroborated_count`、`flattening_checked`、
  `flattening_available`、`flattening_signal_count`、`signals[]`、
  `categories{}`
- 诊断码：`OBFUSCATION_INPUT_TRUNCATED`、`OBFUSCATION_FLATTENING_UNAVAILABLE`

---

## 5. 安全分析族（security，5 个）

### 5.1 security.hardening — 安全保护检测

对 ELF 加固事实逐项判定并产出 7 条规则的 Finding：`executable-elf`、
`executable-stack`、`missing-relro`、`partial-relro`、`missing-stack-canary`、
`missing-cfi`、`missing-pac`（PAC 规则仅 AArch64 目标有意义）。PE 目标基于
`basic.pe` 的 `security_flags` 产出 5 条规则：`pe-no-aslr`、`pe-no-dep`、
`pe-no-cfg`、`pe-no-high-entropy-va`、`pe-unsigned`。

- kind：`collector`；requires：`[basic.file]`；软依赖：`[basic.elf, basic.pe]`；default_enabled：是；
  cacheable：是
- 支持格式：`elf`、`pe`
- 选项：无
- data 字段：`hardening_summary{finding_count}`、`platform`（`elf`/`pe`/`unknown`）（Finding 本体在结果的
  findings 列表，与 CLI 输出一致）
- 诊断码：无

### 5.2 security.dangerous-api — 危险 API 检测

按符号名匹配导入/导出的危险 API。归一化规则：先剥前导下划线再剥 `_chk`
后缀（FORTIFY 变体 `__strcpy_chk` 归一到 `strcpy` 后匹配）；刻意排除
`memcpy`/`memmove`/`memset`/`malloc`/`free`/`printf` 这类噪声过高的名字。
内置 `DANGEROUS_APIS` 表共 **76 条、10 个类别**，覆盖 POSIX 与 Windows API
（Windows 名称大小写不敏感匹配）。

- kind：`detector`；requires：`[basic.symbols]`；软依赖：`[basic.callgraph]`；
  default_enabled：是；cacheable：是
- 支持格式：`elf`、`pe`
- 选项：`include_imports=True`、`include_exports=True`、`min_severity="info"`
- Finding 形态：`rule_id=security.dangerous-api.<canonical>`、置信度恒为
  `HIGH`、`fingerprint=<canonical>:<usage>:<name>`；evidence 含
  `evidence_level`（`linkage` 或 `call-site`）、`call_site_count`、
  `call_sites`（前 10 个地址）与 `call_site_evidence`。有调用图时导入型命中
  升级为 call-site 证据；没有时保持 linkage。
- data 字段：`matched_apis[]`、`finding_count`、`counts_by_severity{}`、
  `call_site_evidence`、`call_site_confirmed_apis[]`、
  `call_site_confirmed_count`
- 诊断码：`SYMBOLS_STRIPPED`（info；说明改用动态符号表检测）

### 5.3 security.vulnerability — 漏洞模式识别

把危险 API 的链接事实映射为 CWE 类别漏洞模式。CWE 先按具体 API 映射，再按
类别回退（网络类 → CWE-300、文件类 → CWE-73 等）；链接级命中按
`(CWE, canonical)` 去重。软依赖齐全且污点库可加载时，追加污点路径规则
`security.vulnerability.taint.<sink>`（缺省 CWE-20、置信度 HIGH、
`fingerprint=taint:<source>:<sink>:<call_site_hex>`；调用点匹配按
`kind=="call-argument"` 的地址比对）。

- kind：`detector`；requires：`[security.dangerous-api]`；软依赖：
  `[basic.dataflow, basic.callgraph, basic.symbols]`（三者全部 SUCCESS 才启用
  污点链，否则仅输出链接级推断）；default_enabled：是；cacheable：是
- 支持格式：`elf`、`pe`
- 选项：无
- data 字段：`vulnerability_count`、`taint_path_count`、`taint_sources[]`、
  `taint_sinks[]`、`parameter_controllable_count`、`vulnerability_patterns{}`、
  `counts_by_cwe{}`、`counts_by_severity{}`、`hardening_findings`、
  `string_indicators{url_count, sensitive_count, base64_count}`
- 诊断码：无（污点链不可用时静默降级）

### 5.4 security.dynamic-loading — 动态加载风险

ELF 基于 `basic.dynamic` 的契约事实判定 7 条规则：`rpath`（严重度 MEDIUM/置信度
MEDIUM）、`relative-search-path`（HIGH/HIGH）、`world-writable-search-path`
（HIGH/MEDIUM）、`textrel`（MEDIUM/HIGH）、`symbolic-binding`（MEDIUM/MEDIUM）、
`interposition`（MEDIUM/MEDIUM）、`unversioned-dependency`（LOW/LOW）。PE 目标基于
`basic.pe` 导入表判定 `pe-relative-dll-path`（HIGH/HIGH）与
`pe-untrusted-dll-path`（MEDIUM/MEDIUM）。

- kind：`collector`；requires：`[basic.file]`；软依赖：`[basic.dynamic, basic.pe]`；default_enabled：是；
  cacheable：是
- 支持格式：`elf`、`pe`
- 选项：无
- data 字段：`needed[]`、`needed_count`、`rpath`、`runpath`、`search_path[]`、
  `relative_path_entries[]`、`world_writable_entries[]`（PE 含 `untrusted_dll_paths[]`）、`textrel`、
  `symbolic`、`interpose`、`bind_now`、`versioned_libraries[]`、
  `summary{finding_count}`
- 诊断码：`NO_DYNAMIC_SECTION`（warning；ELF 目标无 `.dynamic` 段时仍成功返回空集）

### 5.5 security.risk — 风险评分

聚合四源结果——`security.hardening`、`security.dangerous-api`、
`security.dynamic-loading` 的 Finding 与 `advanced.strings` 的分类事实——按
指纹去重（缺失指纹时回退 `rule:message`），统计严重度/置信度/类别，叠加
V1 口径的 URL/凭据/Base64 加权指标，产出风险分与分档。

- kind：`transformer`；requires：`[security.hardening, security.dangerous-api,
  security.dynamic-loading, advanced.strings]`；软依赖：无；default_enabled：是；
  cacheable：是
- 选项：`severity_weights`（严重度→整数的权重字典）。默认权重
  `critical=12, high=8, medium=5, low=2, info=1`；覆盖时只接受已存在的严重度
  键，未知键忽略，无法 `int()` 的值忽略，负数取 `max(0, value)`。
- 分档公式（`security.py::_default_thresholds_for`）：
  `unit = max(1, weights["high"])`，阈值
  `<unit → low`、`< 3*unit → medium`、`< 6*unit → high`、否则 `critical`；
  即默认权重下 `<8 → low`、`<24 → medium`、`<48 → high`、`≥48 → critical`。
- data 字段：`finding_count`、`unique_finding_count`、`duplicate_count`、
  `counts_by_severity{}`、`counts_by_confidence{}`、`counts_by_category{}`、
  `string_indicators{url_count, url_score, sensitive_count, sensitive_score,
  base64_count, base64_score}`、`risk_score`、`risk_level`、
  `top_findings[]`（`rule_id`/`title`/`severity`/`confidence`）
- 诊断码：无；任一上游非成功时整分析器 `SKIPPED`+`DEPENDENCY_FAILED`
  （见 1.1），此时三条内置规则引擎规则
  （`security.sensitive-string`/`security.hardcoded-url`/
  `security.encoded-payload`）仍会把字符串事实转成发现项，只是没有风险分档。

---

## 6. 动态分析族（dynamic，5 个）

五个采集器共享同一个授权门与结果外壳
（`infrastructure/dynamic/collector.py` + `dynamic_collectors.py` 基类）：

- **授权门三态**：配置无 `dynamic_execution.authorized: true` → `not-authorized`
  （诊断 `DYNAMIC_EXECUTION_NOT_AUTHORIZED`，warning）；授权但探测不到
  `bwrap`/`firejail`/`docker`/`unshare` → `no-sandbox`
  （诊断 `DYNAMIC_SANDBOX_UNAVAILABLE`，warning）；两者满足 → `planned`。
  `dynamic.trace` 在 planned 时额外发 `DYNAMIC_DRY_RUN`（info）。
  所有采集器都**只出计划不执行**（`executed: false`），真实执行器未接入。
- **共享 data 键**：`kind`（`trace` 除外）、`executed`、`state`、`authorized`、
  `reason`、`sandbox`、`plan`、`entrypoint`、`spec`、`harness`。`spec` 为
  驱动计划：`{kind, driver, entrypoint, environment{SOINSIGHT_TARGET,
  SOINSIGHT_ENTRYPOINT, SOINSIGHT_OUTPUT}, arguments[], instrumentation[],
  limits{timeout_seconds, memory_mib}, outputs[]}`。
- **公共元数据**：kind 均为 `collector`；`default_enabled` 均为是；
  **`cacheable` 均为 False**（结果依赖授权与宿主沙箱状态，不入缓存）；
  选项默认值统一为 `timeout_seconds=10`、`memory_mib=512`、`sandbox="auto"`、
  `entrypoint=""`。
- 诊断码（全族共用，各采集器不再有专属码）：`DYNAMIC_EXECUTION_NOT_AUTHORIZED`、
  `DYNAMIC_SANDBOX_UNAVAILABLE`、`DYNAMIC_DRY_RUN`（仅 trace）。

### 6.1 dynamic.trace — Runtime Trace

计划一次沙箱内运行时追踪；`dlopen` 驱动模板已接入，planned 时给出包裹后的
argv、超时与内存上限。

- requires：`[basic.file]`；软依赖：`[basic.symbols]`；data 无 `kind` 键
- 专属字段：`events[]`、`event_kinds[]`

### 6.2 dynamic.arguments — 参数采集

计划对 JNI 入口的参数采集；`harness` 为模板文本（str）。

- requires：无；软依赖：`[basic.symbols]`；`kind="arguments"`
- 专属字段：`entry_points[]`（`name`/`signature`/`language`/`address`/
  `parameters`（int））、`entry_point_count`、`sampling_points[]`
  （`entrypoint`/`points[]`）

### 6.3 dynamic.memory — 内存分析

计划观测库运行期触碰的内存区域。

- requires：无；软依赖：`[basic.dynamic]`；`kind="memory"`
- 专属字段：`observation_points[]`（`kind`/`name`/`detail`）、
  `observation_count`

### 6.4 dynamic.syscalls — 系统调用分析

计划一次默认拒绝（default-deny）的 syscall 拦截，可按危险 API 事实确定监视面。

- requires：无；软依赖：`[security.dangerous-api]`；`kind="syscalls"`
- 专属字段：`policy{default_action, allowlist[], blocklist[]}`、
  `watched_apis[]`、`watched_api_count`

### 6.5 dynamic.coverage — 覆盖率分析

计划按 CFG 基本块对齐的覆盖率采集。

- requires：无；软依赖：`[basic.cfg]`；`kind="coverage"`
- 专属字段：`coverage_map[]`、`block_count`、`edge_count`、`aligned`

---

## 7. 自动化族（automation，5 个）

### 7.1 automation.binary-diff — 符号级 Binary Diff

对比两个 ELF 的函数符号集，产出新增/删除/移动/大小变化的符号清单。

- kind：`collector`；requires：无；软依赖：无；**default_enabled：否**——
  默认扫描不纳入，只能通过 `--capabilities automation.binary-diff` 或
  `analysis.capabilities` 显式请求；cacheable：是
- 配置：**仅程序化** `RuntimeConfig(extra={"binary_diff": {"old_path": ...,
  "new_path": ...}})`，无 YAML/CLI 形式；缺两个路径即失败
- 选项：无
- data 字段（失败态）：`diffed=False`，诊断 `DIFF_TARGETS_MISSING`（error）或
  `DIFF_INVALID_ELF`
- data 字段（成功态）：`diffed=True`、`old{path, function_count}`、
  `new{path, function_count}`、`added`、`removed`、`moved`、`resized_count`、
  `change`、`changes[]`（`change`/`name`/`linkage_name`/`old_address`/
  `new_address`/`old_size`/`new_size`/`language`）

### 7.2 automation.fuzz-target — Fuzz 入口识别

按启发式给静态导出打分，识别适合 fuzzer 驱动的入口（JNI 导出、解析类导出、
普通导出三类；`parameters` 缺类型信息时记长度对）。

- kind：`collector`；requires：`[basic.symbols, basic.types]`；软依赖：无；
  default_enabled：是；cacheable：是
- 选项：`max_targets=50`（钳位下限 1）、`min_score=0`
- data 字段：`exported_functions`、`signature_count`、`target_count`、
  `jni_count`、`parser_like_count`、`buffer_length_pair_count`、`max_targets`、
  `min_score`、`heuristic`（恒为 True）、`targets[]`（`name`/`linkage_name`/
  `signature`/`kind`/`language`/`return_type`/`parameter_count`/
  `parameters[]`（`index`/`name`/`type`/`role`）/`buffer_length_pairs`/
  `score`/`reasons[]`）
- 诊断码：`FUZZ_NO_ENTRYPOINTS`（warning；无候选时仍成功返回空集）

### 7.3 automation.harness — Harness 生成（模板型）

从 fuzz-target 的候选入口生成 libFuzzer/AFL 风格的 harness **源码模板**；
只生成文本，不编译不执行（成功时 `reason="template generated; nothing was
executed"`）。目标选择：`target_name` 精确匹配，未给或未命中取首个候选。

- kind：`collector`；requires：`[automation.fuzz-target]`；软依赖：无；
  default_enabled：是；cacheable：是
- 选项：`target_name=""`、`engine="libfuzzer"`
- data 字段（生成成功）：`generated=True`、`reason`、`engine`、`target_name`、
  `candidate_score`、`harness`（draft 字典：`target`/`linkage_name`/`engine`/
  `language`（恒为 `"c"`）/`template`/`warnings[]`/`source`）
- data 字段（未生成）：`generated=False`、`reason`、`engine`、`target_name`、
  `harness=None`
- 诊断码：`HARNESS_NO_TARGET`（warning，无候选）、
  `HARNESS_UNSUPPORTED_ENGINE`（error，引擎名不支持）、
  `HARNESS_TEMPLATE_INCOMPLETE`（warning，模板含未自动满足的参数）

### 7.4 automation.seed — Seed 生成

从嵌入格式、协议特征与算法常量合成 fuzz 种子；目标字节不可读时
（`SEED_TARGET_UNREADABLE`）仍以通用种子兜底产出。`publish=True` 时写入
`corpus_root`，写失败发 `SEED_PUBLISH_FAILED`。

- kind：`collector`；requires：无；软依赖：
  `[advanced.file-format, advanced.protocol, advanced.constants]`（被拉进计划
  时按其事实产出定向种子，缺席时产出通用种子）；default_enabled：是；
  cacheable：是
- 选项：`min_seeds=8`、`max_seeds=64`、`size=256`、`publish=False`、
  `corpus_root="seed-corpus"`
- data 字段：`seed_count`、`seeds[]`（`name`/`kind`/`size`/`sha256`/
  `rationale`/`source`/`preview`）、`upstream_sources[]`、`target_bytes_used`、
  `targeted_count`、`generic_count`、`published`、`artifacts[]`、`by_kind{}`
- 诊断码：`SEED_TARGET_UNREADABLE`（warning）、`SEED_PUBLISH_FAILED`（warning）

### 7.5 automation.report — 报告自动化

把本次扫描全部分析器结果汇总为一份多格式报告，可选归档到 `reports_root`。
软依赖声明为其余全部 35 个分析器 ID——它们只是排序约束，缺席的小节按
「未运行」呈现，不影响整体成功。

- kind：`transformer`；requires：无；软依赖：35 项（basic 13 + advanced 8 +
  security 5 + dynamic 5 + automation.binary-diff/fuzz-target/harness/seed）；
  default_enabled：是；cacheable：是
- 选项：`formats=["markdown", "json", "sarif", "html", "text"]`、
  `primary="markdown"`、`publish=False`、`reports_root="reports"`、
  `include_data=False`；扩展名映射 `text→txt`、`markdown→md`
- data 字段：`target`、`analyzer_count`、`result_count`、`finding_count`、
  `formats[]`、`rendered_formats[]`、`primary_format`、`report_text`、
  `report_by_format{markdown, json, sarif, html, text}`、`sections[]`
  （`analyzer_id`/`status`/`summary`/`key_count`/`finding_count`）、
  `format_errors{}`、`artifacts[]`、`published`、`generated_at`
- 诊断码：`REPORT_FORMAT_FAILED`（warning，单格式渲染失败不影响其余格式）、
  `REPORT_PUBLISH_FAILED`（warning）

---

## 8. 附录：36 分析器元数据总表

`version` 均为 `"1.0.0"`；`timeout_seconds` 均为默认 60；`cacheable` 除五个
`dynamic.*` 为 False 外均为 True；`default_enabled` 仅 `automation.binary-diff`
为 False。

| 分析器 | kind | requires | optional_requires | default_enabled |
|---|---|---|---|---|
| advanced.algorithm | collector | — | — | 是 |
| advanced.compiler | collector | — | — | 是 |
| advanced.constants | collector | — | — | 是 |
| advanced.file-format | collector | — | — | 是 |
| advanced.library | collector | — | — | 是 |
| advanced.obfuscation | collector | — | basic.cfg | 是 |
| advanced.protocol | collector | — | — | 是 |
| advanced.strings | collector | — | — | 是 |
| automation.binary-diff | collector | — | — | **否** |
| automation.crash-cluster | collector | — | — | **否** |
| automation.fuzz-target | collector | basic.symbols, basic.types | — | 是 |
| automation.harness | collector | automation.fuzz-target | — | 是 |
| automation.report | transformer | — | 其余 35 项全目录 | 是 |
| automation.seed | collector | — | advanced.file-format, advanced.protocol, advanced.constants | 是 |
| automation.workflow | transformer | — | — | **否** |
| basic.callgraph | collector | — | — | 是 |
| basic.cfg | collector | — | — | 是 |
| basic.cpp | collector | basic.elf, basic.dwarf, basic.types | — | 是 |
| basic.dataflow | collector | — | — | 是 |
| basic.disasm | collector | — | — | 是 |
| basic.dwarf | collector | basic.elf | — | 是 |
| basic.dynamic | collector | — | — | 是 |
| basic.elf | collector | basic.file | — | 是 |
| basic.file | collector | — | — | 是 |
| basic.jni | collector | basic.symbols | — | 是 |
| basic.symbols | collector | basic.file | basic.elf, basic.pe | 是 |
| basic.types | collector | basic.elf, basic.dwarf | — | 是 |
| basic.xref | collector | basic.disasm | — | 是 |
| dynamic.arguments | collector | — | basic.symbols | 是 |
| dynamic.coverage | collector | — | basic.cfg | 是 |
| dynamic.memory | collector | — | basic.dynamic | 是 |
| dynamic.syscalls | collector | — | security.dangerous-api | 是 |
| dynamic.trace | collector | basic.file | basic.symbols | 是 |
| security.dangerous-api | detector | basic.symbols | basic.callgraph | 是 |
| security.dynamic-loading | collector | basic.file | basic.dynamic, basic.pe | 是 |
| security.hardening | collector | basic.file | basic.elf, basic.pe | 是 |
| security.risk | transformer | security.hardening, security.dangerous-api, security.dynamic-loading, advanced.strings | — | 是 |
| security.vulnerability | detector | security.dangerous-api | basic.dataflow, basic.callgraph, basic.symbols | 是 |

### automation.crash-cluster — Crash 聚类

读取 `capability_options["automation.crash-cluster"].corpus_dir`（或
`extra.crash_cluster.corpus_dir`）下的崩溃报告文件（文本 / 日志 / JSON），按
`信号 + 栈顶帧` 生成确定性聚类。缺省未配置语料时返回警告 `CRASH_CORPUS_MISSING`。

- kind：`collector`；requires：无；default_enabled：**否**；cacheable：否
- data 字段：`corpus_dir`、`corpus_found`、`file_count`、`crash_count`、`cluster_count`、
  `clusters[]`（`id`/`signal`/`top_frame`/`frames`/`count`/`files`）
- 诊断码：`CRASH_CORPUS_MISSING`、`CRASH_CORPUS_EMPTY`

### automation.workflow — 工作流评估

读取 `extra.workflow` 或 `capability_options.automation.workflow` 中的 `stages`
（也可用 `steps`）声明；每个阶段声明 `name`、`analyzers`、`fail_on` 与
`continue_on_error`。评估当前运行中各分析器结果状态，并按 `fail_on` 严重度阈值
计算门禁结果。

- kind：`transformer`；requires：无；default_enabled：**否**；cacheable：否
- data 字段：`configured`、`executed`、`stage_count`、`stages[]`、`gate`、`gate_failed`、
  `gate_fail_on`、`gate_blocked_findings`、`status`、`issues`
- 诊断码：`WORKFLOW_NOT_CONFIGURED`、`WORKFLOW_NO_STAGES`、`WORKFLOW_UNKNOWN_ANALYZER`、
  `WORKFLOW_GATE_FAILED`

