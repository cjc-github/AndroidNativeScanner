export const SEV_LABEL: Record<string, string> = {
  critical: "严重",
  high: "高",
  medium: "中",
  low: "低",
  info: "提示",
};

export const CONF_LABEL: Record<string, string> = {
  high: "高",
  medium: "中",
  low: "低",
};

export const STATUS_LABEL: Record<string, [string, string]> = {
  success: ["成功", "ok"],
  partial: ["部分完成", "warn"],
  failed: ["失败", "fail"],
  skipped: ["跳过", "info"],
  cancelled: ["已取消", "warn"],
  timeout: ["超时", "fail"],
  cached: ["缓存", "info"],
  pending: ["等待", "info"],
  running: ["进行中", "info"],
};

export interface CapMeta {
  name: string;
  brief: string;
  desc: string;
}

export const CAP_META: Record<string, CapMeta> = {
  "basic.file": {
    name: "文件属性",
    brief: "大小 / 哈希 / 格式判定",
    desc: "读取目标文件本身的基础属性。产出文件名、字节大小、SHA-256 摘要、Magic 头与格式判定，用于确认样本身份并供后续比对。",
  },
  "basic.pe": {
    name: "PE / DLL 解析",
    brief: "PE 头 / 节表 / 导入导出",
    desc: "解析 Windows PE/DLL 的 COFF 与可选头、节表、导入表、导出表、资源目录、调试路径与 DLL 安全标志（ASLR、DEP、CFG、数字签名等）。",
  },
  "basic.elf": {
    name: "ELF 头",
    brief: "架构 / 段表 / 入口点",
    desc: "解析 ELF 头与段表、节表。产出位数、端序、文件类型、机器架构、入口点、段与节数量，以及 GNU RELRO、NX、栈 Canary、CFI、PAC 等加固位。",
  },
  "basic.symbols": {
    name: "符号表",
    brief: "导出导入 / demangle / JNI",
    desc: "枚举动态符号表并恢复函数签名。产出导入与导出函数、导出数据、C++ demangle 后的可读名字、JNI 方法名及语言分类，支持搜索与导出 CSV。",
  },
  "basic.dwarf": {
    name: "DWARF",
    brief: "调试信息函数签名",
    desc: "解析调试信息中的编译单元与函数条目。产出函数签名、参数名与参数类型、返回值、声明文件与行号；stripped 构建会明确报告调试信息缺失。",
  },
  "basic.types": {
    name: "类型恢复",
    brief: "结构体 / 枚举 / 全局变量",
    desc: "从 DWARF 恢复类型系统。产出函数签名清单、全局与局部变量、结构体 / 联合体 / 枚举等复合类型的定义。",
  },
  "basic.cpp": {
    name: "C++ 恢复",
    brief: "RTTI / vtable / 继承",
    desc: "从 RTTI 与 vtable 还原 C++ 类结构。产出类名、虚函数表、继承关系、构造与析构函数、thunk 和 construction vtable，可判断是否 C++ 编写。",
  },
  "basic.disasm": {
    name: "反汇编",
    brief: "指令解码 / 函数体",
    desc: "反汇编可执行段并定位函数边界。产出代码区域清单、函数列表与逐条指令，是控制流图、数据流和交叉引用的基础。",
  },
  "basic.cfg": {
    name: "控制流图",
    brief: "基本块 / 跳转关系",
    desc: "在反汇编结果上恢复过程内控制流。产出每个函数的基本块、跳转边与循环，用于判断分支复杂度和代码结构。",
  },
  "basic.callgraph": {
    name: "调用图",
    brief: "函数调用关系",
    desc: "解析直接调用、PLT 导入调用和间接调用点。产出 caller / callee 关系，用于判断哪些函数被谁调用、哪些入口可达。",
  },
  "basic.dataflow": {
    name: "数据流",
    brief: "寄存器 / 变量追踪",
    desc: "过程内 Use-Def 与可达定义分析。产出每个基本块的定义点、使用点与数据依赖，用于追踪参数在函数内部如何流动。",
  },
  "basic.dynamic": {
    name: "动态链接",
    brief: "PLT / GOT / 重定位",
    desc: "解析动态段与重定位信息。产出依赖库（NEEDED）、SONAME、RPATH / RUNPATH、init/fini 构造函数入口和符号版本要求。",
  },
  "basic.jni": {
    name: "JNI 注册表",
    brief: "静态 / 动态注册",
    desc: "还原 JNI 注册表。静态侧是 Java_* 导出（包名 / 类名 / 方法名 / 参数类型），动态侧从 RegisterNatives 消费的 JNINativeMethod 数组还原方法名、Java 方法描述符与 native 函数地址；strip 后函数只剩地址并如实标注，方法名为简名时所属 Java 类需运行时 FindClass 才知道。",
  },
  "basic.xref": {
    name: "交叉引用",
    brief: "符号 / 地址引用",
    desc: "把指令操作数还原为其指向的字符串字面量。产出「代码地址 → 字符串」的引用关系，用于定位报错文案、协议字段名等线索出处。",
  },
  "advanced.strings": {
    name: "字符串",
    brief: "提取 / 分类 / 敏感信息",
    desc: "提取、定位并分类可打印字符串。产出分类统计（URL、密钥、路径、配置项等）与完整字符串清单及所在偏移，是找线索最快的入口。",
  },
  "advanced.constants": {
    name: "常量分析",
    brief: "整数 / 魔法值",
    desc: "扫描二进制中已知算法的常量表特征。产出命中的魔法值、所属算法族、出现偏移与所在节，是算法识别的底层证据。",
  },
  "advanced.algorithm": {
    name: "算法识别",
    brief: "加密 / 哈希特征",
    desc: "交叉印证常量、符号名和字符串三路证据后给出判定。产出加密 / 哈希 / 密钥派生 / 压缩 / 编码等算法、证据强度（单一或已多源印证）与命中依据。",
  },
  "advanced.file-format": {
    name: "文件格式",
    brief: "容器 / 压缩识别",
    desc: "按签名识别外层与内嵌文件格式。产出格式清单、类别统计（压缩包、镜像、证书等）以及是否已通过结构校验。",
  },
  "advanced.library": {
    name: "库识别",
    brief: "第三方组件指纹",
    desc: "用依赖名、符号和字符串指纹匹配第三方库。产出库名、版本线索、证据来源与置信强度，用于判断集成了哪些开源组件。",
  },
  "advanced.compiler": {
    name: "编译器",
    brief: "工具链 / 优化级别",
    desc: "从注释段、符号和特征识别构建工具链。产出编译器家族与版本、Build ID、Android 版本标识等线索，可反推 NDK 版本。",
  },
  "advanced.protocol": {
    name: "协议分析",
    brief: "消息结构 / 状态机",
    desc: "识别网络协议与私有协议特征。产出协议族、消息结构线索（魔术头、长度字段、状态常量）与证据强度。",
  },
  "advanced.obfuscation": {
    name: "混淆检测",
    brief: "反调试 / 字符串加密",
    desc: "汇总混淆与加壳证据。产出混淆信号列表（控制流扁平化、字符串加密、符号剥离、反调试等）、类别统计与印证强度。",
  },
  "dynamic.trace": {
    name: "动态追踪",
    brief: "运行时调用记录",
    desc: "在显式授权且探测到隔离环境时，产出沙箱执行计划（超时、内存上限、执行方式）。默认拒绝执行目标，因此通常只给计划不给运行数据。",
  },
  "dynamic.arguments": {
    name: "参数采集",
    brief: "入口参数取值",
    desc: "列出可观测的入口参数与采样点，产出候选入口签名与建议采样位置。默认只给沙箱执行计划，不实际运行目标，因此目前不返回真实参数取值。",
  },
  "dynamic.memory": {
    name: "内存观测",
    brief: "映射 / 堆栈白名单",
    desc: "给出运行期可观测的内存范围白名单（按依赖库与链接信息推导）。默认只给沙箱执行计划，不实际读取进程内存。",
  },
  "dynamic.syscalls": {
    name: "系统调用",
    brief: "seccomp 拦截策略",
    desc: "生成默认拒绝的系统调用过滤策略，并标出需要重点观察的危险 API。默认只给沙箱执行计划，不实际拦截调用。",
  },
  "dynamic.coverage": {
    name: "覆盖率",
    brief: "基本块覆盖对齐",
    desc: "把覆盖率采集点对齐到已恢复的控制流基本块，产出块号索引与基本块数量。默认只给沙箱执行计划，不实际采集覆盖率。",
  },
  "security.hardening": {
    name: "加固检查",
    brief: "PIE / NX / RELRO / Canary",
    desc: "评估 ELF 安全加固位。结论汇总在「概览」Tab 的发现项中，覆盖 PIE、NX、RELRO、栈 Canary、CFI 与 PAC。",
  },
  "security.dynamic-loading": {
    name: "动态加载",
    brief: "dlopen / JNI 加载",
    desc: "评估库搜索路径与符号抢占带来的动态加载风险。产出 RPATH/RUNPATH 中的相对路径、可写路径、TEXTREL、符号抢占与 bind-now 情况。",
  },
  "security.dangerous-api": {
    name: "危险 API",
    brief: "高危函数调用",
    desc: "检测导入与导出的高危函数。产出命中的危险 API、按严重度的数量分布，以及调用点处的上下文证据。",
  },
  "security.risk": {
    name: "风险汇总",
    brief: "严重度 / 加权评分",
    desc: "对所有 Finding 去重、聚合并加权评分。产出风险总分与等级、按严重度和置信度的分布、类别分布，以及最需要关注的 Top 发现项。",
  },
  "security.vulnerability": {
    name: "漏洞模式",
    brief: "危险 API 映射 CWE",
    desc: "由危险链接与加固事实推断漏洞类别。产出 CWE 编号映射、漏洞模式计数、加固类发现项与字符串指标。",
  },
  "automation.fuzz-target": {
    name: "Fuzz 目标",
    brief: "入口函数识别",
    desc: "从导出函数中挑选适合做模糊测试的入口。产出候选目标及其评分，以及解析器特征、缓冲区长度配对等启发式依据。",
  },
  "automation.harness": {
    name: "Harness",
    brief: "测试桩生成",
    desc: "为选定入口生成可编译的 Fuzz 测试桩骨架。产出 harness 源码；需要先运行 Fuzz 目标识别出可用入口。",
  },
  "automation.binary-diff": {
    name: "二进制对比",
    brief: "两版本符号差异",
    desc: "对比两个 ELF 的符号集合。产出新增、移除、移动和大小发生变化的函数清单，适合做版本回归与补丁影响面评估。",
  },
  "automation.seed": {
    name: "种子语料",
    brief: "格式 / 协议种子生成",
    desc: "依据已识别的文件格式、协议特征和算法常量生成种子语料。产出种子清单、大小与哈希，以及每条种子的来源依据；无上游事实时退化为通用字节种子。",
  },
  "automation.report": {
    name: "报告归档",
    brief: "多格式报告 / 归档",
    desc: "把本次分析结果汇总为多格式报告（Text / JSON / Markdown / HTML / SARIF）。产出各格式正文、失败格式记录与可选的报告归档路径。",
  },
};

export const CAP_META_ORDER = Object.keys(CAP_META);

export interface CapGroup {
  key: string;
  name: string;
  open: boolean;
}

export const CAP_GROUPS: CapGroup[] = [
  { key: "basic", name: "基础解析", open: true },
  { key: "advanced", name: "高级分析", open: true },
  { key: "security", name: "安全分析", open: true },
  { key: "dynamic", name: "动态分析", open: true },
  { key: "ai", name: "AI 分析", open: true },
  { key: "automation", name: "自动化", open: true },
];

export const SCAN_PRESET = {
  id: "scan",
  name: "全量分析",
  brief: "basic + advanced + security 全部已实现分析器",
};

export const RISK_LEVEL: Record<string, string> = {
  low: "ok",
  medium: "warn",
  high: "fail",
  critical: "fail",
};

export const RISK_LABEL: Record<string, string> = {
  low: "低风险",
  medium: "中风险",
  high: "高风险",
  critical: "严重风险",
};

export const FIELD_LABELS: Record<string, string> = {
  name: "文件名",
  size: "大小",
  format: "格式",
  magic: "文件头",
  sha256: "SHA-256",
  md5: "MD5",
  path: "路径",
  real_path: "真实路径",
  type: "类型",
  kind: "类别",
  count: "数量",
  total: "总计",
  index: "序号",
  elf_class: "ELF 类",
  is_dll: "是否 DLL",
  timestamp: "时间戳",
  timestamp_iso: "编译时间",
  linker_version: "链接器版本",
  image_base: "镜像基址",
  size_of_image: "镜像大小",
  size_of_headers: "头大小",
  subsystem: "子系统",
  dll_characteristics: "DLL 特性",
  security_flags: "安全标志",
  data_directories: "数据目录",
  resources: "资源",
  debug_entries: "调试目录",
  pdb_path: "PDB 路径",
  has_signature: "数字签名",
  has_dotnet: "是否 .NET",
  import_dlls: "导入 DLL",
  imported_functions: "导入函数",
  rva: "RVA",
  forwarder: "转发目标",
  thunk_rva: "Thunk 地址",
  ordinal: "序号",
  hint: "Hint",
  dll: "DLL",
  virtual_address: "虚拟地址",
  virtual_size: "虚拟大小",
  raw_pointer: "文件偏移",
  raw_size: "文件大小",
  endianness: "端序",
  machine: "机器架构",
  entry_point: "入口点",
  program_header_count: "程序头数量",
  section_header_count: "节头数量",
  sections: "节区",
  segments: "段",
  has_gnu_relro: "GNU RELRO",
  executable_stack: "栈可执行",
  has_canary: "栈保护",
  is_pie: "位置无关",
  stripped: "已剥离符号",
  soname: "SONAME",
  needed: "依赖库",
  rpath: "RPATH",
  runpath: "RUNPATH",
  interp: "解释器",
  build_id: "Build ID",
  notes: "注释段",
  functions: "函数",
  symbols: "符号",
  exports: "导出",
  imports: "导入",
  exported_functions: "导出函数",
  exported_data: "导出数据",
  exported_unclassified: "未分类导出",
  demangled_count: "已 demangle",
  jni_count: "JNI 方法",
  language: "语言",
  address: "地址",
  signature: "签名",
  return_type: "返回类型",
  params: "参数",
  arguments: "参数列表",
  locals: "局部变量",
  size_bytes: "字节数",
  offset: "偏移",
  vaddr: "虚拟地址",
  file_offset: "文件偏移",
  strings: "字符串",
  value: "值",
  values: "取值列表",
  encoding: "编码",
  length: "长度",
  occurrences: "出现次数",
  constants: "常量",
  integers: "整数常量",
  confidence: "置信度",
  status: "状态",
  duration_ms: "耗时",
  message: "说明",
  detail: "详情",
  details: "详细信息",
  description: "描述",
  title: "标题",
  level: "级别",
  severity: "严重度",
  rule_id: "规则",
  evidence: "证据",
  source: "来源",
  version: "版本",
  analyzer_version: "分析器版本",
  findings: "发现项",
  results: "结果",
  summary: "摘要",
  warnings: "警告",
  errors: "错误",
  ok: "成功",
  error: "错误",
  reason: "原因",
  tags: "标签",
  category: "分类",
  features: "特征",
  matches: "匹配项",
  candidates: "候选",
  algorithm: "算法",
  algorithms: "算法列表",
  family: "算法族",
  compiler: "编译器",
  toolchain: "工具链",
  optimization: "优化级别",
  library: "库",
  libraries: "库列表",
  protocol: "协议",
  protocols: "协议列表",
  corroborated: "已佐证",
  constant: "常量",
  file: "文件",
  section: "节区",
  symbol: "符号",
  block: "基本块",
  instruction: "指令",
  edge: "边",
  node: "节点",
  match: "匹配",
  candidate: "候选",
  finding: "发现项",
  diagnostic: "诊断",
  warning: "警告",
  protection: "保护项",
  dependency: "依赖",
  imported: "导入",
  exported: "导出",
  demangled: "已 demangle",
  jni: "JNI",
  dwarf: "DWARF",
  elf: "ELF",
  static_count: "静态注册数",
  dynamic_count: "动态注册数",
  dynamic_array_count: "注册数组数",
  dynamic_registrations: "动态注册表",
  on_load_present: "JNI_OnLoad",
  register_natives_imported: "导入 RegisterNatives",
  method_name: "方法名",
  qualified: "是否全限定名",
  function_address: "函数地址",
  function_symbol: "函数符号",
  function_named: "是否有符号名",
  array_slot: "数组位置",
  relocation_offsets: "重定位槽",
  relocation: "重定位",
  struct: "结构体",
  enum: "枚举",
  global: "全局变量",
  field: "字段",
  member: "成员",
  vtable: "虚表",
  caller: "调用方",
  callee: "被调用方",
  xref: "交叉引用",
  reference: "引用",
  string: "字符串",
  integer: "整数常量",
  occurrence: "出现",
  callgraph: "调用图",
  callers: "调用方",
  callees: "被调用方",
  edges: "边",
  nodes: "节点",
  blocks: "基本块",
  instructions: "指令",
  cfg: "控制流图",
  dataflow: "数据流",
  xrefs: "交叉引用",
  references: "引用",
  families: "算法族",
  scan_truncated: "是否截断扫描",
  scanned_bytes: "已扫描字节",
  comment_sections: "注释节区",
  has_android_ident: "是否含 Android 标识",
  toolchains: "工具链",
  hit_count: "命中次数",
  hits: "命中项",
  category_counts: "分类统计",
  formats: "格式",
  outer_format: "外层格式",
  verified_count: "已验证数量",
  categories: "分类",
  truncation_reason: "截断原因",
  entries: "条目",
  limit: "上限",
  mode: "模式",
  flags: "标志",
  bits: "位",
  width: "宽度",
  alignment: "对齐",
  compiler_version: "编译器版本",
  build_flags: "构建参数",
  debug_info: "调试信息",
  has_debug_info: "是否含调试信息",
  units: "编译单元",
  decl_file: "声明文件",
  decl_line: "声明行号",
  parameters: "参数",
  parameter_count: "参数数量",
  local_count: "局部变量数",
  call_count: "调用次数",
  callee_count: "被调用数",
  caller_count: "调用方数",
  symbol_table: "符号表",
  dynamic_symbols: "动态符号",
  needed_libs: "依赖库",
  exported_count: "导出数量",
  imported_count: "导入数量",
  weak: "弱符号",
  binding: "绑定",
  visibility: "可见性",
  section_name: "节区名",
  section_type: "节区类型",
  permissions: "权限",
  risk_score: "风险评分",
  overall: "总体",
  by_severity: "按严重度",
  api_count: "API 数量",
  apis: "API 列表",
  dangerous: "危险项",
  arch: "架构",
  call_edges: "调用边",
  code_region_count: "代码区数量",
  code_regions: "代码区",
  decoder: "解码器",
  def_count: "定义数量",
  diffed: "是否已对比",
  external_calls: "外部调用",
  function_count: "函数数量",
  import_count: "导入数量",
  indirect_count: "间接调用数",
  loop_count: "循环数量",
  reaching_pair_count: "可达定义对数量",
  scope: "作用域",
  signal_count: "信号数量",
  signals: "信号",
  truncated: "是否截断",
  use_count: "使用次数",
  added: "新增",
  removed: "移除",
  changed: "变更",
  unchanged: "未变更",
  basic_blocks: "基本块",
  block_count: "基本块数",
  jump_count: "跳转数",
  instruction_count: "指令数",
  mnemonic: "助记符",
  operands: "操作数",
  register: "寄存器",
  registers: "寄存器",
  stack: "栈",
  heap: "堆",
  authorization: "授权",
  bind_now: "立即绑定",
  events: "事件",
  executed: "已执行",
  fini: "FINI",
  fini_array: "FINI 数组",
  init: "INIT",
  init_array: "INIT 数组",
  interpose: "可插入",
  preinit_array: "PREINIT 数组",
  referenced_string_count: "引用字符串数",
  relative_path_entries: "相对路径条目",
  search_path: "搜索路径",
  state: "状态",
  strings_truncated: "字符串是否截断",
  symbol_function_count: "函数符号数",
  symbol_versions: "符号版本",
  symbolic: "符号方式",
  buffer_length_pair_count: "缓冲区-长度配对数量",
  by_kind: "按类别",
  class_count: "类数量",
  classes: "类",
  construction_vtable_count: "构造虚表数量",
  heuristic: "启发式",
  max_targets: "目标上限",
  min_score: "最低分",
  parser_like_count: "类解析器函数数",
  signatures: "签名",
  target_count: "目标数量",
  targets: "目标",
  textrel: "TEXTREL",
  variable_count: "变量数量",
  variables: "变量",
  versioned_libraries: "带版本库",
  world_writable_entries: "全局可写条目",
  risk: "风险",
  score: "评分",
  grade: "等级",
  hardening: "加固",
  protections: "保护项",
  missing: "缺失项",
  present: "已具备",
  imports_resolved: "已解析导入",
  plt: "PLT",
  got: "GOT",
  relocations: "重定位",
  dynamic: "动态链接",
  trace: "追踪记录",
  types: "类型",
  structs: "结构体",
  enums: "枚举",
  globals: "全局变量",
  fields: "字段",
  members: "成员",
  base: "基类",
  bases: "基类列表",
  vtables: "虚表",
  rtti: "RTTI",
  inheritance: "继承关系",
};

export const DIAG_CN: Record<string, string> = {
  STRINGS_INPUT_TRUNCATED: "文件超出扫描字节上限，超出部分未被扫描。",
  ALGORITHM_INPUT_TRUNCATED: "文件超出扫描字节上限，超出部分未被扫描。",
  COMPILER_INPUT_TRUNCATED: "文件超出扫描字节上限，超出部分未被扫描。",
  CONSTANTS_INPUT_TRUNCATED: "文件超出扫描字节上限，超出部分未被扫描。",
  FORMAT_INPUT_TRUNCATED: "文件超出扫描字节上限，超出部分未被扫描。",
  LIBRARY_INPUT_TRUNCATED: "文件超出扫描字节上限，超出部分未被扫描。",
  OBFUSCATION_INPUT_TRUNCATED: "文件超出扫描字节上限，超出部分未被扫描。",
  PROTOCOL_INPUT_TRUNCATED: "文件超出扫描字节上限，超出部分未被扫描。",
  STRINGS_TRUNCATED: "字符串列表已截断到选项上限，计数按完整扫描结果统计。",
  CALLGRAPH_TRUNCATED: "调用图在函数数 / 边数上限处截断。",
  CFG_TRUNCATED: "函数列表已截断到选项上限。",
  DATAFLOW_TRUNCATED: "函数列表已截断到选项上限。",
  DISASM_TRUNCATED: "指令列表已截断到选项上限。",
  XREF_STRINGS_TRUNCATED: "字符串表已截断到选项上限。",
  XREF_TRUNCATED: "交叉引用列表已截断到选项上限。",
  RELOCATIONS_TRUNCATED: "重定位条目列表已截断到选项上限，计数按完整镜像统计。",
  SYMBOL_VERSIONS_TRUNCATED: "带版本符号列表已截断，计数按完整镜像统计。",
  SYMBOLS_TRUNCATED: "导出函数列表已截断到选项上限。",
  CPP_TRUNCATED: "C++ 分析输出已截断到选项上限。",
  CALLGRAPH_NO_DECODER: "Capstone 未安装，调用点无法解析到函数（pip install capstone 可启用）。",
  CFG_NO_DECODER: "Capstone 未安装，控制流无法恢复（pip install capstone 可启用）。",
  DATAFLOW_NO_DECODER: "Capstone 未安装，数据流无法恢复（pip install capstone 可启用）。",
  DISASM_DECODER_UNAVAILABLE: "Capstone 未安装，指令未反汇编（pip install capstone 可启用）。",
  XREF_DECODER_UNAVAILABLE: "Capstone 未安装，交叉引用未解析（pip install capstone 可启用）。",
  DISASM_UNSUPPORTED_ARCH: "该架构没有对应的指令解码器，仅给出符号边界。",
  XREF_UNSUPPORTED_ARCH: "该架构没有对应的引用解析器，交叉引用未解析。",
  CALLGRAPH_NO_CODE_REGIONS: "没有带地址的可执行段，无法构建调用图。",
  CFG_NO_CODE_REGIONS: "没有带地址的可执行段，无法构建控制流图。",
  DATAFLOW_NO_CODE_REGIONS: "没有带地址的可执行段，无法分析数据流。",
  DISASM_NO_CODE_REGIONS: "没有带地址的可执行段，已跳过反汇编。",
  XREF_NO_CODE_REGIONS: "没有带地址的可执行段，已跳过交叉引用分析。",
  NO_DYNAMIC_SECTION: "没有动态段，该镜像不是动态链接的共享对象。",
  NO_SYMBOL_TABLE: "没有动态符号表或常规符号表。",
  SYMBOLS_STRIPPED: "常规符号表缺失，危险 API 仅通过动态符号表识别。",
  INVALID_ELF: "输入不是有效的 ELF 镜像。",
  INVALID_PE: "输入不是有效的 PE/DLL 镜像。",
  UNSUPPORTED_TARGET_FORMAT: "没有所选分析器支持该目标文件格式。",
  INVALID_TARGET: "目标路径无效或文件不存在。",
  NO_ANALYZERS_SELECTED: "没有注册或选中任何分析器，框架未执行分析工作。",
  ANALYSIS_PLAN_ERROR: "分析计划生成失败，请检查目标与分析器配置。",
  ANALYZER_TIMEOUT: "分析器超出时间预算，已被中止。",
  ANALYZER_EXCEPTION: "分析器在运行中抛出异常。",
  DEPENDENCY_FAILED: "所需的上游分析器未成功完成。",
  RULE_EXCEPTION: "字符串规则执行时抛出异常，已被跳过。",
  BASELINE_UNREADABLE: "基线文件不可读或格式不正确。",
  BASELINE_APPLIED: "部分发现项已按基线抑制。",
  BASELINE_WRITTEN: "发现项指纹已写入基线文件。",
  GATE_THRESHOLD_INVALID: "质量门阈值配置无效。",
  GATE_PASSED: "没有被抑制的发现项达到质量门阈值，检查通过。",
  GATE_FAILED: "发现项达到或超过质量门阈值，检查未通过。",
  DIFF_TARGETS_MISSING: "binary-diff 需要两个目标：请提供 old 与 new 两个镜像。",
  DIFF_INVALID_ELF: "指定的对比文件不是有效的 ELF 镜像。",
  JNI_NO_DYNAMIC_REGISTRATION: "未发现 JNI 动态注册入口。",
  JNI_STRIPPED_FUNCTIONS: "被注册的函数缺少符号名（strip 过的镜像只能给出地址）。",
  FUZZ_NO_ENTRYPOINTS: "没有导出函数通过筛选，模糊测试没有可驱动的入口。",
  DYNAMIC_DRY_RUN: "已生成沙箱执行计划但未启动进程：真实采集器尚未接入。",
  DYNAMIC_COLLECTOR_UNAVAILABLE: "无法构造采集器计划。",
  DYNAMIC_EXECUTION_NOT_AUTHORIZED: "动态执行未获授权，采集被跳过。",
  DYNAMIC_SANDBOX_UNAVAILABLE: "没有可用的沙箱隔离原语，拒绝在宿主上执行不可信代码。",
  DWARF_UNREADABLE: "调试信息（DWARF）无法解析。",
  HARNESS_NO_TARGET: "动态 harness 没有可用的目标。",
  HARNESS_UNSUPPORTED_ENGINE: "指定的执行引擎不受支持。",
  HARNESS_TEMPLATE_INCOMPLETE: "部分参数无法自动满足，生成的是模板，需人工补全后才能编译运行。",
  OBFUSCATION_FLATTENING_UNAVAILABLE:
    "未提供 basic.cfg 的控制流图，无法判定控制流扁平化；启用 basic.cfg 后可得到该结论。",
  SEED_TARGET_UNREADABLE: "目标文件不可读，无法生成通用种子。",
  SEED_PUBLISH_FAILED: "种子写入失败。",
  REPORT_FORMAT_FAILED: "报告生成失败。",
  REPORT_PUBLISH_FAILED: "报告归档失败。",
};

export function groupOf(id: string): string {
  const dot = id.indexOf(".");
  return dot > 0 ? id.slice(0, dot) : "other";
}

export function fieldLabel(key: string): { text: string; known: boolean } {
  const zh = FIELD_LABELS[key];
  if (zh) return { text: zh, known: true };
  const m = /^(.+?)_(count|total|num|size|len|list|items|entries|ids)$/.exec(key);
  if (m && FIELD_LABELS[m[1]]) {
    const suffix: Record<string, string> = {
      count: "数量",
      total: "总计",
      num: "数量",
      size: "大小",
      len: "长度",
      list: "列表",
      items: "条目",
      entries: "条目",
      ids: "ID 列表",
    };
    return { text: FIELD_LABELS[m[1]] + suffix[m[2]], known: true };
  }
  const p = /^(has|is|can|should)_(.+)$/.exec(key);
  if (p && FIELD_LABELS[p[2]]) {
    return { text: "是否" + FIELD_LABELS[p[2]], known: true };
  }
  return { text: key, known: false };
}

export function diagCnMessage(d: DiagnosticLike): string {
  return DIAG_CN[d.code || ""] || d.message || "";
}

interface DiagnosticLike {
  code?: string;
  message?: string;
}

/* ---------- 发现项描述中文化 ---------- */

interface FindingLike {
  rule_id?: string;
  message?: string;
}

const FINDING_CN_FIXED: Record<string, string> = {
  "security.encoded-payload": "二进制中嵌入了可解码的 Base64 数据块。",
  "security.hardening.executable-elf": "ELF 类型为 EXEC 而非 DYN，可能缺少 PIE 加固。",
  "security.hardening.executable-stack": "PT_GNU_STACK 可执行，NX 可能被禁用。",
  "security.hardening.missing-relro": "未找到 PT_GNU_RELRO 段，可能缺少重定位加固。",
  "security.hardening.partial-relro": "PT_GNU_RELRO 未覆盖 GOT，加载器完成后全局偏移表仍可写，对其写入可重定向调用。",
  "security.hardening.missing-stack-canary": "未引用 __stack_chk_fail 或 __stack_chk_guard，可能未启用 -fstack-protector。",
  "security.hardening.missing-cfi": "未引用 __cfi_slowpath/__cfi_check 运行时支持，间接调用目标可能未校验。",
  "security.hardening.missing-pac": "GNU 属性注释未声明 GNU_PROPERTY_AARCH64_FEATURE_1_PAC，返回地址与指针未做认证。",
  "security.dynamic-loading.rpath": "DT_RPATH 会被用于该映像的全部依赖（而非仅自身库）；路径中的可写条目可劫持全部依赖。",
  "security.dynamic-loading.textrel": "DT_TEXTREL 使加载器改写代码页，要求加载时可写，削弱代码完整性。",
  "security.dynamic-loading.symbolic-binding": "DF_SYMBOLIC 使该映像的定义优先于全局作用域，依赖库无法再抢占；该行为同样会对其他对象隐藏被植入的定义。",
  "security.dynamic-loading.interposition": "DF_1_INTERPOSE 允许该映像替换其加载库的符号；对注入器而言合法，对被投放的库而言则是恶意行为。",
};

const usageCn = (u: string) => (u === "export" || u === "exports" ? "导出" : "导入");

/** 按规则 ID 把后端英文 message 翻译成中文；未知规则回退原文。 */
export function findingCnMessage(f: FindingLike): string {
  const id = f.rule_id || "";
  const msg = f.message || "";
  if (!msg) return "";
  const fixed = FINDING_CN_FIXED[id];
  if (fixed) return fixed;

  let m: RegExpExecArray | null;

  if (id.startsWith("security.sensitive-string.")) {
    m = /^A string matching '(.+?)' is embedded in the binary\.$/.exec(msg);
    if (m) return `二进制中嵌入了匹配“${m[1]}”的字符串。`;
  }
  if (id === "security.hardcoded-url") {
    m = /^The binary embeds '(.+)'\.$/.exec(msg);
    if (m) return `二进制中嵌入了“${m[1]}”。`;
  }

  if (id.startsWith("security.dangerous-api.")) {
    m = /^The library (\w+)s '(.+?)' \((.+?)\) and calls it at (\d+) site\(s\); the capability is reachable and used\.$/.exec(msg);
    if (m) return `该库${usageCn(m[1])}了“${m[2]}”（${m[3]}），并在 ${m[4]} 处调用；该能力可达且已被使用。`;
    m = /^The library (\w+)s '(.+?)' \((.+?)\); the capability is reachable through this symbol\.$/.exec(msg);
    if (m) return `该库${usageCn(m[1])}了“${m[2]}”（${m[3]}）；通过该符号此能力可达。`;
  }

  if (id.startsWith("security.vulnerability.") && !id.includes(".taint.")) {
    m = /^The library reaches and calls '(.+?)' \((.+?)\) at (\d+) site\(s\); this matches (.+?)\. The argument at the call site derives from the function's own parameters, so the caller controls it \(taint analysis, intra-procedural\)\.$/.exec(msg);
    if (m) return `该库在 ${m[3]} 处到达并调用“${m[1]}”（${m[2]}），匹配 ${m[4]}。调用点实参来自函数自身参数，故调用者可控（过程内污点分析）。`;
    m = /^The library reaches and calls '(.+?)' \((.+?)\) at (\d+) site\(s\); this matches (.+?)\. No taint analysis was performed, so attacker-controlled data is not established\.$/.exec(msg);
    if (m) return `该库在 ${m[3]} 处到达并调用“${m[1]}”（${m[2]}），匹配 ${m[4]}。未执行污点分析，尚不能确认数据受攻击者控制。`;
    m = /^The library can reach '(.+?)' \((.+?)\); this matches (.+?)\. The use is inferred from linkage only, not from a call site with attacker-controlled data\.$/.exec(msg);
    if (m) return `该库可到达“${m[1]}”（${m[2]}），匹配 ${m[3]}。该用途仅由链接关系推断，并非来自含攻击者可控数据的调用点。`;
    m = /^The library calls '(.+?)' \((.+?)\) at (0x[0-9a-fA-F]+) with data that originates from '(.+?)'; the value travels (.+?)\. This matches (.+?)\.$/.exec(msg);
    if (m) return `该库在 ${m[3]} 处调用“${m[1]}”（${m[2]}），数据来自“${m[4]}”，传播路径为 ${m[5]}。匹配 ${m[6]}。`;
  }

  if (id.startsWith("security.vulnerability.taint.")) {
    m = /^Data from '(.+?)' reaches (.+?)\(\) at (0x[0-9a-fA-F]+) through (.+?)\(\); the value travels (.+?)\.$/.exec(msg);
    if (m) return `来自“${m[1]}”的数据经 ${m[4]}() 在 ${m[3]} 处到达 ${m[2]}()，传播路径为 ${m[5]}。`;
  }

  if (id === "security.dynamic-loading.relative-search-path") {
    m = /: (.+)\.$/.exec(msg);
    if (m) return `相对搜索路径条目会使工作目录中被植入的库取代预期库被加载：${m[1]}。`;
  }
  if (id === "security.dynamic-loading.world-writable-search-path") {
    m = /found in (.+?);/.exec(msg);
    if (m) return `任何本地用户都可替换 ${m[1]} 中的库；从该路径启动的进程可能执行攻击者控制的代码。`;
  }
  if (id === "security.dynamic-loading.unversioned-dependency") {
    m = /from (.+?), so a different build/.exec(msg);
    if (m) return `该映像未要求 ${m[1]} 提供带版本的符号，因此该库的任意其他构建版本都能满足依赖。`;
  }

  return msg;
}
