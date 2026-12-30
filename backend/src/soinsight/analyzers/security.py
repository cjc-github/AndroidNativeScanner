"""Built-in Security domain analyzers."""

from typing import Optional

from ..core.analyzer import Analyzer, AnalyzerKind, AnalyzerMetadata
from ..infrastructure.elf import ElfFormatError, parse_elf
from ..infrastructure.formats import detect_file_format
from ..infrastructure.pe import PeFormatError, parse_pe
from ..infrastructure.taint_paths import analyse_taint_paths
from ..core.models import (
    AnalysisResult,
    AnalysisStatus,
    AnalysisTarget,
    Confidence,
    Diagnostic,
    DiagnosticLevel,
    Finding,
    Severity,
)

# 文本化结果（format_text）使用的中文标签
_SEVERITY_LABELS = {"critical": "严重", "high": "高", "medium": "中", "low": "低", "info": "提示"}
_CONFIDENCE_LABELS = {"high": "高", "medium": "中", "low": "低"}
_RISK_LABELS = {"low": "低风险", "medium": "中风险", "high": "高风险", "critical": "严重风险"}

class SecurityHardeningAnalyzer(Analyzer):
    metadata = AnalyzerMetadata(
        id="security.hardening",
        name="Hardening Analyzer",
        version="1.0.0",
        description="Evaluate ELF and PE hardening facts.",
        requires=("basic.file",),
        optional_requires=("basic.elf", "basic.pe"),
        supported_formats=("elf", "pe"),
    )

    def analyze(self, target: AnalysisTarget, context) -> AnalysisResult:
        elf_data = _optional_success_data(context, "basic.elf")
        pe_data = _optional_success_data(context, "basic.pe")
        if elf_data is None and pe_data is None:
            file_data = _optional_success_data(context, "basic.file") or {}
            fmt = file_data.get("format") or getattr(target, "file_type", "unknown")
            if fmt not in ("elf", "pe"):
                try:
                    fmt = detect_file_format(target.real_path)
                except OSError:
                    fmt = "unknown"
            if fmt == "pe":
                try:
                    pe_data = _pe_data_from_file(target.real_path)
                except PeFormatError:
                    pe_data = None
            elif fmt == "elf":
                try:
                    elf = parse_elf(target.real_path)
                    elf_data = {
                        "type": elf.header.type,
                        "machine": elf.header.machine,
                        **elf.hardening_facts(),
                    }
                except ElfFormatError:
                    elf_data = None

        findings: list[Finding] = []
        if pe_data is not None:
            findings.extend(_pe_hardening_findings(pe_data))
        elif elf_data is not None:
            findings.extend(_elf_hardening_findings(elf_data))
        return AnalysisResult(
            analyzer_id=self.metadata.id,
            analyzer_version=self.metadata.version,
            status=AnalysisStatus.SUCCESS,
            data={
                "hardening_summary": {"finding_count": len(findings)},
                "platform": "pe" if pe_data is not None else ("elf" if elf_data is not None else "unknown"),
            },
            findings=findings,
        )

    def format_text(self, result: AnalysisResult) -> Optional[str]:
        """Format hardening analysis result as text."""
        if result.status != AnalysisStatus.SUCCESS:
            return None

        data = result.data
        summary = data.get("hardening_summary", {})
        finding_count = summary.get("finding_count", 0)

        lines = [
            "=== 安全加固检查 ===",
            f"发现项: {finding_count}",
            "",
        ]

        if result.findings:
            lines.append("=== 加固问题 ===")
            for finding in result.findings:
                severity = _SEVERITY_LABELS.get(finding.severity.value, finding.severity.value)
                lines.append(f"  [{severity}] {finding.title}")
                lines.append(f"    {finding.message}")
                lines.append("")
        else:
            lines.append("未发现加固问题。")

        return "\n".join(lines)


def _optional_success_data(context, analyzer_id: str) -> dict | None:
    result = context.optional(analyzer_id)
    if result is None or result.status != AnalysisStatus.SUCCESS:
        return None
    return result.data or {}


def _pe_data_from_file(path) -> dict:
    from .pe import pe_to_dict

    return pe_to_dict(parse_pe(path))


def _elf_hardening_findings(elf_data: dict) -> list[Finding]:
    findings: list[Finding] = []
    if elf_data.get("type") == "EXEC":
        findings.append(
            Finding(
                rule_id="security.hardening.executable-elf",
                rule_version="1.0.0",
                title="Executable ELF lacks shared-object hardening baseline",
                category="hardening",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                message="ELF type is EXEC rather than DYN; PIE hardening may be absent.",
            )
        )
    if elf_data.get("executable_stack") is True:
        findings.append(
            Finding(
                rule_id="security.hardening.executable-stack",
                rule_version="1.0.0",
                title="Executable stack is enabled",
                category="hardening",
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                message="PT_GNU_STACK is executable; NX may be disabled.",
            )
        )
    if elf_data.get("has_gnu_relro") is False:
        findings.append(
            Finding(
                rule_id="security.hardening.missing-relro",
                rule_version="1.0.0",
                title="GNU RELRO is not present",
                category="hardening",
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                message="No PT_GNU_RELRO segment found; relocation hardening may be absent.",
            )
        )
    if elf_data.get("relro_mode") == "partial":
        findings.append(
            Finding(
                rule_id="security.hardening.partial-relro",
                rule_version="1.0.0",
                title="RELRO protection is partial",
                category="hardening",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                message=(
                    "PT_GNU_RELRO does not cover the GOT, so the global "
                    "offset table stays writable after the loader has "
                    "finished; a write there can redirect calls."
                ),
            )
        )
    if elf_data.get("has_stack_canary") is False:
        findings.append(
            Finding(
                rule_id="security.hardening.missing-stack-canary",
                rule_version="1.0.0",
                title="Stack canary protection is not detected",
                category="hardening",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                message=(
                    "Neither __stack_chk_fail nor __stack_chk_guard is "
                    "referenced; -fstack-protector may be disabled."
                ),
            )
        )
    if elf_data.get("has_cfi") is False:
        findings.append(
            Finding(
                rule_id="security.hardening.missing-cfi",
                rule_version="1.0.0",
                title="Control Flow Integrity is not detected",
                category="hardening",
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                message=(
                    "No __cfi_slowpath/__cfi_check runtime support is "
                    "referenced; an indirect call target may be unchecked."
                ),
            )
        )
    if _missing_pac(elf_data):
        findings.append(
            Finding(
                rule_id="security.hardening.missing-pac",
                rule_version="1.0.0",
                title="AArch64 pointer authentication is not enabled",
                category="hardening",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                message=(
                    "The GNU property note does not declare "
                    "GNU_PROPERTY_AARCH64_FEATURE_1_PAC; return addresses "
                    "and pointers are not authenticated."
                ),
            )
        )
    return findings


def _pe_hardening_findings(pe_data: dict) -> list[Finding]:
    flags = pe_data.get("security_flags") or {}
    format_name = str(pe_data.get("format") or "")
    findings: list[Finding] = []

    def add(rule_id: str, title: str, severity: Severity, confidence: Confidence, message: str) -> None:
        findings.append(
            Finding(
                rule_id=rule_id,
                rule_version="1.0.0",
                title=title,
                category="hardening",
                severity=severity,
                confidence=confidence,
                message=message,
            )
        )

    if flags.get("aslr") is False:
        add(
            "security.hardening.pe-no-aslr",
            "PE image does not opt into ASLR",
            Severity.MEDIUM,
            Confidence.HIGH,
            "DLL_CHARACTERISTICS does not set DYNAMIC_BASE; the image may be loaded at a fixed base address.",
        )
    if flags.get("dep") is False:
        add(
            "security.hardening.pe-no-dep",
            "PE image does not opt into DEP/NX",
            Severity.HIGH,
            Confidence.HIGH,
            "DLL_CHARACTERISTICS does not set NX_COMPAT; data pages may remain executable.",
        )
    if flags.get("cfg") is False:
        add(
            "security.hardening.pe-no-cfg",
            "Control Flow Guard is not enabled",
            Severity.MEDIUM,
            Confidence.MEDIUM,
            "DLL_CHARACTERISTICS does not set GUARD_CF; indirect call targets are not protected.",
        )
    if flags.get("high_entropy_va") is False and format_name.startswith("PE32+"):
        add(
            "security.hardening.pe-no-high-entropy-va",
            "High Entropy VA is not enabled",
            Severity.LOW,
            Confidence.MEDIUM,
            "DLL_CHARACTERISTICS does not set HIGH_ENTROPY_VA; 64-bit ASLR entropy is reduced.",
        )
    if flags.get("signed") is False:
        add(
            "security.hardening.pe-unsigned",
            "PE image has no Authenticode signature",
            Severity.LOW,
            Confidence.MEDIUM,
            "The PE security directory is empty; publisher identity and integrity are not signed.",
        )
    return findings


# --- dangerous API rule table ------------------------------------------------
#
# The judgment is data, not code: each entry maps a symbol name to its
# category, severity and remediation. Matching is exact on the symbol name
# after normalising FORTIFY ("__strcpy_chk") and leading-underscore variants,
# so a substring can never produce a false hit.
#
# Deliberately excluded: ubiquitous primitives such as memcpy, memmove, memset,
# malloc, free and printf. They appear in every shared object, so reporting
# them would bury the findings that matter.

DANGEROUS_APIS: dict[str, tuple[str, Severity, str]] = {
    # 命令执行
    "system": ("命令执行", Severity.CRITICAL,
               "避免把不可信输入传给 system()；改用 execve 并显式传参数组。"),
    "popen": ("命令执行", Severity.CRITICAL,
              "popen 会经过 shell 解释；改用 posix_spawn 或 pipe+fork+exec。"),
    "execl": ("命令执行", Severity.HIGH, "确认参数来自可信来源，优先使用 execv 数组形式。"),
    "execlp": ("命令执行", Severity.HIGH, "确认参数来自可信来源，优先使用 execv 数组形式。"),
    "execle": ("命令执行", Severity.HIGH, "确认参数来自可信来源，优先使用 execv 数组形式。"),
    "execv": ("命令执行", Severity.HIGH, "确认参数来自可信来源且不做 shell 解释。"),
    "execvp": ("命令执行", Severity.HIGH, "确认参数来自可信来源且不做 shell 解释。"),
    "execvpe": ("命令执行", Severity.HIGH, "确认参数来自可信来源且不做 shell 解释。"),
    "execve": ("命令执行", Severity.HIGH, "确认参数来自可信来源且不做 shell 解释。"),
    "posix_spawn": ("命令执行", Severity.HIGH, "确认要执行的程序路径来自可信来源。"),
    "posix_spawnp": ("命令执行", Severity.HIGH, "确认要执行的程序路径来自可信来源。"),
    # 动态加载
    "dlopen": ("动态加载", Severity.HIGH,
               "dlopen 的路径必须来自可信来源；校验库的真实路径与签名。"),
    "dlsym": ("动态加载", Severity.HIGH,
              "通过 dlsym 获取的函数指针应做存在性与完整性校验。"),
    "dladdr": ("动态加载", Severity.LOW, "仅用于符号查询，确认不用于绕过校验。"),
    # 内存破坏
    "strcpy": ("内存破坏", Severity.HIGH,
               "改用 strncpy/strlcpy 并保证终止符；或启用 FORTIFY。"),
    "strcat": ("内存破坏", Severity.HIGH,
               "改用 strncat/strlcat 并保证终止符；或启用 FORTIFY。"),
    "sprintf": ("内存破坏", Severity.HIGH, "改用 snprintf 并传入缓冲区大小。"),
    "vsprintf": ("内存破坏", Severity.HIGH, "改用 vsnprintf 并传入缓冲区大小。"),
    "gets": ("内存破坏", Severity.CRITICAL, "gets 无法限制长度，必须替换为 fgets。"),
    "scanf": ("内存破坏", Severity.MEDIUM, "为 %s/%[ 指定字段宽度，或改用 fgets+解析。"),
    "sscanf": ("内存破坏", Severity.MEDIUM, "为 %s/%[ 指定字段宽度，或改用 fgets+解析。"),
    "alloca": ("内存破坏", Severity.MEDIUM, "alloca 分配不可校验，改用固定缓冲区或堆。"),
    # 权限操作
    "setuid": ("权限操作", Severity.HIGH, "确认提权路径不可被外部输入影响。"),
    "setgid": ("权限操作", Severity.HIGH, "确认提权路径不可被外部输入影响。"),
    "seteuid": ("权限操作", Severity.HIGH, "确认提权路径不可被外部输入影响。"),
    "setegid": ("权限操作", Severity.HIGH, "确认提权路径不可被外部输入影响。"),
    "setreuid": ("权限操作", Severity.HIGH, "确认提权路径不可被外部输入影响。"),
    "chmod": ("权限操作", Severity.MEDIUM, "确认目标路径与权限位来自可信来源。"),
    "chown": ("权限操作", Severity.MEDIUM, "确认目标路径与属主来自可信来源。"),
    "umask": ("权限操作", Severity.LOW, "确认不会放宽新建文件的默认权限。"),
    # 注入与反调试
    "ptrace": ("注入/反调试", Severity.HIGH,
               "ptrace 可用于注入或反调试；确认其用途符合产品预期。"),
    "process_vm_readv": ("注入/反调试", Severity.HIGH, "可读取其他进程内存，确认用途合法。"),
    "process_vm_writev": ("注入/反调试", Severity.HIGH, "可写入其他进程内存，确认用途合法。"),
    "mprotect": ("内存保护修改", Severity.HIGH,
                 "把内存改为可执行会削弱 NX；确认不是为了自修改代码。"),
    "mmap": ("内存映射", Severity.LOW, "确认未映射可执行段。"),
    # 进程与持久化
    "fork": ("进程创建", Severity.MEDIUM, "确认子进程不会继承不可信的执行上下文。"),
    "vfork": ("进程创建", Severity.MEDIUM, "vfork 语义危险，优先使用 fork 或 posix_spawn。"),
    "daemon": ("进程创建", Severity.LOW, "确认后台化行为符合产品预期。"),
    # 网络外联
    "socket": ("网络通信", Severity.LOW, "确认外联目标与传输内容符合隐私政策。"),
    "connect": ("网络通信", Severity.LOW, "确认外联目标与传输内容符合隐私政策。"),
    # 文件与痕迹
    "unlink": ("文件操作", Severity.LOW, "确认删除路径不可被外部输入控制。"),
    "remove": ("文件操作", Severity.LOW, "确认删除路径不可被外部输入控制。"),
    "rename": ("文件操作", Severity.LOW, "确认重命名路径不可被外部输入控制。"),
    # Windows 命令执行 / 进程创建
    "winexec": ("命令执行", Severity.CRITICAL,
                "WinExec 不提供完整参数控制且可能经过 shell；改用 CreateProcess 并校验输入。"),
    "shellexecutea": ("命令执行", Severity.HIGH,
                      "ShellExecute 会按文件关联执行目标；校验路径与参数来源。"),
    "shellexecutew": ("命令执行", Severity.HIGH,
                      "ShellExecute 会按文件关联执行目标；校验路径与参数来源。"),
    "shellexecuteexa": ("命令执行", Severity.HIGH,
                        "ShellExecuteEx 会按文件关联执行目标；校验路径与参数来源。"),
    "shellexecuteexw": ("命令执行", Severity.HIGH,
                        "ShellExecuteEx 会按文件关联执行目标；校验路径与参数来源。"),
    "createprocessa": ("进程创建", Severity.MEDIUM,
                       "CreateProcess 可启动任意程序；确认命令行来自可信来源。"),
    "createprocessw": ("进程创建", Severity.MEDIUM,
                       "CreateProcess 可启动任意程序；确认命令行来自可信来源。"),
    # Windows 动态加载
    "loadlibrarya": ("动态加载", Severity.HIGH,
                     "LoadLibrary 可按名称加载任意 DLL；路径必须来自可信来源。"),
    "loadlibraryw": ("动态加载", Severity.HIGH,
                     "LoadLibrary 可按名称加载任意 DLL；路径必须来自可信来源。"),
    "loadlibraryexa": ("动态加载", Severity.HIGH,
                       "LoadLibraryEx 可按名称加载任意 DLL；路径与搜索标志必须可控。"),
    "loadlibraryexw": ("动态加载", Severity.HIGH,
                       "LoadLibraryEx 可按名称加载任意 DLL；路径与搜索标志必须可控。"),
    "getprocaddress": ("动态加载", Severity.HIGH,
                       "GetProcAddress 解析的函数指针应校验存在性与完整性。"),
    "ldrloaddll": ("动态加载", Severity.HIGH,
                   "LdrLoadDll 是更底层的加载接口；确认加载路径来自可信来源。"),
    "ldrgetprocedureaddress": ("动态加载", Severity.HIGH,
                               "LdrGetProcedureAddress 解析的函数指针应校验来源与完整性。"),
    "setdlldirectorya": ("动态加载", Severity.MEDIUM,
                         "SetDllDirectory 改变 DLL 搜索路径；避免指向用户可写目录。"),
    "setdlldirectoryw": ("动态加载", Severity.MEDIUM,
                         "SetDllDirectory 改变 DLL 搜索路径；避免指向用户可写目录。"),
    # Windows 内存 / 注入
    "virtualallocex": ("内存保护修改", Severity.HIGH,
                       "VirtualAllocEx 可向其他进程分配内存；确认用途合法。"),
    "virtualprotect": ("内存保护修改", Severity.MEDIUM,
                       "修改内存页权限可能启用可执行数据；确认不是自修改代码。"),
    "writeprocessmemory": ("注入/反调试", Severity.CRITICAL,
                           "WriteProcessMemory 可改写其他进程内存；确认用途合法。"),
    "createremotethread": ("注入/反调试", Severity.CRITICAL,
                           "CreateRemoteThread 可在其他进程执行代码；确认用途合法。"),
    "createremotethreadex": ("注入/反调试", Severity.CRITICAL,
                             "CreateRemoteThreadEx 可在其他进程执行代码；确认用途合法。"),
    "ntcreatethreadex": ("注入/反调试", Severity.CRITICAL,
                         "NtCreateThreadEx 可在其他进程执行代码；确认用途合法。"),
    "queueuserapc": ("注入/反调试", Severity.HIGH,
                     "QueueUserAPC 可劫持其他线程执行路径；确认用途合法。"),
    "openprocess": ("注入/反调试", Severity.HIGH,
                    "OpenProcess 可取得其他进程句柄；确认访问权限与目标合法。"),
    "setwindowshookexa": ("注入/反调试", Severity.HIGH,
                          "SetWindowsHookEx 可注入消息钩子；确认用途与作用域合法。"),
    "setwindowshookexw": ("注入/反调试", Severity.HIGH,
                          "SetWindowsHookEx 可注入消息钩子；确认用途与作用域合法。"),
    "isdebuggerpresent": ("注入/反调试", Severity.LOW,
                          "IsDebuggerPresent 通常用于反调试；确认行为符合产品预期。"),
    "checkremotedebuggerpresent": ("注入/反调试", Severity.LOW,
                                   "CheckRemoteDebuggerPresent 通常用于反调试；确认行为符合产品预期。"),
    # Windows 权限 / 服务 / 注册表
    "adjusttokenprivileges": ("权限操作", Severity.HIGH,
                              "AdjustTokenPrivileges 可启用敏感权限；确认提权路径不可被外部输入影响。"),
    "createservicea": ("权限操作", Severity.HIGH,
                       "CreateService 可注册系统服务；确认服务路径与权限可控。"),
    "createservicew": ("权限操作", Severity.HIGH,
                       "CreateService 可注册系统服务；确认服务路径与权限可控。"),
    "regsetvalueexa": ("文件操作", Severity.MEDIUM,
                       "RegSetValueEx 可写入注册表值；确认写入位置与数据来自可信来源。"),
    "regsetvalueexw": ("文件操作", Severity.MEDIUM,
                       "RegSetValueEx 可写入注册表值；确认写入位置与数据来自可信来源。"),
}

_SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

_DEFAULT_OPTIONS = {
    "include_imports": True,
    "include_exports": True,
    "min_severity": "info",
}


class SecurityDangerousApiAnalyzer(Analyzer):
    """Detect dangerous APIs in a shared object's symbol table.

    Consumes the ``basic.symbols`` result: an imported dangerous API means the
    library can reach that behaviour, an exported one means it offers it to
    its callers. Both are facts about linkage; a match reports a capability, not
    a proof of use.

    ``basic.callgraph`` is an optional dependency: when it is part of the same
    scan, imported APIs also carry the call sites the call graph resolved, and
    the evidence is marked ``call-site`` instead of ``linkage``. Without it the
    detector still runs -- it simply says less.
    """

    metadata = AnalyzerMetadata(
        id="security.dangerous-api",
        name="Dangerous API Detection",
        version="1.0.0",
        description="Detect dangerous imported and exported APIs.",
        kind=AnalyzerKind.DETECTOR,
        requires=("basic.symbols",),
        optional_requires=("basic.callgraph",),
        supported_formats=("elf", "pe"),
    )

    def analyze(self, target: AnalysisTarget, context) -> AnalysisResult:
        del target
        options = _resolve_options(context)
        symbols = context.require("basic.symbols")
        callgraph = context.optional("basic.callgraph")
        call_sites = _import_call_sites(callgraph)
        call_graph_ran = callgraph is not None and callgraph.status == AnalysisStatus.SUCCESS
        findings: list[Finding] = []
        matched: set[str] = set()

        if options["include_imports"]:
            for record in symbols.data.get("imports", []):
                matched |= self._inspect(
                    record, options, findings, usage="import", call_sites=call_sites
                )
        if options["include_exports"]:
            for record in symbols.data.get("functions", []):
                matched |= self._inspect(
                    record, options, findings, usage="export", call_sites=call_sites
                )

        confirmed = {
            name
            for name in matched
            if call_sites.get(name, {}).get("call_site_count", 0)
        }
        return AnalysisResult(
            analyzer_id=self.metadata.id,
            analyzer_version=self.metadata.version,
            status=AnalysisStatus.SUCCESS,
            data={
                "matched_apis": sorted(matched),
                "finding_count": len(findings),
                "counts_by_severity": _count_by_severity(findings),
                # True means the call graph took part, so an absent call site
                # is a fact ("not called through the PLT"), not missing data.
                "call_site_evidence": call_graph_ran,
                "call_site_confirmed_apis": sorted(confirmed),
                "call_site_confirmed_count": len(confirmed),
            },
            findings=findings,
            diagnostics=_stripped_diagnostic(self.metadata.id, symbols),
        )

    def format_text(self, result: AnalysisResult) -> Optional[str]:
        """Format dangerous API analysis result as text."""
        if result.status != AnalysisStatus.SUCCESS:
            return None

        data = result.data
        matched_apis = data.get("matched_apis", [])
        finding_count = data.get("finding_count", 0)
        counts_by_severity = data.get("counts_by_severity", {})

        lines = [
            "=== 危险 API 检测 ===",
            f"命中 API 数: {len(matched_apis)}",
            f"发现项: {finding_count}",
            "",
        ]

        # 按严重程度统计
        if counts_by_severity:
            lines.append("=== 严重度分布 ===")
            for severity in ["critical", "high", "medium", "low"]:
                count = counts_by_severity.get(severity, 0)
                if count > 0:
                    lines.append(f"  {_SEVERITY_LABELS.get(severity, severity)}: {count}")
            lines.append("")

        # 显示匹配的 API
        if matched_apis:
            lines.append(f"=== 命中的危险 API（显示前 {min(20, len(matched_apis))} / 共 {len(matched_apis)} 个）===")
            for api in matched_apis[:20]:
                lines.append(f"  - {api}")
            if len(matched_apis) > 20:
                lines.append(f"  ... 以及另外 {len(matched_apis) - 20} 个 API")
            lines.append("")

        # 显示详细发现
        if result.findings:
            lines.append("=== 详细发现项 ===")
            for finding in result.findings[:10]:
                severity = _SEVERITY_LABELS.get(finding.severity.value, finding.severity.value)
                lines.append(f"  [{severity}] {finding.title}")
                lines.append(f"    {finding.message}")
                if finding.remediation:
                    lines.append(f"    修复建议: {finding.remediation}")
                lines.append("")

            if len(result.findings) > 10:
                lines.append(f"  ... 以及另外 {len(result.findings) - 10} 个发现项")

        return "\n".join(lines)

    def _inspect(
        self,
        record: dict,
        options: dict,
        findings: list[Finding],
        *,
        usage: str,
        call_sites: dict | None = None,
    ) -> set[str]:
        name = record.get("name", "")
        if not name:
            return set()
        canonical = _canonical_symbol(name)
        rule = DANGEROUS_APIS.get(canonical)
        if rule is None:
            canonical = canonical.lower()
            rule = DANGEROUS_APIS.get(canonical)
        if rule is None:
            return set()
        category, severity, remediation = rule
        if _SEVERITY_ORDER[severity] < _SEVERITY_ORDER[options["min_severity"]]:
            return set()
        sites = (call_sites or {}).get(name)
        call_site_count = sites.get("call_site_count", 0) if sites else 0
        evidence = {
            "symbol": name,
            "canonical_symbol": canonical,
            "usage": usage,
            "source": record.get("source", ".dynsym"),
            "api_category": category,
            # ``linkage`` means "declared/reachable"; ``call-site`` means the
            # call graph also found where the symbol is called.
            "evidence_level": "call-site" if call_site_count else "linkage",
            "call_site_count": call_site_count,
        }
        if sites:
            evidence["call_sites"] = tuple(sites.get("call_sites", ())[:10])
        if call_site_count:
            message = (
                f"The library {usage}s '{name}' ({category}) and calls it at "
                f"{call_site_count} site(s); the capability is reachable and used."
            )
        else:
            message = (
                f"The library {usage}s '{name}' ({category}); "
                f"the capability is reachable through this symbol."
            )
        findings.append(
            Finding(
                rule_id=f"security.dangerous-api.{canonical}",
                rule_version=self.metadata.version,
                title=f"Dangerous API {usage}ed: {name}",
                category="dangerous-api",
                severity=severity,
                confidence=Confidence.HIGH,
                message=message,
                fingerprint=f"{canonical}:{usage}:{name}",
                evidence=(evidence,),
                remediation=remediation,
            )
        )
        return {canonical}


def _import_call_sites(callgraph) -> dict:
    """Index ``basic.callgraph`` external calls by imported symbol name."""
    if callgraph is None or callgraph.status != AnalysisStatus.SUCCESS:
        return {}
    records = callgraph.data.get("external_calls") or ()
    return {
        record.get("name"): record
        for record in records
        if record.get("name") and record.get("call_site_count")
    }


def _canonical_symbol(name: str) -> str:
    """Normalise FORTIFY and leading-underscore variants for exact matching."""
    canonical = name
    if canonical.startswith("__") and not canonical.startswith("___"):
        canonical = canonical[2:]
    if canonical.endswith("_chk") and len(canonical) > 4:
        canonical = canonical[:-4]
    return canonical


def _count_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
    return counts


def _resolve_options(context) -> dict:
    """Read capability options with defaults, types and range enforced."""
    extra = getattr(getattr(context, "config", None), "extra", None) or {}
    declared = extra.get("capability_options", {}).get(
        "security.dangerous-api", {}
    )
    resolved = dict(_DEFAULT_OPTIONS)
    for key in ("include_imports", "include_exports"):
        if key in declared:
            resolved[key] = bool(declared[key])
    if "min_severity" in declared:
        candidate = str(declared["min_severity"]).lower()
        if candidate in _SEVERITY_ORDER:
            resolved["min_severity"] = candidate
    return resolved


_DEFAULT_FINDING_WEIGHTS = {
    "critical": 12,
    "high": 8,
    "medium": 5,
    "low": 2,
    "info": 1,
}


class SecurityRiskAnalyzer(Analyzer):
    """Summarize findings and string indicators into one risk picture.

    The analyzer runs inside the DAG, so it can consume analyzer findings
    (hardening, dangerous API) and the ``advanced.strings`` classified facts
    directly. Findings produced by built-in rules are emitted after the DAG
    completes and therefore surface at scan level, never duplicated here;
    the string-based indicators cover the same sources with counts.

    The score is a heuristic ordering aid, not a probability. Weights default
    to a severity ladder (12/8/5/2/1) plus the V1 string weighting
    (url=2, key/token=4, JWT=3, generic credential=2, base64=3) so a V1-style
    comparison stays meaningful; every severity weight is overridable through
    capability options.
    """

    metadata = AnalyzerMetadata(
        id="security.risk",
        name="Risk Analyzer",
        version="1.0.0",
        description="Dedup, aggregate and score findings by severity and confidence.",
        kind=AnalyzerKind.TRANSFORMER,
        requires=(
            "security.hardening",
            "security.dangerous-api",
            "security.dynamic-loading",
            "advanced.strings",
        ),
    )

    def analyze(self, target: AnalysisTarget, context) -> AnalysisResult:
        del target
        weights, thresholds = _resolve_risk_options(context)
        findings: list[Finding] = []
        for analyzer_id in self.metadata.requires:
            upstream = context.require(analyzer_id)
            findings.extend(upstream.findings)

        unique, duplicate_count = _dedupe(findings)
        unique.sort(
            key=lambda finding: (-_SEVERITY_ORDER[finding.severity], finding.rule_id)
        )

        severity_counts = _count(finding.severity.value for finding in unique)
        confidence_counts = _count(finding.confidence.value for finding in unique)
        category_counts = _count(finding.category for finding in unique)

        score = sum(weights[finding.severity.value] for finding in unique)
        indicators = _string_indicators(context)
        score += indicators.pop("score")

        return AnalysisResult(
            analyzer_id=self.metadata.id,
            analyzer_version=self.metadata.version,
            status=AnalysisStatus.SUCCESS,
            data={
                "finding_count": len(findings),
                "unique_finding_count": len(unique),
                "duplicate_count": duplicate_count,
                "counts_by_severity": severity_counts,
                "counts_by_confidence": confidence_counts,
                "counts_by_category": category_counts,
                "string_indicators": indicators,
                "risk_score": score,
                "risk_level": _level_for(score, thresholds),
                "top_findings": [
                    {
                        "rule_id": finding.rule_id,
                        "title": finding.title,
                        "severity": finding.severity.value,
                        "confidence": finding.confidence.value,
                    }
                    for finding in unique[:5]
                ],
            },
        )

    def format_text(self, result: AnalysisResult) -> Optional[str]:
        """Format risk analysis result as text."""
        if result.status != AnalysisStatus.SUCCESS:
            return None

        data = result.data
        risk_score = data.get("risk_score", 0)
        risk_level = data.get("risk_level", "unknown")
        finding_count = data.get("finding_count", 0)
        unique_count = data.get("unique_finding_count", 0)
        duplicate_count = data.get("duplicate_count", 0)
        counts_by_severity = data.get("counts_by_severity", {})
        counts_by_category = data.get("counts_by_category", {})
        string_indicators = data.get("string_indicators", {})
        top_findings = data.get("top_findings", [])

        lines = [
            "=== 安全风险评估 ===",
            f"风险评分: {risk_score}",
            f"风险等级: {_RISK_LABELS.get(risk_level, risk_level)}",
            f"发现项总数: {finding_count}（去重后: {unique_count}，重复: {duplicate_count}）",
            "",
        ]

        # 按严重程度统计
        if counts_by_severity:
            lines.append("=== 按严重度分布 ===")
            for severity in ["critical", "high", "medium", "low"]:
                count = counts_by_severity.get(severity, 0)
                if count > 0:
                    lines.append(f"  {_SEVERITY_LABELS.get(severity, severity)}: {count}")
            lines.append("")

        # 按类别统计
        if counts_by_category:
            lines.append("=== 按类别分布 ===")
            for category, count in sorted(counts_by_category.items(), key=lambda x: x[1], reverse=True):
                lines.append(f"  {category}: {count}")
            lines.append("")

        # 字符串指标
        if string_indicators:
            lines.append("=== 字符串指标 ===")
            url_count = string_indicators.get("url_count", 0)
            url_score = string_indicators.get("url_score", 0)
            sensitive_count = string_indicators.get("sensitive_count", 0)
            sensitive_score = string_indicators.get("sensitive_score", 0)
            base64_count = string_indicators.get("base64_count", 0)
            base64_score = string_indicators.get("base64_score", 0)

            lines.append(f"  URL: {url_count}（评分: {url_score}）")
            lines.append(f"  敏感字符串: {sensitive_count}（评分: {sensitive_score}）")
            lines.append(f"  Base64: {base64_count}（评分: {base64_score}）")
            lines.append("")

        # 显示高风险发现
        if top_findings:
            lines.append("=== 风险最高的发现项 ===")
            for finding in top_findings:
                severity = _SEVERITY_LABELS.get(finding.get("severity", ""), finding.get("severity", "未知"))
                confidence = _CONFIDENCE_LABELS.get(finding.get("confidence", ""), finding.get("confidence", "未知"))
                lines.append(f"  [{severity}/{confidence}] {finding.get('title', 'N/A')}")
                lines.append(f"    规则: {finding.get('rule_id', 'N/A')}")
                lines.append("")

        return "\n".join(lines)


# --- vulnerability pattern classification ----------------------------------
# A dangerous linkage reports a reachable capability, not a call site with
# attacker-controlled data. Each inferred vulnerability therefore carries
# MEDIUM confidence and is emitted once per (CWE, canonical API).

# APIs whose primary hazard differs from their broad category (format strings
# are a write primitive, not a buffer copy).
_VULN_CWE_BY_API = {
    "sprintf": ("CWE-134", "Use of Externally-Controlled Format String"),
    "vsprintf": ("CWE-134", "Use of Externally-Controlled Format String"),
}

_VULN_CWE_BY_CATEGORY = {
    "命令执行": ("CWE-78", "OS Command Injection"),
    "动态加载": ("CWE-829", "Untrusted Search Path"),
    "内存破坏": ("CWE-120", "Buffer Copy without Checking Size"),
    "权限操作": ("CWE-266", "Incorrect Permission Assignment or Authorization"),
    "注入/反调试": ("CWE-749", "Exposed Dangerous Method or Function"),
    "内存保护修改": ("CWE-732", "Incorrect Permission Assignment for Critical Resource"),
    "内存映射": ("CWE-770", "Allocation of Resources Without Limits"),
    "进程创建": ("CWE-250", "Execution with Unnecessary Privileges"),
    "网络通信": ("CWE-300", "Channel Accessible by Non-Endpoint"),
    "文件操作": ("CWE-73", "External Control of File Name or Path"),
}


class SecurityVulnerabilityAnalyzer(Analyzer):
    """Infer vulnerability classes from dangerous linkage facts.

    Consumes ``security.dangerous-api`` and maps each matched API to the
    CWE its broad category suggests. This is a pattern layer on top of the
    symbol-matching detector: linkage proves the capability is reachable,
    nothing more, so the confidence is deliberately MEDIUM.
    """

    metadata = AnalyzerMetadata(
        id="security.vulnerability",
        name="Vulnerability Pattern Analyzer",
        version="1.0.0",
        description="Infer vulnerability classes from dangerous linkage facts.",
        kind=AnalyzerKind.DETECTOR,
        requires=("security.dangerous-api",),
        optional_requires=(
            "basic.dataflow",
            "basic.callgraph",
            "basic.symbols",
        ),
        supported_formats=("elf", "pe"),
    )

    def analyze(self, target: AnalysisTarget, context) -> AnalysisResult:
        del target
        dangerous = context.require("security.dangerous-api")
        findings: list[Finding] = []
        taint_paths = self._taint_paths(context)
        patterns: dict[str, int] = {}
        counts_by_cwe: dict[str, int] = {}
        counts_by_severity: dict[str, int] = {}
        seen: set[tuple[str, str]] = set()

        for source in dangerous.findings:
            canonical = _canonical_of(source)
            category = _category_of(source)
            cwe, title = _cwe_for(canonical, category)
            if cwe is None:
                continue
            key = (cwe, canonical)
            if key in seen:
                continue
            seen.add(key)
            severity = source.severity.value
            call_site_count = _call_site_count_of(source)
            evidence_level = "call-site" if call_site_count else "linkage"
            patterns[title] = patterns.get(title, 0) + 1
            counts_by_cwe[cwe] = counts_by_cwe.get(cwe, 0) + 1
            counts_by_severity[severity] = counts_by_severity.get(severity, 0) + 1
            if call_site_count:
                message = (
                    f"The library reaches and calls '{canonical}' ({category}) at "
                    f"{call_site_count} site(s); this matches {cwe}. No taint "
                    f"analysis was performed, so attacker-controlled data is "
                    f"not established."
                )
            else:
                message = (
                    f"The library can reach '{canonical}' ({category}); this "
                    f"matches {cwe}. The use is inferred from linkage only, "
                    f"not from a call site with attacker-controlled data."
                )
            evidence = {
                "cwe": cwe,
                "api": canonical,
                "api_category": category,
                "usage": _usage_of(source),
                "evidence_level": evidence_level,
                "call_site_count": call_site_count,
                "source_analyzer": "security.dangerous-api",
            }
            call_sites = _call_sites_of(source)
            if call_sites:
                evidence["call_sites"] = call_sites
            controllable, taint_details = _taint_at_call_sites(context, call_sites)
            if controllable:
                evidence["parameter_controllable"] = True
                evidence["taint"] = taint_details
                evidence["evidence_level"] = "call-site+taint"
                message = (
                    f"The library reaches and calls '{canonical}' ({category}) at "
                    f"{call_site_count} site(s); this matches {cwe}. The "
                    f"argument at the call site derives from the function's own "
                    f"parameters, so the caller controls it (taint analysis, "
                    f"intra-procedural)."
                )
            path = _path_for_sink(taint_paths, canonical)
            if path is not None:
                evidence["taint_path"] = path.as_dict()
                evidence["taint_source"] = path.source
                evidence["taint_chain"] = (
                    f"{path.source}() -> {path.caller}() -> {path.sink}()"
                )
                evidence["evidence_level"] = "call-site+taint"
                message = (
                    f"The library calls '{canonical}' ({category}) at "
                    f"{path.call_site:#x} with data that originates from "
                    f"'{path.source}'; the value travels "
                    f"{path.source}() -> {path.caller}() -> {path.sink}(). "
                    f"This matches {cwe}."
                )
            findings.append(
                Finding(
                    rule_id=f"security.vulnerability.{cwe}",
                    rule_version=self.metadata.version,
                    title=f"Potential {title} via {canonical}()",
                    category="vulnerability",
                    severity=source.severity,
                    # Confidence stays MEDIUM even with a confirmed call site:
                    # a call proves use, not attacker-controlled input. The taint
                    # evidence shows that the caller controls the argument, which
                    # is not the same claim.
                    confidence=Confidence.MEDIUM,
                    message=message,
                    fingerprint=f"vuln:{cwe}:{canonical}",
                    evidence=[evidence],
                    remediation=source.remediation,
                )
            )

        # The tainted sinks are tracked separately: the set above holds the
        # (CWE, API) pairs of the linkage findings, which is a different
        # kind of key.
        findings.extend(self._taint_findings(taint_paths, set()))

        return AnalysisResult(
            analyzer_id=self.metadata.id,
            analyzer_version=self.metadata.version,
            status=AnalysisStatus.SUCCESS,
            data={
                "vulnerability_count": len(findings),
                "taint_path_count": len(taint_paths),
                "taint_sources": sorted({path.source for path in taint_paths}),
                "taint_sinks": sorted({path.sink for path in taint_paths}),
                "parameter_controllable_count": sum(
                    1
                    for finding in findings
                    if any(
                        entry.get("parameter_controllable")
                        for entry in (finding.evidence or ())
                        if isinstance(entry, dict)
                    )
                ),
                "vulnerability_patterns": patterns,
                "counts_by_cwe": counts_by_cwe,
                "counts_by_severity": counts_by_severity,
                "hardening_findings": _hardening_finding_count(context),
                "string_indicators": _string_summary(context),
            },
            findings=findings,
        )

    def _taint_paths(self, context):
        """The source-to-sink paths the taint analysis found.

        The analysis needs the symbol table (to resolve the source names),
        the call graph (to know where the sinks are called) and the data
        flow (to know which register carried the tainted value). Any of them
        may be absent, and then there are simply no paths.
        """
        symbols = context.optional("basic.symbols")
        callgraph = context.optional("basic.callgraph")
        dataflow = context.optional("basic.dataflow")
        if symbols is None or callgraph is None or dataflow is None:
            return ()
        library = _taint_library(context)
        if library is None:
            return ()
        try:
            return analyse_taint_paths(
                library=library,
                symbols=symbols.data or {},
                callgraph=callgraph.data or {},
                dataflow=dataflow.data or {},
            )
        except Exception:  # pragma: no cover - 分析失败时的兜底
            return ()

    def _taint_findings(self, taint_paths, seen) -> list[Finding]:
        """The findings for the sinks that are reached by tainted data.

        A sink that the dangerous-API detector does not know about is still
        a sink: the taint path is the stronger evidence, because it names
        the source the data came from. The sink's own CWE comes from the
        taint library.
        """
        produced: list[Finding] = []
        for path in taint_paths:
            if path.sink_symbol in seen:
                continue
            seen.add(path.sink_symbol)
            cwe = path.cwe or "CWE-20"
            title = f"Untrusted data reaches {path.sink}()"
            message = (
                f"Data from '{path.source}' reaches {path.sink}() at "
                f"{path.call_site:#x} through {path.caller}(); the value "
                f"travels {path.source}() -> {path.caller}() -> {path.sink}()."
            )
            evidence = {
                "cwe": cwe,
                "api": path.sink,
                "api_category": path.category,
                "usage": "taint-path",
                "evidence_level": "call-site+taint",
                "call_site_count": 1,
                "call_sites": (hex(path.call_site),),
                "source_analyzer": "basic.dataflow",
                "taint_path": path.as_dict(),
                "taint_source": path.source,
                "taint_chain": (
                    f"{path.source}() -> {path.caller}() -> {path.sink}()"
                ),
            }
            produced.append(
                Finding(
                    rule_id=f"security.vulnerability.taint.{path.sink}",
                    rule_version=self.metadata.version,
                    title=title,
                    category="vulnerability",
                    severity=Severity(path.severity)
                    if path.severity in {item.value for item in Severity}
                    else Severity.HIGH,
                    # The path proves where the data came from, not that it
                    # reaches a dangerous operation, so the confidence stays
                    # MEDIUM.
                    confidence=Confidence.MEDIUM,
                    message=message,
                    fingerprint=f"taint:{path.source}:{path.sink}:{path.call_site:x}",
                    evidence=[evidence],
                    remediation=None,
                )
            )
        return produced

    def format_text(self, result: AnalysisResult) -> Optional[str]:
        """Format vulnerability analysis result as text."""
        if result.status != AnalysisStatus.SUCCESS:
            return None

        data = result.data
        counts_by_cwe = data.get("counts_by_cwe", {})
        counts_by_severity = data.get("counts_by_severity", {})
        hardening = data.get("hardening_findings", 0)

        lines = [
            "=== 漏洞模式识别 ===",
            f"推断出的漏洞类: {data.get('vulnerability_count', 0)}",
            f"关联的加固发现项: {hardening}",
            "",
        ]

        if counts_by_cwe:
            lines.append("=== 按 CWE 分布 ===")
            for cwe, count in sorted(counts_by_cwe.items()):
                lines.append(f"  {cwe}: {count}")
            lines.append("")

        if counts_by_severity:
            lines.append("=== 按严重度分布 ===")
            for severity in ["critical", "high", "medium", "low"]:
                count = counts_by_severity.get(severity, 0)
                if count > 0:
                    lines.append(f"  {_SEVERITY_LABELS.get(severity, severity)}: {count}")
            lines.append("")

        if result.findings:
            lines.append("=== 推断的漏洞模式 ===")
            for finding in result.findings[:15]:
                severity = _SEVERITY_LABELS.get(finding.severity.value, finding.severity.value)
                lines.append(f"  [{severity}] {finding.title}")
                if finding.remediation:
                    lines.append(f"    修复建议: {finding.remediation}")
                lines.append("")

        return "\n".join(lines)


def _canonical_of(finding: Finding) -> str:
    """Recover the canonical symbol name from a dangerous-API finding."""
    if finding.evidence:
        canonical = finding.evidence[0].get("canonical_symbol", "")
        if canonical:
            return canonical
    return finding.rule_id.rsplit(".", 1)[-1]


def _category_of(finding: Finding) -> str:
    return finding.evidence[0].get("api_category", "") if finding.evidence else ""


def _evidence_entry(finding, key: str, default=None):
    """Look ``key`` up in the finding's evidence entries."""
    for entry in finding.evidence:
        if isinstance(entry, dict) and key in entry:
            return entry[key]
    return default


def _call_site_count_of(finding) -> int:
    return int(_evidence_entry(finding, "call_site_count", 0) or 0)


def _call_sites_of(finding):
    return _evidence_entry(finding, "call_sites", ())


def _usage_of(finding: Finding) -> str:
    return finding.evidence[0].get("usage", "") if finding.evidence else ""


def _cwe_for(canonical: str, category: str) -> tuple[str, str] | None:
    if canonical in _VULN_CWE_BY_API:
        return _VULN_CWE_BY_API[canonical]
    return _VULN_CWE_BY_CATEGORY.get(category)


def _hardening_finding_count(context) -> int:
    hardening = context.optional("security.hardening")
    if hardening is None:
        return 0
    return len(hardening.findings)


def _string_summary(context) -> dict[str, int]:
    strings = context.optional("advanced.strings")
    if strings is None:
        return {}
    classified = strings.data.get("classified", {})
    return {
        "url_count": int(classified.get("url", {}).get("count", 0) or 0),
        "sensitive_count": int(classified.get("sensitive", {}).get("count", 0) or 0),
        "base64_count": int(classified.get("base64", {}).get("count", 0) or 0),
    }


def _dedupe(findings: list[Finding]) -> tuple[list[Finding], int]:
    unique: dict[tuple[str, ...], Finding] = {}
    for finding in findings:
        key = (
            finding.fingerprint
            or f"{finding.rule_id}:{finding.message}"
        )
        unique.setdefault(key, finding)
    duplicates = len(findings) - len(unique)
    return list(unique.values()), duplicates


def _string_indicators(context) -> dict[str, int]:
    """V1-style weights over classified strings; no double count with rules."""
    strings = context.require("advanced.strings")
    classified = strings.data.get("classified", {})
    sensitive = classified.get("sensitive", {})
    sensitive_score = 0
    for hit in sensitive.get("hits", []):
        label = hit.get("label", "")
        sensitive_score += 4 if ("Key" in label or "Token" in label) else (
            3 if "JWT" in label else 2
        )
    # Counts must use the totals so a max_hits-per-category cap cannot
    # silently shrink the reported indicator counts.
    sensitive_count = int(sensitive.get("count", 0) or 0) or len(sensitive.get("hits", []))
    url_count = int(classified.get("url", {}).get("count", 0) or 0)
    base64_count = int(classified.get("base64", {}).get("count", 0) or 0)
    return {
        "url_count": url_count,
        "url_score": url_count * 2,
        "sensitive_count": sensitive_count,
        "sensitive_score": sensitive_score,
        "base64_count": base64_count,
        "base64_score": base64_count * 3,
        "score": url_count * 2 + sensitive_score + base64_count * 3,
    }


def _count(values) -> dict[str, int]:
    counts: dict[str, int] = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return counts


def _level_for(score: int, thresholds: tuple[int, str]) -> str:
    for boundary, level in thresholds:
        if score < boundary:
            return level
    return "critical"


def _resolve_risk_options(context) -> tuple[dict[str, int], tuple[tuple[int, str], ...]]:
    extra = getattr(getattr(context, "config", None), "extra", None) or {}
    declared = extra.get("capability_options", {}).get("security.risk", {})
    weights = dict(_DEFAULT_FINDING_WEIGHTS)
    if isinstance(declared.get("severity_weights"), dict):
        for severity, value in declared["severity_weights"].items():
            if severity not in weights:
                continue
            try:
                candidate = int(value)
            except (TypeError, ValueError):
                continue
            weights[severity] = max(0, candidate)
    return weights, _default_thresholds_for(weights)


def _default_thresholds_for(weights: dict[str, int]) -> tuple[tuple[int, str], ...]:
    """Boundaries scale with the weight of one high finding, so overridden
    weights and levels stay proportionate: below one high finding is ``low``,
    up to three is ``medium``, up to six is ``high``, beyond is ``critical``."""
    unit = max(1, weights["high"])
    return ((unit, "low"), (unit * 3, "medium"), (unit * 6, "high"))


def _missing_pac(elf_data: dict) -> bool:
    """True only when the target is AArch64 and its property note omits PAC."""
    if elf_data.get("machine") != "AArch64":
        return False
    return elf_data.get("has_pac") is False


def _stripped_diagnostic(analyzer_id: str, symbols) -> list[Diagnostic]:
    """Note when the regular symbol table was unavailable."""
    if symbols.data.get("stripped"):
        return [
            Diagnostic(
                code="SYMBOLS_STRIPPED",
                level=DiagnosticLevel.INFO,
                message=(
                    "The regular symbol table is absent; dangerous APIs are "
                    "detected from the dynamic symbol table only."
                ),
                analyzer_id=analyzer_id,
            )
        ]
    return []


def _taint_at_call_sites(context, call_sites) -> tuple[bool, list[dict]]:
    """Whether a tainted value reaches one of the call sites.

    ``basic.dataflow`` reports, per function, the calls whose arguments derive
    from that function's parameters. When one of those calls is also a call
    site of a dangerous API, the argument is controlled by the caller.

    The analysis is intra-procedural, so the claim is "the caller controls
    this argument", never "an attacker controls it".
    """
    if not call_sites:
        return False, []
    dataflow = context.optional("basic.dataflow")
    if dataflow is None:
        return False, []
    tainted: dict[str, list[dict]] = {}
    for function in (dataflow.data or {}).get("functions") or ():
        for flow in function.get("taint_flows") or ():
            if not isinstance(flow, dict) or flow.get("kind") != "call-argument":
                continue
            address = str(flow.get("address") or "").lower()
            if not address:
                continue
            tainted.setdefault(address, []).append(
                {
                    "call_site": flow.get("address"),
                    "source": flow.get("source"),
                    "target": flow.get("target"),
                    "depth": flow.get("depth"),
                    "function": function.get("name"),
                }
            )
    if not tainted:
        return False, []
    matched: list[dict] = []
    for site in call_sites:
        for detail in tainted.get(str(site).lower(), ()):
            matched.append(detail)
    return bool(matched), matched[:10]



def _taint_library(context):
    """The taint library the data-flow analyzer used, if it loaded one.

    The library is a configuration, so both analyzers have to agree on it.
    The data-flow analyzer records the path it used; when that is absent the
    default location is tried, and a library that cannot be read means there
    are no source-to-sink paths.
    """
    from ..infrastructure.taint_library import (
        DEFAULT_LIBRARY_PATH,
        TaintLibraryError,
        load_taint_library,
    )

    extra = getattr(getattr(context, "config", None), "extra", None) or {}
    declared = extra.get("capability_options", {}).get("basic.dataflow", {})
    path = declared.get("taint_library") or str(DEFAULT_LIBRARY_PATH)
    try:
        return load_taint_library(path)
    except TaintLibraryError:
        return None


def _path_for_sink(paths, sink_symbol: str):
    """The first taint path that ends in the given sink function."""
    for path in paths:
        if path.sink_symbol == sink_symbol:
            return path
    return None
