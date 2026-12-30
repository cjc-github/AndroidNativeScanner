"""Built-in Basic domain symbol analyzer.

``basic.symbols`` enumerates the functions a shared object exports and
recovers as much signature information as the binary itself retains:

* symbol facts from ``.dynsym``/``.symtab`` (bind, visibility, address, size);
* C++ parameter types decoded from the Itanium ABI mangled name;
* the Java package, class, method and argument types decoded from a JNI
  native method name.

A stripped release ``.so`` keeps ``.dynsym`` but drops ``.symtab``, so local
symbols and DWARF-derived parameter names are unavailable; the analyzer reports
what it can prove and never invents types.
"""

from __future__ import annotations

from typing import Optional

from ..core.analyzer import Analyzer, AnalyzerMetadata
from ..core.models import (
    AnalysisResult,
    AnalysisStatus,
    AnalysisTarget,
    Diagnostic,
    DiagnosticLevel,
)
from ..infrastructure.elf import (
    ElfFile,
    ElfFormatError,
    Symbol,
    decode_jni_symbol,
    demangle,
    parse_elf,
)
from ..infrastructure.formats import detect_file_format
from ..infrastructure.pe import PeFormatError, parse_pe
from .pe import pe_to_dict

ANALYZER_ID = "basic.symbols"

_DEFAULT_OPTIONS = {
    "demangle": True,
    "jni_decode": True,
    "include_data_symbols": False,
    "max_functions": 10000,
}

_DYNSYM = ".dynsym"
_SYMTAB = ".symtab"

_LANGUAGE_LABELS = {"c": "C", "c++": "C++", "jni": "JNI", "unknown": "未知"}
_KIND_LABELS = {"function": "函数", "object": "对象", "data": "数据", "unknown": "未知"}


class BasicSymbolsAnalyzer(Analyzer):
    """Collect exported symbols and recover function signatures."""

    metadata = AnalyzerMetadata(
        id=ANALYZER_ID,
        name="Symbol Analyzer",
        version="1.0.0",
        description=(
            "Enumerate imported/exported symbols and recover function signatures."
        ),
        requires=("basic.file",),
        optional_requires=("basic.elf", "basic.pe"),
        supported_formats=("elf", "pe"),
    )

    def analyze(self, target: AnalysisTarget, context) -> AnalysisResult:
        options = _resolve_options(context)
        if _target_format(target, context) == "pe":
            return self._analyze_pe(target, options)
        diagnostics: list[Diagnostic] = []
        try:
            elf = parse_elf(target.real_path)
        except ElfFormatError as exc:
            return AnalysisResult(
                analyzer_id=ANALYZER_ID,
                analyzer_version=self.metadata.version,
                status=AnalysisStatus.FAILED,
                diagnostics=[
                    Diagnostic(
                        code="INVALID_ELF",
                        level=DiagnosticLevel.ERROR,
                        message=str(exc),
                        analyzer_id=ANALYZER_ID,
                    )
                ],
            )

        tables = _present_tables(elf)
        if not tables:
            diagnostics.append(
                Diagnostic(
                    code="NO_SYMBOL_TABLE",
                    level=DiagnosticLevel.WARNING,
                    message="No dynamic or regular symbol table is present.",
                    analyzer_id=ANALYZER_ID,
                )
            )

        exported_functions: list[dict] = []
        exported_data: list[dict] = []
        unclassified: list[dict] = []
        imports: list[dict] = []
        local_count = 0
        exported_data_count = 0
        import_count = 0
        unclassified_count = 0
        seen_exported: set[str] = set()
        seen_imports: set[str] = set()

        # .dynsym is parsed before .symtab, so the dynamic symbol table wins
        # when the same export appears in both.
        for symbol in elf.symbols:
            if not symbol.is_defined:
                if symbol.name and symbol.name not in seen_imports:
                    seen_imports.add(symbol.name)
                    import_count += 1
                    imports.append(_import_record(symbol))
                continue
            if symbol.bind == "LOCAL":
                local_count += 1
                continue
            if symbol.name in seen_exported:
                continue
            if symbol.is_function:
                seen_exported.add(symbol.name)
                exported_functions.append(_function_record(symbol, options))
            elif symbol.type == "OBJECT":
                seen_exported.add(symbol.name)
                exported_data_count += 1
                if options["include_data_symbols"]:
                    exported_data.append(_data_record(symbol))
            else:
                # A defined global symbol with no type: typically assembly
                # code built without a ".type" directive. It is part of the
                # export table and callable, but nothing proves it is a
                # function, so it is reported separately rather than guessed.
                seen_exported.add(symbol.name)
                unclassified_count += 1
                unclassified.append(_data_record(symbol))

        truncated = len(exported_functions) > options["max_functions"]
        if truncated:
            exported_functions = exported_functions[: options["max_functions"]]
            diagnostics.append(
                Diagnostic(
                    code="SYMBOLS_TRUNCATED",
                    level=DiagnosticLevel.WARNING,
                    message=(
                        f"Exported function list truncated to "
                        f"{options['max_functions']} entries."
                    ),
                    analyzer_id=ANALYZER_ID,
                )
            )

        demangled_count = sum(
            1 for record in exported_functions if record["demangled"] is not None
        )
        jni_count = sum(1 for record in exported_functions if record["jni"] is not None)

        data = {
            "symbol_tables": list(tables),
            "stripped": elf.is_stripped,
            "counts": {
                "exported_functions": len(exported_functions),
                "exported_data": exported_data_count,
                "exported_unclassified": unclassified_count,
                "imports": import_count,
                "local": local_count,
            },
            "demangled_count": demangled_count,
            "jni_count": jni_count,
            "functions": exported_functions,
            # Always reported: imports and untyped exports are facts about
            # what the library can reach, so gating them behind an option
            # would silently weaken downstream analyzers such as
            # security.dangerous-api.
            "imports": imports,
            "unclassified_symbols": unclassified,
        }
        if options["include_data_symbols"]:
            data["data_symbols"] = exported_data

        return AnalysisResult(
            analyzer_id=ANALYZER_ID,
            analyzer_version=self.metadata.version,
            status=AnalysisStatus.SUCCESS,
            data=data,
            diagnostics=diagnostics,
        )

    def _analyze_pe(self, target: AnalysisTarget, options: dict) -> AnalysisResult:
        """Adapt PE export/import tables to the shared symbol result shape."""
        try:
            pe_data = pe_to_dict(parse_pe(target.real_path))
        except PeFormatError as exc:
            return AnalysisResult(
                analyzer_id=ANALYZER_ID,
                analyzer_version=self.metadata.version,
                status=AnalysisStatus.FAILED,
                diagnostics=[
                    Diagnostic(
                        code="INVALID_PE",
                        level=DiagnosticLevel.ERROR,
                        message=str(exc),
                        analyzer_id=ANALYZER_ID,
                    )
                ],
            )

        diagnostics: list[Diagnostic] = []
        exports = ((pe_data.get("exports") or {}).get("functions") or [])
        exported_functions: list[dict] = []
        for item in exports:
            name = item.get("name") or f"ordinal_{item.get('ordinal')}"
            record = _pe_function_record(name, item.get("rva"), "pe.export")
            if item.get("ordinal") is not None:
                record["ordinal"] = item.get("ordinal")
            forwarder = item.get("forwarder")
            if forwarder:
                record["signature"] = f"{name} -> {forwarder}"
                record["forwarder"] = forwarder
            exported_functions.append(record)

        imports: list[dict] = []
        seen_imports: set[str] = set()
        for group in pe_data.get("imports") or []:
            dll = str(group.get("dll") or "")
            for fn in group.get("functions") or []:
                name = fn.get("name") or f"ordinal_{fn.get('ordinal')}"
                key = f"{dll.lower()}:{name.lower()}"
                if key in seen_imports:
                    continue
                seen_imports.add(key)
                imports.append(
                    {
                        "name": name,
                        "kind": "function",
                        "source": f"pe.import:{dll}" if dll else "pe.import",
                        "dll": dll,
                        "ordinal": fn.get("ordinal"),
                        "hint": fn.get("hint"),
                        "thunk_rva": fn.get("thunk_rva"),
                    }
                )

        total_exports = len(exported_functions)
        truncated = total_exports > options["max_functions"]
        if truncated:
            exported_functions = exported_functions[: options["max_functions"]]
            diagnostics.append(
                Diagnostic(
                    code="SYMBOLS_TRUNCATED",
                    level=DiagnosticLevel.WARNING,
                    message=(
                        f"Exported function list truncated to "
                        f"{options['max_functions']} entries."
                    ),
                    analyzer_id=ANALYZER_ID,
                )
            )
        if not exported_functions and not imports:
            diagnostics.append(
                Diagnostic(
                    code="NO_SYMBOL_TABLE",
                    level=DiagnosticLevel.WARNING,
                    message="PE image has no imports or exports.",
                    analyzer_id=ANALYZER_ID,
                )
            )

        tables = []
        if exported_functions:
            tables.append("pe.export")
        if imports:
            tables.append("pe.import")
        data = {
            "format": "pe",
            "symbol_tables": tables,
            "stripped": not (exported_functions or imports),
            "counts": {
                "exported_functions": len(exported_functions),
                "exported_data": 0,
                "exported_unclassified": 0,
                "imports": len(imports),
                "local": 0,
            },
            "demangled_count": 0,
            "jni_count": 0,
            "functions": exported_functions,
            "imports": imports,
            "unclassified_symbols": [],
        }
        if options["include_data_symbols"]:
            data["data_symbols"] = []
        return AnalysisResult(
            analyzer_id=ANALYZER_ID,
            analyzer_version=self.metadata.version,
            status=AnalysisStatus.SUCCESS,
            data=data,
            diagnostics=diagnostics,
        )

    def format_text(self, result: AnalysisResult) -> Optional[str]:
        """Format symbol analysis result as text."""
        if result.status == AnalysisStatus.FAILED:
            return "=== 符号分析失败 ==="

        if result.status != AnalysisStatus.SUCCESS:
            return None

        data = result.data
        lines = [
            "=== 符号分析 ===",
            f"符号表: {', '.join(data.get('symbol_tables', []))}",
            f"已剥离: {'是' if data.get('stripped') else '否'}",
            "",
            "数量统计:",
            f"  导出函数: {data.get('counts', {}).get('exported_functions', 0)}",
            f"  导出数据: {data.get('counts', {}).get('exported_data', 0)}",
            f"  未分类导出: {data.get('counts', {}).get('exported_unclassified', 0)}",
            f"  导入符号: {data.get('counts', {}).get('imports', 0)}",
            f"  本地符号: {data.get('counts', {}).get('local', 0)}",
            f"  已 demangle: {data.get('demangled_count', 0)}",
            f"  JNI 方法: {data.get('jni_count', 0)}",
        ]

        functions = data.get("functions", [])
        if functions:
            lines.append("")
            lines.append(f"=== 导出函数（显示前 {min(20, len(functions))} / 共 {len(functions)} 个）===")
            for func in functions[:20]:
                lines.append(f"  {func.get('name', 'N/A')}")
                sig = func.get('signature')
                if sig and sig != func.get('name'):
                    lines.append(f"    签名: {sig}")
                if func.get('language') != 'c':
                    lines.append(f"    语言: {_LANGUAGE_LABELS.get(func.get('language'), func.get('language', '未知'))}")
                if func.get('namespace'):
                    lines.append(f"    命名空间: {func['namespace']}")

        imports = data.get("imports", [])
        if imports:
            lines.append("")
            lines.append(f"=== 导入符号（显示前 {min(20, len(imports))} / 共 {len(imports)} 个）===")
            for imp in imports[:20]:
                kind = imp.get('kind', 'unknown')
                lines.append(f"  {imp.get('name', 'N/A')}（{_KIND_LABELS.get(kind, kind)}）")

        return "\n".join(lines)


def _resolve_options(context) -> dict:
    """Read capability options with defaults, types and ranges enforced."""
    extra = getattr(getattr(context, "config", None), "extra", None) or {}
    declared = extra.get("capability_options", {}).get(ANALYZER_ID, {})
    resolved = dict(_DEFAULT_OPTIONS)
    for key in ("demangle", "jni_decode", "include_data_symbols"):
        if key in declared:
            resolved[key] = bool(declared[key])
    if "max_functions" in declared:
        try:
            value = int(declared["max_functions"])
        except (TypeError, ValueError):
            value = _DEFAULT_OPTIONS["max_functions"]
        resolved["max_functions"] = max(1, min(value, 100000))
    return resolved


def _present_tables(elf: ElfFile) -> tuple[str, ...]:
    tables: list[str] = []
    if elf.has_section(_DYNSYM):
        tables.append(_DYNSYM)
    if elf.has_section(_SYMTAB):
        tables.append(_SYMTAB)
    return tuple(tables)


def _function_record(symbol: Symbol, options: dict) -> dict:
    record = {
        "name": symbol.name,
        "signature": symbol.name,
        "language": "c",
        "kind": "function",
        "namespace": "",
        "short_name": symbol.name,
        "parameters": [],
        "return_type": None,
        "bind": symbol.bind,
        "visibility": symbol.visibility,
        "address": hex(symbol.value),
        "size": symbol.size,
        "source": _table_name(symbol),
        "demangled": None,
        "jni": None,
    }

    jni = decode_jni_symbol(symbol.name) if options["jni_decode"] else None
    if jni is not None:
        record["language"] = "jni"
        record["namespace"] = jni.qualified_name.rpartition(".")[0]
        record["short_name"] = jni.method
        record["parameters"] = list(jni.parameters)
        record["return_type"] = jni.return_type
        record["signature"] = _jni_signature(jni)
        record["jni"] = {
            "package": jni.package,
            "class": jni.class_name,
            "method": jni.method,
            "parameters": list(jni.parameters),
            "return_type": jni.return_type,
        }
        return record

    if options["demangle"]:
        decoded = demangle(symbol.name)
        if decoded.kind not in ("unmangled", "undecoded"):
            record["language"] = "c++"
            record["kind"] = decoded.kind
            record["namespace"] = decoded.namespace
            record["short_name"] = decoded.short_name
            record["parameters"] = list(decoded.parameters)
            record["return_type"] = decoded.return_type
            record["signature"] = decoded.display
            record["demangled"] = {
                "display": decoded.display,
                "kind": decoded.kind,
                "qualified_name": decoded.qualified_name,
                "namespace": decoded.namespace,
                "short_name": decoded.short_name,
                "parameters": list(decoded.parameters),
                "return_type": decoded.return_type,
            }
    return record


def _jni_signature(jni) -> str:
    if jni.parameters or jni.return_type:
        rendered = ", ".join(jni.parameters)
        if jni.return_type:
            return f"{jni.return_type} {jni.qualified_name}({rendered})"
        return f"{jni.qualified_name}({rendered})"
    return jni.qualified_name


def _data_record(symbol: Symbol) -> dict:
    return {
        "name": symbol.name,
        "bind": symbol.bind,
        "visibility": symbol.visibility,
        "address": hex(symbol.value),
        "size": symbol.size,
        "source": _table_name(symbol),
    }


def _import_record(symbol: Symbol) -> dict:
    return {
        "name": symbol.name,
        "kind": symbol.type,
        "source": _table_name(symbol),
    }


def _table_name(symbol: Symbol) -> str:
    return symbol.table if symbol.table in (_DYNSYM, _SYMTAB) else _DYNSYM

def _target_format(target: AnalysisTarget, context) -> str:
    """Resolve the target format without forcing an ELF-only parse."""
    file_result = context.optional("basic.file")
    if file_result is not None and file_result.status == AnalysisStatus.SUCCESS:
        fmt = (file_result.data or {}).get("format")
        if fmt in ("elf", "pe"):
            return fmt
    file_type = getattr(target, "file_type", "unknown")
    if file_type in ("elf", "pe"):
        return file_type
    try:
        detected = detect_file_format(target.real_path)
    except OSError:
        detected = "unknown"
    return "pe" if detected == "pe" else "elf"


def _pe_function_record(name: str, rva: object, source: str) -> dict:
    return {
        "name": name,
        "signature": name,
        "language": "c",
        "kind": "function",
        "namespace": "",
        "short_name": name,
        "parameters": [],
        "return_type": None,
        "bind": "GLOBAL",
        "visibility": "DEFAULT",
        "address": str(rva) if rva else "",
        "size": 0,
        "source": source,
        "demangled": None,
        "jni": None,
    }
