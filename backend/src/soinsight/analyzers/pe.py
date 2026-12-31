"""Built-in PE/COFF (Windows DLL/EXE) structure analyzer."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from ..core.analyzer import Analyzer, AnalyzerMetadata
from ..core.models import (
    AnalysisResult,
    AnalysisStatus,
    AnalysisTarget,
    Diagnostic,
    DiagnosticLevel,
)
from ..infrastructure.pe import PeFile, PeFormatError, parse_pe
from ..infrastructure.pe import constants as pe_constants

ANALYZER_ID = "basic.pe"


class BasicPeAnalyzer(Analyzer):
    """Parse PE headers, sections, imports, exports, resources and flags."""

    metadata = AnalyzerMetadata(
        id=ANALYZER_ID,
        name="PE Analyzer",
        version="1.0.0",
        description=(
            "Parse PE/COFF headers, sections, import/export tables, resources, "
            "debug paths and DLL security characteristics."
        ),
        requires=("basic.file",),
        supported_formats=("pe",),
    )

    def analyze(self, target: AnalysisTarget, context) -> AnalysisResult:
        del context
        try:
            image = parse_pe(target.real_path)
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
        return AnalysisResult(
            analyzer_id=ANALYZER_ID,
            analyzer_version=self.metadata.version,
            status=AnalysisStatus.SUCCESS,
            data=pe_to_dict(image),
        )

    def format_text(self, result: AnalysisResult) -> Optional[str]:
        if result.status != AnalysisStatus.SUCCESS:
            return None
        data = result.data
        counts = data.get("counts", {})
        flags = data.get("security_flags", {})
        lines = [
            "=== PE / DLL 结构分析 ===",
            f"格式: {data.get('format')}",
            f"架构: {data.get('machine')}",
            f"类型: {'DLL' if data.get('is_dll') else 'EXE / 其他 PE'}",
            f"子系统: {data.get('subsystem')}",
            f"入口点: {data.get('entry_point')}",
            f"镜像基址: {data.get('image_base')}",
            f"镜像大小: {data.get('size_of_image', 0):,} 字节",
            "",
            "=== 安全标志 ===",
            f"ASLR: {'是' if flags.get('aslr') else '否'}",
            f"DEP/NX: {'是' if flags.get('dep') else '否'}",
            f"CFG: {'是' if flags.get('cfg') else '否'}",
            f"High Entropy VA: {'是' if flags.get('high_entropy_va') else '否'}",
            f"数字签名: {'存在' if flags.get('signed') else '未发现'}",
            f".NET: {'是' if flags.get('dotnet') else '否'}",
            "",
            f"=== 节表（{counts.get('sections', 0)} 个） ===",
        ]
        for section in data.get("sections", [])[:20]:
            lines.append(
                f"  {section.get('name', ''):<10} "
                f"VA {section.get('virtual_address'):>10} "
                f"VS {section.get('virtual_size', 0):>8} "
                f"RAW {section.get('raw_pointer'):>10} "
                f"RS {section.get('raw_size', 0):>8} "
                f"[{section.get('permissions', '---')}]"
            )
        if counts.get("sections", 0) > 20:
            lines.append(f"  ... 其余 {counts['sections'] - 20} 个")
        lines.append("")
        lines.append(f"=== 导入表（{counts.get('import_dlls', 0)} 个 DLL / {counts.get('imported_functions', 0)} 个函数） ===")
        for group in data.get("imports", [])[:15]:
            lines.append(f"  {group.get('dll', '')}")
            for function in group.get("functions", [])[:20]:
                name = function.get("name") or f"ordinal_{function.get('ordinal')}"
                lines.append(f"    - {name}")
        if counts.get("import_dlls", 0) > 15:
            lines.append(f"  ... 其余 {counts['import_dlls'] - 15} 个 DLL")
        lines.append("")
        export_table = data.get("exports") or {}
        export_functions = export_table.get("functions", [])
        lines.append(f"=== 导出表（{counts.get('exported_functions', 0)} 个函数） ===")
        if export_table.get("dll_name"):
            lines.append(f"  DLL 名称: {export_table.get('dll_name')}")
        for function in export_functions[:20]:
            suffix = (
                f" -> {function.get('forwarder')}"
                if function.get("forwarder")
                else ""
            )
            lines.append(
                f"  {function.get('name') or ('#' + str(function.get('ordinal')))} "
                f"ordinal={function.get('ordinal')} rva={function.get('rva')}{suffix}"
            )
        if len(export_functions) > 20:
            lines.append(f"  ... 其余 {len(export_functions) - 20} 个")
        delay = data.get("delay_imports") or []
        if delay:
            lines.append("")
            lines.append(f"=== 延迟导入（{len(delay)} 个 DLL） ===")
            for group in delay[:15]:
                names = ", ".join(
                    function.get("name") or f"ordinal_{function.get('ordinal')}"
                    for function in group.get("functions", [])[:20]
                )
                lines.append(f"  {group.get('dll', '')}: {names}")
        tls = data.get("tls") or {}
        if tls:
            lines.append("")
            lines.append(
                f"=== TLS（回调 {tls.get('callback_count', 0)} 个） ==="
            )
            for address in tls.get("callbacks", [])[:10]:
                lines.append(f"  callback {address}")
        load_config = data.get("load_config") or {}
        if load_config:
            lines.append("")
            lines.append("=== Load Config ===")
            lines.append(
                f"  CFG 函数数: {load_config.get('guard_cf_function_count', 0)}"
            )
            guard_names = load_config.get("guard_flags_names") or []
            if guard_names:
                lines.append(f"  GuardFlags: {', '.join(guard_names)}")
        version_info = data.get("version_info") or {}
        if version_info:
            lines.append("")
            lines.append("=== 版本资源 ===")
            if version_info.get("file_version"):
                lines.append(f"  文件版本: {version_info['file_version']}")
            if version_info.get("product_version"):
                lines.append(f"  产品版本: {version_info['product_version']}")
            for key, value in list((version_info.get("strings") or {}).items())[:8]:
                lines.append(f"  {key}: {value}")
        clr = data.get("clr") or {}
        if clr:
            lines.append("")
            lines.append(
                f"=== .NET CLR（{clr.get('metadata_version') or '未知版本'}） ==="
            )
            if clr.get("streams"):
                lines.append(f"  元数据流: {', '.join(clr['streams'])}")
        authenticode = data.get("authenticode") or {}
        if authenticode:
            lines.append("")
            lines.append(
                f"=== Authenticode（{len(authenticode.get('entries') or [])} 个证书表项） ==="
            )
            for entry in (authenticode.get("entries") or [])[:5]:
                lines.append(
                    f"  type={entry.get('certificate_type')} len={entry.get('length')} sha256={entry.get('sha256', '')[:16]}"
                )
                for cert in (entry.get("certificates") or [])[:3]:
                    lines.append(
                        f"    证书: {cert.get('subject') or '—'}（签发者: {cert.get('issuer') or '—'}）"
                    )
        if data.get("pdb_path"):
            lines.append("")
            lines.append(f"PDB: {data['pdb_path']}")
        return "\n".join(lines)


def pe_to_dict(image: PeFile) -> dict:
    """Convert parser dataclasses into the JSON-friendly analyzer payload."""
    header = image.header
    timestamp = header.timestamp
    timestamp_iso = None
    if timestamp:
        try:
            timestamp_iso = datetime.fromtimestamp(
                timestamp, tz=timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OverflowError, OSError, ValueError):
            timestamp_iso = None
    imported_functions = sum(len(group.functions) for group in image.imports)
    exported_functions = (
        len(image.export_table.functions) if image.export_table else 0
    )
    flags = header.dll_characteristics
    return {
        "format": header.format,
        "machine": header.machine_name,
        "machine_code": f"0x{header.machine:04x}",
        "is_dll": header.is_dll,
        "timestamp": timestamp,
        "timestamp_iso": timestamp_iso,
        "characteristics": list(header.characteristic_names),
        "linker_version": f"{header.linker_major}.{header.linker_minor}",
        "entry_point": f"0x{header.address_of_entry_point:x}",
        "image_base": f"0x{header.image_base:x}",
        "size_of_image": header.size_of_image,
        "size_of_headers": header.size_of_headers,
        "size_of_code": header.size_of_code,
        "size_of_initialized_data": header.size_of_initialized_data,
        "size_of_uninitialized_data": header.size_of_uninitialized_data,
        "section_alignment": header.section_alignment,
        "file_alignment": header.file_alignment,
        "os_version": ".".join(str(part) for part in header.os_version),
        "image_version": ".".join(str(part) for part in header.image_version),
        "subsystem_version": ".".join(
            str(part) for part in header.subsystem_version
        ),
        "subsystem": header.subsystem_name,
        "subsystem_code": header.subsystem,
        "checksum": f"0x{header.checksum:08x}",
        "dll_characteristics": list(header.dll_characteristic_names),
        "security_flags": {
            "aslr": bool(flags & pe_constants.DLLCHAR_DYNAMIC_BASE),
            "dep": bool(flags & pe_constants.DLLCHAR_NX_COMPAT),
            "cfg": bool(flags & pe_constants.DLLCHAR_GUARD_CF),
            "high_entropy_va": bool(flags & pe_constants.DLLCHAR_HIGH_ENTROPY_VA),
            "force_integrity": bool(flags & pe_constants.DLLCHAR_FORCE_INTEGRITY),
            "no_seh": bool(flags & pe_constants.DLLCHAR_NO_SEH),
            "app_container": bool(flags & pe_constants.DLLCHAR_APP_CONTAINER),
            "terminal_server_aware": bool(
                flags & pe_constants.DLLCHAR_TERMINAL_SERVER_AWARE
            ),
            "signed": image.has_signature,
            "dotnet": image.has_dotnet,
        },
        "has_signature": image.has_signature,
        "security_directory_offset": hex(image.security_directory_offset),
        "security_directory_size": image.security_directory_size,
        "has_dotnet": image.has_dotnet,
        "pdb_path": image.pdb_path,
        "data_directories": [
            {
                "index": entry.index,
                "name": entry.name,
                "rva": f"0x{entry.rva:x}",
                "size": entry.size,
            }
            for entry in image.data_directories
            if entry.rva or entry.size
        ],
        "sections": [
            {
                "name": section.name,
                "virtual_address": f"0x{section.virtual_address:x}",
                "virtual_size": section.virtual_size,
                "raw_pointer": f"0x{section.raw_pointer:x}",
                "raw_size": section.raw_size,
                "permissions": section.permissions,
                "characteristics": f"0x{section.characteristics:08x}",
                "flags": list(section.characteristic_names),
            }
            for section in image.sections
        ],
        "imports": [
            _import_group_to_dict(group) for group in image.imports
        ],
        "delay_imports": [
            _import_group_to_dict(group) for group in image.delay_imports
        ],
        "tls": _tls_to_dict(image.tls),
        "load_config": _load_config_to_dict(image.load_config),
        "version_info": image.version_info,
        "clr": _clr_to_dict(image.clr),
        "authenticode": _authenticode_to_dict(image.authenticode),
        "exports": {
            "dll_name": image.export_table.dll_name if image.export_table else None,
            "ordinal_base": (
                image.export_table.ordinal_base if image.export_table else 0
            ),
            "functions": [
                {
                    "name": function.name,
                    "ordinal": function.ordinal,
                    "rva": f"0x{function.rva:x}",
                    "forwarder": function.forwarder,
                }
                for function in (image.export_table.functions if image.export_table else ())
            ],
        },
        "resources": [
            {
                "type": resource.type,
                "name": resource.name,
                "language": resource.language,
                "rva": f"0x{resource.data_rva:x}",
                "size": resource.size,
                "codepage": resource.codepage,
            }
            for resource in image.resources
        ],
        "debug_entries": [
            {
                "type": entry.debug_type,
                "size": entry.size,
                "pointer": f"0x{entry.raw_pointer:x}",
                "pdb_path": entry.pdb_path,
            }
            for entry in image.debug_entries
        ],
        "counts": {
            "sections": len(image.sections),
            "import_dlls": len(image.imports),
            "imported_functions": imported_functions,
            "exported_functions": exported_functions,
            "resources": len(image.resources),
            "debug_entries": len(image.debug_entries),
            "delay_import_dlls": len(image.delay_imports),
            "delay_imported_functions": sum(
                len(group.functions) for group in image.delay_imports
            ),
            "tls_callbacks": len(image.tls.callbacks) if image.tls else 0,
            "authenticode_certificates": (
                sum(len(entry.certificates) for entry in image.authenticode.entries)
                if image.authenticode
                else 0
            ),
        },
    }


def _import_group_to_dict(group) -> dict:
    return {
        "dll": group.dll,
        "functions": [
            {
                "name": function.name,
                "ordinal": function.ordinal,
                "hint": function.hint,
                "thunk_rva": (
                    f"0x{function.thunk_rva:x}"
                    if function.thunk_rva is not None
                    else None
                ),
                "iat_rva": (
                    f"0x{function.iat_rva:x}"
                    if function.iat_rva is not None
                    else None
                ),
            }
            for function in group.functions
        ],
    }


def _tls_to_dict(tls) -> dict | None:
    if tls is None:
        return None
    return {
        "start_address_raw_data": hex(tls.start_address_raw_data),
        "end_address_raw_data": hex(tls.end_address_raw_data),
        "address_of_index": hex(tls.address_of_index),
        "address_of_callbacks": hex(tls.address_of_callbacks),
        "size_of_zero_fill": tls.size_of_zero_fill,
        "characteristics": hex(tls.characteristics),
        "callback_count": len(tls.callbacks),
        "callbacks": [hex(item) for item in tls.callbacks],
        "callback_rvas": [hex(item) for item in tls.callback_rvas],
    }


def _load_config_to_dict(load_config: dict | None) -> dict | None:
    if load_config is None:
        return None
    pointer_keys = {
        "security_cookie",
        "seh_handler_table",
        "guard_cf_check_function_pointer",
        "guard_cf_dispatch_function_pointer",
        "guard_cf_function_table",
    }
    result = {}
    for key, value in load_config.items():
        if key in pointer_keys and isinstance(value, int):
            result[key] = hex(value)
        else:
            result[key] = value
    return result


def _clr_to_dict(clr) -> dict | None:
    if clr is None:
        return None
    return {
        "header_size": clr.header_size,
        "major_runtime_version": clr.major_runtime_version,
        "minor_runtime_version": clr.minor_runtime_version,
        "metadata_rva": hex(clr.metadata_rva),
        "metadata_size": clr.metadata_size,
        "flags": hex(clr.flags),
        "entry_point_token": hex(clr.entry_point_token),
        "metadata_version": clr.metadata_version,
        "streams": list(clr.streams),
    }


def _authenticode_to_dict(authenticode) -> dict | None:
    if authenticode is None:
        return None
    return {
        "offset": hex(authenticode.offset),
        "size": authenticode.size,
        "entries": [
            {
                "length": entry.length,
                "revision": entry.revision,
                "certificate_type": entry.certificate_type,
                "sha256": entry.sha256,
                "certificates": [
                    {
                        "sha256": cert.sha256,
                        "subject": cert.subject,
                        "issuer": cert.issuer,
                        "not_before": cert.not_before,
                        "not_after": cert.not_after,
                    }
                    for cert in entry.certificates
                ],
            }
            for entry in authenticode.entries
        ],
    }
