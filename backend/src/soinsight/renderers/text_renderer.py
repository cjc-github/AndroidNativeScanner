"""Human-readable framework renderer."""

from ..application import ApplicationResponse
from .base import Renderer

_TEXT_SIGNATURE_LIMIT = 40


def _format_bytes(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.1f} MB"


def _dwarf_signatures(result) -> dict[str, str]:
    """Index DWARF signatures by mangled name, when debug info was parsed."""
    dwarf_result = result.results.get("basic.dwarf")
    if dwarf_result is None or not dwarf_result.data.get("has_debug_info"):
        return {}
    return {
        record["linkage_name"]: record["signature"]
        for record in dwarf_result.data.get("functions", [])
        if record.get("linkage_name")
    }


def _render_pe(result) -> list[str]:
    """Render the ``basic.pe`` facts, or nothing when not collected."""
    pe_result = result.results.get("basic.pe")
    if pe_result is None or not pe_result.data:
        return []
    data = pe_result.data
    counts = data.get("counts", {})
    flags = data.get("security_flags", {})
    lines = [
        "",
        "PE / DLL:",
        f"  Format               {data.get('format', 'PE')} ({data.get('machine', 'unknown')})",
        f"  Kind                 {'DLL' if data.get('is_dll') else 'PE image'}",
        f"  Subsystem            {data.get('subsystem', 'unknown')}",
        f"  Entry point          {data.get('entry_point', '0x0')}",
        f"  Image base           {data.get('image_base', '0x0')}",
        f"  ASLR / DEP / CFG     "
        f"{'yes' if flags.get('aslr') else 'no'} / "
        f"{'yes' if flags.get('dep') else 'no'} / "
        f"{'yes' if flags.get('cfg') else 'no'}",
        f"  Sections             {counts.get('sections', 0)}",
        f"  Imports              {counts.get('import_dlls', 0)} DLL(s), "
        f"{counts.get('imported_functions', 0)} function(s)",
        f"  Exports              {counts.get('exported_functions', 0)} function(s)",
        f"  Resources            {counts.get('resources', 0)}",
    ]
    for section in data.get("sections", [])[:_TEXT_LISTING_LIMIT]:
        lines.append(
            f"    {section.get('name', ''):<10} "
            f"VA {section.get('virtual_address')} "
            f"size {section.get('virtual_size', 0)} "
            f"[{section.get('permissions', '---')}]"
        )
    if counts.get("sections", 0) > _TEXT_LISTING_LIMIT:
        lines.append(f"    ... and {counts['sections'] - _TEXT_LISTING_LIMIT} more")
    if data.get("pdb_path"):
        lines.append(f"  PDB                  {data['pdb_path']}")
    return lines


def _render_symbols(result) -> list[str]:
    """Render the ``basic.symbols`` facts as a compact signature list."""
    symbol_result = result.results.get("basic.symbols")
    if symbol_result is None or not symbol_result.data:
        return []
    data = symbol_result.data
    counts = data.get("counts", {})
    dwarf = _dwarf_signatures(result)
    enriched = sum(1 for record in data.get("functions", []) if record["name"] in dwarf)
    lines = [
        "",
        "Symbols:",
        f"  Symbol tables        {', '.join(data.get('symbol_tables', [])) or 'none'}",
        f"  Exported functions   {counts.get('exported_functions', 0)}",
        f"  Demangled            {data.get('demangled_count', 0)}",
        f"  JNI methods          {data.get('jni_count', 0)}",
    ]
    if dwarf:
        lines.append(f"  With parameter names {enriched}")
    if counts.get("exported_unclassified"):
        lines.append(
            f"  Untyped exports      {counts['exported_unclassified']}"
        )
    if data.get("stripped"):
        lines.append("  Regular symbols      stripped (.symtab absent)")
    functions = data.get("functions", [])
    if functions:
        lines.append("  Signatures:")
        for record in functions[:_TEXT_SIGNATURE_LIMIT]:
            # Prefer the DWARF signature: it carries parameter names, which
            # the dynamic symbol table cannot express.
            signature = dwarf.get(record["name"], record.get("signature", ""))
            lines.append(f"    {signature or record.get('name', '')}")
        remaining = len(functions) - _TEXT_SIGNATURE_LIMIT
        if remaining > 0:
            lines.append(f"    ... and {remaining} more")
    return lines


_TEXT_STRING_LIMIT = 5


def _render_strings(result) -> list[str]:
    """Render the ``advanced.strings`` facts, or nothing when not collected."""
    strings_result = result.results.get("advanced.strings")
    if strings_result is None or not strings_result.data:
        return []
    data = strings_result.data
    counts = data.get("counts", {})
    lines = [
        "",
        "Strings:",
        f"  Printable strings    {counts.get('unique_strings', 0)} unique / "
        f"{counts.get('total_strings', 0)} occurrences",
    ]
    classified = data.get("classified", {})
    categories = [
        ("URLs", "url"),
        ("Sensitive", "sensitive"),
        ("Base64 blobs", "base64"),
    ]
    summary = ", ".join(
        f"{label} {_category_count(classified, category)}"
        for label, category in categories
    )
    lines.append(f"  Classified           {summary}")
    for label, category in categories:
        shown = classified.get(category, {}).get("hits", [])[:_TEXT_STRING_LIMIT]
        for hit in shown:
            lines.append(f"    {label}: {_elide(str(hit.get('value', '')))}")
        remainder = _category_count(classified, category) - len(shown)
        if remainder > 0:
            lines.append(f"    {label}: ... and {remainder} more")
    return lines


def _render_dynamic(result) -> list[str]:
    """Render the ``basic.dynamic`` facts, or nothing when not collected."""
    dynamic_result = result.results.get("basic.dynamic")
    if dynamic_result is None or not dynamic_result.data:
        return []
    data = dynamic_result.data
    if not data.get("has_dynamic"):
        return []
    lines = [
        "",
        "Dynamic linking:",
        f"  Needed libraries     {data.get('needed_count', 0)}",
    ]
    for name in data.get("needed", []):
        lines.append(f"    {name}")
    if data.get("soname"):
        lines.append(f"  SONAME               {data['soname']}")
    for label, key in (("RPATH", "rpath"), ("RUNPATH", "runpath")):
        if data.get(key):
            lines.append(f"  {label:<20} {data[key]}")
    lines.append(
        f"  Constructors         {data.get('constructor_count', 0)}"
    )
    versions = data.get("symbol_versions", {})
    lines.append(
        f"  Symbol versions      {versions.get('versioned_symbol_count', 0)} "
        f"symbol(s), "
        f"{len(versions.get('requirements', []))} requirement(s)"
    )
    relocations = data.get("relocations", {})
    lines.append(
        f"  Relocations          {relocations.get('total', 0):,} "
        f"({relocations.get('import_count', 0):,} to external symbols)"
    )
    return lines


_TEXT_XREF_LIMIT = 8


def _render_jni(result) -> list[str]:
    """Render the ``basic.jni`` facts, or nothing when not collected."""
    jni_result = result.results.get("basic.jni")
    if jni_result is None or not jni_result.data:
        return []
    data = jni_result.data
    static_count = data.get("static_count", 0)
    dynamic_count = data.get("dynamic_count", 0)
    if not static_count and not dynamic_count:
        return []
    lines = [
        "",
        "JNI registrations:",
        f"  Static (Java_* exports)   {static_count}",
        f"  Dynamic (RegisterNatives) {dynamic_count}"
        f" in {data.get('dynamic_array_count', 0)} arrays",
    ]
    for item in (data.get("dynamic_registrations") or [])[:_TEXT_JNI_LIMIT]:
        target = (
            item.get("function_symbol")
            if item.get("function_named")
            else item.get("function_address")
        )
        lines.append(
            f"    {item.get('method_name')} {item.get('signature')} -> {target}"
        )
    remainder = dynamic_count - min(
        len(data.get("dynamic_registrations") or []), _TEXT_JNI_LIMIT
    )
    if remainder > 0:
        lines.append(f"    ... and {remainder} more")
    return lines


_TEXT_JNI_LIMIT = 12


def _render_xrefs(result) -> list[str]:
    """Render the ``basic.xref`` facts, or nothing when not collected."""
    xref_result = result.results.get("basic.xref")
    if xref_result is None or not xref_result.data:
        return []
    data = xref_result.data
    lines = [
        "",
        "Cross references:",
        f"  Strings              {data.get('string_count', 0)}",
        f"  Referenced strings   {data.get('referenced_string_count', 0)}",
        f"  Code references      {data.get('xref_count', 0)}",
    ]
    if data.get("truncated"):
        lines.append("  (truncated)")
    for entry in data.get("xrefs", [])[:_TEXT_XREF_LIMIT]:
        value = entry.get("string", "")
        lines.append(
            f"    {entry.get('instruction_address')} -> "
            f"{entry.get('string_address')} "
            f"[{entry.get('kind')}] {_elide(value)}"
        )
    remainder = data.get("xref_count", 0) - min(
        len(data.get("xrefs", [])), _TEXT_XREF_LIMIT
    )
    if remainder > 0:
        lines.append(f"    ... and {remainder} more")
    return lines


_TEXT_LISTING_LIMIT = 6


def _render_formats(result) -> list[str]:
    """Render the ``advanced.file-format`` facts, or nothing when not collected."""
    result_item = result.results.get("advanced.file-format")
    if result_item is None or not result_item.data:
        return []
    data = result_item.data
    lines = [
        "",
        "File formats:",
        f"  Outer                {data.get('outer_format') or 'unknown'}",
        f"  Embedded hits        {data.get('format_count', 0)}"
        f" ({data.get('verified_count', 0)} verified)",
    ]
    for entry in data.get("formats", [])[:_TEXT_LISTING_LIMIT]:
        section = entry.get("section") or "file"
        marker = "ok" if entry.get("verified") else "magic"
        lines.append(
            f"    {entry.get('offset')} {entry.get('format')} [{section}] {marker}"
        )
    remaining = data.get("format_count", 0) - min(
        len(data.get("formats", [])), _TEXT_LISTING_LIMIT
    )
    if remaining > 0:
        lines.append(f"    ... and {remaining} more")
    return lines


def _render_libraries(result) -> list[str]:
    """Render the ``advanced.library`` facts, or nothing when not collected."""
    result_item = result.results.get("advanced.library")
    if result_item is None or not result_item.data:
        return []
    data = result_item.data
    lines = [
        "",
        "Libraries:",
        f"  Identified           {data.get('library_count', 0)}"
        f" ({data.get('corroborated_count', 0)} corroborated)",
    ]
    for item in data.get("libraries", [])[:_TEXT_LISTING_LIMIT]:
        details = ", ".join(ev.get("detail") for ev in item.get("evidence", [])[:2])
        lines.append(f"    {item.get('library')} [{item.get('family')}] {details}")
    remaining = data.get("library_count", 0) - min(
        len(data.get("libraries", [])), _TEXT_LISTING_LIMIT
    )
    if remaining > 0:
        lines.append(f"    ... and {remaining} more")
    return lines


def _render_compilers(result) -> list[str]:
    """Render the ``advanced.compiler`` facts, or nothing when not collected."""
    result_item = result.results.get("advanced.compiler")
    if result_item is None or not result_item.data:
        return []
    data = result_item.data
    lines = [
        "",
        "Toolchain:",
        f"  Identified           {data.get('toolchain_count', 0)}"
        f" ({data.get('corroborated_count', 0)} corroborated)",
    ]
    if data.get("has_build_id"):
        lines.append("  Build ID             present")
    if data.get("has_android_ident"):
        lines.append("  Android note         present")
    for item in data.get("toolchains", [])[:_TEXT_LISTING_LIMIT]:
        version = f" v{item.get('version')}" if item.get("version") else ""
        lines.append(f"    {item.get('toolchain')}{version}")
    return lines


def _render_protocols(result) -> list[str]:
    """Render the ``advanced.protocol`` facts, or nothing when not collected."""
    result_item = result.results.get("advanced.protocol")
    if result_item is None or not result_item.data:
        return []
    data = result_item.data
    lines = [
        "",
        "Protocols:",
        f"  Identified           {data.get('protocol_count', 0)}"
        f" ({data.get('corroborated_count', 0)} corroborated)",
    ]
    for item in data.get("protocols", [])[:_TEXT_LISTING_LIMIT]:
        lines.append(f"    {item.get('protocol')} [{item.get('family')}]")
    remaining = data.get("protocol_count", 0) - min(
        len(data.get("protocols", [])), _TEXT_LISTING_LIMIT
    )
    if remaining > 0:
        lines.append(f"    ... and {remaining} more")
    return lines


def _render_obfuscation(result) -> list[str]:
    """Render the ``advanced.obfuscation`` facts, or nothing when not collected."""
    result_item = result.results.get("advanced.obfuscation")
    if result_item is None or not result_item.data:
        return []
    data = result_item.data
    lines = [
        "",
        "Obfuscation:",
        f"  Signals              {data.get('signal_count', 0)}"
        f" ({data.get('corroborated_count', 0)} corroborated)",
    ]
    for item in data.get("signals", [])[:_TEXT_LISTING_LIMIT]:
        lines.append(f"    {item.get('signal')} [{item.get('category')}]")
    return lines


_TEXT_FUZZ_TARGET_LIMIT = 5


def _render_fuzz_targets(result) -> list[str]:
    """Render the ``automation.fuzz-target`` facts, or nothing when not collected."""
    result_item = result.results.get("automation.fuzz-target")
    if result_item is None or not result_item.data:
        return []
    data = result_item.data
    lines = [
        "",
        "Fuzz targets:",
        f"  Candidates           {data.get('target_count', 0)}"
        f" (JNI {data.get('jni_count', 0)}, parser-like {data.get('parser_like_count', 0)})",
        f"  Buffer+length pairs  {data.get('buffer_length_pair_count', 0)}",
    ]
    for item in data.get("targets", [])[:_TEXT_FUZZ_TARGET_LIMIT]:
        lines.append(f"    {item.get('score'):>3} {item.get('name')} [{item.get('kind')}]")
    remaining = data.get("target_count", 0) - min(
        len(data.get("targets", [])), _TEXT_FUZZ_TARGET_LIMIT
    )
    if remaining > 0:
        lines.append(f"    ... and {remaining} more")
    if data.get("heuristic"):
        lines.append("  (ranking is heuristic, not a fuzzability verdict)")
    return lines


def _render_harness(result) -> list[str]:
    """Render the ``automation.harness`` facts, or nothing when not collected."""
    result_item = result.results.get("automation.harness")
    if result_item is None or not result_item.data:
        return []
    data = result_item.data
    if not data.get("generated"):
        return ["", "Harness:", f"  Not generated       {data.get('reason')}"]
    harness = data.get("harness") or {}
    warnings = harness.get("warnings") or ()
    lines = [
        "",
        "Harness:",
        f"  Target               {harness.get('target')} [{harness.get('engine')}]",
        f"  Score                {data.get('candidate_score')}",
        f"  Unresolved params    {len(warnings)}",
    ]
    for warning in warnings[:3]:
        lines.append(f"    - {warning}")
    lines.append(
        f"  Source               {len(str(harness.get('source') or '').splitlines())} lines, "
        "see --format json"
    )
    return lines


def _category_count(classified: dict, category: str) -> int:
    return int(classified.get(category, {}).get("count", 0) or 0)


def _elide(text: str, limit: int = 80) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


class TextRenderer(Renderer):
    format = "text"

    def render(self, response: ApplicationResponse) -> str:
        lines: list[str] = []
        if response.result is not None:
            result = response.result
            lines.extend(
                [
                    "Target:",
                    f"  Path       {result.target.path}",
                    f"  Size       {_format_bytes(result.target.size)}",
                    f"  SHA-256    {result.target.sha256}",
                    "",
                    "Analysis:",
                ]
            )
            for analyzer_id in result.resolved_analyzers:
                analyzer_result = result.results.get(analyzer_id)
                if analyzer_result is None:
                    continue
                lines.append(
                    f"  {analyzer_id}  {analyzer_result.status.value}  "
                    f"{analyzer_result.duration_ms} ms"
                )
            file_result = result.results.get("basic.file")
            if file_result is not None and file_result.data:
                lines.extend(
                    [
                        "",
                        "File facts:",
                        f"  Format      {file_result.data.get('format', 'unknown')}",
                        f"  Magic       {file_result.data.get('magic', '')}",
                        f"  Name        {file_result.data.get('name', result.target.name)}",
                    ]
                )
            lines.extend(_render_pe(result))
            lines.extend(_render_symbols(result))
            lines.extend(_render_dynamic(result))
            lines.extend(_render_strings(result))
            lines.extend(_render_xrefs(result))
            lines.extend(_render_jni(result))
            lines.extend(_render_formats(result))
            lines.extend(_render_libraries(result))
            lines.extend(_render_compilers(result))
            lines.extend(_render_protocols(result))
            lines.extend(_render_obfuscation(result))
            lines.extend(_render_fuzz_targets(result))
            lines.extend(_render_harness(result))
            lines.extend(["", "Findings:"])
            if result.findings:
                suppressed = sum(1 for item in result.findings if item.suppressed)
                label = f"Findings: {len(result.findings)}"
                if suppressed:
                    label += f" ({suppressed} baselined)"
                lines[-1] = label
                for finding in result.findings:
                    marker = " [baselined]" if finding.suppressed else ""
                    lines.append(
                        f"  [{finding.severity.value}] {finding.title}{marker}"
                    )
            else:
                lines.append("  none")
            diagnostics = result.diagnostics
        else:
            diagnostics = response.diagnostics

        if diagnostics:
            if lines:
                lines.append("")
            lines.append("Diagnostics:")
            for diagnostic in diagnostics:
                lines.append(
                    f"- [{diagnostic.level.value}] {diagnostic.code}: "
                    f"{diagnostic.message}"
                )

        if not lines:
            lines.append("SOInsight completed without output.")
        return "\n".join(lines) + "\n"
