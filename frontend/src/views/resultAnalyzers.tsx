import { useEffect, useMemo, useState } from "react";
import { useConsole } from "../state";
import { KV, Pager, SearchInput, type KVRow } from "../components/common";
import {
  CAP_META,
  RISK_LABEL,
  RISK_LEVEL,
  SEV_LABEL,
  STATUS_LABEL,
  diagCnMessage,
  fieldLabel,
} from "../shared/meta";
import {
  DEFAULT_PAGE_SIZE,
  baseFileName,
  clampPage,
  downloadCsv,
  fmtBytes,
  fmtCount,
  fmtMs,
  sevRank,
  statusClass,
} from "../shared/format";
import { readStoredRecord, writeStoredRecord } from "../shared/persist";
import type { AnalyzerResult, Diagnostic, SymbolFunction } from "../shared/types";

const RESULT_TEXT_OPEN_KEY = "soinsight.results.text-open.v1";

/* ================= analyzer renderers ================= */

function CountBox({ n, label }: { n: unknown; label: string }) {
  return (
    <div className="count-box">
      <div className="n">{n == null ? "—" : String(n)}</div>
      <div className="l">{label}</div>
    </div>
  );
}

function FileData({ d }: { d: Record<string, unknown> }) {
  return (
    <KV
      rows={[
        ["文件名", d.name, true],
        ["大小", typeof d.size === "number" ? fmtBytes(d.size) : d.size],
        ["格式", d.format],
        ["magic", d.magic, true],
        ["SHA-256", d.sha256, true, true],
      ]}
    />
  );
}

function ElfData({ d }: { d: Record<string, unknown> }) {
  return (
    <>
      <KV
        rows={[
          ["ELF 类", d.elf_class],
          ["端序", d.endianness],
          ["类型", d.type],
          ["机器", d.machine],
          ["入口点", d.entry_point, true],
          ["程序头数量", d.program_header_count],
          ["节头数量", d.section_header_count],
        ]}
      />
      <div className="fact-row">
        {d.has_gnu_relro ? (
          <span className="chip ok">GNU RELRO 已开启</span>
        ) : (
          <span className="chip fail">GNU RELRO 缺失</span>
        )}
        {d.executable_stack ? (
          <span className="chip fail">栈可执行（NX 关闭）</span>
        ) : (
          <span className="chip ok">栈不可执行（NX 开启）</span>
        )}
      </div>
    </>
  );
}

interface SymbolsData {
  counts?: Record<string, number>;
  functions?: SymbolFunction[];
  demangled_count?: number;
  jni_count?: number;
  stripped?: boolean;
  [key: string]: unknown;
}


function SymbolsData({ d }: { d: SymbolsData }) {
  const s = useConsole();
  const [query, setQuery] = useState("");
  const [lang, setLang] = useState("all");
  const [page, setPage] = useState(1);

  const all = useMemo(() => d.functions || [], [d.functions]);
  useEffect(() => setPage(1), [all]);
  const langCount: Record<string, number> = {};
  all.forEach((f) => {
    langCount[f.language || ""] = (langCount[f.language || ""] || 0) + 1;
  });
  const q = query.trim().toLowerCase();
  const filtered = all.filter((f) => {
    if (lang !== "all" && f.language !== lang) return false;
    if (q) {
      const hay = ((f.name || "") + " " + (f.signature || "") + " " + (f.namespace || "")).toLowerCase();
      if (hay.indexOf(q) === -1) return false;
    }
    return true;
  });
  const cur = clampPage(page, filtered.length, DEFAULT_PAGE_SIZE);
  const start = (cur - 1) * DEFAULT_PAGE_SIZE;
  const rows = filtered.slice(start, start + DEFAULT_PAGE_SIZE);
  const c = d.counts || {};

  const exportCsv = () => {
    downloadCsv(
      baseFileName(s.target?.name) + ".symbols.csv",
      ["符号", "签名", "语言", "绑定", "可见性", "地址", "大小", "来源"],
      filtered.map((f) => [
        f.name,
        f.signature || "",
        f.language,
        f.bind,
        f.visibility,
        f.address,
        f.size,
        f.source,
      ])
    );
  };

  return (
    <>
      <div className="counts">
        <CountBox n={c.exported_functions} label="导出函数" />
        <CountBox n={c.imports} label="导入符号" />
        <CountBox n={c.exported_data} label="导出数据" />
        <CountBox n={c.exported_unclassified} label="未分类导出" />
        <CountBox n={d.demangled_count} label="已 demangle" />
        <CountBox n={d.jni_count} label="JNI 方法" />
        {d.stripped && (
          <div className="count-box">
            <div className="n" style={{ color: "var(--warn)" }}>
              已剥离
            </div>
            <div className="l">.symtab 缺失</div>
          </div>
        )}
      </div>
      <div className="sym-tools" data-for="basic.symbols">
        <SearchInput
          wrapperClassName="sym-search"
          placeholder="搜索符号名 / 签名…"
          aria-label="搜索符号"
          value={query}
          onValueChange={(value) => {
            setQuery(value);
            setPage(1);
          }}
        />
        <select
          aria-label="语言筛选"
          value={lang}
          onChange={(e) => {
            setLang(e.target.value);
            setPage(1);
          }}
        >
          <option value="all">全部语言</option>
          {Object.keys(langCount)
            .sort()
            .map((l) => (
              <option value={l} key={l}>
                {l} ({langCount[l]})
              </option>
            ))}
        </select>
        <span className="count">
          匹配 {filtered.length} / 共 {all.length}
        </span>
        <button
          className="small"
          type="button"
          title="导出当前筛选结果的全部符号"
          onClick={exportCsv}
        >
          导出 CSV
        </button>
      </div>
      <div className="table-wrap">
        <table className="data">
          <thead>
            <tr>
              <th>符号</th>
              <th>签名 / 语言</th>
              <th>绑定</th>
              <th>可见性</th>
              <th>地址</th>
              <th>大小</th>
              <th>来源</th>
            </tr>
          </thead>
          <tbody>
            {rows.length ? (
              rows.map((f, i) => (
                <tr key={start + i}>
                  <td className="wrap">
                    <span className="sym-name" title={f.name}>
                      {f.name}
                    </span>
                  </td>
                  <td className="wrap">
                    {f.signature || f.name}{" "}
                    <span className={"lang " + (f.language || "")}>{f.language}</span>
                  </td>
                  <td>{f.bind}</td>
                  <td>{f.visibility}</td>
                  <td className="mono">{f.address}</td>
                  <td className="mono">{f.size}</td>
                  <td>{f.source}</td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan={7} style={{ color: "var(--muted)", padding: 14 }}>
                  没有匹配的符号
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {filtered.length > 0 && (
        <Pager
          page={cur}
          total={filtered.length}
          label="个符号"
          onPage={setPage}
        />
      )}
    </>
  );
}

interface JniRegistration {
  method_name?: string;
  signature?: string;
  function_named?: boolean;
  function_symbol?: string;
  function_address?: string;
  qualified?: boolean;
  array_slot?: string | number;
}


function JniData({ d }: { d: Record<string, unknown> }) {
  const rawRegs = d.dynamic_registrations;
  const regs = (rawRegs || []) as JniRegistration[];
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [rawRegs]);
  const cur = clampPage(page, regs.length, DEFAULT_PAGE_SIZE);
  const start = (cur - 1) * DEFAULT_PAGE_SIZE;
  const rows = regs.slice(start, start + DEFAULT_PAGE_SIZE);
  return (
    <>
      <div className="counts">
        <CountBox n={d.static_count} label="静态注册" />
        <CountBox n={d.dynamic_count} label="动态注册" />
        <CountBox n={d.dynamic_array_count} label="注册数组" />
        {d.on_load_present ? (
          <div className="count-box">
            <div className="n">有</div>
            <div className="l">JNI_OnLoad</div>
          </div>
        ) : (
          <div className="count-box">
            <div className="n">无</div>
            <div className="l">JNI_OnLoad</div>
          </div>
        )}
      </div>
      {regs.length ? (
        <>
          <div className="table-wrap" style={{ marginTop: 12 }}>
            <table className="data">
              <thead>
                <tr>
                  <th>方法名</th>
                  <th>Java 签名</th>
                  <th>native 函数</th>
                  <th>命名</th>
                  <th>数组位置</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r, i) => {
                  const target = r.function_named ? r.function_symbol : r.function_address;
                  const nameNote = r.qualified ? "全限定名" : "简名 · 所属类需 FindClass";
                  return (
                    <tr key={start + i}>
                      <td className="wrap mono">{r.method_name}</td>
                      <td className="wrap mono">{r.signature}</td>
                      <td className="wrap mono">
                        {target}
                        {r.function_named ? "" : "（无符号名）"}
                      </td>
                      <td className="wrap small">{nameNote}</td>
                      <td className="wrap small mono">{r.array_slot}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <Pager
            page={cur}
            total={regs.length}
            label="条动态注册"
            onPage={setPage}
          />
        </>
      ) : d.on_load_present || d.register_natives_imported ? (
        <div className="note">
          检测到 JNI_OnLoad / RegisterNatives，但没有找到形似 JNINativeMethod 的数组。
          数组被混淆或位于非常规位置时会出现这种情况。
        </div>
      ) : (
        <div className="note">该镜像不做动态 JNI 注册（没有 JNI_OnLoad，也没有导入 RegisterNatives）。</div>
      )}
    </>
  );
}

interface DwarfFunction {
  name?: string;
  return_type?: string;
  signature?: string;
  parameters?: { name: string; type: string }[];
  decl_file?: string;
  decl_line?: number;
}


function DwarfData({ d }: { d: Record<string, unknown> }) {
  const rawFunctions = d.functions;
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [rawFunctions]);
  if (!d.has_debug_info) {
    return (
      <div className="note">
        {String(
          d.note || "没有调试信息（stripped 构建）。参数名来自 DWARF，缺失时其他分析器如实报告。"
        )}
      </div>
    );
  }
  const all = (rawFunctions || []) as DwarfFunction[];
  const cur = clampPage(page, all.length, DEFAULT_PAGE_SIZE);
  const start = (cur - 1) * DEFAULT_PAGE_SIZE;
  const rows = all.slice(start, start + DEFAULT_PAGE_SIZE);
  return (
    <>
      <KV
        rows={[
          ["DWARF 版本", d.version],
          ["编译单元数", ((d.units as unknown[]) || []).length],
          ["函数数", all.length],
        ]}
      />
      <div className="table-wrap" style={{ marginTop: 10 }}>
        <table className="data">
          <thead>
            <tr>
              <th>函数</th>
              <th>返回类型 / 签名</th>
              <th>参数（名称: 类型）</th>
              <th>声明位置</th>
            </tr>
          </thead>
          <tbody>
            {rows.length ? (
              rows.map((f, i) => (
                <tr key={start + i}>
                  <td className="wrap mono">{f.name}</td>
                  <td className="wrap">
                    {f.return_type || ""} {f.signature || ""}
                  </td>
                  <td className="wrap small">
                    {(f.parameters || []).map((p) => p.name + ": " + p.type).join("; ")}
                  </td>
                  <td className="mono">{f.decl_file ? f.decl_file + ":" + f.decl_line : "—"}</td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan={4} style={{ color: "var(--muted)" }}>
                  无函数记录
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {all.length > 0 && (
        <Pager
          page={cur}
          total={all.length}
          label="个函数"
          onPage={setPage}
        />
      )}
    </>
  );
}


function DangerousApiData({ d }: { d: Record<string, unknown> }) {
  const rawApis = d.matched_apis;
  const allApis = (rawApis || []) as string[];
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [rawApis]);
  const cur = clampPage(page, allApis.length, DEFAULT_PAGE_SIZE);
  const start = (cur - 1) * DEFAULT_PAGE_SIZE;
  const matched = allApis.slice(start, start + DEFAULT_PAGE_SIZE).map((a) => (
    <span className="chip warn mono" key={a}>
      {a}
    </span>
  ));
  const bySev = (d.counts_by_severity || {}) as Record<string, number>;
  const sevChips = Object.keys(bySev)
    .sort((a, b) => sevRank(b) - sevRank(a))
    .map((sev) => (
      <span className={"sev-badge " + sev} key={sev}>
        {SEV_LABEL[sev] || sev} × {bySev[sev]}
      </span>
    ));
  return (
    <>
      <div className="fact-row" style={{ marginTop: 0 }}>
        <span className="chip info">命中 {String(d.finding_count)} 项</span>
        {sevChips.length ? sevChips : <span className="chip ok">未发现危险 API</span>}
      </div>
      {allApis.length > 0 && (
        <>
          <div className="fact-row" style={{ marginTop: 8 }}>
            <span style={{ fontSize: 12.5, color: "var(--muted)" }}>命中 API：</span>
            {matched}
          </div>
          <Pager
            page={cur}
            total={allApis.length}
            label="个命中 API"
            onPage={setPage}
          />
        </>
      )}
    </>
  );
}

interface StringsData {
  counts?: Record<string, number>;
  classified?: Record<string, { count?: number; hits?: Record<string, unknown>[] }>;
  scan_truncated?: boolean;
  [key: string]: unknown;
}


function StringsData({ d }: { d: StringsData }) {
  const [page, setPage] = useState(1);
  const counts = d.counts || {};
  const classified = useMemo(() => d.classified || {}, [d.classified]);
  const chipFor = (label: string, key: string) => {
    const c = classified[key] || { count: 0 };
    return (
      <span className={"chip " + (c.count ? "warn" : "ok")}>
        {label} × {c.count || 0}
      </span>
    );
  };
  const rows = useMemo(() => {
    const out: { key: string; hit: Record<string, unknown> }[] = [];
    ["url", "sensitive", "base64"].forEach((key) => {
      ((classified[key] || {}).hits || []).forEach((hit) => {
        out.push({ key, hit });
      });
    });
    return out;
  }, [classified]);
  useEffect(() => setPage(1), [rows]);
  const cur = clampPage(page, rows.length, DEFAULT_PAGE_SIZE);
  const start = (cur - 1) * DEFAULT_PAGE_SIZE;
  const visible = rows.slice(start, start + DEFAULT_PAGE_SIZE);
  return (
    <>
      <div>
        <CountBox n={counts.unique_strings} label="唯一字符串" />{" "}
        <CountBox n={counts.total_strings} label="出现次数" />
      </div>
      <div className="fact-row" style={{ marginTop: 10 }}>
        {chipFor("URL", "url")}
        {chipFor("敏感字符串", "sensitive")}
        {chipFor("Base64", "base64")}
        {d.scan_truncated && <span className="chip warn">输入被截断</span>}
      </div>
      <div className="table-wrap" style={{ marginTop: 10 }}>
        <table className="data">
          <thead>
            <tr>
              <th>类别</th>
              <th>值</th>
              <th>偏移</th>
              <th>节</th>
              <th>备注</th>
            </tr>
          </thead>
          <tbody>
            {visible.length ? (
              visible.map(({ key, hit }, i) => (
                <tr key={start + i}>
                  <td>
                    <span className={"chip " + (key === "url" ? "info" : "warn")}>{key}</span>
                  </td>
                  <td className="wrap mono">{String(hit.value || "")}</td>
                  <td className="mono">{String(hit.offset || "")}</td>
                  <td className="mono">{String(hit.section || "—")}</td>
                  <td className="wrap small">
                    {String(hit.label || (hit.decoded ? "解码预览: " + hit.decoded : ""))}
                  </td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan={5} style={{ color: "var(--muted)" }}>
                  无分类命中
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {rows.length > 0 && (
        <Pager
          page={cur}
          total={rows.length}
          label="条分类命中"
          onPage={setPage}
        />
      )}
    </>
  );
}

interface PeSectionRow {
  name?: string;
  virtual_address?: string;
  virtual_size?: number;
  raw_pointer?: string;
  raw_size?: number;
  permissions?: string;
  flags?: string[];
}

interface PeImportFunction {
  name?: string | null;
  ordinal?: number | null;
  hint?: number | null;
  thunk_rva?: string | null;
}

interface PeImportGroup {
  dll?: string;
  functions?: PeImportFunction[];
}

interface PeExportFunction {
  name?: string | null;
  ordinal?: number;
  rva?: string;
  forwarder?: string | null;
}

interface PeTlsInfo {
  callback_count?: number;
  callbacks?: string[];
  start_address_raw_data?: string;
  address_of_callbacks?: string;
}

interface PeLoadConfig {
  size?: number;
  guard_flags?: number;
  guard_flags_names?: string[];
  guard_cf_function_count?: number;
  guard_cf_function_table?: string;
  security_cookie?: string;
}

interface PeVersionInfo {
  file_version?: string;
  product_version?: string;
  strings?: Record<string, string>;
  translations?: string[];
}

interface PeClrInfo {
  metadata_version?: string | null;
  streams?: string[];
  flags?: string;
  entry_point_token?: string;
}

interface PeCertificateInfo {
  sha256?: string;
  subject?: string;
  issuer?: string;
  not_before?: string | null;
  not_after?: string | null;
}

interface PeCertificateEntry {
  length?: number;
  revision?: number;
  certificate_type?: number;
  sha256?: string;
  certificates?: PeCertificateInfo[];
}

interface PeAuthenticode {
  offset?: string;
  size?: number;
  entries?: PeCertificateEntry[];
}

interface PeDataShape extends Record<string, unknown> {
  format?: string;
  machine?: string;
  is_dll?: boolean;
  timestamp_iso?: string | null;
  subsystem?: string;
  entry_point?: string;
  image_base?: string;
  size_of_image?: number;
  size_of_headers?: number;
  linker_version?: string;
  pdb_path?: string | null;
  counts?: Record<string, number>;
  security_flags?: Record<string, boolean>;
  sections?: PeSectionRow[];
  imports?: PeImportGroup[];
  delay_imports?: PeImportGroup[];
  exports?: { dll_name?: string | null; functions?: PeExportFunction[] };
  resources?: Record<string, unknown>[];
  tls?: PeTlsInfo | null;
  load_config?: PeLoadConfig | null;
  version_info?: PeVersionInfo | null;
  clr?: PeClrInfo | null;
  authenticode?: PeAuthenticode | null;
}

function PeData({ d }: { d: PeDataShape }) {
  const s = useConsole();
  const counts = d.counts || {};
  const flags = d.security_flags || {};
  const sections = d.sections || [];
  const imports = d.imports || [];
  const delayImports = d.delay_imports || [];
  const exportsTable = d.exports || {};
  const exportFunctions = exportsTable.functions || [];
  const resources = d.resources || [];
  const tls = d.tls || null;
  const loadConfig = d.load_config || null;
  const versionInfo = d.version_info || null;
  const clr = d.clr || null;
  const authenticode = d.authenticode || null;
  const certEntries = authenticode?.entries || [];
  const certificates = certEntries.flatMap((entry) => entry.certificates || []);
  const extRows: [string, string, boolean?][] = [];
  if (tls) {
    const callbacks = tls.callbacks || [];
    extRows.push([
      "TLS 回调",
      (tls.callback_count ?? callbacks.length) +
        " 个" +
        (callbacks.length ? " · " + callbacks.join("、") : ""),
      true,
    ]);
  }
  if (loadConfig) {
    const flags = loadConfig.guard_flags_names || [];
    extRows.push([
      "Load Config",
      "CFG 函数 " +
        (loadConfig.guard_cf_function_count ?? 0) +
        " 个" +
        (flags.length ? " · GuardFlags " + flags.join("、") : ""),
    ]);
  }
  if (versionInfo) {
    const parts = [
      versionInfo.file_version ? "文件 " + versionInfo.file_version : "",
      versionInfo.product_version ? "产品 " + versionInfo.product_version : "",
    ].filter(Boolean);
    for (const [key, value] of Object.entries(versionInfo.strings || {})) {
      parts.push(key + "=" + value);
    }
    extRows.push(["版本资源", parts.join(" · ") || "—"]);
  }
  if (clr) {
    const streams = clr.streams || [];
    extRows.push([
      ".NET CLR",
      (clr.metadata_version || "未知版本") +
        (streams.length ? " · 元数据流 " + streams.join("、") : ""),
    ]);
  }
  if (authenticode) {
    extRows.push([
      "Authenticode",
      certEntries.length +
        " 个证书表项 · " +
        certificates.length +
        " 张证书" +
        (certificates.length
          ? " · " + certificates.map((cert) => cert.subject || "—").join("；")
          : ""),
    ]);
  }
  const [sectionPage, setSectionPage] = useState(1);
  const [importPage, setImportPage] = useState(1);
  const [exportPage, setExportPage] = useState(1);
  const [resourcePage, setResourcePage] = useState(1);
  const sectionCur = clampPage(sectionPage, sections.length, DEFAULT_PAGE_SIZE);
  const importCur = clampPage(importPage, imports.length, DEFAULT_PAGE_SIZE);
  const exportCur = clampPage(exportPage, exportFunctions.length, DEFAULT_PAGE_SIZE);
  const resourceCur = clampPage(resourcePage, resources.length, DEFAULT_PAGE_SIZE);
  const sectionRows = sections.slice(
    (sectionCur - 1) * DEFAULT_PAGE_SIZE,
    sectionCur * DEFAULT_PAGE_SIZE
  );
  const importRows = imports.slice(
    (importCur - 1) * DEFAULT_PAGE_SIZE,
    importCur * DEFAULT_PAGE_SIZE
  );
  const exportRows = exportFunctions.slice(
    (exportCur - 1) * DEFAULT_PAGE_SIZE,
    exportCur * DEFAULT_PAGE_SIZE
  );
  const resourceRows = resources.slice(
    (resourceCur - 1) * DEFAULT_PAGE_SIZE,
    resourceCur * DEFAULT_PAGE_SIZE
  );
  const base = baseFileName(s.target?.name);
  const exportSectionsCsv = () =>
    downloadCsv(
      base + ".pe-sections.csv",
      ["名称", "虚拟地址", "虚拟大小", "文件偏移", "文件大小", "权限", "特性"],
      sections.map((sec) => [
        sec.name || "",
        sec.virtual_address || "",
        sec.virtual_size ?? "",
        sec.raw_pointer || "",
        sec.raw_size ?? "",
        sec.permissions || "",
        (sec.flags || []).join("、"),
      ])
    );
  const exportImportsCsv = () => {
    const rows: unknown[][] = [];
    imports.forEach((group) => {
      (group.functions || []).forEach((fn) => {
        rows.push([
          group.dll || "",
          fn.name || "ordinal_" + fn.ordinal,
          fn.ordinal ?? "",
          fn.hint ?? "",
          fn.thunk_rva || "",
        ]);
      });
    });
    downloadCsv(
      base + ".pe-imports.csv",
      ["DLL", "函数", "序号", "Hint", "Thunk RVA"],
      rows
    );
  };
  const exportExportsCsv = () =>
    downloadCsv(
      base + ".pe-exports.csv",
      ["序号", "名称", "RVA", "转发目标"],
      exportFunctions.map((fn) => [
        fn.ordinal ?? "",
        fn.name || "",
        fn.rva || "",
        fn.forwarder || "",
      ])
    );
  const exportResourcesCsv = () =>
    downloadCsv(
      base + ".pe-resources.csv",
      ["类型", "名称", "语言", "RVA", "大小"],
      resources.map((res) => [
        String(res.type ?? ""),
        String(res.name ?? ""),
        String(res.language ?? ""),
        String(res.rva ?? ""),
        String(res.size ?? ""),
      ])
    );
  const tableHead = (title: string, onExport: () => void) => (
    <div className="pe-table-head">
      <h4>{title}</h4>
      <button
        type="button"
        className="small"
        title={"导出" + title + " CSV"}
        onClick={onExport}
      >
        导出 CSV
      </button>
    </div>
  );
  const flagChip = (label: string, on?: boolean) => (
    <span className={"chip " + (on ? "ok" : "warn")} key={label}>
      {label} {on ? "已启用" : "未启用"}
    </span>
  );
  return (
    <>
      <KV
        rows={[
          ["格式", d.format],
          ["架构", d.machine],
          ["类型", d.is_dll ? "DLL" : "PE / EXE"],
          ["子系统", d.subsystem],
          ["入口点", d.entry_point, true],
          ["镜像基址", d.image_base, true],
          ["镜像大小", typeof d.size_of_image === "number" ? fmtBytes(d.size_of_image) : d.size_of_image],
          ["链接器版本", d.linker_version],
          ["编译时间", d.timestamp_iso],
          ["PDB 路径", d.pdb_path || "—", true],
        ]}
      />
      <div>
        <CountBox n={counts.sections} label="节区" />{" "}
        <CountBox n={counts.import_dlls} label="导入 DLL" />{" "}
        <CountBox n={counts.imported_functions} label="导入函数" />{" "}
        <CountBox n={counts.exported_functions} label="导出函数" />{" "}
        <CountBox n={counts.resources} label="资源" />
      </div>
      <div className="fact-row" style={{ marginTop: 10 }}>
        {flagChip("ASLR", flags.aslr)}
        {flagChip("DEP/NX", flags.dep)}
        {flagChip("CFG", flags.cfg)}
        {flagChip("High Entropy VA", flags.high_entropy_va)}
        {flagChip("数字签名", flags.signed)}
        {flagChip(".NET", flags.dotnet)}
      </div>
      {extRows.length > 0 && (
        <div style={{ marginTop: 12 }}>
          <KV rows={extRows} />
        </div>
      )}

      {tableHead("节表", exportSectionsCsv)}
      <div className="table-wrap">
        <table className="data">
          <thead>
            <tr>
              <th>名称</th>
              <th>虚拟地址</th>
              <th>虚拟大小</th>
              <th>文件偏移</th>
              <th>文件大小</th>
              <th>权限</th>
              <th>特性</th>
            </tr>
          </thead>
          <tbody>
            {sectionRows.length ? (
              sectionRows.map((sec, i) => (
                <tr key={(sectionCur - 1) * DEFAULT_PAGE_SIZE + i}>
                  <td className="mono">{sec.name || "—"}</td>
                  <td className="mono">{sec.virtual_address || "—"}</td>
                  <td>{sec.virtual_size ?? "—"}</td>
                  <td className="mono">{sec.raw_pointer || "—"}</td>
                  <td>{sec.raw_size ?? "—"}</td>
                  <td className="mono">{sec.permissions || "—"}</td>
                  <td className="wrap small">{(sec.flags || []).join("、") || "—"}</td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan={7} className="sum-empty">无节区记录</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {sections.length > 0 && (
        <Pager
          page={sectionCur}
          total={sections.length}
          label="个节区"
          onPage={setSectionPage}
        />
      )}

      {tableHead("导入表", exportImportsCsv)}
      {imports.length ? (
        <>
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>DLL</th>
                  <th>函数</th>
                </tr>
              </thead>
              <tbody>
                {importRows.map((group, i) => (
                  <tr key={(importCur - 1) * DEFAULT_PAGE_SIZE + i}>
                    <td className="mono wrap">{group.dll || "—"}</td>
                    <td className="wrap mono small">
                      {(group.functions || [])
                        .map((fn) => fn.name || ("ordinal_" + fn.ordinal))
                        .join("、") || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager
            page={importCur}
            total={imports.length}
            label="个导入 DLL"
            onPage={setImportPage}
          />
        </>
      ) : (
        <div className="note">无导入表记录。</div>
      )}

      {delayImports.length > 0 && (
        <>
          <div className="pe-table-head">
            <h4>延迟导入</h4>
            <span className="small" style={{ color: "var(--muted)" }}>
              {delayImports.length} 个 DLL
            </span>
          </div>
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>DLL</th>
                  <th>函数</th>
                </tr>
              </thead>
              <tbody>
                {delayImports.map((group, i) => (
                  <tr key={i}>
                    <td className="mono wrap">{group.dll || "—"}</td>
                    <td className="wrap mono small">
                      {(group.functions || [])
                        .map((fn) => fn.name || ("ordinal_" + fn.ordinal))
                        .join("、") || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {certificates.length > 0 && (
        <>
          <div className="pe-table-head">
            <h4>Authenticode 证书</h4>
            <span className="small" style={{ color: "var(--muted)" }}>
              {certificates.length} 张证书
            </span>
          </div>
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>主体</th>
                  <th>签发者</th>
                  <th>有效期</th>
                  <th>SHA-256</th>
                </tr>
              </thead>
              <tbody>
                {certificates.map((cert, i) => (
                  <tr key={i}>
                    <td className="wrap">{cert.subject || "—"}</td>
                    <td className="wrap">{cert.issuer || "—"}</td>
                    <td className="wrap small">
                      {(cert.not_before || "—") + " ~ " + (cert.not_after || "—")}
                    </td>
                    <td className="mono wrap small">{cert.sha256 || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {tableHead(
        exportsTable.dll_name ? "导出表 · " + exportsTable.dll_name : "导出表",
        exportExportsCsv
      )}
      {exportFunctions.length ? (
        <>
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>序号</th>
                  <th>名称</th>
                  <th>RVA</th>
                  <th>转发目标</th>
                </tr>
              </thead>
              <tbody>
                {exportRows.map((fn, i) => (
                  <tr key={(exportCur - 1) * DEFAULT_PAGE_SIZE + i}>
                    <td className="mono">{fn.ordinal ?? "—"}</td>
                    <td className="mono wrap">{fn.name || "—"}</td>
                    <td className="mono">{fn.rva || "—"}</td>
                    <td className="mono wrap">{fn.forwarder || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager
            page={exportCur}
            total={exportFunctions.length}
            label="个导出函数"
            onPage={setExportPage}
          />
        </>
      ) : (
        <div className="note">无导出函数。</div>
      )}

      {resources.length > 0 && (
        <>
          {tableHead("资源", exportResourcesCsv)}
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>类型</th>
                  <th>名称</th>
                  <th>语言</th>
                  <th>RVA</th>
                  <th>大小</th>
                </tr>
              </thead>
              <tbody>
                {resourceRows.map((res, i) => (
                  <tr key={(resourceCur - 1) * DEFAULT_PAGE_SIZE + i}>
                    <td className="mono">{String(res.type ?? "—")}</td>
                    <td className="mono">{String(res.name ?? "—")}</td>
                    <td className="mono">{String(res.language ?? "—")}</td>
                    <td className="mono">{String(res.rva ?? "—")}</td>
                    <td>{String(res.size ?? "—")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager
            page={resourceCur}
            total={resources.length}
            label="个资源"
            onPage={setResourcePage}
          />
        </>
      )}
    </>
  );
}

function RiskData({ d }: { d: Record<string, unknown> }) {
  const sev = (d.counts_by_severity || {}) as Record<string, number>;
  const sevChips = Object.keys(sev)
    .sort((a, b) => sevRank(b) - sevRank(a))
    .map((s) => (
      <span className={"sev-badge " + s} key={s}>
        {SEV_LABEL[s] || s} × {sev[s]}
      </span>
    ));
  const level = String(d.risk_level || "");
  const ind = (d.string_indicators || {}) as Record<string, number>;
  return (
    <>
      <div className="fact-row" style={{ marginTop: 0 }}>
        <span className={"chip " + (RISK_LEVEL[level] || "info")}>
          {RISK_LABEL[level] || level}（{String(d.risk_score)} 分）
        </span>
        <span className="chip info">
          去重后 {String(d.unique_finding_count)} / 原 {String(d.finding_count)}
        </span>
      </div>
      <div className="fact-row" style={{ marginTop: 8 }}>
        {sevChips.length ? sevChips : <span className="chip ok">无分析器发现项</span>}
      </div>
      <div className="fact-row" style={{ marginTop: 8 }}>
        <span className="small" style={{ color: "var(--muted)" }}>
          字符串指标：URL × {String(ind.url_count)}（{String(ind.url_score)}分）、敏感 ×{" "}
          {String(ind.sensitive_count)}（{String(ind.sensitive_score)}分）、Base64 ×{" "}
          {String(ind.base64_count)}（{String(ind.base64_score)}分）
        </span>
      </div>
    </>
  );
}

function GenericData({ d }: { d: Record<string, unknown> }) {
  const entries = Object.keys(d || {}).map((k) => [k, d[k]] as [string, unknown]);
  if (!entries.length) return <div className="note">该分析器没有返回数据字段。</div>;
  const rows: KVRow[] = entries.map((e) => {
    const complex = e[1] !== null && typeof e[1] === "object";
    const label = fieldLabel(e[0]);
    return [label.text, e[1], false, complex, e[0]];
  });
  return <KV rows={rows} />;
}

function AnalyzerBody({ id, data }: { id: string; data: Record<string, unknown> }) {
  if (id === "basic.file") return <FileData d={data} />;
  if (id === "basic.pe") return <PeData d={data as PeDataShape} />;
  if (id === "basic.elf") return <ElfData d={data} />;
  if (id === "basic.symbols") return <SymbolsData d={data as SymbolsData} />;
  if (id === "basic.jni") return <JniData d={data} />;
  if (id === "basic.dwarf") return <DwarfData d={data} />;
  if (id === "advanced.strings") return <StringsData d={data as StringsData} />;
  if (id === "security.dangerous-api") return <DangerousApiData d={data} />;
  if (id === "security.hardening")
    return <div className="note">加固结论见「概览」Tab 的发现项汇总。</div>;
  if (id === "security.risk") return <RiskData d={data} />;
  return <GenericData d={data} />;
}

function DiagnosticLine({ d }: { d: Diagnostic }) {
  return (
    <div className={"diag " + (d.level || "")}>
      <span className="code">{d.code}</span>
      <span>{diagCnMessage(d)}</span>
      {d.analyzer_id && (
        <span style={{ color: "var(--muted)", fontFamily: "var(--mono)", fontSize: 11.5 }}>
          {d.analyzer_id}
        </span>
      )}
    </div>
  );
}


function AnalyzerDiagnostics({ diagnostics }: { diagnostics: Diagnostic[] }) {
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [diagnostics]);
  const cur = clampPage(page, diagnostics.length, DEFAULT_PAGE_SIZE);
  const start = (cur - 1) * DEFAULT_PAGE_SIZE;
  const rows = diagnostics.slice(start, start + DEFAULT_PAGE_SIZE);
  return (
    <>
      {rows.map((d, i) => (
        <DiagnosticLine d={d} key={start + i} />
      ))}
      <Pager
        page={cur}
        total={diagnostics.length}
        label="条诊断"
        onPage={setPage}
      />
    </>
  );
}

export function AnalyzerPanel({
  id,
  result,
  active,
  name,
}: {
  id: string;
  result: AnalyzerResult;
  active: boolean;
  name: string;
}) {
  const data = (result.data || {}) as Record<string, unknown>;
  const meta = CAP_META[id] || null;
  const diags = result.diagnostics || [];
  const [textOpen, setTextOpen] = useState(() => {
    const saved = readStoredRecord(RESULT_TEXT_OPEN_KEY);
    return id in saved ? saved[id] : true;
  });
  return (
    <div className={"tab-panel" + (active ? " active" : "")} data-tab={id} data-kind="analyzer" role="tabpanel">
      <div className="panel-head">
        <b>{name}</b>
        <span className="cap-id">{id}</span>
        <span className={"chip " + statusClass(result.status)}>
          {(STATUS_LABEL[result.status || ""] || ["未知"])[0]}
        </span>
        {result.cache_hit && <span className="chip info">缓存命中</span>}
      </div>
      {meta?.desc && <p className="panel-desc">{meta.desc}</p>}
      <AnalyzerBody id={id} data={data} />
      {result.text && (
        <details
          className="text-block"
          open={textOpen}
          onToggle={(e) => {
            const open = e.currentTarget.open;
            setTextOpen(open);
            const saved = readStoredRecord(RESULT_TEXT_OPEN_KEY);
            writeStoredRecord(RESULT_TEXT_OPEN_KEY, { ...saved, [id]: open });
          }}
        >
          <summary>
            文本化结果<span className="len">{fmtCount(result.text.length)} 字符</span>
          </summary>
          <pre className="text-pre">{result.text}</pre>
        </details>
      )}
      {diags.length > 0 && (
        <div style={{ marginTop: 10 }}>
          <AnalyzerDiagnostics diagnostics={diags} />
        </div>
      )}
    </div>
  );
}
