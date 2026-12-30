import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useConsole } from "../state";
import { CopyButton, KV, Pager, SearchInput, type KVRow } from "../components/common";
import {
  CAP_GROUPS,
  CAP_META,
  CONF_LABEL,
  RISK_LABEL,
  RISK_LEVEL,
  SEV_LABEL,
  STATUS_LABEL,
  diagCnMessage,
  findingCnMessage,
  fieldLabel,
  groupOf,
} from "../shared/meta";
import {
  baseFileName,
  DEFAULT_PAGE_SIZE,
  clampPage,
  copyText,
  downloadCsv,
  fmtBytes,
  fmtCount,
  fmtMs,
  fmtTime,
  sevRank,
  statusClass,
  triggerDownload,
} from "../shared/format";
import { buildHtmlReport, buildMarkdown, reportBaseName } from "../shared/report";
import type {
  AnalyzeResponse,
  AnalyzerResult,
  Diagnostic,
  Finding,
  ScanResult,
  SymbolFunction,
} from "../shared/types";

/* ================= empty / progress ================= */

function EmptyState({ kind, message }: { kind: string; message?: string }) {
  const s = useConsole();
  const cfg =
    kind === "running"
      ? { title: "正在分析，请稍候…", hint: "分析在本机 Python 实算，结果出来后按分析器分 Tab 展示。", cls: "" }
      : kind === "error"
      ? { title: "分析未完成", hint: "", cls: " es-error" }
      : kind === "notice"
      ? { title: "已停止本次分析", hint: "服务端子进程已终止，可重新选择能力后再次运行。", cls: " es-notice" }
      : {
          title: "还没有分析结果",
          hint: "进入「项目管理」的项目详情，创建任务（选择目标文件和分析能力）并运行。",
          cls: "",
        };
  return (
    <div id="empty-state" className={cfg.cls.trim() || undefined}>
      <div className="es-title">{cfg.title}</div>
      <div className="es-hint">
        {message ? message : cfg.hint}
        {message && cfg.hint ? (
          <>
            <br />
            {cfg.hint}
          </>
        ) : null}
      </div>
      <div className="es-back">
        <button className="small" type="button" onClick={() => s.setView("config")}>
          返回项目管理
        </button>
      </div>
    </div>
  );
}

/* ================= result summary ================= */

function CopyIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="9" y="9" width="11" height="11" rx="2" />
      <path d="M5 15V5a2 2 0 0 1 2-2h8" />
    </svg>
  );
}

function CheckIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M20 6 9 17l-5-5" />
    </svg>
  );
}

function SummaryPanel({ scan }: { scan: ScanResult }) {
  const s = useConsole();
  const [cmdCopied, setCmdCopied] = useState(false);
  const command = (s.response?.command || []).join(" ");
  const findings = (scan.findings || []).slice().sort((a, b) => sevRank(b.severity) - sevRank(a.severity));
  const diagnostics = scan.diagnostics || [];
  const target = scan.target || {};
  const rows: [string, string, string?, boolean?][] = [
    ["所属项目", s.summaryProjectName || "—"],
    ["所属任务", s.summaryTaskName || "—"],
    ["被测目标", target.path || "—", "mono"],
    ["运行时间", fmtTime(scan.started_at)],
    ["测试时长", fmtMs(scan.duration_ms)],
    ["等价命令", command, "cmd"],
    ["SHA-256", target.sha256 || "—", "mono"],
  ];
  const cur = s.currentRun;

  const exportReport = (kind: "md" | "html") => {
    if (!s.response) return;
    const base = reportBaseName(s.response) + ".report." + kind;
    if (kind === "md") {
      triggerDownload(
        new Blob([buildMarkdown(s.response)], { type: "text/markdown;charset=utf-8" }),
        base
      );
    } else {
      triggerDownload(
        new Blob([buildHtmlReport(s.response)], { type: "text/html;charset=utf-8" }),
        base
      );
    }
  };
  if (cur) {
    const capList = cur.capabilities || [];
    const groupedCaps = CAP_GROUPS.map((group) => {
      const items = capList.filter((id) => groupOf(id) === group.key);
      if (!items.length) return "";
      const names = items.map((id) => CAP_META[id]?.name || id);
      return group.name + "：" + names.join("、");
    }).filter(Boolean);
    const modeText =
      cur.mode === "scan"
        ? "全量分析（basic + advanced + security）"
        : groupedCaps.length
        ? groupedCaps.join("\n")
        : cur.modules || "—";
    rows.push(["实例", "第 " + cur.seq + " 次运行" + (cur.status === "success" ? "（成功）" : cur.status === "running" ? "（运行中）" : "（失败）")]);
    rows.push(["分析项", modeText]);
    rows.push(["分析器数", String(cur.analyzer_count) + " 个"]);
    rows.push(["发现项", String(cur.finding_count) + " 项"]);
    if (typeof cur.exit_code === "number") rows.push(["退出码", String(cur.exit_code)]);
    if (cur.error_message) rows.push(["失败原因", cur.error_message, "", true]);
  }

  return (
    <div className="tab-panel active" id="panel-summary" data-tab="summary">
      <div className="sum-section">
        <div className="ss-head">
          <h2>任务概览</h2>
          <span className="ss-sub">本次任务的基本信息与被测目标。</span>
          <span className="ss-actions">
            {cur && (
              <button
                type="button"
                className="small"
                disabled={s.taskRunBusy}
                title="按同一配置再跑一次，生成新的运行实例"
                onClick={() => void s.runTaskById(Number(cur.task_id))}
              >
                ↻ 重新运行
              </button>
            )}
            <button
              type="button"
              className="small"
              title="导出 Markdown 报告文件"
              onClick={() => exportReport("md")}
            >
              导出 Markdown
            </button>
            <button
              type="button"
              className="small"
              title="导出可离线打开的 HTML 报告文件"
              onClick={() => exportReport("html")}
            >
              导出 HTML
            </button>
          </span>
        </div>
        <div className="kv" id="summary-task-kv">
          {rows.map((r) => (
            <div key={r[0]}>
              <span className="k">{r[0]}</span>
              <span
                className={"v " + (r[2] || "") + (r[0] === "分析项" ? " pre-line" : "")}
                style={r[3] ? { color: "var(--fail)" } : undefined}
              >
                {r[0] === "等价命令" && command ? (
                  <span className="cmd-copy-wrap">
                    <span className="cmd-text">{r[1]}</span>
                    <button
                      type="button"
                      className={"icon-btn copy-cmd-btn" + (cmdCopied ? " is-copied" : "")}
                      title={cmdCopied ? "已复制" : "复制命令"}
                      aria-label={cmdCopied ? "已复制" : "复制命令"}
                      onClick={() =>
                        copyText(command, null, (ok) => {
                          if (!ok) return;
                          setCmdCopied(true);
                          window.setTimeout(() => setCmdCopied(false), 1500);
                        })
                      }
                    >
                      {cmdCopied ? <CheckIcon /> : <CopyIcon />}
                    </button>
                  </span>
                ) : r[0] === "SHA-256" && target.sha256 ? (
                  <span className="cmd-copy-wrap">
                    <span className="cmd-text">{r[1]}</span>
                    <CopyButton text={String(target.sha256)} label="复制 SHA-256" />
                  </span>
                ) : r[0] === "被测目标" && target.path ? (
                  <span className="cmd-copy-wrap">
                    <span className="cmd-text">{r[1]}</span>
                    <CopyButton text={String(target.path)} label="复制目标路径" />
                  </span>
                ) : (
                  r[1]
                )}
              </span>
            </div>
          ))}
        </div>
      </div>

      <FindingsTable findings={findings} />
      <DiagnosticsTable diagnostics={diagnostics} />
    </div>
  );
}


function FindingsTable({ findings }: { findings: Finding[] }) {
  const s = useConsole();
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [findings]);
  const pages = Math.max(1, Math.ceil(findings.length / DEFAULT_PAGE_SIZE));
  const cur = Math.min(Math.max(1, page), pages);
  const rows = findings.slice((cur - 1) * DEFAULT_PAGE_SIZE, cur * DEFAULT_PAGE_SIZE);

  const exportCsv = () => {
    const result = s.response?.payload?.result;
    if (!result) return;
    downloadCsv(
      baseFileName(s.target?.name) + ".findings.csv",
      ["严重程度", "标题", "规则", "置信度", "说明", "修复建议"],
      (result.findings || []).slice().sort((a, b) => sevRank(b.severity) - sevRank(a.severity)).map((f) => [
        SEV_LABEL[f.severity || ""] || f.severity,
        f.title,
        f.rule_id,
        f.confidence,
        findingCnMessage(f),
        f.remediation || "",
      ])
    );
  };

  return (
    <div className="sum-section">
      <div className="ss-head">
        <h2>发现项</h2>
        <span className="ss-sub">
          按危险等级由高到低排列，共 <span id="summary-finding-total">{findings.length}</span> 条。
        </span>
        <span className="ss-actions">
          <button className="small" type="button" onClick={exportCsv}>
            导出 CSV
          </button>
        </span>
      </div>
      <div className="tbl-wrap">
        <table className="tbl">
          <thead>
            <tr>
              <th>#</th>
              <th>发现 ID</th>
              <th>发现描述</th>
              <th>置信度</th>
              <th>危险等级</th>
              <th>修复建议</th>
            </tr>
          </thead>
          <tbody id="summary-finding-body">
            {rows.length ? (
              rows.map((f, i) => {
                const sev = f.severity || "info";
                const conf = f.confidence || "low";
                return (
                  <tr key={(f.rule_id || "") + i}>
                    <td className="num">{(cur - 1) * DEFAULT_PAGE_SIZE + i + 1}</td>
                    <td className="id">{f.rule_id || "—"}</td>
                    <td className="desc">{findingCnMessage(f)}</td>
                    <td>
                      <span className={"chip " + conf}>{CONF_LABEL[conf] || conf}</span>
                    </td>
                    <td>
                      <span className={"chip " + sev}>{SEV_LABEL[sev] || sev}</span>
                    </td>
                    <td className="desc">
                      {f.remediation && f.remediation !== "None" ? (
                        f.remediation
                      ) : (
                        <span style={{ color: "var(--muted)" }}>—</span>
                      )}
                    </td>
                  </tr>
                );
              })
            ) : (
              <tr>
                <td colSpan={6} className="sum-empty">
                  本次任务没有发现项。
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {findings.length > 0 && (
        <Pager
          page={cur}
          total={findings.length}
          label="条发现项"
          onPage={setPage}
        />
      )}
    </div>
  );
}


function DiagnosticsTable({ diagnostics }: { diagnostics: Diagnostic[] }) {
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [diagnostics]);
  const pages = Math.max(1, Math.ceil(diagnostics.length / DEFAULT_PAGE_SIZE));
  const cur = Math.min(Math.max(1, page), pages);
  const rows = diagnostics.slice((cur - 1) * DEFAULT_PAGE_SIZE, cur * DEFAULT_PAGE_SIZE);

  return (
    <div className="sum-section">
      <div className="ss-head">
        <h2>诊断信息</h2>
        <span className="ss-sub">
          分析过程中产生的提示与告警，共 <span id="summary-diag-total">{diagnostics.length}</span> 条。
        </span>
      </div>
      <div className="tbl-wrap">
        <table className="tbl">
          <thead>
            <tr>
              <th>#</th>
              <th>级别</th>
              <th>诊断代码</th>
              <th>所属分析器</th>
              <th>诊断说明</th>
            </tr>
          </thead>
          <tbody id="summary-diag-body">
            {rows.length ? (
              rows.map((d, i) => {
                const cls =
                  ({ error: "fail", warning: "warn", info: "info" } as Record<string, string>)[
                    d.level || ""
                  ] || "info";
                const lvlText =
                  ({ error: "错误", warning: "警告", info: "提示" } as Record<string, string>)[
                    d.level || ""
                  ] ||
                  d.level ||
                  "提示";
                return (
                  <tr key={i}>
                    <td className="num">{(cur - 1) * DEFAULT_PAGE_SIZE + i + 1}</td>
                    <td>
                      <span className={"chip " + cls}>{lvlText}</span>
                    </td>
                    <td className="id">{d.code || "—"}</td>
                    <td className="mono">{d.analyzer_id || "—"}</td>
                    <td className="desc">{diagCnMessage(d)}</td>
                  </tr>
                );
              })
            ) : (
              <tr>
                <td colSpan={5} className="sum-empty">
                  本次任务没有诊断信息。
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {diagnostics.length > 0 && (
        <Pager
          page={cur}
          total={diagnostics.length}
          label="条诊断"
          onPage={setPage}
        />
      )}
    </div>
  );
}

/* ================= raw panel ================= */

function RawPanel({ response }: { response: AnalyzeResponse }) {
  const s = useConsole();
  const report = response.report;
  const text = JSON.stringify(response, null, 2);

  const downloadJson = () => {
    if (report && report.url) {
      const a = document.createElement("a");
      a.href = report.url;
      a.download = report.name || "analysis.json";
      document.body.appendChild(a);
      a.click();
      a.remove();
      return;
    }
    const blob = new Blob([text], { type: "application/json" });
    triggerDownload(blob, baseFileName(s.target?.name) + ".soinsight.json");
  };

  return (
    <div className="tab-panel active" id="panel-raw" data-tab="raw">
      <div className="raw-actions">
        <button className="small" type="button" onClick={downloadJson}>
          下载 JSON
        </button>
        <button
          className="small"
          type="button"
          onClick={() => {
            const result = response.payload?.result;
            if (!result) return;
            downloadCsv(
              baseFileName(s.target?.name) + ".findings.csv",
              ["严重程度", "标题", "规则", "置信度", "说明", "修复建议"],
              (result.findings || [])
                .slice()
                .sort((a, b) => sevRank(b.severity) - sevRank(a.severity))
                .map((f) => [
                  SEV_LABEL[f.severity || ""] || f.severity,
                  f.title,
                  f.rule_id,
                  f.confidence,
                  f.message,
                  f.remediation || "",
                ])
            );
          }}
        >
          导出发现项 CSV
        </button>
      </div>
      <div id="raw-info">
        {report && report.path ? (
          <>
            <div className="raw-path">
              <div className="raw-path-k">分析结果文件</div>
              <div className="raw-path-v mono">{report.path}</div>
              <div className="raw-path-meta">
                {fmtBytes(report.size)} ·{" "}
                <a href={report.url} download={report.name}>
                  下载 {report.name}
                </a>
              </div>
            </div>
            <p className="hint" style={{ marginTop: 10 }}>
              结果 JSON 已由服务端保存到上述路径，页面不再内联渲染（完整扫描可达数 MB）。
              分析器明细见左侧各 Tab。
            </p>
          </>
        ) : (
          <div className="raw-path">
            <div className="raw-path-k">分析结果</div>
            <div className="raw-path-v">服务端未返回文件路径，可直接下载本次结果</div>
            <div className="raw-path-meta">约 {fmtBytes(text.length)}</div>
          </div>
        )}
      </div>
    </div>
  );
}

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
  exports?: { dll_name?: string | null; functions?: PeExportFunction[] };
  resources?: Record<string, unknown>[];
}

function PeData({ d }: { d: PeDataShape }) {
  const s = useConsole();
  const counts = d.counts || {};
  const flags = d.security_flags || {};
  const sections = d.sections || [];
  const imports = d.imports || [];
  const exportsTable = d.exports || {};
  const exportFunctions = exportsTable.functions || [];
  const resources = d.resources || [];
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

function AnalyzerPanel({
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
        <details className="text-block" open>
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

function capabilityName(id: string, catalog?: Record<string, { name: string }>): string {
  const remote = catalog && catalog[id];
  const local = CAP_META[id];
  return (remote && remote.name) || (local && local.name) || id;
}

function resultGroupsFor(ids: string[]) {
  const seen: Record<string, boolean> = {};
  const groups: string[] = [];
  ids.forEach((id) => {
    const key = groupOf(id);
    if (seen[key]) return;
    seen[key] = true;
    groups.push(key);
  });
  return groups.map((key) => CAP_GROUPS.filter((g) => g.key === key)[0] || { key, name: key || "其他", open: false });
}

/* ================= batch ================= */


function BatchResults({ data }: { data: AnalyzeResponse }) {
  const payload = data.payload || {};
  const summary = payload.summary || {};
  const rawDocuments = payload.results;
  const documents = rawDocuments || {};
  const paths = Object.keys(documents);
  const rawFailed = summary.failed;
  const failedPaths = rawFailed || [];
  const exitOk = data.exit_code === 0;
  const [pathPage, setPathPage] = useState(1);
  const [failedPage, setFailedPage] = useState(1);
  useEffect(() => setPathPage(1), [rawDocuments]);
  useEffect(() => setFailedPage(1), [rawFailed]);
  const pathCur = clampPage(pathPage, paths.length, DEFAULT_PAGE_SIZE);
  const pathStart = (pathCur - 1) * DEFAULT_PAGE_SIZE;
  const visiblePaths = paths.slice(pathStart, pathStart + DEFAULT_PAGE_SIZE);
  const failedCur = clampPage(failedPage, failedPaths.length, DEFAULT_PAGE_SIZE);
  const failedStart = (failedCur - 1) * DEFAULT_PAGE_SIZE;
  const visibleFailed = failedPaths.slice(failedStart, failedStart + DEFAULT_PAGE_SIZE);
  return (
    <>
      <div className="result-meta">
        <span className={"chip " + (exitOk ? "ok" : "warn")}>退出码 {data.exit_code}</span>
        <span className="chip info">目标 {summary.target_count || paths.length} 个</span>
        <span className="chip info">完成 {summary.completed_count || paths.length} 个</span>
        <span className={"chip " + (summary.failed_count ? "warn" : "ok")}>
          失败 {summary.failed_count || 0} 个
        </span>
        <span className="chip info">发现项 {summary.finding_count || 0} 条</span>
        <div className="meta-line">
          <span className="meta-label">等价命令：</span>
          <code className="cmd">{(data.command || []).join(" ")}</code>
          <button
            className="small"
            onClick={(e) => copyText((data.command || []).join(" "), e.currentTarget)}
          >
            复制命令
          </button>
        </div>
      </div>
      {failedPaths.length ? (
        <div className="notice">
          <b>失败的目标：</b>
          <br />
          {visibleFailed.map((p, i) => (
            <span key={failedStart + i}>
              {p}
              <br />
            </span>
          ))}
          <Pager
            page={failedCur}
            total={failedPaths.length}
            label="个失败目标"
            onPage={setFailedPage}
          />
        </div>
      ) : null}
      <div className="panel">
        <h3>逐目标结果</h3>
        {visiblePaths.map((path) => {
          const scan = documents[path] || ({} as ScanResult);
          const findings = (scan.findings || []).length;
          const analyzers = Object.keys(scan.results || {}).length;
          return (
            <div className="meta-line" key={path}>
              <code className="cmd">{path}</code>
              <span className="chip info">{analyzers} 个分析器</span>
              <span className={"chip " + (findings ? "warn" : "ok")}>{findings} 条发现项</span>
            </div>
          );
        })}
        {paths.length > 0 && (
          <Pager
            page={pathCur}
            total={paths.length}
            label="个目标"
            onPage={setPathPage}
          />
        )}
      </div>
    </>
  );
}

/* ================= main results ================= */

function ResultBody({ response }: { response: AnalyzeResponse }) {
  const s = useConsole();
  const scan = response.payload?.result || {};
  const results = scan.results || {};
  const order =
    scan.resolved_analyzers && scan.resolved_analyzers.length
      ? scan.resolved_analyzers
      : Object.keys(results);
  const ids = order.filter((id) => results[id]);
  const activeTab = s.activeTab === "summary" || s.activeTab === "raw" || ids.indexOf(s.activeTab) >= 0
    ? s.activeTab
    : "summary";
  const tabOrder = ["summary", ...ids, "raw"];
  const [tabQuery, setTabQuery] = useState("");
  const [groupOpen, setGroupOpen] = useState<Record<string, boolean>>({});
  const q = tabQuery.trim().toLowerCase();
  const visibleIds = q
    ? ids.filter((id) => (capabilityName(id, s.catalogMeta) + " " + id).toLowerCase().indexOf(q) >= 0)
    : ids;
  const visibleGroups = resultGroupsFor(visibleIds);
  const groupIsOpen = (g: { key: string; open: boolean }) =>
    q ? true : g.key in groupOpen ? !!groupOpen[g.key] : !!g.open;
  const allOpen = visibleGroups.every((g) => groupIsOpen(g));
  const setAllOpen = (open: boolean) => {
    const next: Record<string, boolean> = {};
    visibleGroups.forEach((g) => (next[g.key] = open));
    setGroupOpen(next);
  };
  const tabsRef = useRef<HTMLDivElement>(null);
  const layoutRef = useRef<HTMLDivElement>(null);
  const panelsRef = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    const layout = layoutRef.current;
    if (!layout) return;
    const stage = layout.closest(".stage");
    const fit = () => {
      if (window.matchMedia("(max-width: 860px)").matches) {
        layout.classList.remove("is-fitted");
        layout.style.removeProperty("height");
        stage?.classList.remove("has-fitted-results");
        return;
      }
      const footer = document.querySelector("footer");
      const footerHeight = footer ? footer.getBoundingClientRect().height : 0;
      const top = layout.getBoundingClientRect().top;
      const available = Math.max(320, Math.floor(window.innerHeight - top - footerHeight - 16));
      layout.style.height = available + "px";
      layout.classList.add("is-fitted");
      stage?.classList.add("has-fitted-results");
    };
    fit();
    window.addEventListener("resize", fit);
    return () => {
      window.removeEventListener("resize", fit);
      stage?.classList.remove("has-fitted-results");
    };
  }, [s.currentRun]);

  useEffect(() => {
    const el = tabsRef.current?.querySelector(".tab.active");
    if (el && "scrollIntoView" in el) {
      try {
        (el as HTMLElement).scrollIntoView({ behavior: "smooth", block: "nearest", inline: "nearest" });
      } catch {
        (el as HTMLElement).scrollIntoView();
      }
    }
    if (panelsRef.current) panelsRef.current.scrollTop = 0;
  }, [activeTab]);

  return (
    <>
      {s.currentRun && (
        <div className="proj-topbar">
          <nav className="breadcrumb" aria-label="层级导航">
            <button type="button" className="crumb" onClick={s.backToProjects}>
              项目管理
            </button>
            <span className="crumb-sep">/</span>
            <button
              type="button"
              className="crumb"
              onClick={() => s.openProjectDetail(Number(s.currentRun!.project_id))}
            >
              {s.currentRun.project_name || "项目"}
            </button>
            <span className="crumb-sep">/</span>
            <button
              type="button"
              className="crumb"
              onClick={() => void s.openTaskDetail(Number(s.currentRun!.task_id))}
            >
              {s.currentRun.task_name || "任务"}
            </button>
            <span className="crumb-sep">/</span>
            <span className="crumb current">实例 {s.currentRun.seq}</span>
          </nav>
        </div>
      )}
      <div id="result-body">
        <div className="result-layout" ref={layoutRef}>
          <div className="tabs-wrap">
            <div className="tabs-toolbar">
              <SearchInput
                className="tab-search"
                aria-label="搜索分析器"
                placeholder="搜索分析器名称 / ID…"
                spellCheck={false}
                value={tabQuery}
                onValueChange={setTabQuery}
              />
              {visibleGroups.length > 1 && (
                <button
                  type="button"
                  className="small"
                  onClick={() => setAllOpen(!allOpen)}
                >
                  {allOpen ? "全部折叠" : "全部展开"}
                </button>
              )}
            </div>
            <div
              className="tabs"
              id="result-tabs"
              role="tablist"
              ref={tabsRef}
              onKeyDown={(e) => {
                if (e.key !== "ArrowUp" && e.key !== "ArrowDown") return;
                e.preventDefault();
                const delta = e.key === "ArrowDown" ? 1 : -1;
                const cur = tabOrder.indexOf(activeTab);
                const next = Math.min(
                  tabOrder.length - 1,
                  Math.max(0, (cur < 0 ? 0 : cur) + delta)
                );
                s.setActiveTab(tabOrder[next]);
              }}
            >
              <button
                type="button"
                className={"tab" + (activeTab === "summary" ? " active" : "")}
                role="tab"
                aria-selected={activeTab === "summary"}
                tabIndex={activeTab === "summary" ? 0 : -1}
                onClick={() => s.setActiveTab("summary")}
              >
                <span className="label">概览</span>
              </button>
              {visibleGroups.map((group) => {
                const items = visibleIds.filter((id) => groupOf(id) === group.key);
                return (
                  <details
                    className="result-group"
                    key={group.key}
                    open={groupIsOpen(group)}
                    onToggle={(e) => {
                      const el = e.currentTarget;
                      setGroupOpen((prev) => {
                        const cur = group.key in prev ? !!prev[group.key] : !!group.open;
                        if (cur === el.open) return prev;
                        return { ...prev, [group.key]: el.open };
                      });
                    }}
                  >
                    <summary>
                      <span className="rgg-name">{group.name}</span>
                      <span className="rgg-count">{items.length}</span>
                    </summary>
                    <div className="result-group-body">
                      {items.map((id) => {
                        const r = results[id] || {};
                        return (
                          <button
                            type="button"
                            className={"tab" + (activeTab === id ? " active" : "")}
                            role="tab"
                            aria-selected={activeTab === id}
                            tabIndex={activeTab === id ? 0 : -1}
                            title={id}
                            key={id}
                            onClick={() => s.setActiveTab(id)}
                          >
                            <span className="label">{capabilityName(id, s.catalogMeta)}</span>
                            <span className="id">{id}</span>
                            {typeof r.duration_ms === "number" && (
                              <span className="dur">{fmtMs(r.duration_ms)}</span>
                            )}
                          </button>
                        );
                      })}
                    </div>
                  </details>
                );
              })}
              {q && !visibleIds.length ? (
                <div className="tab-no-hit">没有匹配「{tabQuery}」的分析器</div>
              ) : null}
              <button
                type="button"
                className={"tab" + (activeTab === "raw" ? " active" : "")}
                role="tab"
                aria-selected={activeTab === "raw"}
                tabIndex={activeTab === "raw" ? 0 : -1}
                onClick={() => s.setActiveTab("raw")}
              >
                <span className="label">原始 JSON</span>
              </button>
            </div>
          </div>
          <div className="tab-panels" id="result-panels" ref={panelsRef}>
            {activeTab === "summary" ? (
              <SummaryPanel scan={scan} />
            ) : null}
            {ids.map((id) => (
              <AnalyzerPanel
                key={id}
                id={id}
                result={results[id] || {}}
                active={activeTab === id}
                name={capabilityName(id, s.catalogMeta)}
              />
            ))}
            {activeTab === "raw" ? <RawPanel response={response} /> : null}
          </div>
        </div>
      </div>
    </>
  );
}

export function ResultsView() {
  const s = useConsole();
  const progress = s.progress;

  return (
    <section className="view active" data-view="results">
      {s.running && progress && (
        <div id="progress-card">
          <div className="pc-head">
            <span className="spinner on" />
            <span className="pc-title">正在分析…</span>
            <button className="small" type="button" onClick={() => void s.cancelRun()}>
              {s.cancelling ? "正在停止…" : "■ 停止"}
            </button>
          </div>
          <div className="pc-target">
            {progress.targetName}
            {progress.targetSize != null ? "（" + fmtBytes(progress.targetSize) + "）" : ""}
          </div>
          <div className="pc-meta">
            <span>
              已用 {s.elapsed.toFixed(1)} s / 上限 {s.health?.analysis_timeout_seconds || 180} s
            </span>
            <span>{progress.stage}</span>
          </div>
        </div>
      )}

      <section id="results">
        {s.response && s.response.payload ? (
          s.response.payload.summary ? (
            <BatchResults data={s.response} />
          ) : s.response.payload.result ? (
            <ResultBody response={s.response} />
          ) : s.emptyState ? (
            <EmptyState kind={s.emptyState.kind} message={s.emptyState.message} />
          ) : (
            <EmptyState kind="error" message={s.response.error || "服务未返回分析结果。"} />
          )
        ) : s.emptyState ? (
          <EmptyState kind={s.emptyState.kind} message={s.emptyState.message} />
        ) : (
          <EmptyState kind="idle" />
        )}
      </section>
    </section>
  );
}
