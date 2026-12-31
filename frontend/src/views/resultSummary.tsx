import { useEffect, useState } from "react";
import { useConsole } from "../state";
import { CopyButton, KV, Pager, type KVRow } from "../components/common";
import {
  CAP_GROUPS,
  CAP_META,
  CONF_LABEL,
  SEV_LABEL,
  diagCnMessage,
  findingCnMessage,
  groupOf,
} from "../shared/meta";
import {
  DEFAULT_PAGE_SIZE,
  baseFileName,
  clampPage,
  copyText,
  downloadCsv,
  fmtBytes,
  fmtCount,
  fmtMs,
  fmtTime,
  sevRank,
  triggerDownload,
} from "../shared/format";
import type {
  AnalyzeResponse,
  Diagnostic,
  Finding,
  ScanResult,
} from "../shared/types";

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

export function SummaryPanel({
  scan,
  response,
  onExportReport,
  exporting,
}: {
  scan: ScanResult;
  response: AnalyzeResponse;
  onExportReport: (kind: "md" | "html") => void;
  exporting?: boolean;
}) {
  const s = useConsole();
  const [cmdCopied, setCmdCopied] = useState(false);
  const command = (response.command || []).join(" ");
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
              disabled={exporting}
              onClick={() => onExportReport("md")}
            >
              导出 Markdown
            </button>
            <button
              type="button"
              className="small"
              title="导出可离线打开的 HTML 报告文件"
              disabled={exporting}
              onClick={() => onExportReport("html")}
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

      <FindingsTable findings={findings} scan={scan} targetName={target.path || target.name} />
      <DiagnosticsTable diagnostics={diagnostics} />
    </div>
  );
}


function FindingsTable({
  findings,
  scan,
  targetName,
}: {
  findings: Finding[];
  scan: ScanResult;
  targetName?: string;
}) {
  const s = useConsole();
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [findings]);
  const pages = Math.max(1, Math.ceil(findings.length / DEFAULT_PAGE_SIZE));
  const cur = Math.min(Math.max(1, page), pages);
  const rows = findings.slice((cur - 1) * DEFAULT_PAGE_SIZE, cur * DEFAULT_PAGE_SIZE);

  const exportCsv = () => {
    const result = scan;
    if (!result) return;
    downloadCsv(
      baseFileName(targetName || s.target?.name) + ".findings.csv",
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

export function RawPanel({ response, targetName }: { response: AnalyzeResponse; targetName?: string }) {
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
    triggerDownload(blob, baseFileName(targetName || s.target?.name) + ".soinsight.json");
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
              baseFileName(targetName || s.target?.name) + ".findings.csv",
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
