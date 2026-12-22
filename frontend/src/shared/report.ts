/** 把一次分析结果导出为 Markdown / HTML 报告（纯前端生成，不依赖服务端）。 */

import { SEV_LABEL, findingCnMessage } from "./meta";
import { fmtBytes, fmtMs, fmtTime, sevRank } from "./format";
import type { AnalyzeResponse, Finding } from "./types";

function esc(text: unknown): string {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function reportBaseName(response: AnalyzeResponse): string {
  const target = response.payload?.result?.target || {};
  const name = target.name || "analysis";
  return String(name).replace(/[\\/:*?"<>|\s]+/g, "_");
}

interface ReportData {
  targetName: string;
  targetPath: string;
  sha256: string;
  size: string;
  status: string;
  startedAt: string;
  duration: string;
  command: string;
  analyzerCount: number;
  findings: Finding[];
  analyzers: { id: string; status: string; duration: string; diagnostics: string[] }[];
  diagnostics: string[];
}

function collect(response: AnalyzeResponse): ReportData {
  const scan = response.payload?.result || {};
  const target = scan.target || {};
  const results = scan.results || {};
  const order =
    (scan.resolved_analyzers && scan.resolved_analyzers.length
      ? scan.resolved_analyzers
      : Object.keys(results)) || [];
  const findings = (scan.findings || [])
    .slice()
    .sort((a, b) => sevRank(b.severity) - sevRank(a.severity));
  const analyzers = order.map((id) => {
    const r = results[id] || {};
    const diags = (r.diagnostics || [])
      .map((d) => (d.message || "").trim())
      .filter(Boolean);
    return {
      id,
      status: String(r.status || "unknown"),
      duration: typeof r.duration_ms === "number" ? fmtMs(r.duration_ms) : "—",
      diagnostics: diags,
    };
  });
  const diagnostics = (scan.diagnostics || [])
    .map((d) => (d.message || "").trim())
    .filter(Boolean);
  return {
    targetName: target.name || "—",
    targetPath: target.path || "—",
    sha256: target.sha256 || "—",
    size: fmtBytes(target.size),
    status: String(scan.status || "—"),
    startedAt: fmtTime(scan.started_at),
    duration: fmtMs(scan.duration_ms),
    command: (response.command || []).join(" "),
    analyzerCount: order.length,
    findings,
    analyzers,
    diagnostics,
  };
}

export function buildMarkdown(response: AnalyzeResponse): string {
  const r = collect(response);
  const lines: string[] = [];
  lines.push("# SOInsight 分析报告 · " + r.targetName);
  lines.push("");
  lines.push("| 项目 | 值 |");
  lines.push("| --- | --- |");
  lines.push("| 目标 | `" + r.targetName + "` |");
  lines.push("| 路径 | `" + r.targetPath + "` |");
  lines.push("| 大小 | " + r.size + " |");
  lines.push("| SHA-256 | `" + r.sha256 + "` |");
  lines.push("| 状态 | " + r.status + " |");
  lines.push("| 开始时间 | " + r.startedAt + " |");
  lines.push("| 耗时 | " + r.duration + " |");
  lines.push("| 分析器数 | " + r.analyzerCount + " |");
  lines.push("| 发现项 | " + r.findings.length + " |");
  lines.push("");
  if (r.command) {
    lines.push("## 等价命令");
    lines.push("");
    lines.push("```bash");
    lines.push(r.command);
    lines.push("```");
    lines.push("");
  }
  lines.push("## 发现项（" + r.findings.length + "）");
  lines.push("");
  if (!r.findings.length) {
    lines.push("本次分析没有发现项。");
  } else {
    lines.push("| 严重程度 | 标题 | 规则 | 置信度 | 说明 | 修复建议 |");
    lines.push("| --- | --- | --- | --- | --- | --- |");
    r.findings.forEach((f) => {
      const cells = [
        SEV_LABEL[f.severity || ""] || f.severity || "",
        f.title || "",
        f.rule_id || "",
        f.confidence || "",
        findingCnMessage(f) || f.message || "",
        f.remediation || "",
      ].map((c) => String(c).replace(/\|/g, "\\|").replace(/\n/g, " "));
      lines.push("| " + cells.join(" | ") + " |");
    });
  }
  lines.push("");
  lines.push("## 分析器明细（" + r.analyzers.length + "）");
  lines.push("");
  r.analyzers.forEach((a) => {
    lines.push("- `" + a.id + "` · " + a.status + " · " + a.duration);
    a.diagnostics.forEach((msg) => lines.push("  - " + msg));
  });
  if (r.diagnostics.length) {
    lines.push("");
    lines.push("## 运行诊断");
    lines.push("");
    r.diagnostics.forEach((msg) => lines.push("- " + msg));
  }
  lines.push("");
  lines.push("> 本报告由 SOInsight Web 控制台本地生成。完整数据见控制台的「原始 JSON」。");
  lines.push("");
  return lines.join("\n");
}

export function buildHtmlReport(response: AnalyzeResponse): string {
  const r = collect(response);
  const rows = r.findings
    .map(
      (f) =>
        "<tr>" +
        "<td>" + esc(SEV_LABEL[f.severity || ""] || f.severity || "") + "</td>" +
        "<td>" + esc(f.title || "") + "</td>" +
        "<td><code>" + esc(f.rule_id || "") + "</code></td>" +
        "<td>" + esc(f.confidence || "") + "</td>" +
        "<td>" + esc(findingCnMessage(f) || f.message || "") + "</td>" +
        "<td>" + esc(f.remediation || "") + "</td>" +
        "</tr>"
    )
    .join("\n");
  const analyzers = r.analyzers
    .map(
      (a) =>
        "<tr><td><code>" + esc(a.id) + "</code></td><td>" + esc(a.status) + "</td><td>" +
        esc(a.duration) + "</td><td>" + esc(a.diagnostics.join("；")) + "</td></tr>"
    )
    .join("\n");
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SOInsight 分析报告 · ${esc(r.targetName)}</title>
<style>
  body { font: 14px/1.6 system-ui, "Segoe UI", "Microsoft YaHei", sans-serif; margin: 24px auto; max-width: 1080px; color: #1f2328; padding: 0 16px; }
  h1 { font-size: 20px; } h2 { font-size: 16px; margin-top: 26px; }
  table { border-collapse: collapse; width: 100%; font-size: 13px; }
  th, td { border: 1px solid #d0d7de; padding: 6px 10px; text-align: left; vertical-align: top; }
  th { background: #f3f5f7; }
  code { font-family: ui-monospace, Consolas, monospace; font-size: 12.5px; word-break: break-all; }
  .kv { border-collapse: collapse; } .kv td:first-child { width: 120px; color: #57606a; }
  @media print { body { margin: 0; } }
</style>
</head>
<body>
<h1>SOInsight 分析报告 · ${esc(r.targetName)}</h1>
<table class="kv">
<tr><td>目标</td><td><code>${esc(r.targetName)}</code></td></tr>
<tr><td>路径</td><td><code>${esc(r.targetPath)}</code></td></tr>
<tr><td>大小</td><td>${esc(r.size)}</td></tr>
<tr><td>SHA-256</td><td><code>${esc(r.sha256)}</code></td></tr>
<tr><td>状态</td><td>${esc(r.status)}</td></tr>
<tr><td>开始时间</td><td>${esc(r.startedAt)}</td></tr>
<tr><td>耗时</td><td>${esc(r.duration)}</td></tr>
<tr><td>分析器数</td><td>${esc(r.analyzerCount)}</td></tr>
<tr><td>发现项</td><td>${esc(r.findings.length)}</td></tr>
</table>
${r.command ? `<h2>等价命令</h2><pre><code>${esc(r.command)}</code></pre>` : ""}
<h2>发现项（${r.findings.length}）</h2>
${rows ? `<table><thead><tr><th>严重程度</th><th>标题</th><th>规则</th><th>置信度</th><th>说明</th><th>修复建议</th></tr></thead><tbody>${rows}</tbody></table>` : "<p>本次分析没有发现项。</p>"}
<h2>分析器明细（${r.analyzers.length}）</h2>
<table><thead><tr><th>分析器</th><th>状态</th><th>耗时</th><th>诊断</th></tr></thead><tbody>${analyzers}</tbody></table>
${r.diagnostics.length ? `<h2>运行诊断</h2><ul>${r.diagnostics.map((m) => `<li>${esc(m)}</li>`).join("")}</ul>` : ""}
<p style="margin-top:28px;color:#57606a;font-size:12px">本报告由 SOInsight Web 控制台本地生成。</p>
</body>
</html>
`;
}