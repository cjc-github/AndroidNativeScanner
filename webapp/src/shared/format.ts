import { SEV_LABEL } from "./meta";
import type { Finding } from "./types";

export function fmtBytes(n: unknown): string {
  if (typeof n !== "number" || !isFinite(n)) return "—";
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KiB";
  return (n / 1024 / 1024).toFixed(2) + " MiB";
}

export function fmtMs(n: unknown): string {
  if (typeof n !== "number" || !isFinite(n)) return "—";
  return n < 1000 ? n + " ms" : (n / 1000).toFixed(2) + " s";
}

export function fmtTime(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return String(iso);
  const pad = (n: number) => (n < 10 ? "0" : "") + n;
  return (
    d.getFullYear() +
    "-" +
    pad(d.getMonth() + 1) +
    "-" +
    pad(d.getDate()) +
    " " +
    pad(d.getHours()) +
    ":" +
    pad(d.getMinutes()) +
    ":" +
    pad(d.getSeconds())
  );
}

export function fmtEpoch(seconds?: number | null): string {
  if (!seconds) return "—";
  return fmtTime(new Date(seconds * 1000).toISOString());
}

export function fmtCount(n: number | string): string {
  return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

export function fmtPct(value: unknown): string {
  const n = Number(value);
  if (!isFinite(n)) return "—";
  return (Math.round(n * 10) / 10).toString().replace(/\.0$/, "") + "%";
}

export function sevRank(s?: string): number {
  return { critical: 5, high: 4, medium: 3, low: 2, info: 1 }[s || ""] || 0;
}

export function statusClass(status?: string): string {
  const entry = status ? STATUS_CLASSES[status] : undefined;
  return entry || "info";
}

const STATUS_CLASSES: Record<string, string> = {
  success: "ok",
  partial: "warn",
  failed: "fail",
  skipped: "info",
  cancelled: "warn",
  timeout: "fail",
  cached: "info",
  pending: "info",
  running: "info",
};

export function copyText(text: string, btn?: HTMLButtonElement | null): void {
  const fallback = () => {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
    } catch {
      /* ignore */
    }
    ta.remove();
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).catch(fallback);
  } else {
    fallback();
  }
  if (btn) {
    const old = btn.textContent;
    btn.textContent = "已复制";
    setTimeout(() => {
      btn.textContent = old;
    }, 1200);
  }
}

export function triggerDownload(blob: Blob, filename: string): void {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

export function csvCell(value: unknown): string {
  if (value === null || value === undefined) return "";
  let text = String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
  if (/[",\r\n]/.test(text)) return '"' + text.replace(/"/g, '""') + '"';
  return text;
}

export function downloadCsv(filename: string, header: unknown[], rows: unknown[][]): void {
  const body = [header.map(csvCell).join(",")];
  rows.forEach((row) => body.push(row.map(csvCell).join(",")));
  const blob = new Blob(["\ufeff" + body.join("\r\n")], { type: "text/csv;charset=utf-8" });
  triggerDownload(blob, filename);
}

export function findingsCsvRows(findings: Finding[]): unknown[][] {
  return findings
    .slice()
    .sort((a, b) => sevRank(b.severity) - sevRank(a.severity))
    .map((f) => [
      SEV_LABEL[f.severity || ""] || f.severity,
      f.title,
      f.rule_id,
      f.confidence,
      f.message,
      f.remediation || "",
    ]);
}

export function clampPage(page: number, total: number, pageSize: number): number {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return Math.min(Math.max(1, page), pages);
}

export function pageCount(total: number, pageSize: number): number {
  return Math.max(1, Math.ceil(total / pageSize));
}

export function baseFileName(targetName?: string): string {
  const name = targetName || "analysis";
  return String(name).replace(/[\\/:*?"<>|\s]+/g, "_");
}
