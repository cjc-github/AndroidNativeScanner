import { useEffect, useRef, useState, type InputHTMLAttributes, type ReactNode } from "react";
import { DEFAULT_PAGE_SIZE, copyText, fmtCount, pageCount } from "../shared/format";
import { nextSort, type SortState } from "../shared/list";

/* ---------- modal ---------- */

interface ModalProps {
  id?: string;
  open: boolean;
  title: ReactNode;
  titleId: string;
  boxClass?: string;
  children: ReactNode;
  onClose: () => void;
  closeOnOverlay?: boolean;
  trap?: boolean;
  dialogRole?: "dialog" | "alertdialog";
  describedBy?: string;
}

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export function Modal({
  id,
  open,
  title,
  titleId,
  boxClass = "modal-small",
  children,
  onClose,
  closeOnOverlay = true,
  trap = true,
  dialogRole = "dialog",
  describedBy,
}: ModalProps) {
  const boxRef = useRef<HTMLDivElement>(null);
  const returnFocus = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!open) return;
    returnFocus.current = document.activeElement as HTMLElement | null;
    const box = boxRef.current;
    const timer = window.setTimeout(() => {
      const items = box ? (Array.from(box.querySelectorAll(FOCUSABLE)) as HTMLElement[]) : [];
      const visible = items.filter((el) => el.offsetParent !== null);
      const firstInput = visible.filter((el) =>
        ["INPUT", "SELECT", "TEXTAREA"].includes(el.tagName)
      )[0];
      (firstInput || visible[0])?.focus();
    }, 30);
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Tab" || !trap || !box) return;
      const items = (Array.from(box.querySelectorAll(FOCUSABLE)) as HTMLElement[]).filter(
        (el) => el.offsetParent !== null
      );
      if (!items.length) return;
      const first = items[0];
      const last = items[items.length - 1];
      if (!box.contains(document.activeElement)) {
        e.preventDefault();
        first.focus();
      } else if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener("keydown", onKey);
      const back = returnFocus.current;
      if (back && back.focus) {
        try {
          back.focus();
        } catch {
          /* element gone */
        }
      }
    };
  }, [open, trap]);

  if (!open) return null;

  return (
    <div
      className="modal-overlay"
      id={id}
      role={dialogRole}
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={describedBy}
      onClick={(e) => {
        if (closeOnOverlay && e.target === e.currentTarget) onClose();
      }}
    >
      <div className={"modal-box " + boxClass} ref={boxRef}>
        <div className="modal-head">
          <div className="t" id={titleId}>
            {title}
          </div>
          <button type="button" className="x" aria-label="关闭" onClick={onClose}>
            ✕
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

/* ---------- search input ---------- */

export function SearchInput({
  value,
  onValueChange,
  wrapperClassName,
  className,
  onKeyDown,
  ...rest
}: Omit<InputHTMLAttributes<HTMLInputElement>, "value" | "onChange" | "type"> & {
  value: string;
  onValueChange: (value: string) => void;
  wrapperClassName?: string;
}) {
  return (
    <span
      className={
        "search-box" +
        (value ? " has-value" : "") +
        (wrapperClassName ? " " + wrapperClassName : "")
      }
    >
      <input
        {...rest}
        type="search"
        className={("search-input" + (className ? " " + className : "")).trim()}
        value={value}
        onChange={(e) => onValueChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Escape" && value) {
            e.preventDefault();
            onValueChange("");
          }
          onKeyDown?.(e);
        }}
      />
      {value && (
        <button
          type="button"
          className="search-clear"
          aria-label="清空搜索"
          title="清空搜索（Esc）"
          onClick={() => onValueChange("")}
        >
          ✕
        </button>
      )}
    </span>
  );
}

/* ---------- key-value grid ---------- */

export type KVRow = [label: string, value: unknown, mono?: boolean, small?: boolean, rawKey?: string];

const KV_INLINE_LIMIT = 400;
const KV_FOLD_THRESHOLD = 4000;
const KV_FOLD_INLINE_LIMIT = 20000;
const KV_MAX_ROWS = 10;

function tryPrettyJson(text: string): string | null {
  const trimmed = text.trim();
  if (!trimmed || (trimmed[0] !== "{" && trimmed[0] !== "[")) return null;
  try {
    return JSON.stringify(JSON.parse(trimmed), null, 2);
  } catch {
    return null;
  }
}

function KVValue({ text }: { text: string }) {
  if (text.length > KV_FOLD_THRESHOLD) {
    const foldBody =
      text.length > KV_FOLD_INLINE_LIMIT
        ? text.slice(0, KV_FOLD_INLINE_LIMIT) +
          "\n\n…（仅内联前 " +
          fmtCount(KV_FOLD_INLINE_LIMIT) +
          " 字符，完整内容见「结果 JSON」Tab 的服务端文件）"
        : text;
    return (
      <>
        <span className="v-foldsum">
          {text.slice(0, KV_INLINE_LIMIT)}{" "}
          <span className="v-foldmeta">… 共 {fmtCount(text.length)} 字符</span>
        </span>
        <details className="v-fold">
          <summary>展开全文</summary>
          <pre className="v-foldpre">{foldBody}</pre>
        </details>
      </>
    );
  }
  const pretty = tryPrettyJson(text);
  if (pretty) {
    const lineCount = pretty.split("\n").length;
    if (lineCount > KV_MAX_ROWS) {
      return (
        <pre
          className="v-json is-clipped"
          data-rows={lineCount}
          title={"共 " + lineCount + " 行，此处显示前 " + KV_MAX_ROWS + " 行，滚动查看其余内容"}
        >
          {pretty}
        </pre>
      );
    }
    return <pre className="v-json">{pretty}</pre>;
  }
  return <>{text}</>;
}

export function KV({ rows }: { rows: KVRow[] }) {
  return (
    <div className="kv">
      {rows.map((r, i) => {
        const raw = r[1] == null ? "—" : r[1];
        const text = raw !== null && typeof raw === "object" ? JSON.stringify(raw) : String(raw);
        const cls = (r[2] ? " mono" : "") + (r[3] ? " small" : "");
        const rawKey = r[4];
        return (
          <div key={i}>
            <div className="k" title={rawKey && rawKey !== r[0] ? "原始字段：" + rawKey : undefined}>
              {r[0]}
            </div>
            <div className={"v" + cls}>
              {raw === "—" || text === "—" ? "—" : <KVValue text={text} />}
            </div>
          </div>
        );
      })}
    </div>
  );
}

/* ---------- chips ---------- */

export function Chip({
  tone = "info",
  mono = false,
  children,
}: {
  tone?: string;
  mono?: boolean;
  children: ReactNode;
}) {
  return <span className={"chip " + tone + (mono ? " mono" : "")}>{children}</span>;
}

/* ---------- pager ---------- */

function pageButtons(page: number, pages: number, onPage: (n: number) => void) {
  const out: ReactNode[] = [];
  const push = (n: number) => {
    out.push(
      <button key={"p" + n} type="button" className={n === page ? "current" : undefined} onClick={() => onPage(n)}>
        {n}
      </button>
    );
  };
  if (pages <= 7) {
    for (let i = 1; i <= pages; i++) push(i);
    return out;
  }
  const start = Math.max(2, page - 1);
  const end = Math.min(pages - 1, page + 1);
  push(1);
  if (start > 2) out.push(<span key="gap1" className="pg-gap">…</span>);
  for (let j = start; j <= end; j++) push(j);
  if (end < pages - 1) out.push(<span key="gap2" className="pg-gap">…</span>);
  push(pages);
  return out;
}

export function Pager({
  page,
  total,
  label = "条",
  onPage,
}: {
  page: number;
  total: number;
  label?: string;
  onPage: (page: number) => void;
}) {
  const pageSize = DEFAULT_PAGE_SIZE;
  const pages = pageCount(total, pageSize);
  const from = total ? (page - 1) * pageSize + 1 : 0;
  const to = Math.min(total, page * pageSize);
  return (
    <div className="pager">
      <span className="pg-info">
        共 {total} {label}
        {total > 0 ? " · " + from + "\u2013" + to + " · 第 " + page + " / " + pages + " 页" : ""}
      </span>
      {total > 0 && (
        <span className="pg-pages">
          <button type="button" disabled={page <= 1} onClick={() => onPage(page - 1)}>
            ‹ 上一页
          </button>
          {pageButtons(page, pages, onPage)}
          <button type="button" disabled={page >= pages} onClick={() => onPage(page + 1)}>
            下一页 ›
          </button>
        </span>
      )}
    </div>
  );
}

/* ---------- 可排序表头 ---------- */

export function SortTh({
  label,
  sortKey,
  sort,
  onSort,
  className,
  right,
}: {
  label: string;
  sortKey: string;
  sort: SortState | null;
  onSort: (next: SortState) => void;
  className?: string;
  right?: boolean;
}) {
  const active = !!sort && sort.key === sortKey;
  return (
    <th
      className={className}
      style={right ? { textAlign: "right" } : undefined}
      aria-sort={active ? (sort!.dir === "asc" ? "ascending" : "descending") : "none"}
    >
      <button
        type="button"
        className={"th-sort" + (active ? " on" : "")}
        title={"按" + label + "排序"}
        onClick={() => onSort(nextSort(sort, sortKey))}
      >
        {label}
        <span className="th-arrow" aria-hidden="true">
          {active ? (sort!.dir === "asc" ? "↑" : "↓") : "↕"}
        </span>
      </button>
    </th>
  );
}

/* ---------- 空值占位：全站统一用 — ---------- */

export function EmptyVal() {
  return (
    <span className="empty-val" title="未设置">
      —
    </span>
  );
}

/* ---------- 一键复制小按钮 ---------- */

const CopyGlyph = () => (
  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <rect x="9" y="9" width="11" height="11" rx="2" />
    <path d="M5 15V5a2 2 0 0 1 2-2h8" />
  </svg>
);

const CheckGlyph = () => (
  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M20 6 9 17l-5-5" />
  </svg>
);

export function CopyButton({ text, label = "复制" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className={"icon-btn copy-btn" + (copied ? " is-copied" : "")}
      title={copied ? "已复制" : label}
      aria-label={copied ? "已复制" : label}
      onClick={() =>
        copyText(text, null, (ok) => {
          if (!ok) return;
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1500);
        })
      }
    >
      {copied ? <CheckGlyph /> : <CopyGlyph />}
    </button>
  );
}

/* ---------- icons ---------- */

export const PencilSvg = () => (
  <svg
    viewBox="0 0 24 24"
    width="14"
    height="14"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.8"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <path d="M12 20h9" />
    <path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4Z" />
  </svg>
);

export const EyeSvg = () => (
  <svg
    viewBox="0 0 24 24"
    width="14"
    height="14"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.8"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6Z" />
    <circle cx="12" cy="12" r="2.5" />
  </svg>
);

export const TrashSvg = () => (
  <svg
    viewBox="0 0 24 24"
    width="14"
    height="14"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.8"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <path d="M3 6h18" />
    <path d="M8 6V4h8v2" />
    <path d="M19 6l-1 14H6L5 6" />
    <path d="M10 11v5" />
    <path d="M14 11v5" />
  </svg>
);

export const PlusSvg = () => (
  <svg
    viewBox="0 0 24 24"
    width="16"
    height="16"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <path d="M12 5v14" />
    <path d="M5 12h14" />
  </svg>
);

export const ChartSvg = () => (
  <svg
    viewBox="0 0 24 24"
    width="16"
    height="16"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.8"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <path d="M4 20V10" />
    <path d="M10 20V4" />
    <path d="M16 20v-7" />
    <path d="M22 20H2" />
  </svg>
);

export const DocSvg = () => (
  <svg
    viewBox="0 0 24 24"
    width="28"
    height="28"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.5"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
    <path d="M14 2v6h6" />
    <path d="M9 13h6" />
    <path d="M9 17h6" />
  </svg>
);

export const ChevronSvg = () => (
  <svg viewBox="0 0 12 12" fill="none" aria-hidden="true">
    <path
      d="M4.6 3 L7.4 6 L4.6 9"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  </svg>
);

/* 状态图标：成功 / 失败 / 未扫描（替代彩色标签框） */

export const StatusOkSvg = () => (
  <svg
    viewBox="0 0 24 24"
    width="15"
    height="15"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.9"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <circle cx="12" cy="12" r="9" />
    <path d="M8.5 12.2l2.4 2.4 4.6-5" />
  </svg>
);

export const StatusFailSvg = () => (
  <svg
    viewBox="0 0 24 24"
    width="15"
    height="15"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.9"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <circle cx="12" cy="12" r="9" />
    <path d="M9 9l6 6M15 9l-6 6" />
  </svg>
);

export const StatusNoneSvg = () => (
  <svg
    viewBox="0 0 24 24"
    width="15"
    height="15"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.9"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <circle cx="12" cy="12" r="9" />
    <path d="M8.5 12h7" />
  </svg>
);

export const StatusRunSvg = () => (
  <svg
    viewBox="0 0 24 24"
    width="15"
    height="15"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.9"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <path d="M20.5 12a8.5 8.5 0 1 1-2.6-6.1" />
    <path d="M12 7.5V12l3 1.8" />
  </svg>
);

export const StatusWarnSvg = () => (
  <svg
    viewBox="0 0 24 24"
    width="15"
    height="15"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.9"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <path d="M12 4.2 21 19.5H3L12 4.2Z" />
    <path d="M12 10v4" />
    <path d="M12 17h.01" />
  </svg>
);

export const StatusInfoSvg = () => (
  <svg
    viewBox="0 0 24 24"
    width="15"
    height="15"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.9"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <circle cx="12" cy="12" r="9" />
    <path d="M12 11v5" />
    <path d="M12 8h.01" />
  </svg>
);

/* 状态 = 图标 + 文字（去掉标签外框） */

const STATUS_ICON_MAP: Record<string, { kind: string; label: string }> = {
  success: { kind: "ok", label: "成功" },
  error: { kind: "fail", label: "失败" },
  failed: { kind: "fail", label: "失败" },
  running: { kind: "run", label: "运行中" },
  queued: { kind: "info", label: "排队中" },
  partial: { kind: "warn", label: "部分完成" },
  cancelled: { kind: "warn", label: "已取消" },
  timeout: { kind: "fail", label: "超时" },
  skipped: { kind: "info", label: "跳过" },
  cached: { kind: "info", label: "缓存" },
  pending: { kind: "info", label: "等待" },
  none: { kind: "none", label: "未扫描" },
};

export function StatusIconText({
  status,
  kind,
  label,
}: {
  status?: string;
  kind?: string;
  label?: string;
}) {
  const mapped = STATUS_ICON_MAP[status || ""];
  const k = kind || mapped?.kind || "none";
  const text = label || mapped?.label || status || "未知";
  const icon =
    k === "ok" ? (
      <StatusOkSvg />
    ) : k === "fail" ? (
      <StatusFailSvg />
    ) : k === "run" ? (
      <StatusRunSvg />
    ) : k === "warn" ? (
      <StatusWarnSvg />
    ) : k === "info" ? (
      <StatusInfoSvg />
    ) : (
      <StatusNoneSvg />
    );
  return (
    <span className={"status-ico " + k} title={text}>
      {icon}
      <span className="si-text">{text}</span>
    </span>
  );
}

export function StatusChip({ status }: { status?: string }) {
  const map: Record<string, [string, string]> = {
    success: ["成功", "ok"],
    partial: ["部分完成", "warn"],
    failed: ["失败", "fail"],
    skipped: ["跳过", "info"],
    cancelled: ["已取消", "warn"],
    timeout: ["超时", "fail"],
    cached: ["缓存", "info"],
    running: ["运行中", "info"],
    queued: ["排队中", "info"],
    pending: ["等待", "info"],
  };
  const [label, tone] = map[status || ""] || [status || "未知", "info"];
  return <Chip tone={tone}>{label}</Chip>;
}
