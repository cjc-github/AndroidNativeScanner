import { useEffect, useRef, type ReactNode } from "react";
import { fmtCount, pageCount } from "../shared/format";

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
  pageSize = 10,
  onPage,
}: {
  page: number;
  total: number;
  label?: string;
  pageSize?: number;
  onPage: (page: number) => void;
}) {
  const pages = pageCount(total, pageSize);
  return (
    <div className="pager">
      <span className="pg-info">
        共 {total} {label} · 第 {page} / {pages} 页
      </span>
      <span className="pg-pages">
        <button type="button" disabled={page <= 1} onClick={() => onPage(page - 1)}>
          ‹ 上一页
        </button>
        {pageButtons(page, pages, onPage)}
        <button type="button" disabled={page >= pages} onClick={() => onPage(page + 1)}>
          下一页 ›
        </button>
      </span>
    </div>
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
    pending: ["等待", "info"],
  };
  const [label, tone] = map[status || ""] || [status || "未知", "info"];
  return <Chip tone={tone}>{label}</Chip>;
}
