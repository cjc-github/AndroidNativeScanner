import { fmtBytes } from "../shared/format";
import type { ProgressInfo } from "../state";

export function ProgressCard({
  progress,
  elapsed,
  timeoutSeconds,
  cancelling,
  onCancel,
}: {
  progress: ProgressInfo;
  elapsed: number;
  timeoutSeconds: number;
  cancelling: boolean;
  onCancel: () => void;
}) {
  const total = progress.total || 0;
  const completed = progress.completed || 0;
  const pct = total > 0 ? Math.min(100, Math.round((completed / total) * 100)) : null;
  const finished = progress.finished || [];
  const batchLabel =
    progress.targetTotal && progress.targetTotal > 1
      ? "正在批量分析（" +
        (progress.targetIndex || 1) +
        "/" +
        progress.targetTotal +
        "）"
      : "正在分析…";
  return (
    <div id="progress-card">
      <div className="pc-head">
        <span className="spinner on" />
        <span className="pc-title">{batchLabel}</span>
        <button type="button" className="small" onClick={onCancel}>
          {cancelling ? "正在停止…" : "■ 停止"}
        </button>
      </div>
      <div className="pc-target">
        {progress.targetName}
        {progress.targetSize != null ? "（" + fmtBytes(progress.targetSize) + "）" : ""}
      </div>
      <div
        className="pc-bar"
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={pct ?? undefined}
        aria-label="分析进度"
      >
        <div
          className={"pc-bar-fill" + (pct === null ? " indeterminate" : "")}
          style={pct !== null ? { width: pct + "%" } : undefined}
        />
      </div>
      <div className="pc-meta">
        <span>
          已用 {elapsed.toFixed(1)} s / 上限 {timeoutSeconds} s
        </span>
        <span>{progress.stage}</span>
        {total > 0 && (
          <span>
            已完成 {completed} / {total} 个分析器
          </span>
        )}
        {progress.current && <span className="pc-current">当前 {progress.current}</span>}
      </div>
      {finished.length > 0 && (
        <div className="pc-recent" aria-label="最近完成的分析器">
          {finished.slice(-6).map((item, index) => (
            <span
              className={"pc-step " + (item.status || "")}
              key={item.analyzer_id + index}
            >
              {item.analyzer_id} · {item.status}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
