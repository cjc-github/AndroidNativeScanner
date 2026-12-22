import { useEffect, useState } from "react";
import { useConsole } from "../state";
import { Pager } from "../components/common";
import { clampPage, fmtEpoch, fmtEpochFull } from "../shared/format";

const SORT_OPTIONS: [string, string][] = [
  ["name", "按名称排序"],
  ["updated", "按更新时间排序"],
];

export function PresetsView() {
  const s = useConsole();
  const [page, setPage] = useState(1);
  const [query, setQuery] = useState("");
  const [sortKey, setSortKey] = useState("name");
  useEffect(() => setPage(1), [s.presets]);

  const q = query.trim().toLowerCase();
  const filtered = s.presets.filter((p) => {
    if (!q) return true;
    return (
      (p.name || "").toLowerCase().indexOf(q) >= 0 ||
      (p.capabilities || []).some((id) => id.toLowerCase().indexOf(q) >= 0)
    );
  });
  const sorted = filtered.slice().sort((a, b) => {
    if (sortKey === "updated") {
      return (Number(b.updated_at) || 0) - (Number(a.updated_at) || 0);
    }
    return String(a.name || "").localeCompare(String(b.name || ""), "zh-CN", { numeric: true });
  });
  const cur = clampPage(page, sorted.length, s.pageSize);
  const rows = sorted.slice((cur - 1) * s.pageSize, cur * s.pageSize);

  return (
    <section className="view active" data-view="presets">
      <div className="panel">
        <div className="list-head">
          <div className="lh-main">
            <h2>分析脚本管理</h2>
            <div className="lh-sub">
              预置分析脚本 = 一组分析项组合。创建任务时选中即可一键套用；这里可以新增、编辑、删除。
            </div>
          </div>
          <div className="lh-actions">
            <input
              id="preset-search"
              className="search-input"
              aria-label="搜索脚本名称或能力 ID"
              placeholder="搜索脚本名称或能力 ID…"
              spellCheck={false}
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
              }}
            />
            <select
              className="filter-select"
              aria-label="脚本排序方式"
              value={sortKey}
              onChange={(e) => {
                setSortKey(e.target.value);
                setPage(1);
              }}
            >
              {SORT_OPTIONS.map(([v, label]) => (
                <option key={v} value={v}>
                  {label}
                </option>
              ))}
            </select>
            <button className="primary" type="button" onClick={() => s.openPresetModal(null)}>
              ＋ 新建脚本
            </button>
          </div>
        </div>

        {!s.presets.length && !s.presetsLoaded ? (
          <div className="empty-block list-loading" role="status" aria-live="polite">
            <span className="spinner on" /> 正在加载分析脚本…
          </div>
        ) : !s.presets.length ? (
          <div className="empty-block">
            <div className="eb-title">还没有分析脚本</div>
            <div className="eb-hint">
              把常用的分析项组合保存成脚本，创建任务时选中即可一键套用。
            </div>
          </div>
        ) : !sorted.length ? (
          <div className="empty-block">
            <div className="eb-title">没有匹配「{query}」的分析脚本</div>
            <div className="eb-hint">换个关键词试试，或清空搜索框查看全部脚本。</div>
          </div>
        ) : (
          <>
            {rows.map((p) => {
              const caps =
                p.mode === "scan"
                  ? "全量分析：basic + advanced + security 全部已实现分析器"
                  : "自定义分析项 " +
                    (p.capabilities || []).length +
                    " 项：" +
                    ((p.capabilities || []).join("、") || "（无）");
              return (
                <div className="preset-admin-row" data-preset-id={p.id} key={p.id}>
                  <div className="pa-main">
                    <div className="pa-name">{p.name}</div>
                    <div className="pa-meta">
                      {caps}
                      {p.updated_at ? (
                        <span title={fmtEpochFull(p.updated_at)}>
                          {" · 更新于 " + fmtEpoch(p.updated_at)}
                        </span>
                      ) : (
                        ""
                      )}
                    </div>
                  </div>
                  <div className="pa-acts">
                    <button type="button" className="small" onClick={() => s.openPresetModal(p)}>
                      编辑
                    </button>
                    <button
                      type="button"
                      className="small danger-btn"
                      onClick={() => s.requestDeletePreset(p)}
                    >
                      删除
                    </button>
                  </div>
                </div>
              );
            })}
            <Pager
              page={cur}
              total={sorted.length}
              label="个脚本"
              pageSize={s.pageSize}
              onPage={setPage}
              onPageSize={s.setPageSize}
            />
          </>
        )}
      </div>
    </section>
  );
}