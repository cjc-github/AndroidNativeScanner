import { useEffect, useState } from "react";
import { useConsole } from "../state";
import { EmptyVal, Pager, PencilSvg, SearchInput, SortTh, TrashSvg } from "../components/common";
import { DEFAULT_PAGE_SIZE, clampPage, fmtEpoch, fmtEpochFull } from "../shared/format";
import { sortRows, type SortState } from "../shared/list";

export function PresetsView() {
  const s = useConsole();
  const [page, setPage] = useState(1);
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<SortState | null>({ key: "name", dir: "asc" });
  useEffect(() => setPage(1), [s.presets]);

  const q = query.trim().toLowerCase();
  const filtered = s.presets.filter((p) => {
    if (!q) return true;
    return (
      (p.name || "").toLowerCase().indexOf(q) >= 0 ||
      (p.capabilities || []).some((id) => id.toLowerCase().indexOf(q) >= 0)
    );
  });
  const sorted = sortRows(filtered, sort, {
    name: (p) => p.name,
    mode: (p) => (p.mode === "scan" ? "全量分析" : "自定义分析项"),
    updated: (p) => Number(p.updated_at) || 0,
  });
  const cur = clampPage(page, sorted.length, DEFAULT_PAGE_SIZE);
  const rows = sorted.slice((cur - 1) * DEFAULT_PAGE_SIZE, cur * DEFAULT_PAGE_SIZE);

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
            <SearchInput
              id="preset-search"
              aria-label="搜索脚本名称或能力 ID"
              placeholder="搜索脚本名称或能力 ID…"
              spellCheck={false}
              value={query}
              onValueChange={(value) => {
                setQuery(value);
                setPage(1);
              }}
            />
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
            <div className="p-table-wrap">
              <table className="p-table preset-table">
                <thead>
                  <tr>
                    <SortTh label="脚本名称" sortKey="name" sort={sort} onSort={setSort} />
                    <SortTh label="分析模式" sortKey="mode" sort={sort} onSort={setSort} />
                    <th className="c-caps">分析项</th>
                    <SortTh label="更新时间" sortKey="updated" sort={sort} onSort={setSort} />
                    <th className="c-actions" style={{ textAlign: "right" }}>
                      操作
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((p) => {
                    const isScan = p.mode === "scan";
                    const caps = p.capabilities || [];
                    return (
                      <tr key={p.id} data-preset-id={p.id}>
                        <td>
                          <button
                            type="button"
                            className="name-link pa-name"
                            title="编辑脚本"
                            onClick={() => s.openPresetModal(p)}
                          >
                            {p.name}
                          </button>
                        </td>
                        <td>
                          <span className="pa-mode">
                            {isScan ? "全量分析" : "自定义"}
                          </span>
                        </td>
                        <td className="c-caps">
                          {isScan ? (
                            "basic + advanced + security 全部已实现分析器"
                          ) : caps.length ? (
                            <>
                              <span className="pa-count">{caps.length} 项：</span>
                              {caps.join("、")}
                            </>
                          ) : (
                            <EmptyVal />
                          )}
                        </td>
                        <td
                          className="c-time"
                          title={p.updated_at ? fmtEpochFull(p.updated_at) : undefined}
                        >
                          {p.updated_at ? fmtEpoch(p.updated_at) : <EmptyVal />}
                        </td>
                        <td className="c-actions">
                          <div className="row-actions">
                            <button
                              type="button"
                              className="icon-btn"
                              title="编辑"
                              aria-label="编辑"
                              onClick={() => s.openPresetModal(p)}
                            >
                              <PencilSvg />
                            </button>
                            <button
                              type="button"
                              className="icon-btn danger-btn"
                              title="删除"
                              aria-label="删除"
                              onClick={() => s.requestDeletePreset(p)}
                            >
                              <TrashSvg />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <Pager
              page={cur}
              total={sorted.length}
              label="个脚本"
              onPage={setPage}
            />
          </>
        )}
      </div>
    </section>
  );
}
