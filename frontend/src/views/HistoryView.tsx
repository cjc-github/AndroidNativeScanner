import { useState } from "react";
import { useConsole } from "../state";
import { EmptyVal, EyeSvg, Pager, SearchInput, SortTh, StatusIconText, TrashSvg } from "../components/common";
import { DEFAULT_PAGE_SIZE, clampPage, fmtEpoch, fmtEpochFull } from "../shared/format";
import { sortRows, type SortState } from "../shared/list";
import type { Task } from "../shared/types";

const STATUS_FILTERS: [string, string][] = [
  ["all", "全部状态"],
  ["success", "成功"],
  ["failed", "失败"],
  ["running", "运行中"],
];

function statusBucket(task: Task): string {
  const st = task.status || "";
  if (st === "success") return "success";
  if (st === "running") return "running";
  return "failed";
}

export function HistoryView() {
  const s = useConsole();
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("all");
  const [sort, setSort] = useState<SortState | null>(null);

  const q = query.trim().toLowerCase();
  const filtered = s.tasks.filter((t) => {
    if (status !== "all" && statusBucket(t) !== status) return false;
    if (!q) return true;
    return (
      (t.name || "").toLowerCase().indexOf(q) >= 0 ||
      (t.target_name || "").toLowerCase().indexOf(q) >= 0 ||
      (t.project_name || "").toLowerCase().indexOf(q) >= 0 ||
      (t.description || "").toLowerCase().indexOf(q) >= 0
    );
  });
  const sorted = sortRows(filtered, sort, {
    name: (t) => t.name,
    project: (t) => t.project_name || "",
    created: (t) => Number(t.created_at) || 0,
    runs: (t) => Number(t.run_count) || 0,
    status: (t) => statusBucket(t),
  });
  const page = clampPage(s.historyPage, sorted.length, DEFAULT_PAGE_SIZE);
  const rows = sorted.slice((page - 1) * DEFAULT_PAGE_SIZE, page * DEFAULT_PAGE_SIZE);

  return (
    <section className="view active" data-view="history">
      <div className="panel">
        <div className="list-head">
          <div className="lh-main">
            <h2>任务管理</h2>
            <div className="lh-sub">
              任务与完整分析结果已保存在本地状态文件中，刷新页面后仍然保留。
            </div>
          </div>
          <div className="lh-actions">
            <SearchInput
              id="task-search"
              aria-label="搜索任务名称、目标或所属项目"
              placeholder="搜索任务 / 目标 / 项目…"
              spellCheck={false}
              value={query}
              onValueChange={(value) => {
                setQuery(value);
                s.setHistoryPage(1);
              }}
            />
            <select
              className="filter-select"
              aria-label="按执行状态筛选"
              value={status}
              onChange={(e) => {
                setStatus(e.target.value);
                s.setHistoryPage(1);
              }}
            >
              {STATUS_FILTERS.map(([v, label]) => (
                <option key={v} value={v}>
                  {label}
                </option>
              ))}
            </select>
          </div>
        </div>
        {!s.tasks.length && !s.tasksLoaded ? (
          <div className="empty-block list-loading" role="status" aria-live="polite">
            <span className="spinner on" /> 正在加载任务…
          </div>
        ) : !s.tasks.length ? (
          <div className="empty-block">
            <div className="eb-title">还没有任务</div>
            <div className="eb-hint">
              进入项目详情创建任务并运行分析，任务与完整结果会保存在本地状态文件，刷新页面不丢失。
            </div>
            <div className="eb-actions">
              <button type="button" className="primary" onClick={() => s.setView("config")}>
                去项目管理
              </button>
            </div>
          </div>
        ) : !sorted.length ? (
          <div className="empty-block">
            <div className="eb-title">没有符合条件的任务</div>
            <div className="eb-hint">换个关键词或状态筛选看看，或清空筛选查看全部任务。</div>
          </div>
        ) : (
          <>
            <div className="p-table-wrap">
              <table className="p-table">
                <thead>
                  <tr>
                    <SortTh label="任务名称" sortKey="name" sort={sort} onSort={setSort} />
                    <SortTh label="所属项目" sortKey="project" sort={sort} onSort={setSort} />
                    <SortTh label="创建时间" sortKey="created" sort={sort} onSort={setSort} />
                    <SortTh label="实例数" sortKey="runs" sort={sort} onSort={setSort} />
                    <SortTh label="执行状态" sortKey="status" sort={sort} onSort={setSort} />
                    <th className="c-actions" style={{ textAlign: "right" }}>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((t) => (
                    <tr key={t.id}>
                      <td>
                        <button
                          type="button"
                          className="name-link"
                          title={t.name}
                          onClick={() => void s.openTaskDetail(Number(t.id))}
                        >
                          {t.name}
                        </button>
                        <div className="cell-sub">{t.target_name || <EmptyVal />}</div>
                      </td>
                      <td>{t.project_name || <EmptyVal />}</td>
                      <td className="c-time" title={fmtEpochFull(t.created_at)}>
                        {fmtEpoch(t.created_at)}
                      </td>
                      <td>{typeof t.run_count === "number" ? t.run_count : "—"}</td>
                      <td className="c-status">
                        <StatusIconText status={t.status} />
                      </td>
                      <td className="c-actions">
                        <div className="row-actions">
                          <button
                            type="button"
                            className="icon-btn"
                            title="查看"
                            aria-label="查看"
                            onClick={() => void s.openTaskDetail(Number(t.id))}
                          >
                            <EyeSvg />
                          </button>
                          <button
                            type="button"
                            className="icon-btn danger-btn"
                            title="删除"
                            aria-label="删除"
                            onClick={() => s.requestDeleteTask(t)}
                          >
                            <TrashSvg />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager
              page={page}
              total={sorted.length}
              label="个任务"
              onPage={s.setHistoryPage}
            />
          </>
        )}
      </div>
    </section>
  );
}