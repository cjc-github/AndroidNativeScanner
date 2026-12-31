import { useEffect, useMemo, useState } from "react";
import { useConsole } from "../state";
import { EyeSvg, Pager, SearchInput, StatusIconText, TrashSvg } from "../components/common";
import { DEFAULT_PAGE_SIZE, clampPage, fmtEpoch, fmtEpochFull, fmtMs } from "../shared/format";
import type { Run } from "../shared/types";

export function ResultListView() {
  const s = useConsole();
  const [query, setQuery] = useState("");
  const [projectFilter, setProjectFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [page, setPage] = useState(1);

  useEffect(() => {
    void s.loadResultRuns({
      project_id: projectFilter === "all" ? "" : projectFilter,
      status: statusFilter === "all" ? "finished" : statusFilter,
      q: query.trim(),
      page,
      page_size: DEFAULT_PAGE_SIZE,
    });
  }, [s.loadResultRuns, projectFilter, statusFilter, query, page]);

  const runs = s.resultRuns;
  const projects = useMemo(
    () =>
      s.projects
        .slice()
        .sort((a, b) => (a.name || "").localeCompare(b.name || "", "zh-CN")),
    [s.projects]
  );
  const total = s.resultRunsTotal;
  const currentPage = clampPage(page, total, DEFAULT_PAGE_SIZE);
  const rows = runs;
  const hasFilter =
    !!query.trim() || projectFilter !== "all" || statusFilter !== "all";

  const runContent = (run: Run) =>
    run.mode === "scan"
      ? "全量分析"
      : "自定义分析项 " + (run.capabilities || []).length + " 项";

  return (
    <section className="view active" data-view="results">
      <div className="panel">
        <div className="list-head">
          <div className="lh-main">
            <h2>分析结果</h2>
            <div className="lh-sub">
              共 {total} 条已完成的分析结果，按运行时间倒序排列；点击实例名称或操作按钮进入详情。
            </div>
          </div>
          <div className="lh-actions">
            <SearchInput
              aria-label="搜索项目、任务、目标"
              placeholder="搜索项目 / 任务 / 目标…"
              spellCheck={false}
              value={query}
              onValueChange={(value) => {
                setQuery(value);
                setPage(1);
              }}
            />
            <select
              className="filter-select"
              aria-label="按项目筛选"
              value={projectFilter}
              onChange={(e) => {
                setProjectFilter(e.target.value);
                setPage(1);
              }}
            >
              <option value="all">全部项目</option>
              {projects.map((project) => (
                <option key={project.id} value={String(project.id)}>
                  {project.name}
                </option>
              ))}
            </select>
            <select
              className="filter-select"
              aria-label="按运行状态筛选"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setPage(1);
              }}
            >
              <option value="all">全部状态</option>
              <option value="success">成功</option>
              <option value="failed">失败</option>
            </select>
          </div>
        </div>

        {s.resultRunsLoading && !runs.length ? (
          <div className="empty-block list-loading" role="status" aria-live="polite">
            <span className="spinner on" /> 正在加载分析结果…
          </div>
        ) : !total && !hasFilter ? (
          <div className="empty-block">
            <div className="eb-title">还没有分析结果</div>
            <div className="eb-hint">
              进入「项目管理」的项目详情，创建任务并运行分析；每次运行都会保存为一个可回看的实例。
            </div>
            <div className="eb-actions">
              <button type="button" className="primary" onClick={() => s.setView("config")}>
                去项目管理
              </button>
            </div>
          </div>
        ) : !total ? (
          <div className="empty-block">
            <div className="eb-title">没有符合条件的分析结果</div>
            <div className="eb-hint">换个关键词、项目或状态筛选看看，或清空筛选查看全部结果。</div>
          </div>
        ) : (
          <>
            <div className="p-table-wrap">
              <table className="p-table">
                <thead>
                  <tr>
                    <th>实例</th>
                    <th>任务</th>
                    <th>项目</th>
                    <th className="c-desc">目标</th>
                    <th>分析内容</th>
                    <th>发现项</th>
                    <th>耗时</th>
                    <th>状态</th>
                    <th>运行时间</th>
                    <th className="c-actions" style={{ textAlign: "right" }}>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((run) => (
                    <tr key={run.id}>
                      <td>
                        <button
                          type="button"
                          className="name-link"
                          title="查看该实例的分析结果"
                          onClick={() => void s.viewTaskRun(Number(run.id))}
                        >
                          实例 {run.seq}
                        </button>
                      </td>
                      <td>{run.task_name || "未命名任务"}</td>
                      <td>{run.project_name || "—"}</td>
                      <td className="c-desc">
                        <div
                          className="cell-one"
                          title={run.target_path || run.target_name || ""}
                        >
                          {run.target_name || run.target_path || "—"}
                        </div>
                      </td>
                      <td>{runContent(run)}</td>
                      <td>
                        {typeof run.finding_count === "number"
                          ? run.finding_count + " 项"
                          : "—"}
                      </td>
                      <td className="c-time">{fmtMs(run.duration_ms)}</td>
                      <td className="c-status">
                        <StatusIconText status={run.status} />
                      </td>
                      <td className="c-time" title={fmtEpochFull(run.created_at)}>
                        {fmtEpoch(run.created_at)}
                      </td>
                      <td className="c-actions">
                        <div className="row-actions">
                          <button
                            type="button"
                            className="icon-btn"
                            title="查看分析结果"
                            aria-label="查看分析结果"
                            onClick={() => void s.viewTaskRun(Number(run.id))}
                          >
                            <EyeSvg />
                          </button>
                          <button
                            type="button"
                            className="icon-btn danger-btn"
                            title="删除实例"
                            aria-label="删除实例"
                            onClick={() => s.requestDeleteRun(run)}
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
              page={currentPage}
              total={total}
              label="条分析结果"
              onPage={setPage}
            />
          </>
        )}
      </div>
    </section>
  );
}
