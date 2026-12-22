import { useState } from "react";
import { useConsole } from "../state";
import {
  ChartSvg,
  DocSvg,
  EmptyVal,
  PencilSvg,
  PlusSvg,
  Pager,
  SortTh,
  StatusIconText,
} from "../components/common";
import { TaskCapsSummary } from "../components/CapabilityTree";
import { clampPage, fmtEpoch, fmtEpochFull } from "../shared/format";
import { sortRows, type SortState } from "../shared/list";
import type { Run, Task } from "../shared/types";

function Breadcrumb({ items }: { items: { label: string; onClick?: () => void }[] }) {
  return (
    <div className="proj-topbar">
      <nav className="breadcrumb" aria-label="层级导航">
        {items.map((item, i) => (
          <span key={i}>
            {i > 0 && <span className="crumb-sep">/</span>}
            {item.onClick ? (
              <button type="button" className="crumb" onClick={item.onClick}>
                {item.label}
              </button>
            ) : (
              <span className="crumb current">{item.label}</span>
            )}
          </span>
        ))}
      </nav>
    </div>
  );
}

function RunPage({ task, run }: { task: Task; run: Run }) {
  const s = useConsole();
  const modeLabel =
    run.mode === "scan"
      ? "全量分析（basic + advanced + security）"
      : run.mode === "single"
      ? "单能力：" + (run.capabilities || []).join(", ")
      : "自定义分析项 " +
        (run.capabilities || []).length +
        " 项" +
        (run.capabilities && run.capabilities.length ? "：" + run.capabilities.join(", ") : "");

  return (
    <section className="view active" data-view="project">
      <Breadcrumb
        items={[
          { label: "项目管理", onClick: s.backToProjects },
          { label: task.project_name || "项目", onClick: s.backToProject },
          { label: task.name, onClick: s.backToTask },
          { label: "实例 " + run.seq },
        ]}
      />
      <div className="panel">
        <h3 style={{ margin: "0 0 12px", fontSize: 15 }}>
          实例 {run.seq}{" "}
          <span className={"chip " + (run.status === "success" ? "ok" : "fail")}>
            {run.status === "success" ? "成功" : "失败"}
          </span>
        </h3>
        <div className="kv">
          <div>
            <div className="k">所属任务</div>
            <div className="v">{task.name}</div>
          </div>
          <div>
            <div className="k">目标</div>
            <div className="v">{run.target_name || "—"}</div>
          </div>
          <div>
            <div className="k">分析项</div>
            <div className="v">{modeLabel}</div>
          </div>
          <div>
            <div className="k">运行时间</div>
            <div className="v">{fmtEpoch(run.created_at)}</div>
          </div>
          <div>
            <div className="k">耗时</div>
            <div className="v">
              {typeof run.duration_ms === "number" ? (run.duration_ms / 1000).toFixed(1) + " s" : "—"}
            </div>
          </div>
          <div>
            <div className="k">分析器</div>
            <div className="v">{run.analyzer_count} 个</div>
          </div>
          <div>
            <div className="k">发现项</div>
            <div className="v">{run.finding_count} 项</div>
          </div>
          <div>
            <div className="k">退出码</div>
            <div className="v">{typeof run.exit_code === "number" ? run.exit_code : "—"}</div>
          </div>
        </div>
        {run.error_message && (
          <div className="es-hint" style={{ marginTop: 10, color: "var(--fail)" }}>
            失败原因：{run.error_message}
          </div>
        )}
        <div className="ss-head" style={{ marginTop: 16 }}>
          <h2>本次结果</h2>
          <span className="ss-actions">
            <button
              type="button"
              className="primary small"
              onClick={() => void s.viewTaskRun(Number(run.id))}
            >
              回放完整结果
            </button>
          </span>
        </div>
        <p className="hint">
          点击「回放完整结果」切换到分析结果视图，可查看该实例的全部分析器明细。
        </p>
      </div>
    </section>
  );
}

function TaskPage({ task, runs }: { task: Task; runs: Run[] }) {
  const s = useConsole();
  const [tab, setTab] = useState<"runs" | "info">("runs");
  const [sort, setSort] = useState<SortState | null>(null);
  const [runStatus, setRunStatus] = useState("all");
  const filteredRuns = runs.filter((r) => {
    if (runStatus === "all") return true;
    if (runStatus === "success") return r.status === "success";
    if (runStatus === "running") return r.status === "running";
    return r.status !== "success" && r.status !== "running";
  });
  const sortedRuns = sortRows(filteredRuns, sort, {
    seq: (r) => Number(r.seq) || 0,
    findings: (r) => Number(r.finding_count) || 0,
    duration: (r) => Number(r.duration_ms) || 0,
    status: (r) => r.status || "",
  });
  const page = clampPage(s.taskRunPage, sortedRuns.length, s.pageSize);
  const rows = sortedRuns.slice((page - 1) * s.pageSize, page * s.pageSize);

  const tabs = [
    { key: "runs" as const, label: "实例列表", count: runs.length },
    { key: "info" as const, label: "任务信息" },
  ];

  return (
    <section className="view active" data-view="project">
      <Breadcrumb
        items={[
          { label: "项目管理", onClick: s.backToProjects },
          { label: task.project_name || "项目", onClick: s.backToProject },
          { label: task.name },
        ]}
      />
      <div className="task-head">
        <div className="th-main">
          <h2 className="th-name">{task.name}</h2>
          <div className="th-meta">
            {task.project_name || "—"} · {task.target_name || "—"}
          </div>
        </div>
        <div className="th-actions">
          <button
            type="button"
            className="primary"
            disabled={s.taskRunBusy}
            onClick={() => void s.runTaskNow(task)}
          >
            <span className={"spinner" + (s.taskRunBusy ? " on" : "")} />
            <span>{s.taskRunBusy ? "运行中…" : "▶ 运行"}</span>
          </button>
          <button type="button" className="ghost" onClick={() => s.openTaskCapsEditor(task)}>
            修改分析项
          </button>
        </div>
      </div>

      <div
        className="task-tabs"
        role="tablist"
        aria-label="任务详情视图"
        onKeyDown={(e) => {
          if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
          e.preventDefault();
          setTab(tab === "runs" ? "info" : "runs");
        }}
      >
        {tabs.map((item) => (
          <button
            key={item.key}
            type="button"
            id={"task-tab-" + item.key}
            className={"task-tab" + (tab === item.key ? " active" : "")}
            role="tab"
            aria-selected={tab === item.key}
            aria-controls={"task-panel-" + item.key}
            tabIndex={tab === item.key ? 0 : -1}
            onClick={() => setTab(item.key)}
          >
            {item.label}
            {typeof item.count === "number" && (
              <span className="task-tab-count">{item.count}</span>
            )}
          </button>
        ))}
      </div>

      {tab === "runs" && (
        <div
          id="task-panel-runs"
          role="tabpanel"
          aria-labelledby="task-tab-runs"
        >
          {!runs.length ? (
            <div className="task-empty">
              <div className="te-icon">
                <DocSvg />
              </div>
              <div className="te-title">还没有运行实例</div>
              <div className="te-desc">
                点击右上角「▶ 运行」开始第一次分析，每次运行都会记录为一个实例。
              </div>
            </div>
          ) : (
            <div className="panel proj-list-panel">
              <div className="list-head">
                <div className="lh-main">
                  <h2>运行实例</h2>
                  <div className="lh-sub">每次运行产生一个实例，点击实例名进入详情。</div>
                </div>
                <div className="lh-actions">
                  <select
                    className="filter-select"
                    aria-label="按运行状态筛选实例"
                    value={runStatus}
                    onChange={(e) => {
                      setRunStatus(e.target.value);
                      s.setTaskRunPage(1);
                    }}
                  >
                    <option value="all">全部状态</option>
                    <option value="success">成功</option>
                    <option value="failed">失败</option>
                    <option value="running">运行中</option>
                  </select>
                </div>
              </div>
              {!sortedRuns.length ? (
                <div className="p-empty">没有符合筛选条件的运行实例。</div>
              ) : (
              <div className="p-table-wrap">
                <table className="p-table">
                  <thead>
                    <tr>
                      <SortTh label="实例" sortKey="seq" sort={sort} onSort={setSort} />
                      <th className="c-desc">目标</th>
                      <th>分析内容</th>
                      <SortTh label="发现项" sortKey="findings" sort={sort} onSort={setSort} />
                      <SortTh label="耗时" sortKey="duration" sort={sort} onSort={setSort} />
                      <SortTh label="状态" sortKey="status" sort={sort} onSort={setSort} />
                      <th className="c-actions" style={{ textAlign: "right" }}>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((r) => {
                      const caps2 =
                        r.mode === "scan" ? "全量分析" : "自定义分析项 " + (r.capabilities || []).length + " 项";
                      return (
                        <tr key={r.id}>
                          <td>
                            <button
                              type="button"
                              className="name-link"
                              onClick={() => s.openRunPage(r)}
                            >
                              实例 {r.seq}
                            </button>
                            <div className="cell-sub cell-time" title={fmtEpochFull(r.created_at)}>
                              {fmtEpoch(r.created_at)}
                            </div>
                          </td>
                          <td className="c-desc">
                            <div className="cell-one" title={r.target_name}>{r.target_name || <EmptyVal />}</div>
                          </td>
                          <td>
                            {caps2} · {r.analyzer_count} 个分析器
                          </td>
                          <td>{r.finding_count} 项</td>
                          <td className="c-time">
                            {typeof r.duration_ms === "number"
                              ? (r.duration_ms / 1000).toFixed(1) + " s"
                              : "—"}
                          </td>
                          <td className="c-status">
                            <StatusIconText status={r.status} />
                          </td>
                          <td className="c-actions">
                            <div className="row-actions">
                              <button
                                type="button"
                                className="small"
                                disabled={r.status === "running"}
                                title={r.status === "running" ? "实例运行中，结束后可查看" : undefined}
                                onClick={() => void s.viewTaskRun(Number(r.id))}
                              >
                                查看结果
                              </button>
                              <button
                                type="button"
                                className="small danger-btn"
                                disabled={r.status === "running"}
                                onClick={() => s.requestDeleteRun(r)}
                              >
                                删除
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              )}
              <Pager
                page={page}
                total={sortedRuns.length}
                label="个实例"
                pageSize={s.pageSize}
                onPage={s.setTaskRunPage}
                onPageSize={s.setPageSize}
              />
            </div>
          )}
        </div>
      )}

      {tab === "info" && (
        <div
          id="task-panel-info"
          role="tabpanel"
          aria-labelledby="task-tab-info"
        >
          <div className="task-config">
            <div className="tc-row">
              <span className="k">所属项目</span>
              <span className="v">{task.project_name || "—"}</span>
            </div>
            <div className="tc-row">
              <span className="k">目标</span>
              <span className="v">{task.target_name || "—"}</span>
            </div>
            <div className="tc-row">
              <span className="k">任务描述</span>
              <span className="v">{task.description || "—"}</span>
            </div>
            <div className="tc-row tc-caps">
              <span className="k">分析项</span>
              <span className="v">
                <TaskCapsSummary task={task} />
              </span>
            </div>
            <div className="tc-row">
              <span className="k">创建时间</span>
              <span className="v">{fmtEpoch(task.created_at)}</span>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}

export function ProjectDetailView() {
  const s = useConsole();
  const [taskSort, setTaskSort] = useState<SortState | null>(null);

  if (s.subPage && s.subRun && s.subPage.task) {
    return <RunPage task={s.subPage.task} run={s.subRun} />;
  }

  if (s.subPage) {
    if (s.subPage.task) {
      return <TaskPage task={s.subPage.task} runs={s.subPage.runs} />;
    }
    return (
      <section className="view active" data-view="project">
        <Breadcrumb items={[{ label: "项目管理", onClick: s.backToProjects }, { label: "任务详情" }]} />
        <div className="panel">
          <p className="hint">正在加载任务详情…</p>
        </div>
      </section>
    );
  }

  const project = s.projects.filter((p) => p.id === s.currentProjectId)[0];
  if (!project && !s.projectsLoaded) {
    return (
      <section className="view active" data-view="project">
        <Breadcrumb items={[{ label: "项目管理", onClick: s.backToProjects }, { label: "项目" }]} />
        <div className="panel">
          <p className="hint">正在加载项目详情…</p>
        </div>
      </section>
    );
  }
  if (!project) {
    return (
      <section className="view active" data-view="project">
        <Breadcrumb items={[{ label: "项目管理", onClick: s.backToProjects }, { label: "项目" }]} />
        <div className="empty-block">
          <div className="eb-title">项目不存在或已被删除</div>
          <div className="eb-actions">
            <button type="button" className="primary" onClick={s.backToProjects}>
              返回项目管理
            </button>
          </div>
        </div>
      </section>
    );
  }

  const tasks = s.tasks.filter((t) => t.project_id === project.id);
  const sortedTasks = sortRows(tasks, taskSort, {
    name: (t) => t.name,
    status: (t) => t.status || "",
    created: (t) => Number(t.created_at) || 0,
  });
  const page = clampPage(s.taskPage, sortedTasks.length, s.pageSize);
  const rows = sortedTasks.slice((page - 1) * s.pageSize, page * s.pageSize);
  const successCount = tasks.filter((t) => t.status === "success").length;
  const failureCount = tasks.length - successCount;
  const findingCount = tasks.reduce((sum, t) => sum + (Number(t.finding_count) || 0), 0);
  const lastScan = tasks.reduce((latest, t) => Math.max(latest, Number(t.created_at) || 0), 0);

  return (
    <section className="view active" data-view="project">
      <Breadcrumb items={[{ label: "项目管理", onClick: s.backToProjects }, { label: project.name }]} />

      <div className="proj-banner">
        <div className="pb-avatar">
          {((project.name || "?").trim().charAt(0) || "?").toUpperCase()}
        </div>
        <div className="pb-info">
          <div className="pb-name">
            {project.name}
            <span className="chip">{project.task_count} 个任务</span>
          </div>
          <div className="pb-meta">
            {project.version ? "版本 " + project.version + "　·　" : ""}
            {project.description || <EmptyVal />}　·　创建于 {fmtEpoch(project.created_at)}
          </div>
        </div>
        <div className="pb-actions">
          <button type="button" className="primary" onClick={s.openTaskModal}>
            ＋ 新建任务
          </button>
          <button type="button" className="ghost" onClick={() => s.openEditModal("project", project)}>
            编辑项目
          </button>
        </div>
      </div>

      <div className="proj-layout">
        <div className="proj-main">
          <div className="panel proj-list-panel">
            <div className="list-head">
              <div className="lh-main">
                <h2>任务列表</h2>
                <div className="lh-sub">
                  共 {tasks.length} 个任务
                  {sortedTasks.length > s.pageSize
                    ? " · 第 " + page + " / " + Math.max(1, Math.ceil(sortedTasks.length / s.pageSize)) + " 页"
                    : ""}
                </div>
              </div>
            </div>

            {!tasks.length && !s.tasksLoaded ? (
              <div className="empty-block list-loading" role="status" aria-live="polite">
                <span className="spinner on" /> 正在加载任务…
              </div>
            ) : !tasks.length ? (
              <div className="task-empty">
                <div className="te-icon">
                  <DocSvg />
                </div>
                <div className="te-title">该项目还没有任务</div>
                <div className="te-desc">
                  点击下方「＋ 新建任务」按钮
                  <br />
                  选择目标文件与分析能力，开始第一次扫描。
                </div>
                <button type="button" className="te-cta" onClick={s.openTaskModal}>
                  ＋ 新建任务
                </button>
              </div>
            ) : (
              <>
                <div className="p-table-wrap">
                  <table className="p-table">
                    <thead>
                      <tr>
                        <SortTh label="任务名称" sortKey="name" sort={taskSort} onSort={setTaskSort} />
                        <th className="c-desc">描述</th>
                        <SortTh label="状态" sortKey="status" sort={taskSort} onSort={setTaskSort} />
                        <SortTh label="创建时间" sortKey="created" sort={taskSort} onSort={setTaskSort} />
                        <th className="c-actions" style={{ textAlign: "right" }}>操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map((t) => {
                        const caps3 = (t.capabilities || []).join(", ") || t.modules || "全量分析";
                        return (
                          <tr key={t.id}>
                            <td>
                              {t.status === "success" ? (
                                <button
                                  type="button"
                                  className="name-link clamp-2"
                                  title={t.name}
                                  onClick={() => void s.openTaskDetail(Number(t.id))}
                                >
                                  {t.name}
                                </button>
                              ) : (
                                <span className="clamp-2" title={t.name}>
                                  {t.name}
                                </span>
                              )}
                              <div className="cell-sub">
                                {t.target_name || <EmptyVal />} · {caps3}
                              </div>
                            </td>
                            <td className="c-desc">
                              <div className="cell-desc clamp-2" title={t.description}>
                                {t.description ? t.description : <EmptyVal />}
                              </div>
                            </td>
                            <td className="c-status">
                              <StatusIconText status={t.status} />
                            </td>
                            <td className="c-time" title={fmtEpochFull(t.created_at)}>
                              {fmtEpoch(t.created_at)}
                            </td>
                            <td className="c-actions">
                              <div className="row-actions">
                                <button
                                  type="button"
                                  className="icon-btn"
                                  title="编辑"
                                  aria-label="编辑"
                                  onClick={() => s.openEditModal("task", t)}
                                >
                                  <PencilSvg />
                                </button>
                                <button
                                  type="button"
                                  className="small danger-btn"
                                  onClick={() => s.requestDeleteTask(t)}
                                >
                                  删除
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
                  page={page}
                  total={sortedTasks.length}
                  label="个任务"
                  pageSize={s.pageSize}
                  onPage={s.setTaskPage}
                  onPageSize={s.setPageSize}
                />
              </>
            )}
          </div>
        </div>

        <aside className="proj-side">
          <div className="panel">
            <h3>
              <PlusSvg />
              增加任务
            </h3>
            <p className="hint">选择目标文件与分析能力，运行后结果会自动归档到当前项目。</p>
            <button type="button" className="ps-cta" onClick={s.openTaskModal}>
              ＋ 新建任务
            </button>
            <button
              type="button"
              className="ps-cta-ghost"
              onClick={() => s.openEditModal("project", project)}
            >
              <PencilSvg />
              <span>编辑项目</span>
            </button>
          </div>
          <div className="panel">
            <h3>
              <ChartSvg />
              项目概览
            </h3>
            <ul className="side-stat-list">
              <li>
                <span className="ssk">版本</span>
                <span className="ssv">{project.version || "—"}</span>
              </li>
              <li>
                <span className="ssk">任务</span>
                <span className="ssv">{tasks.length}</span>
              </li>
              <li>
                <span className="ssk">成功 / 失败</span>
                <span className="ssv">
                  {successCount} / {failureCount}
                </span>
              </li>
              <li>
                <span className="ssk">发现项</span>
                <span className="ssv">{findingCount}</span>
              </li>
              <li>
                <span className="ssk">最近扫描</span>
                <span className="ssv">{lastScan ? fmtEpoch(lastScan) : "尚未扫描"}</span>
              </li>
            </ul>
          </div>
        </aside>
      </div>
    </section>
  );
}
