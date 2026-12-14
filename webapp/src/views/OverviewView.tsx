import { useConsole } from "../state";
import { Pager } from "../components/common";
import { clampPage, fmtEpoch, fmtMs, fmtPct } from "../shared/format";
import { SEV_LABEL } from "../shared/meta";
import type { OverviewProject, Task } from "../shared/types";

const PAGE_SIZE = 10;
const RANGE_OPTIONS: [string, string][] = [
  ["1", "近 1 天"],
  ["3", "近 3 天"],
  ["7", "近 7 天"],
  ["30", "近 30 天"],
  ["all", "全部"],
];

export function OverviewView() {
  const s = useConsole();
  const ov = s.overview;
  const now = Date.now() / 1000;

  const tasks = s.tasks;
  const success = tasks.filter((t) => t.status === "success").length;
  const localFindings = tasks.reduce((sum, t) => sum + (Number(t.finding_count) || 0), 0);
  const localDuration = tasks.reduce(
    (sum, t) => sum + (typeof t.duration_ms === "number" ? t.duration_ms : 0),
    0
  );
  const analyzers = (s.health && s.health.registered_analyzers.length) || 0;
  const m = ov && ov.metrics;
  const jobs = ov && ov.jobs;
  const sev = ov && ov.severity;
  const rate = m ? m.success_rate : tasks.length ? (success / tasks.length) * 100 : 0;
  const severe = sev ? (Number(sev.critical) || 0) + (Number(sev.high) || 0) : null;
  const avg = m ? m.avg_duration_ms : tasks.length ? localDuration / tasks.length : 0;
  const metrics: { n: string | number; l: string }[] = [
    { n: m ? m.project_count || 0 : s.projects.length, l: "项目" },
    { n: m ? m.task_count || 0 : tasks.length, l: "任务" },
    { n: fmtPct(rate), l: "成功率" },
    { n: jobs ? (jobs.running || 0) + " / " + (jobs.queued || 0) : "—", l: "运行 / 排队" },
    { n: severe === null ? "—" : severe, l: "高危+严重" },
    { n: m ? m.finding_total || 0 : localFindings, l: "发现项" },
    { n: avg ? fmtMs(Math.round(avg)) : "—", l: "平均耗时" },
    { n: analyzers, l: "已注册 Analyzer" },
  ];

  const trend = ov && ov.trend;
  let maxTasks = 1;
  let trendTotal = 0;
  if (trend) {
    trend.forEach((day) => {
      maxTasks = Math.max(maxTasks, Number(day.tasks) || 0);
      trendTotal += Number(day.tasks) || 0;
    });
  }
  let trendSummary = "每天的任务量、成功数与发现项变化。";
  if (trend && trend.length) {
    let st = 0;
    let sf = 0;
    trend.forEach((d) => {
      st += Number(d.tasks) || 0;
      sf += Number(d.success) || 0;
    });
    const findings = trend.reduce((sum, d) => sum + (Number(d.findings) || 0), 0);
    trendSummary =
      "近 14 天 " +
      st +
      " 个任务 · 成功率 " +
      fmtPct(st ? (sf / st) * 100 : 0) +
      " · " +
      findings +
      " 项发现。";
  }

  /* severity */
  const sevOrder = ["critical", "high", "medium", "low", "info"];
  const sevTotal = ov
    ? sevOrder.reduce((sum, key) => sum + (Number((ov.severity || {})[key]) || 0), 0)
    : 0;

  /* project table */
  const allProjects: OverviewProject[] = (ov && ov.projects) || [];
  let filteredProjects: OverviewProject[] = [];
  if (ov) {
    const cutoff =
      s.ovProjectsRange === "all" ? 0 : now - Number(s.ovProjectsRange) * 86400;
    filteredProjects = allProjects.filter((p) => !p.last_scan_at || p.last_scan_at >= cutoff);
  }
  const pPage = clampPage(s.ovProjectsPage || 1, filteredProjects.length, PAGE_SIZE);
  const pStart = (pPage - 1) * PAGE_SIZE;
  const pRows = filteredProjects.slice(pStart, pStart + PAGE_SIZE);

  /* recent tasks */
  let filteredTasks: Task[] = [];
  if (tasks.length) {
    const cutoff = s.ovRecentRange === "all" ? 0 : now - Number(s.ovRecentRange) * 86400;
    filteredTasks = tasks.filter((t) => t.created_at >= cutoff);
  }
  const rPage = clampPage(s.ovRecentPage || 1, filteredTasks.length, PAGE_SIZE);
  const rStart = (rPage - 1) * PAGE_SIZE;
  const rRows = filteredTasks.slice(rStart, rStart + PAGE_SIZE);

  return (
    <section className="view active" data-view="overview">
      <div className="ov-hero">
        <h2>总览</h2>
        <p>
          SOInsight 是模块化 ELF / Android Native 静态分析工具箱。下面汇总本地数据库里的项目与任务，以及当前服务的运行状态。
        </p>
        {s.healthChecked && !s.health && (
          <div id="overview-offline" className="note" style={{ marginTop: 12 }}>
            未连接到本地分析服务，下面只显示本地数据库里已有的记录。
            <button
              className="small"
              type="button"
              style={{ marginLeft: 8 }}
              onClick={() => void s.checkHealth()}
            >
              重新检测连接
            </button>
          </div>
        )}
      </div>

      <div className="panel" style={{ marginTop: 14 }}>
        <div className="list-head">
          <div className="lh-main">
            <h2>数据与能力</h2>
            <div className="lh-sub">
              项目 / 任务 / 风险来自本地 SQLite 聚合，Analyzer 数量来自当前服务。
            </div>
          </div>
        </div>
        <div className="metric-row ov-metrics">
          {metrics.map((it) => (
            <div className="metric" key={it.l}>
              <div className="n">{it.n}</div>
              <div className="l">{it.l}</div>
            </div>
          ))}
        </div>
      </div>

      <div className="panel" style={{ marginTop: 14 }}>
        <div className="list-head">
          <div className="lh-main">
            <h2>近 14 天趋势</h2>
            <div className="lh-sub">{trendSummary}</div>
          </div>
        </div>
        {!ov || !trend || !trend.length ? (
          <div className="ov-empty">连接本地服务后显示近 14 天的任务与发现项趋势。</div>
        ) : !trendTotal ? (
          <div className="ov-empty">近 14 天还没有任务。</div>
        ) : (
          <>
            <div className="trend-legend">
              <span>
                <i className="lg-ok" />成功
              </span>
              <span>
                <i className="lg-err" />失败
              </span>
            </div>
            <div className="trend">
              {trend.map((day) => {
                const tasksN = Number(day.tasks) || 0;
                const ok = Number(day.success) || 0;
                const err = Number(day.errors) || 0;
                const totalH = tasksN ? Math.max(4, Math.round((tasksN / maxTasks) * 100)) : 0;
                const errPct = tasksN ? Math.round((err / tasksN) * 100) : 0;
                const tip =
                  day.date +
                  " · " +
                  tasksN +
                  " 个任务 · " +
                  ok +
                  " 成功 · " +
                  err +
                  " 失败 · " +
                  (Number(day.findings) || 0) +
                  " 项发现";
                return (
                  <div className="trend-col" title={tip} key={day.date}>
                    <div className="trend-track">
                      {totalH ? (
                        <div className="trend-stack" style={{ height: totalH + "%" }}>
                          {err > 0 && <span className="trend-err" style={{ height: errPct + "%" }} />}
                          <span className="trend-ok" />
                        </div>
                      ) : (
                        <span className="trend-zero" />
                      )}
                    </div>
                    <span className="trend-day">{day.label}</span>
                  </div>
                );
              })}
            </div>
          </>
        )}
      </div>

      <div className="ov-grid" style={{ marginTop: 14 }}>
        <div className="panel">
          <div className="list-head">
            <div className="lh-main">
              <h2>风险分布</h2>
              <div className="lh-sub">所有已保存任务的发现项按严重级别汇总。</div>
            </div>
          </div>
          {!ov ? (
            <div className="ov-empty">连接本地服务后显示所有已保存任务的严重级别分布。</div>
          ) : !sevTotal ? (
            <div className="ov-empty">
              还没有发现项。运行包含安全分析的任务后，这里会按严重级别汇总。
            </div>
          ) : (
            <>
              <div className="sev-list">
                {sevOrder.map((key) => {
                  const n = Number((ov.severity || {})[key]) || 0;
                  const pct = sevTotal ? Math.round((n / sevTotal) * 100) : 0;
                  return (
                    <div className="sev-row" key={key}>
                      <span className="sev-name">
                        <i className={"sev-dot sev-" + key} />
                        {SEV_LABEL[key] || key}
                      </span>
                      <span className="sev-bar">
                        <i className={"sev-fill sev-" + key} style={{ width: pct + "%" }} />
                      </span>
                      <span className="sev-n">{n}</span>
                    </div>
                  );
                })}
              </div>
              <div className="sev-total">共 {sevTotal} 项发现</div>
            </>
          )}
        </div>

        <div className="panel">
          <div className="list-head">
            <div className="lh-main">
              <h2>最近失败</h2>
              <div className="lh-sub">最近 5 条失败任务及原因，可点击回看当时的结果。</div>
            </div>
          </div>
          {!ov ? (
            <div className="ov-empty">连接本地服务后显示最近的失败原因。</div>
          ) : !(ov.recent_failures || []).length ? (
            <div className="ov-empty">没有失败任务，最近的扫描全部成功。</div>
          ) : (
            <>
              {(ov.failure_reasons || [])[0] &&
                ((ov.failure_reasons || [])[0].count || 0) > 1 && (
                  <div className="of-top">
                    最常见原因：{(ov.failure_reasons || [])[0].message}（
                    {(ov.failure_reasons || [])[0].count} 次）
                  </div>
                )}
              {(ov.recent_failures || []).map((f) => (
                <div
                  className="ov-failure"
                  key={f.id}
                  onClick={() => void s.openTaskDetail(Number(f.id))}
                  style={{ cursor: "pointer" }}
                >
                  <div className="of-head">
                    <b>
                      {f.project_name || "未分类"} · {f.name}
                    </b>
                    <span className="chip fail">失败</span>
                  </div>
                  <div className="of-meta">
                    {fmtEpoch(f.created_at)}
                    {f.target_name ? " · " + f.target_name : ""}
                  </div>
                  <div className="of-reason" title={f.error_message}>
                    {f.error_message}
                  </div>
                </div>
              ))}
            </>
          )}
        </div>
      </div>

      <div className="panel" style={{ marginTop: 14 }}>
        <div className="list-head">
          <div className="lh-main">
            <h2>项目最近扫描</h2>
            <div className="lh-sub">按最近扫描时间排序，超过 7 天未扫描的项目会标记为陈旧。</div>
          </div>
        </div>
        {!ov ? (
          <div className="ov-empty">连接本地服务后显示每个项目的最近扫描时间。</div>
        ) : !allProjects.length ? (
          <div className="ov-empty">
            还没有项目。新建项目并运行分析后，这里会显示最近扫描时间。
          </div>
        ) : (
          <>
            <div className="ov-toolbar">
              <select
                className="ov-range"
                value={s.ovProjectsRange}
                onChange={(e) => {
                  s.setOvProjectsRange(e.target.value);
                  s.setOvProjectsPage(1);
                }}
              >
                {RANGE_OPTIONS.map(([v, label]) => (
                  <option key={v} value={v}>
                    {label}
                  </option>
                ))}
              </select>
            </div>
            {!pRows.length ? (
              <div className="ov-empty">所选时间范围内没有已扫描的项目。可切换时间范围。</div>
            ) : (
              <>
                <div className="p-table-wrap">
                  <table className="p-table">
                    <thead>
                      <tr>
                        <th>项目名称</th>
                        <th className="c-desc">任务概况</th>
                        <th>最近状态</th>
                        <th>最近扫描</th>
                      </tr>
                    </thead>
                    <tbody>
                      {pRows.map((p) => {
                        const never = !p.last_scan_at;
                        const stale = !never && now - (p.last_scan_at || 0) > 7 * 86400;
                        return (
                          <tr key={p.id}>
                            <td>
                              <button
                                type="button"
                                className="name-link"
                                onClick={() => s.openProjectDetail(Number(p.id))}
                              >
                                {p.name}
                              </button>
                              {stale && <span className="op-stale">超过 7 天</span>}
                            </td>
                            <td className="c-desc">
                              {p.task_count} 个任务 · {p.success_count} 次成功 · {p.finding_count} 项发现
                            </td>
                            <td className="c-status">
                              {p.last_status ? (
                                <span
                                  className={
                                    "chip " + (p.last_status === "success" ? "ok" : "fail")
                                  }
                                >
                                  {p.last_status === "success" ? "最近成功" : "最近失败"}
                                </span>
                              ) : (
                                <span className="chip info">未扫描</span>
                              )}
                            </td>
                            <td className="c-time">
                              {never ? "尚未扫描" : fmtEpoch(p.last_scan_at)}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                <Pager
                  page={pPage}
                  total={filteredProjects.length}
                  label="个项目"
                  pageSize={PAGE_SIZE}
                  onPage={s.setOvProjectsPage}
                />
              </>
            )}
          </>
        )}
      </div>

      <div className="panel" style={{ marginTop: 14 }}>
        <div className="list-head">
          <div className="lh-main">
            <h2>最近任务</h2>
            <div className="lh-sub">按创建时间倒序取最近 5 条，成功后可直接回放完整结果。</div>
          </div>
        </div>
        {!tasks.length ? (
          <div className="empty-block">
            <div className="eb-title">还没有任务</div>
            <div className="eb-hint">
              进入项目详情创建任务并运行分析，这里会显示最近任务。
            </div>
            <div className="eb-actions">
              <button type="button" className="primary" onClick={() => s.setView("config")}>
                去项目管理
              </button>
            </div>
          </div>
        ) : (
          <>
            <div className="ov-toolbar">
              <select
                className="ov-range"
                value={s.ovRecentRange}
                onChange={(e) => {
                  s.setOvRecentRange(e.target.value);
                  s.setOvRecentPage(1);
                }}
              >
                {RANGE_OPTIONS.map(([v, label]) => (
                  <option key={v} value={v}>
                    {label}
                  </option>
                ))}
              </select>
            </div>
            {!rRows.length ? (
              <div className="ov-empty">所选时间范围内没有任务。可切换时间范围。</div>
            ) : (
              <>
                <div className="p-table-wrap">
                  <table className="p-table">
                    <thead>
                      <tr>
                        <th>任务名称</th>
                        <th>所属项目</th>
                        <th>开始时间</th>
                        <th>实例数</th>
                        <th>状态</th>
                        <th style={{ textAlign: "right" }}>操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {rRows.map((t) => (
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
                            <div className="cell-sub">{t.target_name || "—"}</div>
                          </td>
                          <td>{t.project_name || "未分类"}</td>
                          <td className="c-time">{fmtEpoch(t.created_at)}</td>
                          <td>{typeof t.run_count === "number" ? t.run_count : "—"}</td>
                          <td className="c-status">
                            {t.status === "running" ? (
                              <span className="chip info">运行中</span>
                            ) : (
                              <span className={"chip " + (t.status === "success" ? "ok" : "fail")}>
                                {t.status === "success" ? "成功" : "失败"}
                              </span>
                            )}
                          </td>
                          <td className="c-actions">
                            <div className="row-actions">
                              <button
                                type="button"
                                className="small"
                                onClick={() => void s.openTaskDetail(Number(t.id))}
                              >
                                查看
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <Pager
                  page={rPage}
                  total={filteredTasks.length}
                  label="个任务"
                  pageSize={PAGE_SIZE}
                  onPage={s.setOvRecentPage}
                />
              </>
            )}
          </>
        )}
      </div>
    </section>
  );
}
