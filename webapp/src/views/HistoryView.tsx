import { useConsole } from "../state";
import { Pager } from "../components/common";
import { clampPage, fmtEpoch } from "../shared/format";

const PAGE_SIZE = 10;

export function HistoryView() {
  const s = useConsole();
  const page = clampPage(s.historyPage, s.tasks.length, PAGE_SIZE);
  const rows = s.tasks.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  return (
    <section className="view active" data-view="history">
      <div className="panel">
        <h2>任务管理</h2>
        <p className="hint" style={{ marginTop: 0 }}>
          任务与完整分析结果已保存在本地 SQLite 数据库中，刷新页面后仍然保留。
        </p>
        {!s.tasks.length ? (
          <div className="empty-block">
            <div className="eb-title">还没有任务</div>
            <div className="eb-hint">
              进入项目详情创建任务并运行分析，任务与完整结果会保存在本地数据库，刷新页面不丢失。
            </div>
            <div className="eb-actions">
              <button type="button" className="primary" onClick={() => s.setView("config")}>
                去项目管理
              </button>
            </div>
          </div>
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
                    <th>执行状态</th>
                    <th style={{ textAlign: "right" }}>操作</th>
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
                        <div className="cell-sub">{t.target_name || "—"}</div>
                      </td>
                      <td>{t.project_name || "—"}</td>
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
                  ))}
                </tbody>
              </table>
            </div>
            <Pager
              page={page}
              total={s.tasks.length}
              label="个任务"
              pageSize={PAGE_SIZE}
              onPage={s.setHistoryPage}
            />
          </>
        )}
      </div>
    </section>
  );
}
