import { useEffect, useRef, useState } from "react";
import { useConsole } from "../state";
import { PencilSvg, Pager } from "../components/common";
import { clampPage, fmtEpoch } from "../shared/format";
import type { Project } from "../shared/types";

const PAGE_SIZE = 10;

function RowMenu({ project }: { project: Project }) {
  const s = useConsole();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLSpanElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("click", onDoc);
    return () => document.removeEventListener("click", onDoc);
  }, [open]);

  return (
    <span className="menu-wrap" ref={ref}>
      <button
        type="button"
        className="menu-dots"
        aria-label="更多操作"
        title="更多操作"
        onClick={(e) => {
          e.stopPropagation();
          setOpen((v) => !v);
        }}
      >
        ⋮
      </button>
      <div className={"menu-pop" + (open ? " open" : "")}>
        <button
          type="button"
          onClick={() => {
            setOpen(false);
            s.requestDeleteProject(project);
          }}
        >
          删除项目…
        </button>
      </div>
    </span>
  );
}

export function ProjectsView() {
  const s = useConsole();
  const q = s.projectQuery;
  const all = q
    ? s.projects.filter(
        (p) =>
          (p.name || "").toLowerCase().indexOf(q) >= 0 ||
          (p.description || "").toLowerCase().indexOf(q) >= 0 ||
          (p.version || "").toLowerCase().indexOf(q) >= 0
      )
    : s.projects;
  const page = clampPage(s.projectPage, all.length, PAGE_SIZE);
  const rows = all.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  return (
    <section className="view active" data-view="config">
      {s.healthChecked && !s.health && (
        <div id="banner" className="show">
          <h3>页面还无法调用分析：未连接到本地分析服务</h3>
          <p>
            浏览器里的 HTML 自己不能执行本机的 Python 分析。请先在<strong>项目目录</strong>
            启动本地服务，再刷新本页：
          </p>
          <pre>{`Windows：双击 backend\\start-web.bat
任意平台：py -3 backend/server.py          # 启动并自动打开浏览器
指定端口：py -3 backend/server.py --port 9000`}</pre>
          <p>
            推荐用 <code>py -3</code>（Python 3.10）而不是裸 <code>python</code>：
            本机默认的 Python 3.13 未安装依赖 PyYAML，用它会启动失败。
          </p>
          <p>
            服务只绑定 127.0.0.1，不会把本机文件暴露到局域网；分析由服务以子进程方式调用{" "}
            <code>python -m soinsight</code> 完成。
          </p>
          <div className="actions">
            <button className="small" type="button" onClick={() => void s.checkHealth()}>
              重新检测连接
            </button>
          </div>
        </div>
      )}

      <div className="panel">
        <div className="list-head">
          <div className="lh-main">
            <h2>项目管理</h2>
            <div className="lh-sub">
              项目用于把一批分析任务归到一起。点击项目名称进入项目详情，在里面创建任务。
            </div>
          </div>
          <div className="lh-actions">
            <input
              id="project-search"
              className="search-input"
              placeholder="搜索项目名称或描述…"
              spellCheck={false}
              value={s.projectQuery}
              onChange={(e) => {
                s.setProjectQuery(e.target.value.trim().toLowerCase());
                s.setProjectPage(1);
              }}
            />
            <button className="primary new-project-btn" type="button" onClick={s.openProjectModal}>
              ＋ 新建项目
            </button>
          </div>
        </div>

        {!s.projects.length ? (
          <div className="empty-block">
            <div className="eb-title">还没有项目</div>
            <div className="eb-hint">
              项目用于把一批分析任务归到一起，创建后可在详情页里建任务。
            </div>
            <div className="eb-actions">
              <button type="button" className="primary" onClick={s.openProjectModal}>
                ＋ 新建项目
              </button>
            </div>
          </div>
        ) : !all.length ? (
          <div className="empty-block">
            <div className="eb-title">没有匹配「{s.projectQuery}」的项目</div>
            <div className="eb-hint">换个关键词试试，或清空搜索框查看全部项目。</div>
          </div>
        ) : (
          <>
            <div className="p-table-wrap">
              <table className="p-table">
                <thead>
                  <tr>
                    <th>项目名称</th>
                    <th>版本</th>
                    <th className="c-desc">描述</th>
                    <th>创建时间</th>
                    <th style={{ textAlign: "right" }}>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((p) => (
                    <tr key={p.id}>
                      <td>
                        <button
                          type="button"
                          className="name-link clamp-2"
                          title={p.name}
                          onClick={() => s.openProjectDetail(Number(p.id))}
                        >
                          {p.name}
                        </button>
                        <div className="cell-sub">{p.task_count} 个任务</div>
                      </td>
                      <td>{p.version || "—"}</td>
                      <td className="c-desc">
                        <div className="cell-desc clamp-2" title={p.description}>
                          {p.description ? p.description : <span className="cell-sub">（无描述）</span>}
                        </div>
                      </td>
                      <td className="c-time">{fmtEpoch(p.created_at)}</td>
                      <td className="c-actions">
                        <div className="row-actions">
                          <button
                            type="button"
                            className="icon-btn"
                            title="编辑"
                            aria-label="编辑"
                            onClick={() => s.openEditModal("project", p)}
                          >
                            <PencilSvg />
                          </button>
                          <RowMenu project={p} />
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager
              page={page}
              total={all.length}
              label="个项目"
              pageSize={PAGE_SIZE}
              onPage={s.setProjectPage}
            />
          </>
        )}
      </div>
    </section>
  );
}
