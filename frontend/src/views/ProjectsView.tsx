import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { useConsole } from "../state";
import { EmptyVal, Pager, SortTh } from "../components/common";
import { clampPage, fmtEpoch, fmtEpochFull } from "../shared/format";
import { sortRows, type SortState } from "../shared/list";
import type { Project } from "../shared/types";

function RowMenu({ project }: { project: Project }) {
  const s = useConsole();
  const [open, setOpen] = useState(false);
  const [up, setUp] = useState(false);
  const ref = useRef<HTMLSpanElement>(null);
  const popRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("click", onDoc);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("click", onDoc);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  // 表格容器为了横向滚动设了 overflow，纵向也会裁剪绝对定位的下拉：
  // 下方放不下时给菜单加上 .up 改为向上弹，否则最后一行的菜单点不到。
  useLayoutEffect(() => {
    if (!open) {
      setUp(false);
      return;
    }
    const pop = popRef.current;
    if (!pop) return;
    const rect = pop.getBoundingClientRect();
    const wrap = pop.closest(".p-table-wrap");
    const limit = wrap
      ? wrap.getBoundingClientRect()
      : { top: 0, bottom: window.innerHeight };
    // 下方放不下、且容器内上方还装得下整块菜单，才改成向上弹
    setUp(rect.bottom > limit.bottom + 1 && rect.top - limit.top > rect.height + 8);
  }, [open]);

  return (
    <span className="menu-wrap" ref={ref}>
      <button
        type="button"
        className="menu-dots"
        aria-label={"更多操作：" + project.name}
        aria-haspopup="menu"
        aria-expanded={open}
        title="更多操作"
        onClick={(e) => {
          e.stopPropagation();
          setOpen((v) => !v);
        }}
      >
        ⋮
      </button>
      <div
        className={"menu-pop" + (open ? " open" : "") + (up ? " up" : "")}
        ref={popRef}
        role="menu"
      >
        <button
          type="button"
          role="menuitem"
          onClick={() => {
            setOpen(false);
            s.openEditModal("project", project);
          }}
        >
          编辑项目…
        </button>
        <button
          type="button"
          role="menuitem"
          className="danger"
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
  const [sort, setSort] = useState<SortState | null>(null);
  const q = s.projectQuery;
  const all = q
    ? s.projects.filter(
        (p) =>
          (p.name || "").toLowerCase().indexOf(q) >= 0 ||
          (p.description || "").toLowerCase().indexOf(q) >= 0 ||
          (p.version || "").toLowerCase().indexOf(q) >= 0
      )
    : s.projects;
  const sorted = sortRows(all, sort, {
    name: (p) => p.name,
    version: (p) => p.version || "",
    created: (p) => Number(p.created_at) || 0,
    tasks: (p) => Number(p.task_count) || 0,
  });
  const page = clampPage(s.projectPage, sorted.length, s.pageSize);
  const rows = sorted.slice((page - 1) * s.pageSize, page * s.pageSize);

  return (
    <section className="view active" data-view="config">
      {s.healthChecked && !s.health && (
        <div id="banner" className="show">
          <h3>页面还无法调用分析：未连接到本地分析服务</h3>
          <p>
            浏览器里的 HTML 自己不能执行本机的 Python 分析。请先在<strong>项目目录</strong>
            启动本地服务，再刷新本页：
          </p>
          <pre>{`Windows：双击 scripts\\start-web.bat
任意平台：./scripts/start.sh
指定端口：./scripts/start.sh --port 9000`}</pre>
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
              aria-label="搜索项目名称或描述"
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

        {!s.projects.length && !s.projectsLoaded ? (
          <div className="empty-block list-loading" role="status" aria-live="polite">
            <span className="spinner on" /> 正在加载项目…
          </div>
        ) : !s.projects.length ? (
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
                    <SortTh label="项目名称" sortKey="name" sort={sort} onSort={setSort} />
                    <SortTh label="版本" sortKey="version" sort={sort} onSort={setSort} />
                    <th className="c-desc">描述</th>
                    <SortTh label="创建时间" sortKey="created" sort={sort} onSort={setSort} />
                    <th className="c-actions" style={{ textAlign: "right" }}>操作</th>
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
                      <td>{p.version ? p.version : <EmptyVal />}</td>
                      <td className="c-desc">
                        <div className="cell-desc clamp-2" title={p.description}>
                          {p.description ? p.description : <EmptyVal />}
                        </div>
                      </td>
                      <td className="c-time" title={fmtEpochFull(p.created_at)}>
                        {fmtEpoch(p.created_at)}
                      </td>
                      <td className="c-actions">
                        <div className="row-actions">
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
              total={sorted.length}
              label="个项目"
              pageSize={s.pageSize}
              onPage={s.setProjectPage}
              onPageSize={s.setPageSize}
            />
          </>
        )}
      </div>
    </section>
  );
}