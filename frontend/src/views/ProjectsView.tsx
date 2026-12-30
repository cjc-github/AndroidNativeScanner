import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useConsole } from "../state";
import { EmptyVal, Pager, PencilSvg, SearchInput, SortTh, TrashSvg } from "../components/common";
import { DEFAULT_PAGE_SIZE, clampPage, fmtEpoch, fmtEpochFull } from "../shared/format";
import { sortRows, type SortState } from "../shared/list";
import type { Project } from "../shared/types";

/** 行尾「⋮」菜单。
 *
 *  菜单用 Portal 挂到 document.body、position: fixed 按视口坐标定位：
 *  表格容器为横向滚动设了 overflow，容器内的绝对定位下拉会被纵向裁掉，
 *  且「翻到按钮上方」也要求容器内上方有空间——表格只有一行时根本不够。
 *  Portal 到 body 后不受任何 overflow / 层叠上下文影响，再按视口空间
 *  决定向下还是向上弹、左右夹在视口内，并随滚动 / 缩放跟着按钮走。
 */
function RowMenu({ project }: { project: Project }) {
  const s = useConsole();
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<{ left: number; top: number } | null>(null);
  const wrapRef = useRef<HTMLSpanElement>(null);
  const popRef = useRef<HTMLDivElement>(null);

  const close = useCallback(() => {
    setOpen(false);
    setPos(null);
  }, []);

  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      const target = e.target as Node;
      if (wrapRef.current && wrapRef.current.contains(target)) return;
      if (popRef.current && popRef.current.contains(target)) return;
      close();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") close();
    };
    document.addEventListener("click", onDoc);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("click", onDoc);
      document.removeEventListener("keydown", onKey);
    };
  }, [open, close]);

  useLayoutEffect(() => {
    if (!open) return;
    const place = () => {
      const dots = wrapRef.current?.querySelector<HTMLElement>(".menu-dots");
      const pop = popRef.current;
      if (!dots || !pop) return;
      const a = dots.getBoundingClientRect();
      const p = pop.getBoundingClientRect();
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      const gap = 6;
      const edge = 8;
      let top = a.bottom + gap;
      // 视口下方放不下、上方有空间就向上弹；两侧都放不下就贴住底边
      if (top + p.height > vh - edge) {
        const above = a.top - gap - p.height;
        top = above >= edge ? above : Math.max(edge, vh - edge - p.height);
      }
      const left = Math.min(Math.max(a.right - p.width, edge), vw - p.width - edge);
      setPos((cur) =>
        cur && cur.left === left && cur.top === top ? cur : { left, top }
      );
    };
    place();
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
  }, [open]);

  return (
    <>
      <button
        type="button"
        className="icon-btn"
        title="编辑项目"
        aria-label={"编辑项目：" + project.name}
        onClick={() => s.openEditModal("project", project)}
      >
        <PencilSvg />
      </button>
      <span className="menu-wrap" ref={wrapRef}>
        <button
          type="button"
          className="menu-dots"
          aria-label={"更多操作：" + project.name}
          aria-haspopup="menu"
          aria-expanded={open}
          title="更多操作"
          onClick={(e) => {
            e.stopPropagation();
            if (open) close();
            else setOpen(true);
          }}
        >
          ⋮
        </button>
        {open &&
          createPortal(
            <div
              className="menu-pop open"
              ref={popRef}
              role="menu"
              style={
                pos
                  ? { left: pos.left, top: pos.top }
                  : { left: 0, top: 0, visibility: "hidden" }
              }
            >
              <button
                type="button"
                role="menuitem"
                className="danger"
                onClick={() => {
                  close();
                  s.requestDeleteProject(project);
                }}
              >
                <TrashSvg />
                <span>删除项目…</span>
              </button>
            </div>,
            document.body
          )}
      </span>
    </>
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
  const page = clampPage(s.projectPage, sorted.length, DEFAULT_PAGE_SIZE);
  const rows = sorted.slice((page - 1) * DEFAULT_PAGE_SIZE, page * DEFAULT_PAGE_SIZE);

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
            <SearchInput
              id="project-search"
              aria-label="搜索项目名称或描述"
              placeholder="搜索项目名称或描述…"
              spellCheck={false}
              value={s.projectQuery}
              onValueChange={(value) => {
                s.setProjectQuery(value.trim().toLowerCase());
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
              onPage={s.setProjectPage}
            />
          </>
        )}
      </div>
    </section>
  );
}