import { useState } from "react";
import { useConsole } from "../state";
import { ChevronSvg, KV } from "../components/common";
import type { CatalogModule } from "../shared/types";

function CapabilityMap({ modules }: { modules: CatalogModule[] }) {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  if (!modules.length) {
    return (
      <p className="hint" style={{ margin: 0 }}>
        未获取到能力目录，连接本地服务后自动显示。
      </p>
    );
  }
  let done = 0;
  let total = 0;
  return (
    <>
      <div className="cap-tree" role="tree">
        {modules.map((mod) => {
          const caps = mod.capabilities || [];
          if (!caps.length) return null;
          const implemented = caps.filter((c) => c.implemented).length;
          done += implemented;
          total += caps.length;
          const open = !!expanded[mod.id];
          return (
            <section
              key={mod.id}
              className={"cap-group" + (open ? " open" : "")}
              data-group={mod.id}
              role="treeitem"
              aria-expanded={open}
            >
              <div
                className="domain-head"
                role="group"
                onClick={() => setExpanded((prev) => ({ ...prev, [mod.id]: !prev[mod.id] }))}
              >
                <button
                  className="tw"
                  type="button"
                  aria-expanded={open}
                  aria-label={"展开或收起 " + mod.name}
                >
                  <ChevronSvg />
                </button>
                <span className="g-name">{mod.name}</span>
                <span className="g-count">
                  {implemented}/{caps.length}
                </span>
              </div>
              <div className="children" role="group">
                {caps.map((cap) => (
                  <div className="cap-card map-leaf" role="treeitem" key={cap.id}>
                    <span
                      className={"map-dot " + (cap.implemented ? "done" : "planned")}
                      aria-hidden="true"
                    />
                    <span className="cmd">{cap.id}</span>
                    <span className="cn">{cap.name || ""}</span>
                  </div>
                ))}
              </div>
            </section>
          );
        })}
      </div>
      <p className="hint" style={{ margin: "10px 0 0" }}>
        共 <b>{total}</b> 项能力，已实现 <b>{done}</b> 项，规划中 <b>{total - done}</b> 项。
        <span
          className="map-dot done"
          style={{ display: "inline-block", verticalAlign: "middle" }}
        />{" "}
        已实现　
        <span
          className="map-dot planned"
          style={{ display: "inline-block", verticalAlign: "middle" }}
        />{" "}
        规划中。点域头展开查看。
      </p>
    </>
  );
}

export function SettingsView() {
  const s = useConsole();
  const project = s.projects.filter((p) => p.id === s.currentProjectId)[0];
  const h = s.health;

  return (
    <section className="view active" data-view="settings">
      <div className="panel">
        <h2>设置</h2>
        <p className="hint" style={{ marginTop: 0 }}>
          偏好只保存在本机浏览器（localStorage），项目与任务数据保存在本地 SQLite
          数据库，两者互不影响。
        </p>

        <div className="section-title" style={{ marginTop: 18 }}>
          界面风格
        </div>
        <select
          className="style-switch"
          aria-label="界面风格"
          title="界面风格（快捷键 1-4）"
          value={s.styleName}
          onChange={(e) => s.setStyleName(e.target.value)}
        >
          <option value="a">暗黑指挥中心</option>
          <option value="b">清爽 SaaS 浅色</option>
          <option value="c">极简开发者终端</option>
          <option value="d">霓虹薄荷</option>
        </select>
        <p className="hint" style={{ marginTop: 8 }}>
          默认使用第二项「清爽 SaaS 浅色」，快捷键 1-4 可快速切换。选择保存在本机浏览器，刷新与下次进入仍生效。
        </p>

        <div className="section-title" style={{ marginTop: 18 }}>
          当前偏好
        </div>
        <KV
          rows={[
            ["分析模式", s.mode === "scan" ? "组合扫描（全部已实现能力）" : "多选能力"],
            ["已选能力", s.capabilities.length ? s.capabilities.join(", ") : "（未选择）"],
            ["服务器路径", s.pathValue ? s.pathValue : "（未设置）"],
            ["当前项目", project ? project.name : "（未选择）"],
          ]}
        />
        <div className="row" style={{ marginTop: 12 }}>
          <button type="button" className="small" onClick={s.clearPrefs}>
            清除本地偏好
          </button>
        </div>
        <p className="hint" style={{ marginTop: 8 }}>
          清除后模式、已选能力与服务器路径会回到初始状态，分析结果与任务记录不受影响。
        </p>
      </div>

      <div className="panel" style={{ marginTop: 14 }}>
        <h2>运行环境</h2>
        <p className="hint" style={{ marginTop: 0 }}>
          来自本地分析服务 <code>/api/health</code>，用于确认页面连的是哪一份服务。
        </p>
        {!h ? (
          <KV rows={[["服务状态", "未连接到本地分析服务"]]} />
        ) : (
          <KV
            rows={[
              ["服务状态", "正常"],
              ["版本", "v" + h.version],
              ["Python", h.python],
              ["平台", h.platform],
              ["仓库根目录", h.repo_root],
              ["已注册 Analyzer", String(h.registered_analyzers.length)],
              ["单次分析超时上限", h.analysis_timeout_seconds + " s"],
            ]}
          />
        )}
      </div>

      <div className="panel" style={{ marginTop: 14 }}>
        <h2>分析能力</h2>
        <p className="hint" style={{ marginTop: 0 }}>
          SOInsight 全量分析能力地图，含已实现与规划中的能力。来自 <code>/api/modules</code>。
        </p>
        <CapabilityMap modules={s.catalogModules} />
      </div>
    </section>
  );
}
