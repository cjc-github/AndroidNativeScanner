import { useState } from "react";
import { useConsole } from "../state";
import { ChevronSvg, KV } from "../components/common";
import { CAP_META } from "../shared/meta";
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
      <div className="cap-tree settings-cap-tree" role="tree">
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
                {caps.map((cap) => {
                  const local = CAP_META[cap.id];
                  const name = cap.name || (local && local.name) || cap.id;
                  const desc = (local && local.desc) || cap.description || "";
                  return (
                    <div className="cap-card map-leaf" role="treeitem" key={cap.id}>
                      <span
                        className={"map-dot " + (cap.implemented ? "done" : "planned")}
                        aria-hidden="true"
                      />
                      <div className="map-main">
                        <div className="map-head">
                          <span className="map-name">{name}</span>
                          <span className="cmd">{cap.id}</span>
                        </div>
                        <div className="map-desc">{desc || "暂无描述"}</div>
                      </div>
                    </div>
                  );
                })}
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

type SettingsTab = "style" | "prefs" | "env" | "caps";

const SETTINGS_TABS: { key: SettingsTab; label: string }[] = [
  { key: "style", label: "界面风格" },
  { key: "prefs", label: "当前偏好" },
  { key: "env", label: "运行环境" },
  { key: "caps", label: "分析能力" },
];

export function SettingsView() {
  const s = useConsole();
  const [tab, setTab] = useState<SettingsTab>("style");
  const project = s.projects.filter((p) => p.id === s.currentProjectId)[0];
  const h = s.health;

  const moveTab = (delta: number) => {
    const index = SETTINGS_TABS.findIndex((item) => item.key === tab);
    const next = (index + delta + SETTINGS_TABS.length) % SETTINGS_TABS.length;
    setTab(SETTINGS_TABS[next].key);
  };

  return (
    <section className="view active" data-view="settings">
      <div className="settings-layout">
        <nav
          className="settings-tabs"
          role="tablist"
          aria-label="设置分类"
          aria-orientation="vertical"
          onKeyDown={(e) => {
            if (e.key !== "ArrowUp" && e.key !== "ArrowDown") return;
            e.preventDefault();
            moveTab(e.key === "ArrowDown" ? 1 : -1);
          }}
        >
          {SETTINGS_TABS.map((item) => (
            <button
              key={item.key}
              type="button"
              id={"settings-tab-" + item.key}
              className={"settings-tab" + (tab === item.key ? " active" : "")}
              role="tab"
              aria-selected={tab === item.key}
              aria-controls={"settings-panel-" + item.key}
              tabIndex={tab === item.key ? 0 : -1}
              onClick={() => setTab(item.key)}
            >
              {item.label}
            </button>
          ))}
        </nav>

        {tab === "style" && (
          <div
            className="panel settings-panel"
            id="settings-panel-style"
            role="tabpanel"
            aria-labelledby="settings-tab-style"
          >
            <h2>界面风格</h2>
            <p className="hint" style={{ marginTop: 0 }}>
              偏好只保存在本机浏览器（localStorage），项目与任务数据保存在本地状态
              文件，两者互不影响。
            </p>
            <select
              className="style-switch"
              aria-label="界面风格"
              title="界面风格（快捷键 1-8）"
              value={s.styleName}
              onChange={(e) => s.setStyleName(e.target.value)}
            >
              <option value="a">暗黑指挥中心</option>
              <option value="b">清爽 SaaS 浅色</option>
              <option value="c">极简开发者终端</option>
              <option value="d">霓虹薄荷</option>
              <option value="e">明亮指挥中心（A 反色）</option>
              <option value="f">暗黑 SaaS（B 反色）</option>
              <option value="g">浅色开发者终端（C 反色）</option>
              <option value="h">浅色霓虹薄荷（D 反色）</option>
            </select>
            <p className="hint" style={{ marginTop: 8 }}>
              默认使用第二项「清爽 SaaS 浅色」，快捷键 1-8 可快速切换。选择保存在本机浏览器，刷新与下次进入仍生效。
            </p>
          </div>
        )}

        {tab === "prefs" && (
          <div
            className="panel settings-panel"
            id="settings-panel-prefs"
            role="tabpanel"
            aria-labelledby="settings-tab-prefs"
          >
            <h2>当前偏好</h2>
            <KV
              rows={[
                ["分析模式", s.mode === "scan" ? "全量分析（全部已实现能力）" : "自定义分析项"],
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
        )}

        {tab === "env" && (
          <div
            className="panel settings-panel"
            id="settings-panel-env"
            role="tabpanel"
            aria-labelledby="settings-tab-env"
          >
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
            <div className="row" style={{ marginTop: 12 }}>
              <a className="btn-link" href="/so-scan.html">
                打开深度分析台 →
              </a>
            </div>
          </div>
        )}

        {tab === "caps" && (
          <div
            className="panel settings-panel"
            id="settings-panel-caps"
            role="tabpanel"
            aria-labelledby="settings-tab-caps"
          >
            <h2>分析能力</h2>
            <p className="hint" style={{ marginTop: 0 }}>
              SOInsight 全量分析能力地图，含已实现与规划中的能力。来自 <code>/api/modules</code>。
            </p>
            <CapabilityMap modules={s.catalogModules} />
          </div>
        )}
      </div>
    </section>
  );
}
