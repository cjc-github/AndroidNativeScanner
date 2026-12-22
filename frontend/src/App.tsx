import { useEffect, useLayoutEffect, useRef } from "react";
import { ConsoleProvider, useConsole } from "./state";
import { OverviewView } from "./views/OverviewView";
import { ProjectsView } from "./views/ProjectsView";
import { ProjectDetailView } from "./views/ProjectDetailView";
import { ResultsView } from "./views/ResultsView";
import { HistoryView } from "./views/HistoryView";
import { PresetsView } from "./views/PresetsView";
import { SettingsView } from "./views/SettingsView";
import { ProjectModal, EditModal, ConfirmModal } from "./components/BasicModals";
import { TaskWizardModal } from "./components/TaskWizardModal";
import { PresetModal } from "./components/PresetModal";
import { STYLE_ORDER, isStyleName } from "./shared/styles";

const NavIcon = ({ name }: { name: string }) => {
  if (name === "overview") {
    return (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
        <rect x="3" y="3" width="7.5" height="7.5" rx="1.5" />
        <rect x="13.5" y="3" width="7.5" height="7.5" rx="1.5" />
        <rect x="3" y="13.5" width="7.5" height="7.5" rx="1.5" />
        <rect x="13.5" y="13.5" width="7.5" height="7.5" rx="1.5" />
      </svg>
    );
  }
  if (name === "config") {
    return (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
        <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
      </svg>
    );
  }
  if (name === "history") {
    return (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="12" cy="12" r="9" />
        <path d="M12 7v5l3.2 1.9" />
      </svg>
    );
  }
  if (name === "presets") {
    return (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
        <path d="M4 17l6-6-6-6" />
        <path d="M12 19h8" />
      </svg>
    );
  }
  if (name === "results") {
    return (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
        <path d="M3 20h18" />
        <path d="M6.5 20v-5" />
        <path d="M12 20V6" />
        <path d="M17.5 20v-8" />
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="12" cy="12" r="3" />
      <path d="M19.4 15a1.7 1.7 0 0 0 .34 1.87l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.7 1.7 0 0 0-1.87-.34 1.7 1.7 0 0 0-1.03 1.56V21a2 2 0 1 1-4 0v-.09A1.7 1.7 0 0 0 8.94 19.4a1.7 1.7 0 0 0-1.87.34l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.7 1.7 0 0 0 .34-1.87 1.7 1.7 0 0 0-1.56-1.03H3a2 2 0 1 1 0-4h.09A1.7 1.7 0 0 0 4.6 8.94a1.7 1.7 0 0 0-.34-1.87l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.7 1.7 0 0 0 1.87.34h.08A1.7 1.7 0 0 0 10 3.04V3a2 2 0 1 1 4 0v.09a1.7 1.7 0 0 0 1.03 1.56 1.7 1.7 0 0 0 1.87-.34l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.7 1.7 0 0 0-.34 1.87v.08a1.7 1.7 0 0 0 1.56 1.04H21a2 2 0 1 1 0 4h-.09a1.7 1.7 0 0 0-1.51 1.03z" />
    </svg>
  );
};

/* 品牌标记：顶栏与 B/F 风格的顶部导航条右侧共用同一个图标 */
const BrandMark = ({ size = 26 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 26 26" fill="none" aria-hidden="true">
    <rect x="1.5" y="1.5" width="23" height="23" rx="6" stroke="currentColor" strokeWidth="1.8" />
    <path
      d="M8 8v10M8 13h3.5a2.5 2.5 0 0 0 0-5H8v10"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
    <path
      d="M14.5 18v-6.5h4.5M16 12.5h3"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeOpacity=".7"
      strokeLinecap="round"
    />
  </svg>
);

function Layout() {
  const s = useConsole();
  const topbarRef = useRef<HTMLElement>(null);
  // B / F 风格把左侧导航变成顶部横向导航条：品牌与健康状态并到同一条里，
  // 不再单独占一行顶栏（.topbar 隐藏，--topbar-h 实测为 0）。
  const mergedNav = s.styleName === "b" || s.styleName === "f";

  useLayoutEffect(() => {
    const sync = () => {
      if (topbarRef.current) {
        document.documentElement.style.setProperty(
          "--topbar-h",
          topbarRef.current.offsetHeight + "px"
        );
      }
    };
    sync();
    window.addEventListener("resize", sync);
    return () => window.removeEventListener("resize", sync);
  }, []);

  useLayoutEffect(() => {
    if (topbarRef.current) {
      document.documentElement.style.setProperty(
        "--topbar-h",
        topbarRef.current.offsetHeight + "px"
      );
    }
  }, [s.health, s.styleName]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA") return;
      if ((e.target as HTMLElement | null)?.isContentEditable) return;
      const idx = ["1", "2", "3", "4", "5", "6", "7", "8"].indexOf(e.key);
      if (idx >= 0) s.setStyleName(STYLE_ORDER[idx]);
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [s]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (s.wizardOpen && s.running) return;
      if (s.confirm) {
        s.closeConfirm();
        return;
      }
      if (s.editTarget) {
        s.closeEditModal();
        return;
      }
      if (s.presetModal) {
        s.closePresetModal();
        return;
      }
      if (s.projectModalOpen) {
        s.closeProjectModal();
        return;
      }
      if (s.wizardOpen) s.closeTaskModal();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [s]);

  const navView = s.view === "project" ? "config" : s.view;
  const healthText = s.health
    ? "服务正常"
    : !s.healthChecked || s.healthChecking
    ? "正在连接本地服务…"
    : "未连接";
  const healthTitle = s.health
    ? "版本 v" +
      s.health.version +
      " · " +
      (s.health.registered_analyzers || []).length +
      " 个 Analyzer · Python " +
      s.health.python +
      " · 超时上限 " +
      (s.health.analysis_timeout_seconds || 180) +
      " s（详情见「设置 → 运行环境」）"
    : undefined;

  const navItems = [
    { key: "overview", label: "总览" },
    { key: "config", label: "项目管理" },
    { key: "history", label: "任务管理" },
    { key: "presets", label: "分析脚本" },
    { key: "results", label: "分析结果" },
    { key: "settings", label: "设置" },
  ] as const;

  const go = (view: string) => {
    if (view === "results" && !s.response) return;
    s.setView(view as typeof s.view);
  };

  return (
    <>
      <header className={"topbar" + (mergedNav ? " is-merged" : "")} ref={topbarRef}>
        <div className="brand">
          <BrandMark />
          SOInsight <span className="sub">Web 控制台 · ELF 静态分析</span>
        </div>
        <span className="topbar-spacer" />
        <div className="health" title={healthTitle}>
          <span className={"dot" + (s.health ? " ok" : s.healthChecked ? " bad" : "")} />
          <span>{healthText}</span>
        </div>
      </header>

      <div className="shell">
        <nav className="sidenav">
          {navItems
            .filter((item) => item.key !== "settings")
            .map((item) => (
              <button
                key={item.key}
                className={"nav-item" + (navView === item.key ? " active" : "")}
                data-view={item.key}
                type="button"
                aria-current={navView === item.key ? "page" : undefined}
                disabled={item.key === "results" && !s.response}
                onClick={() => go(item.key)}
              >
                <span className="nav-ico" aria-hidden="true">
                  <NavIcon name={item.key} />
                </span>
                <span className="nav-text">{item.label}</span>
                {item.key === "history" && s.tasks.length > 0 && (
                  <span
                    className="nav-badge"
                    title={"共 " + s.tasks.length + " 个任务"}
                    aria-label={"共 " + s.tasks.length + " 个任务"}
                  >
                    {s.tasks.length}
                  </span>
                )}
                {item.key === "results" && s.response && (
                  <span className="nav-badge" title="当前正在查看的分析结果" aria-label="当前有分析结果">
                    1
                  </span>
                )}
              </button>
            ))}
          <div className="nav-sep" />
          <button
            className={"nav-item" + (navView === "settings" ? " active" : "")}
            data-view="settings"
            type="button"
            aria-current={navView === "settings" ? "page" : undefined}
            onClick={() => go("settings")}
          >
            <span className="nav-ico" aria-hidden="true">
              <NavIcon name="settings" />
            </span>
            <span className="nav-text">设置</span>
          </button>
          {mergedNav && (
            <div className="nav-brand">
              <BrandMark size={22} />
              <span className="nb-name">SOInsight</span>
              <span className="nb-sub">Web 控制台 · ELF 静态分析</span>
              <span className="nav-health" title={healthTitle}>
                <span className={"dot" + (s.health ? " ok" : s.healthChecked ? " bad" : "")} />
                <span>{healthText}</span>
              </span>
            </div>
          )}
        </nav>

        <div className="stage">
          {s.view === "overview" && <OverviewView />}
          {s.view === "config" && <ProjectsView />}
          {s.view === "project" && <ProjectDetailView />}
          {s.view === "results" && <ResultsView />}
          {s.view === "history" && <HistoryView />}
          {s.view === "presets" && <PresetsView />}
          {s.view === "settings" && <SettingsView />}

          <ProjectModal />
          <EditModal />
          <TaskWizardModal />
          <PresetModal />
          <ConfirmModal />

          <div id="toast-box" role="status" aria-live="polite" aria-atomic="false">
            {s.toasts.map((t) => (
              <div className={"toast " + t.kind} key={t.id}>
                {t.message}
              </div>
            ))}
          </div>
        </div>
      </div>

      <footer>
        SOInsight · Web 控制台由 backend/server.py 提供本地分析服务 · 页面与命令行的结果完全一致（同一
        Analyzer、同一 JSON Schema）
      </footer>
    </>
  );
}

export default function App() {
  return (
    <ConsoleProvider>
      <Layout />
    </ConsoleProvider>
  );
}
