import { useEffect, useState } from "react";
import { useConsole } from "../state";
import { ChevronSvg, KV } from "../components/common";
import { CAP_META } from "../shared/meta";
import { fmtBytes } from "../shared/format";
import { STYLE_LABELS, STYLE_ORDER } from "../shared/styles";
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

type SettingsTab = "style" | "env" | "caps";

const SETTINGS_TABS: { key: SettingsTab; label: string }[] = [
  { key: "style", label: "界面风格" },
  { key: "env", label: "运行环境" },
  { key: "caps", label: "分析能力" },
];

type SettingsDraft = {
  analysis_timeout_seconds: string;
  max_upload_mb: string;
  max_reports_kept: string;
  max_concurrent_analyses: string;
  max_results_kept: string;
  result_retention_days: string;
  max_tasks_kept: string;
};

const SETTING_RULES: {
  key: keyof SettingsDraft;
  label: string;
  min: number;
  max: number;
}[] = [
  { key: "analysis_timeout_seconds", label: "单次分析超时上限", min: 10, max: 3600 },
  { key: "max_upload_mb", label: "上传文件大小上限", min: 1, max: 1024 },
  { key: "max_reports_kept", label: "报告保留数量", min: 1, max: 200 },
  { key: "max_concurrent_analyses", label: "最大并发分析数", min: 1, max: 8 },
  { key: "max_results_kept", label: "运行结果保留数量", min: 0, max: 5000 },
  { key: "result_retention_days", label: "结果按天保留", min: 0, max: 3650 },
  { key: "max_tasks_kept", label: "任务保留数量", min: 0, max: 10000 },
];

const DEFAULT_SETTINGS_DRAFT: SettingsDraft = {
  analysis_timeout_seconds: "180",
  max_upload_mb: "128",
  max_reports_kept: "20",
  max_concurrent_analyses: "2",
  max_results_kept: "200",
  result_retention_days: "0",
  max_tasks_kept: "0",
};

export function SettingsView() {
  const s = useConsole();
  const [tab, setTab] = useState<SettingsTab>("style");
  const [draft, setDraft] = useState<SettingsDraft>({
    analysis_timeout_seconds: String(s.settings.analysis_timeout_seconds),
    max_upload_mb: String(s.settings.max_upload_mb),
    max_reports_kept: String(s.settings.max_reports_kept),
    max_concurrent_analyses: String(s.settings.max_concurrent_analyses),
    max_results_kept: String(s.settings.max_results_kept),
    result_retention_days: String(s.settings.result_retention_days),
    max_tasks_kept: String(s.settings.max_tasks_kept),
  });
  const [savingSettings, setSavingSettings] = useState(false);
  const h = s.health;

  useEffect(() => {
    void s.loadStorageStats();
  }, [s.loadStorageStats]);

  useEffect(() => {
    setDraft({
      analysis_timeout_seconds: String(s.settings.analysis_timeout_seconds),
      max_upload_mb: String(s.settings.max_upload_mb),
      max_reports_kept: String(s.settings.max_reports_kept),
      max_concurrent_analyses: String(s.settings.max_concurrent_analyses),
      max_results_kept: String(s.settings.max_results_kept),
      result_retention_days: String(s.settings.result_retention_days),
      max_tasks_kept: String(s.settings.max_tasks_kept),
    });
  }, [
    s.settings.analysis_timeout_seconds,
    s.settings.max_upload_mb,
    s.settings.max_reports_kept,
    s.settings.max_concurrent_analyses,
    s.settings.max_results_kept,
    s.settings.result_retention_days,
    s.settings.max_tasks_kept,
  ]);

  const updateDraft = (key: keyof SettingsDraft, value: string) => {
    setDraft((prev) => ({ ...prev, [key]: value }));
  };

  const validateDraft = (): string | null => {
    for (const rule of SETTING_RULES) {
      const raw = draft[rule.key].trim();
      if (!/^-?\d+$/.test(raw)) {
        return `${rule.label}必须是整数`;
      }
      const value = Number(raw);
      if (value < rule.min || value > rule.max) {
        return `${rule.label}必须在 ${rule.min}-${rule.max} 之间`;
      }
    }
    return null;
  };

  const submitSettings = async () => {
    const error = validateDraft();
    if (error) {
      s.showError(error);
      return;
    }
    setSavingSettings(true);
    try {
      await s.saveSettings({
        analysis_timeout_seconds: Number(draft.analysis_timeout_seconds),
        max_upload_mb: Number(draft.max_upload_mb),
        max_reports_kept: Number(draft.max_reports_kept),
        max_concurrent_analyses: Number(draft.max_concurrent_analyses),
        max_results_kept: Number(draft.max_results_kept),
        result_retention_days: Number(draft.result_retention_days),
        max_tasks_kept: Number(draft.max_tasks_kept),
      });
    } finally {
      setSavingSettings(false);
    }
  };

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
              {STYLE_ORDER.map((name) => (
                <option key={name} value={name}>
                  {STYLE_LABELS[name]}
                </option>
              ))}
            </select>
            <p className="hint" style={{ marginTop: 8 }}>
              默认风格为「清爽 SaaS」（第 3 项，快捷键 3）；同款深浅成对排列，快捷键 1-8 可快速切换。选择保存在本机浏览器，刷新与下次进入仍生效。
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
                  ["单次分析超时上限", s.settings.analysis_timeout_seconds + " s"],
                  ["上传文件大小上限", s.settings.max_upload_mb + " MiB"],
                  ["报告保留数量", s.settings.max_reports_kept + " 份"],
                  ["最大并发分析数", String(s.settings.max_concurrent_analyses)],
                  ["运行结果保留数量", s.settings.max_results_kept + " 条"],
                  [
                    "结果按天保留",
                    s.settings.result_retention_days > 0
                      ? s.settings.result_retention_days + " 天"
                      : "不按天数清理",
                  ],
                  [
                    "任务保留数量",
                    s.settings.max_tasks_kept > 0
                      ? s.settings.max_tasks_kept + " 个"
                      : "不自动清理",
                  ],
                  [
                    "结果文件占用",
                    s.storageStats
                      ? s.storageStats.results_files +
                        " 个 · " +
                        fmtBytes(s.storageStats.results_bytes)
                      : "—",
                  ],
                  [
                    "上传文件占用",
                    s.storageStats
                      ? s.storageStats.uploads_files +
                        " 个 · " +
                        fmtBytes(s.storageStats.uploads_bytes)
                      : "—",
                  ],
                  [
                    "分析报告占用",
                    s.storageStats
                      ? s.storageStats.reports_files +
                        " 个 · " +
                        fmtBytes(s.storageStats.reports_bytes)
                      : "—",
                  ],
                ]}
              />
            )}
            <form
              className="settings-form"
              noValidate
              onSubmit={(e) => {
                e.preventDefault();
                void submitSettings();
              }}
            >
              <h3 className="settings-subtitle">可修改参数</h3>
              <div className="settings-field">
                <label htmlFor="setting-timeout">单次分析超时上限（秒）</label>
                <input
                  id="setting-timeout"
                  type="number"
                  min={10}
                  max={3600}
                  step={1}
                  value={draft.analysis_timeout_seconds}
                  onChange={(e) => updateDraft("analysis_timeout_seconds", e.target.value)}
                />
                <p className="hint">范围 10–3600 秒，超过后自动终止当前分析子进程。</p>
              </div>
              <div className="settings-field">
                <label htmlFor="setting-upload">上传文件大小上限（MiB）</label>
                <input
                  id="setting-upload"
                  type="number"
                  min={1}
                  max={1024}
                  step={1}
                  value={draft.max_upload_mb}
                  onChange={(e) => updateDraft("max_upload_mb", e.target.value)}
                />
                <p className="hint">范围 1–1024 MiB，用于限制单次请求上传文件的大小。</p>
              </div>
              <div className="settings-field">
                <label htmlFor="setting-reports">报告保留数量（份）</label>
                <input
                  id="setting-reports"
                  type="number"
                  min={1}
                  max={200}
                  step={1}
                  value={draft.max_reports_kept}
                  onChange={(e) => updateDraft("max_reports_kept", e.target.value)}
                />
                <p className="hint">范围 1–200 份，超出后自动清理最早生成的分析报告。</p>
              </div>
              <div className="settings-field">
                <label htmlFor="setting-concurrency">最大并发分析数</label>
                <input
                  id="setting-concurrency"
                  type="number"
                  min={1}
                  max={8}
                  step={1}
                  value={draft.max_concurrent_analyses}
                  onChange={(e) => updateDraft("max_concurrent_analyses", e.target.value)}
                />
                <p className="hint">范围 1–8；超出的后台分析任务会进入队列等待执行。</p>
              </div>
              <div className="settings-field">
                <label htmlFor="setting-results">运行结果保留数量（条）</label>
                <input
                  id="setting-results"
                  type="number"
                  min={0}
                  max={5000}
                  step={1}
                  value={draft.max_results_kept}
                  onChange={(e) => updateDraft("max_results_kept", e.target.value)}
                />
                <p className="hint">范围 0–5000；0 表示不按数量清理，超出后自动清理最早的已完成实例及结果文件。</p>
              </div>
              <div className="settings-field">
                <label htmlFor="setting-result-days">结果按天保留（天）</label>
                <input
                  id="setting-result-days"
                  type="number"
                  min={0}
                  max={3650}
                  step={1}
                  value={draft.result_retention_days}
                  onChange={(e) => updateDraft("result_retention_days", e.target.value)}
                />
                <p className="hint">范围 0–3650；0 表示不按天数清理，仅按保留数量清理。</p>
              </div>
              <div className="settings-field">
                <label htmlFor="setting-tasks">任务保留数量（个）</label>
                <input
                  id="setting-tasks"
                  type="number"
                  min={0}
                  max={10000}
                  step={1}
                  value={draft.max_tasks_kept}
                  onChange={(e) => updateDraft("max_tasks_kept", e.target.value)}
                />
                <p className="hint">范围 0–10000；0 表示不自动清理任务，否则保留最新的任务并清理旧任务及上传文件。</p>
              </div>
              <div className="settings-actions">
                <button type="submit" className="primary" disabled={savingSettings}>
                  {savingSettings ? "保存中…" : "保存设置"}
                </button>
                <button
                  type="button"
                  disabled={savingSettings}
                  onClick={() => setDraft({ ...DEFAULT_SETTINGS_DRAFT })}
                >
                  恢复默认值
                </button>
              </div>
            </form>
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
